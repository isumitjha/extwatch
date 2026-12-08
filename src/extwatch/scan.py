"""Find installed editor extensions and read their files without running or following anything."""

import hashlib
import json
import os
import posixpath
import re
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Per-user extensions folders, under the home folder on macOS, Linux and Windows alike.
EDITORS = {
    "vscode": ".vscode/extensions",
    "vscode-insiders": ".vscode-insiders/extensions",
    "cursor": ".cursor/extensions",
    "windsurf": ".windsurf/extensions",
    "vscodium": ".vscode-oss/extensions",
}
MIB = 1024 * 1024
MAX_MANIFEST = 4 * MIB
MAX_SCAN = 64 * MIB  # larger JavaScript is hashed but not scanned for invisible characters
MAX_TOTAL = 4096 * MIB  # bytes read from one extension
MAX_ENTRIES = 100_000  # files and folders in one extension
MAX_DEPTH = 64
CHUNK = MIB

# Publisher and name as VS Code accepts them; anything else is not an installed extension.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}")
JAVASCRIPT = (".js", ".mjs", ".cjs")
NATIVE = re.compile(r"\.(?:node|exe|dll|dylib|so(?:\.\d+)*)$", re.IGNORECASE)
SCRIPT = re.compile(r"\.(?:sh|bash|zsh|command|ps1|bat|cmd)$", re.IGNORECASE)
# ELF, Mach-O (both byte orders, 32 and 64 bit, universal) and Windows PE.
BINARY = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xca\xfe\xba\xbf",
    b"MZ",
)

# Characters that show as nothing: zero-width characters, the combining grapheme joiner, the
# Khmer inherent vowels, variation selectors (Mongolian ones included), tag characters, and the
# Hangul fillers and blank braille pattern, which show as blank space.
INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200d\u2060-\u2064\u2800\u3164"
    "\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
EMOJI_SELECTORS = ("\ufe0e", "\ufe0f")
JOINERS = ("\u200c", "\u200d", "\ufe0f\u200d")
# A subdivision flag such as England's: U+1F3F4, then its code in tag letters and digits.
FLAG_TAGS = re.compile("[\U000e0030-\U000e0039\U000e0061-\U000e007a]{1,7}\U000e007f")
RUN_LIMIT = 16
TOTAL_LIMIT = 64
# The host of a URL that starts a string literal, after any user name and password; the
# scheme in any case, and the slashes also as \/ the way JSON and some minifiers write them.
URL = re.compile(r"""["'`](?i:https?|wss?):(?:\\?/){2}(?:[^\s"'`/@\\]*+@)?([A-Za-z0-9.-]++)""")
MAX_HOSTS = 1_000  # per extension; with more, they are too many to compare

# Directory and file descriptors make every step relative to a folder that is already open, so
# nothing renamed or swapped for a symlink meanwhile is followed. Windows lacks them.
FD_WALK = os.scandir in os.supports_fd and os.open in os.supports_dir_fd
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)

Folder = int | str  # an open directory descriptor, or a path where there are none


class Unreadable(Exception):
    """Why a file or an extension could not be read."""


@dataclass(frozen=True)
class Source:
    name: str  # the editor, or the folder given with --dir
    path: Path


@dataclass(frozen=True)
class Invisible:
    count: int  # invisible characters outside emoji and text
    longest: int  # the longest run of them
    line: int  # the line where that run starts


@dataclass
class Extension:
    source: str
    folder: str
    publisher: str
    name: str
    version: str
    manifest: dict[str, Any]  # the fields a lock records: entry points, activation, dependencies
    files: dict[str, str] = field(default_factory=dict)  # path -> SHA-256
    skipped: dict[str, str] = field(default_factory=dict)  # path -> why it was not read
    executables: set[str] = field(default_factory=set)
    invisible: dict[str, Invisible] = field(default_factory=dict)
    unscanned: set[str] = field(default_factory=set)  # JavaScript too large to scan
    hosts: set[str] = field(default_factory=set)  # in URLs in its JavaScript

    @property
    def id(self) -> str:
        return f"{self.publisher}.{self.name}"

    @property
    def key(self) -> str:
        return self.id.lower()


@dataclass(frozen=True)
class Problem:
    source: str
    folder: str
    reason: str
    extension: Extension | None = None  # when its package.json could be read


@dataclass
class Scan:
    sources: list[str] = field(default_factory=list)
    extensions: list[Extension] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)


def default_sources(home: Path) -> list[Source]:
    return [Source(name, home / rel) for name, rel in EDITORS.items() if (home / rel).is_dir()]


def written(run: str, before: str, after: str) -> bool:
    """Whether `run`, between `before` and `after`, is how emoji or a script is written."""
    visible = before > "\x7f" and before.isprintable() and not before.isspace()
    if run in EMOJI_SELECTORS:  # U+2764 U+FE0F is a red heart; 1 U+FE0F U+20E3 a keycap
        mark = unicodedata.category(before).startswith("M") if before else True
        return (visible and not mark) or after == "\u20e3"
    if run in JOINERS:  # emoji sequences, Persian and Indic text
        return visible
    return before == "\U0001f3f4" and bool(FLAG_TAGS.fullmatch(run))  # a subdivision flag


def invisible(text: str) -> Invisible | None:
    """Invisible characters in `text` that are not part of emoji or text, if there are enough
    to hide code in: a run of RUN_LIMIT or more, or TOTAL_LIMIT or more in all."""
    count = longest = start = 0
    for match in INVISIBLE.finditer(text):
        run = match.group()
        before = text[match.start() - 1] if match.start() else ""
        if written(run, before, text[match.end() : match.end() + 1]):
            continue
        count += len(run)
        if len(run) > longest:
            longest, start = len(run), match.start()
    if longest >= RUN_LIMIT or count >= TOTAL_LIMIT:
        return Invisible(count, longest, text.count("\n", 0, start) + 1)
    return None


def entry_files(manifest: dict[str, Any]) -> set[str]:
    """The files that `main` and `browser` can load, as Node resolves `./out/main`."""
    found = set()
    for value in (manifest["main"], manifest["browser"]):
        if value and not (path := inside(value)).startswith("../"):
            found |= {path, f"{path}.js", posixpath.normpath(f"{path}/index.js")}
    return found


def inside(value: str) -> str:
    """An entry point as a path in the extension; it starts with ../ if it is outside it."""
    path = posixpath.normpath(value.replace("\\", "/"))
    return f"../{path}" if posixpath.isabs(path) else path


def hosts(text: str, limit: int) -> set[str]:
    """Up to `limit` host names and IPv4 addresses of the URLs written out in strings in `text`."""
    found = set()
    for match in URL.finditer(text):
        if len(found) >= limit:
            break
        if len(match[1]) > 253:  # longer than a host name can be
            continue
        labels = match[1].strip(".").lower().split(".")
        numeric = len(labels) == 4 and all(label.isdigit() for label in labels)
        if len(labels) > 1 and all(labels) and (labels[-1].isalpha() or numeric):
            found.add(".".join(labels))
    return found


# Tokens that always match, unterminated strings and comments included, so both passes take
# linear time whatever the input.
COMMENTS = re.compile(
    r'"(?:[^"\\]|\\.)*+"?|(?P<comment>//[^\n]*+|/\*(?:[^*]|\*(?!/))*+(?:\*/)?)|[^"/]++|/',
    re.DOTALL,
)
TRAILING_COMMAS = re.compile(r'"(?:[^"\\]|\\.)*+"?|(?P<comma>,(?=\s*+[}\]]))|[^",]++|,', re.DOTALL)


def lenient_json(text: str) -> Any:
    """Parse JSON, or JSON with comments and trailing commas as editors accept it."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    text = COMMENTS.sub(lambda m: " " if m["comment"] else m[0], text)
    text = TRAILING_COMMAS.sub(lambda m: "" if m["comma"] else m[0], text)
    return json.loads(text)


def strings(value: Any) -> list[str]:
    if isinstance(value, str):
        value = [value]
    return (
        sorted({item for item in value if isinstance(item, str)}) if isinstance(value, list) else []
    )


def parse_manifest(data: bytes) -> tuple[str, str, str, dict[str, Any]]:
    """Publisher, name, version and the recorded fields of a package.json."""
    try:
        manifest = lenient_json(data.decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise Unreadable("package.json is not UTF-8") from None
    except (ValueError, RecursionError):
        raise Unreadable("package.json is not valid JSON") from None
    if not isinstance(manifest, dict):
        raise Unreadable("package.json is not a JSON object")
    publisher, name, version = (manifest.get(key) for key in ("publisher", "name", "version"))
    if not (isinstance(publisher, str) and isinstance(name, str)):
        raise Unreadable("package.json has no publisher or name")
    if not (NAME.fullmatch(publisher) and NAME.fullmatch(name)):
        raise Unreadable("package.json has an invalid publisher or name")
    if not (isinstance(version, str) and 0 < len(version) <= 64):
        raise Unreadable("package.json has no valid version")
    fields = {
        key: manifest[key] if isinstance(manifest.get(key), str) else None
        for key in ("main", "browser")
    }
    for key in ("activationEvents", "extensionDependencies", "extensionPack"):
        fields[key] = strings(manifest.get(key))
    return publisher, name, version, fields


def why(exc: OSError | Unreadable) -> str:
    if isinstance(exc, Unreadable):
        return str(exc)
    where = f"{exc.filename}: " if isinstance(exc.filename, str) else ""
    return f"cannot be read ({where}{exc.strerror or exc})"


def kind(info: os.stat_result) -> str | None:
    """Why a file is not read, judged without opening it: opening a FIFO or device can block."""
    if stat.S_ISLNK(info.st_mode):
        return "a symbolic link, not followed"
    if not stat.S_ISREG(info.st_mode):
        return "not a regular file"
    return None


def lstat(folder: Folder, name: str) -> os.stat_result:
    if isinstance(folder, int):
        return os.stat(name, dir_fd=folder, follow_symlinks=False)
    return os.lstat(os.path.join(folder, name))


def open_file(folder: Folder, name: str, info: os.stat_result) -> int:
    """A descriptor for the regular file `name`, never through a symlink put there after `info`."""
    if isinstance(folder, int):
        fd = os.open(name, os.O_RDONLY | NOFOLLOW, dir_fd=folder)
    else:
        fd = os.open(os.path.join(folder, name), os.O_RDONLY | NOFOLLOW)
    opened = os.fstat(fd)
    if stat.S_ISREG(opened.st_mode) and os.path.samestat(info, opened):
        return fd
    os.close(fd)
    raise Unreadable("changed while being read")


def enter(folder: Folder, name: str, info: os.stat_result) -> Folder:
    """The subfolder `name`, which `info` showed to be a folder and not a symlink."""
    if isinstance(folder, str):
        return os.path.join(folder, name)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags, dir_fd=folder)
    if os.path.samestat(info, os.fstat(fd)):
        return fd
    os.close(fd)
    raise Unreadable(f"{name} changed while being read")


def leave(folder: Folder) -> None:
    if isinstance(folder, int):
        os.close(folder)


def read_small(folder: Folder, name: str, limit: int) -> bytes:
    try:
        info = lstat(folder, name)
    except FileNotFoundError:
        raise Unreadable(f"no {name}") from None
    if reason := kind(info):
        raise Unreadable(f"{name} is {reason}")
    if info.st_size > limit:
        raise Unreadable(f"{name} is larger than {limit // MIB} MiB")
    with open(open_file(folder, name, info), "rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise Unreadable(f"{name} is larger than {limit // MIB} MiB")
    return data


def entries(folder: Folder) -> list[os.DirEntry[str]]:
    with os.scandir(folder) as found:
        return sorted(found, key=lambda entry: entry.name)


class Reader:
    """Hashes every file of one extension, within the limits above."""

    def __init__(self, extension: Extension) -> None:
        self.extension = extension
        self.code = entry_files(extension.manifest)  # loaded as JavaScript whatever their name
        self.entries = 0
        self.bytes = 0

    def walk(self, folder: Folder, prefix: str = "", depth: int = 0) -> None:
        for entry in entries(folder):
            self.entries += 1
            if self.entries > MAX_ENTRIES:
                raise Unreadable(f"more than {MAX_ENTRIES:,} files and folders")
            path = prefix + entry.name
            info = entry.stat(follow_symlinks=False)
            if entry.is_junction():
                self.extension.skipped[path] = "a junction, not followed"
            elif stat.S_ISDIR(info.st_mode):
                if depth == MAX_DEPTH:
                    raise Unreadable(f"folders nested more than {MAX_DEPTH} deep")
                child = enter(folder, entry.name, info)
                try:
                    self.walk(child, f"{path}/", depth + 1)
                finally:
                    leave(child)
            else:
                self.file(folder, entry.name, path, info)

    def file(self, folder: Folder, name: str, path: str, info: os.stat_result) -> None:
        extension = self.extension
        if NATIVE.search(name) or SCRIPT.search(name):
            extension.executables.add(path)
        if reason := kind(info):
            extension.skipped[path] = reason
            return
        self.bytes += info.st_size
        if self.bytes > MAX_TOTAL:
            raise Unreadable(f"more than {MAX_TOTAL // MIB:,} MiB of files")
        javascript = name.lower().endswith(JAVASCRIPT) or path in self.code
        digest, size, head, chunks = hashlib.sha256(), 0, b"", []
        try:
            with open(open_file(folder, name, info), "rb") as file:
                while chunk := file.read(CHUNK):
                    size += len(chunk)
                    if size > info.st_size:
                        raise Unreadable("changed while being read")
                    digest.update(chunk)
                    head = head or chunk[:4]
                    if javascript and info.st_size <= MAX_SCAN:
                        chunks.append(chunk)
        except (OSError, Unreadable) as exc:
            extension.skipped[path] = why(exc)
            return
        extension.files[path] = digest.hexdigest()
        if head.startswith(BINARY) or (head.startswith(b"#!") and not javascript):
            extension.executables.add(path)
        if javascript and info.st_size > MAX_SCAN:
            extension.unscanned.add(path)
        elif javascript:
            text = b"".join(chunks).decode("utf-8-sig", "replace")
            if found := invisible(text):
                extension.invisible[path] = found
            if (
                room := MAX_HOSTS + 1 - len(extension.hosts)
            ) > 0:  # one more shows there are too many
                extension.hosts |= hosts(text, room)


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(number) for number in re.findall(r"\d+", version))


def obsolete(root: Folder) -> set[str]:
    """Folders the editor has marked for removal; it no longer loads them."""
    try:
        marked = lenient_json(read_small(root, ".obsolete", MAX_MANIFEST).decode("utf-8-sig"))
    except (OSError, Unreadable, ValueError, RecursionError):
        return set()  # usually missing; when broken, no folder is treated as removed
    return {name for name, value in marked.items() if value} if isinstance(marked, dict) else set()


def manifest(source: Source, root: Folder, name: str, info: os.stat_result) -> Extension:
    folder = enter(root, name, info)
    try:
        data = read_small(folder, "package.json", MAX_MANIFEST)
    finally:
        leave(folder)
    publisher, ext_name, version, fields = parse_manifest(data)
    return Extension(source.name, name, publisher, ext_name, version, fields)


def scan_source(source: Source, full: bool, found: Scan) -> None:
    root: Folder = str(source.path)
    if FD_WALK:  # the extensions folder itself may be a symlink, as when ~/.vscode is one
        root = os.open(source.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NONBLOCK)
    try:
        removed = obsolete(root)
        newest: dict[str, Extension] = {}
        for entry in entries(root):
            if entry.name in removed:
                continue
            try:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or entry.is_junction():
                    raise Unreadable("a symbolic link, not read")
                if not stat.S_ISDIR(info.st_mode):
                    continue  # the editor's own files, such as extensions.json
                extension = manifest(source, root, entry.name, info)
            except (OSError, Unreadable) as exc:
                found.problems.append(Problem(source.name, entry.name, why(exc)))
                continue
            # Updates can leave the previous version's folder behind; the newest is loaded.
            other = newest.get(extension.key)
            if other is None or version_key(extension.version) > version_key(other.version):
                newest[extension.key] = extension
        for key in sorted(newest):
            extension = newest[key]
            if full:
                try:
                    info = lstat(root, extension.folder)
                    if not stat.S_ISDIR(info.st_mode):
                        raise Unreadable("changed while being read")
                    folder = enter(root, extension.folder, info)
                    try:
                        Reader(extension).walk(folder)
                    finally:
                        leave(folder)
                except (OSError, Unreadable) as exc:
                    found.problems.append(
                        Problem(source.name, extension.folder, why(exc), extension)
                    )
                    continue
            found.extensions.append(extension)
    finally:
        leave(root)


def read_regular(path: Path) -> bytes:
    """The bytes of a file named on the command line; a FIFO or device is refused unopened."""
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise Unreadable(f"{path} is not a regular file")
    with open(path, "rb") as file:
        return file.read()


def scan(sources: list[Source], full: bool) -> Scan:
    """Every extension in `sources`; with `full`, every file of each one is read and hashed."""
    found = Scan()
    for source in sources:
        scan_source(source, full, found)
        found.sources.append(source.name)
    return found
