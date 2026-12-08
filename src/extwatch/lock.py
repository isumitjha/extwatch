"""The lock file, and the risky changes between it and what is installed now."""

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from extwatch import scan
from extwatch.scan import Extension, Problem, Scan

FORMAT = 1
STARTUP = ("*", "onStartupFinished")
LISTS = ("activationEvents", "extensionDependencies", "extensionPack")
SHOWN = 5  # paths listed in one line before "and N more"


class LockError(Exception):
    pass


@dataclass(frozen=True)
class Change:
    rule: str
    text: str


@dataclass
class Review:
    source: str
    id: str
    version: str
    old_version: str | None
    changes: list[Change]


@dataclass
class Diff:
    reviews: list[Review] = field(default_factory=list)
    removed: list[tuple[str, dict[str, Any]]] = field(default_factory=list)


def entry(extension: Extension) -> dict[str, Any]:
    return {
        "id": extension.id,
        "publisher": extension.publisher,
        "version": extension.version,
        "folder": extension.folder,
        **extension.manifest,
        "files": extension.files,
        "skipped": extension.skipped,
        "hosts": sorted(extension.hosts) if len(extension.hosts) <= scan.MAX_HOSTS else None,
    }


def dump(extensions: list[Extension], kept: dict[str, dict[str, Any]] | None = None) -> str:
    """The lock for `extensions`, added to the entries `kept` from an earlier lock."""
    sources = {source: dict(items) for source, items in (kept or {}).items()}
    for extension in extensions:
        sources.setdefault(extension.source, {})[extension.key] = entry(extension)
    sources = {source: items for source, items in sources.items() if items}
    return json.dumps({"extwatch": FORMAT, "sources": sources}, indent=2, sort_keys=True) + "\n"


def write(path: Path, text: str) -> None:
    """Replace `path` in one step, so an interrupted run never leaves half a lock."""
    if not path.name or path.name == "..":
        raise LockError(f"cannot write {path}: not a file name")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    except OSError as exc:
        raise LockError(f"cannot write {path}: {exc.strerror}") from None
    try:
        with open(fd, "w", encoding="utf-8") as file:
            file.write(text)
        os.replace(temporary, path)
    except BaseException as exc:
        temporary.unlink(missing_ok=True)
        if isinstance(exc, OSError):
            raise LockError(f"cannot write {path}: {exc.strerror}") from None
        raise


def valid(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    texts = all(isinstance(item.get(key), str) for key in ("id", "publisher", "version", "folder"))
    entry_points = all(isinstance(item.get(key), str | None) for key in ("main", "browser"))
    lists = all(
        isinstance(item.get(key), list) and all(isinstance(value, str) for value in item[key])
        for key in LISTS
    )
    maps = all(
        isinstance(item.get(key), dict)
        and all(isinstance(value, str) for value in item[key].values())
        for key in ("files", "skipped")
    )
    hosts = item.get("hosts", [])  # missing in locks written before hosts were recorded
    known = hosts is None or isinstance(hosts, list) and all(isinstance(h, str) for h in hosts)
    return texts and entry_points and lists and maps and known


def load(path: Path) -> dict[str, dict[str, dict[str, Any]]]:
    """The extensions in a lock, by source and lower-case id."""
    try:
        data = json.loads(scan.read_regular(path).decode("utf-8-sig"))
    except scan.Unreadable as exc:
        raise LockError(str(exc)) from None
    except FileNotFoundError:
        raise LockError(f"{path} does not exist; run `extwatch lock` first") from None
    except OSError as exc:
        raise LockError(f"cannot read {path}: {exc.strerror}") from None
    except (ValueError, RecursionError):
        raise LockError(f"{path} is not an extwatch lock (not valid JSON)") from None
    if not isinstance(data, dict) or "extwatch" not in data:
        raise LockError(f"{path} is not an extwatch lock")
    if data["extwatch"] != FORMAT:
        raise LockError(f"{path} was written by another version of extwatch")
    sources = data.get("sources")
    if not (
        isinstance(sources, dict)
        and all(isinstance(items, dict) for items in sources.values())
        and all(valid(item) for items in sources.values() for item in items.values())
    ):
        raise LockError(f"{path} is not an extwatch lock (unexpected structure)")
    return sources


def listing(paths: list[str]) -> str:
    more = f" and {len(paths) - SHOWN} more" if len(paths) > SHOWN else ""
    return ", ".join(paths[:SHOWN]) + more


def churn(path: str) -> bool:
    """Files that change without an update: the metadata editors write into package.json (its
    fields are compared on their own), and the bytecode Python caches next to bundled code."""
    return path == "package.json" or path.startswith("__pycache__/") or "/__pycache__/" in path


def entry_point(value: str | None) -> str:
    """`./out/main.js` and `out/main` load the same file."""
    return (value or "").removeprefix("./").removesuffix(".js")


def content(extension: Extension, paths: list[str]) -> list[Change]:
    """What the files among `paths` hide, and which of them could not be checked."""
    changes = []
    for path in paths:
        if found := extension.invisible.get(path):
            changes.append(
                Change(
                    "invisible-unicode",
                    f"invisible Unicode in {path}: {found.count:,} characters outside emoji and "
                    f"text, longest run {found.longest:,} on line {found.line:,}",
                )
            )
        if path in extension.unscanned:
            changes.append(
                Change(
                    "unscanned",
                    f"{path} is larger than {scan.MAX_SCAN // scan.MIB} MiB and was not scanned for "
                    "invisible Unicode",
                )
            )
    if unchecked := [
        f"{path} ({extension.skipped[path]})" for path in paths if path in extension.skipped
    ]:
        changes.append(
            Change("unchecked", f"files that could not be checked: {listing(unchecked)}")
        )
    return changes


def compare(old: dict[str, Any] | None, new: Extension) -> list[Change]:
    """The risky changes from the locked `old` to the installed `new` (`None`: not locked)."""
    changes = [Change("new", "not in the lock")] if old is None else []
    manifest = new.manifest
    if old is not None and old["publisher"].lower() != new.publisher.lower():
        text = f"publisher changed from {old['publisher']} to {new.publisher}"
        changes.append(Change("publisher", text))
    for key in ("main", "browser"):
        value = manifest[key]
        if not value or (old is not None and entry_point(value) == entry_point(old[key])):
            continue
        if scan.inside(value).startswith("../"):
            changes.append(Change("entry-point", f"{key} points outside the extension: {value}"))
        elif old is not None:
            text = f"{key} changed from {old[key] or 'none'} to {value}"
            changes.append(Change("entry-point", text))
    if old is not None:
        for key in ("extensionDependencies", "extensionPack"):
            known = {value.lower() for value in old[key]}
            if added := [value for value in manifest[key] if value.lower() not in known]:
                changes.append(Change("dependency", f"new in {key}: {', '.join(added)}"))
        if "hosts" in old and len(new.hosts) > scan.MAX_HOSTS:
            if old["hosts"] is not None:  # said once, not at every diff
                text = f"more than {scan.MAX_HOSTS:,} hostnames in JavaScript, too many to compare"
                changes.append(Change("network", text))
        elif "hosts" in old and (fresh := sorted(new.hosts - set(old["hosts"] or []))):
            changes.append(Change("network", f"new hostnames in JavaScript: {listing(fresh)}"))
    started = [event for event in STARTUP if event in manifest["activationEvents"]]
    if started and not (old and set(STARTUP) & set(old["activationEvents"])):
        text = f'starts with the editor: activationEvents include "{started[0]}"'
        changes.append(Change("activation", text))
    before_files = old["files"] if old else {}
    before_skipped = old["skipped"] if old else {}
    before = set(before_files) | set(before_skipped)
    now = set(new.files) | set(new.skipped)
    if added := sorted(path for path in now - before if path in new.executables):
        changes.append(Change("executable", f"new native or executable files: {listing(added)}"))
    changed = sorted(
        path
        for path in now | before
        if (before_files.get(path), before_skipped.get(path))
        != (new.files.get(path), new.skipped.get(path))
    )
    changes += content(new, changed)
    # Editors install every version into a folder of its own, named after it.
    if old is not None and (old["version"] == new.version or old["folder"] == new.folder):
        if old["version"] != new.version:
            text = f"version changed from {old['version']} to {new.version} in the same folder"
            changes.append(Change("in-place", text))
        if edited := [path for path in changed if not churn(path)]:
            text = f"{len(edited)} files changed without an update: {listing(edited)}"
            changes.append(Change("in-place", text))
    return changes


def diff(locked: dict[str, dict[str, dict[str, Any]]], found: Scan) -> Diff:
    result = Diff()
    for source in found.sources + sorted(set(locked) - set(found.sources)):
        old = locked.get(source, {})
        installed = {e.key: e for e in found.extensions if e.source == source}
        gone = {key: item for key, item in old.items() if key not in installed}
        reviews = [unreadable(p, gone) for p in found.problems if p.source == source]
        for key in sorted(installed):
            extension = installed[key]
            item = old.get(key)
            if item is None:  # the same name from another publisher replaces a locked one
                name = key.partition(".")[2]
                same = [k for k, v in gone.items() if v["id"].partition(".")[2].lower() == name]
                item = gone.pop(same[0]) if len(same) == 1 else None
            if changes := compare(item, extension):
                old_version = item["version"] if item else None
                reviews.append(
                    Review(source, extension.id, extension.version, old_version, changes)
                )
        result.reviews += sorted(reviews, key=lambda review: review.id.lower())
        result.removed += [(source, gone[key]) for key in sorted(gone)]
    return result


def owner(folder: str, items: dict[str, dict[str, Any]]) -> str | None:
    """The locked extension in `folder`: the one locked there, or the one whose id and a version
    make up its name, as editors name the folder they install each version into."""
    if key := next((k for k, item in items.items() if item["folder"] == folder), None):
        return key
    return next((k for k in items if re.fullmatch(rf"{re.escape(k)}-\d.*", folder.lower())), None)


def unreadable(problem: Problem, gone: dict[str, dict[str, Any]]) -> Review:
    """A folder that could not be checked, named after the locked extension it held, if any."""
    change = [Change("unreadable", problem.reason)]
    if extension := problem.extension:
        item = gone.pop(extension.key, None)
        old_version = item["version"] if item else None
        return Review(problem.source, extension.id, extension.version, old_version, change)
    key = owner(problem.folder, gone)
    if key is None:
        return Review(problem.source, problem.folder, "", None, change)
    item = gone.pop(key)
    return Review(problem.source, item["id"], "", item["version"], change)
