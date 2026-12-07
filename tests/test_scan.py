import hashlib
import json
import os

import pytest
from conftest import install

from extwatch import scan
from extwatch.scan import (
    FLAG_TAGS,
    Invisible,
    Source,
    Unreadable,
    hosts,
    invisible,
    lenient_json,
    parse_manifest,
)

RUN_LIMIT, TOTAL_LIMIT = 16, 64  # as documented in the README
HEART = "\u2764\ufe0f"  # red heart: U+2764 and the emoji variation selector VS16
ENGLAND = "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f"
FAMILY = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
RAINBOW = "\U0001f3f3\ufe0f\u200d\U0001f308"
KEYCAP = "1\ufe0f\u20e3"
PERSIAN = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"  # ZWNJ between two letters
CJK_VARIANT = "\u845b\U000e0100"  # an ideograph with an ideographic variation selector


def hidden(size: int) -> str:
    """Bytes encoded as variation selectors, the way GlassWorm hid its loader."""
    return "".join(
        chr(0xFE00 + byte) if byte < 16 else chr(0xE0100 + byte - 16)
        for byte in (n % 256 for n in range(size))
    )


@pytest.mark.parametrize(
    "text",
    [
        f"const a = 1;\nconst s = '{hidden(400)}';\neval(decode(s));\n",
        "x = `" + "\u200b" * RUN_LIMIT + "`",
        "x = '" + "".join(chr(0xE0000 + 0x20 + n % 90) for n in range(40)) + "'",
        "x = '" + hidden(RUN_LIMIT) + "'",
        "\n".join(f"v{n} = 'a\u200b'" for n in range(TOTAL_LIMIT)),
        ("\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in "eval(atob(x))") + "\U000e007f") * 5,
        "x = '" + "\u3164\ufe00\ufe01" * 40 + "'",
        "x = '" + "\u2800\ufe00\ufe01" * 40 + "'",
        "x = '" + "\u200e\ufe00\ufe01" * 40 + "'",
        "x = '" + "\u00ad\ufe00" * TOTAL_LIMIT + "'",
        "x = '" + "\u034f\ufe00\ufe01" * 40 + "'",
        "x = '" + "\u00e9\ufe00\ufe01\ufe02" * 22 + "'",
        "x = '" + ("a" + ENGLAND[1:]) * 11 + "'",
        "x = '" + "\u00e9\ufe00\ufe01" * 40 + "'",
        "x = '" + "\u4e2d\ufe00\ufe01" * 40 + "'",
        "x = '" + "\u17b4\ufe00\ufe01" * 40 + "'",
        "x = '" + "\u180b\ufe00\ufe01" * 40 + "'",
        "x = '" + "\ufffd\ufe00" * TOTAL_LIMIT + "'",
        "x = '" + "\u0301\ufe0f" * TOTAL_LIMIT + "'",
        "x = '" + "a\U000e0100" * TOTAL_LIMIT + "'",
        "x = '" + "".join("\u845b" + chr(0xE0100 + n % 240) for n in range(2010)) + "'",
        "x = '" + "\u200e\ufe0f" * TOTAL_LIMIT + "'",
        "x = '" + "\u3000\u200d" * TOTAL_LIMIT + "'",
    ],
    ids=[
        "glassworm",
        "zero-width-run",
        "tag-run",
        "run-at-limit",
        "scattered",
        "ascii-in-flag-tags",
        "hangul-filler",
        "braille-blank",
        "after-format-character",
        "after-soft-hyphen",
        "grapheme-joiner",
        "three-after-a-letter",
        "flag-tags-without-a-flag",
        "two-after-a-letter",
        "two-after-an-ideograph",
        "after-khmer-inherent-vowel",
        "after-mongolian-selector",
        "after-replacement-character",
        "emoji-selector-after-a-mark",
        "ideographic-selector-after-a-latin-letter",
        "bytes-as-ideographic-selectors-after-ideographs",
        "emoji-selector-after-a-format-character",
        "joiner-after-a-space",
    ],
)
def test_hidden_code_is_found(text):
    assert invisible(text) is not None


def test_the_finding_counts_and_locates_the_longest_run():
    text = "a = '\u200b'\n" * 3 + "b = '" + hidden(100) + "'\n"
    assert invisible(text) == Invisible(count=103, longest=100, line=4)


@pytest.mark.parametrize(
    "text",
    [
        "const love = '" + HEART * 10_000 + "';",
        f"flags = ['{ENGLAND}', '{ENGLAND}'] * 100",
        f"family = '{FAMILY}'; pride = '{RAINBOW}';" * 1000,
        f"keys = '{KEYCAP}'" * 1000,
        f"fa = '{PERSIAN}'" * 1000,
        f"jp = '{CJK_VARIANT}'" * 10,
        "\ufeffconsole.log('a file that starts with a byte order mark')",
        "x = '" + "\u200b" * (RUN_LIMIT - 1) + "'",
        "\n".join(f"v{n} = 'a\u200b'" for n in range(TOTAL_LIMIT - 1)),
        "plain ASCII only",
    ],
    ids=[
        "emoji-vs16",
        "subdivision-flag",
        "zwj-sequences",
        "keycaps",
        "persian-zwnj",
        "ideographic-variant",
        "bom",
        "run-below-limit",
        "scattered-below-limit",
        "ascii",
    ],
)
def test_emoji_and_text_are_not_findings(text):
    assert invisible(text) is None


def test_a_flag_tag_sequence_must_end_with_cancel_tag():
    assert FLAG_TAGS.fullmatch(ENGLAND[1:])
    assert not FLAG_TAGS.fullmatch(ENGLAND[1:-1])
    # Tag characters that only look like a flag still count, after a flag or not.
    assert invisible("\U0001f3f4" + ENGLAND[1:-1] * 4) is not None


def test_hosts_come_from_urls_written_in_strings():
    text = """
    // see https://docs.example.com/guide, which is in a comment, not a string
    fetch("https://API.Example.net/v1/upload?x=1");
    const ws = new WebSocket('wss://socket.example.org:8443/live');
    const login = `https://user:secret@login.example.com/`;
    get("http://203.0.113.7/payload");
    get("https://localhost:3000"); get("http://1.2.3"); get("https://bad..example.com");
    get("HTTPS://Upper.Example.com/"); get('https:\\/\\/escaped.example.org\\/x');
    get("https://%s.example.com");  // longer than a host name can be
    """.replace("%s", "b" * 250)
    assert hosts(text, 100) == {
        "api.example.net",
        "socket.example.org",
        "login.example.com",
        "203.0.113.7",
        "upper.example.com",
        "escaped.example.org",
    }
    assert len(hosts(text, 3)) == 3


def test_lenient_json_accepts_comments_and_trailing_commas():
    text = """{
      // a comment
      "url": "https://example.com/a//b", /* block
      comment */ "list": [1, 2,],
      "text": "keeps /* this */ and \\" quotes, ]",
    }"""
    assert lenient_json(text) == {
        "url": "https://example.com/a//b",
        "list": [1, 2],
        "text": 'keeps /* this */ and " quotes, ]',
    }
    with pytest.raises(ValueError):
        lenient_json('{"a": 1')


@pytest.mark.parametrize(
    "text",
    [
        "/*a" * 1_400_000,
        '"' + '\\"' * 2_000_000,
        "[" + "/" * 4_000_000,
        '{"a": [1,' + " " * 4_000_000,
    ],
    ids=["open-comments", "open-strings", "slashes", "spaces-after-comma"],
)
def test_lenient_json_takes_linear_time_on_broken_input(text):
    # A pattern that rescans from every unclosed comment or string would take hours here.
    with pytest.raises(ValueError):
        lenient_json(text)


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"[" * 100_000, "package.json is not valid JSON"),
        (b'{"publisher": "a", "name": "b", "version": ' + b"9" * 5000 + b"}", "not valid JSON"),
        (b"\xff\xfe{}", "package.json is not UTF-8"),
        (b"[]", "package.json is not a JSON object"),
        (b'{"name": "b", "version": "1.0.0"}', "package.json has no publisher or name"),
        (b'{"publisher": "a\\u001b", "name": "b", "version": "1"}', "invalid publisher or name"),
        (b'{"publisher": "a", "name": "b.c", "version": "1"}', "invalid publisher or name"),
        (b'{"publisher": "a", "name": "b", "version": 1}', "package.json has no valid version"),
        (b'{"publisher": "a", "name": "b", "version": ""}', "package.json has no valid version"),
    ],
)
def test_broken_manifests_are_reported(data, reason):
    with pytest.raises(Unreadable, match=reason):
        parse_manifest(data)


def test_manifest_fields_are_normalised():
    data = {
        "publisher": "example",
        "name": "tool",
        "version": "2.0.0",
        "main": ["not", "a", "string"],
        "browser": "./web.js",
        "activationEvents": "*",
        "extensionDependencies": ["b.b", 3, "a.a", "a.a"],
    }
    assert parse_manifest(json.dumps(data).encode()) == (
        "example",
        "tool",
        "2.0.0",
        {
            "main": None,
            "browser": "./web.js",
            "activationEvents": ["*"],
            "extensionDependencies": ["a.a", "b.b"],
            "extensionPack": [],
        },
    )


@pytest.fixture(params=[True, False], ids=["descriptors", "paths"])
def walk_mode(request, monkeypatch):
    """Run a test with directory descriptors and with the plain-path walk used on Windows."""
    monkeypatch.setattr(scan, "FD_WALK", request.param)
    return request.param


def read(folder):
    found = scan.scan([Source("test", folder)], full=True)
    return found.extensions, found.problems


def test_files_are_hashed_and_classified(vscode, walk_mode):
    body = b"\x7fELF" + bytes(100)
    install(
        vscode,
        files={
            "out/extension.js": "run()",
            "bin/tool": body,
            "bin/start.sh": "echo hi",
            "lib/addon.node": "",
            "lib/libz.so.1.2": "",
            "README.md": "# Usage\n#! only counts at the start",
            "bin/cli.js": "#!/usr/bin/env node\nrun()",
            "bin/win": b"MZ\x90\x00",
            "bin/fat64": b"\xca\xfe\xba\xbf",
        },
    )
    [extension], problems = read(vscode)
    assert problems == []
    assert extension.files["bin/tool"] == hashlib.sha256(body).hexdigest()
    assert sorted(extension.files) == [
        "README.md",
        "bin/cli.js",
        "bin/fat64",
        "bin/start.sh",
        "bin/tool",
        "bin/win",
        "lib/addon.node",
        "lib/libz.so.1.2",
        "out/extension.js",
        "package.json",
    ]
    assert extension.executables == {
        "bin/fat64",
        "bin/tool",
        "bin/win",
        "bin/start.sh",
        "lib/addon.node",
        "lib/libz.so.1.2",
    }
    assert extension.skipped == {}


def test_symlinks_inside_an_extension_are_never_followed(tmp_path, vscode, walk_mode):
    secret = tmp_path / "secret.txt"
    secret.write_text("outside the extension")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "inner.js").write_text("outside too")
    folder = install(vscode, files={"out/extension.js": "run()"})
    (folder / "out" / "link.js").symlink_to(secret)
    (folder / "dir-link").symlink_to(outside)
    (folder / "dangling").symlink_to(tmp_path / "missing")
    [extension], _ = read(vscode)
    assert extension.skipped == {
        "dangling": "a symbolic link, not followed",
        "dir-link": "a symbolic link, not followed",
        "out/link.js": "a symbolic link, not followed",
    }
    assert sorted(extension.files) == ["out/extension.js", "package.json"]
    hashes = {hashlib.sha256(p.read_bytes()).hexdigest() for p in (secret, outside / "inner.js")}
    assert not hashes & set(extension.files.values())


def test_a_symlinked_package_json_or_extension_folder_is_not_read(tmp_path, vscode, walk_mode):
    real = install(tmp_path / "elsewhere", "example.real")
    (vscode / "example.linked-1.0.0").symlink_to(real)
    folder = vscode / "example.manifest-1.0.0"
    folder.mkdir()
    (folder / "package.json").symlink_to(real / "package.json")
    extensions, problems = read(vscode)
    assert extensions == []
    assert [(p.folder, p.reason) for p in problems] == [
        ("example.linked-1.0.0", "a symbolic link, not read"),
        ("example.manifest-1.0.0", "package.json is a symbolic link, not followed"),
    ]


def test_fifos_are_refused_without_being_opened(vscode, walk_mode):
    folder = install(vscode)
    os.mkfifo(folder / "pipe.js")  # opening it for reading would block until a writer comes
    [extension], _ = read(vscode)
    assert extension.skipped == {"pipe.js": "not a regular file"}


@pytest.mark.parametrize("nofollow", [True, False], ids=["nofollow", "without-nofollow"])
def test_a_file_swapped_for_a_symlink_while_reading_is_not_followed(
    tmp_path, vscode, walk_mode, monkeypatch, nofollow
):
    if not nofollow:  # as on Windows: only the check that the opened file is the listed one
        monkeypatch.setattr(scan, "NOFOLLOW", os.O_NONBLOCK)
    secret = tmp_path / "secret.js"
    secret.write_text("out")  # shorter than the listed file, so only the identity check can tell
    victim = install(vscode, files={"victim.js": "inside"}) / "victim.js"
    real_open = os.open

    def swap_then_open(path, flags, mode=0o777, *, dir_fd=None):
        if str(path).endswith("victim.js") and not victim.is_symlink():
            victim.unlink()
            victim.symlink_to(secret)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap_then_open)
    [extension], _ = read(vscode)
    assert "victim.js" not in extension.files
    reason = "cannot be read" if nofollow else "changed while being read"
    assert extension.skipped["victim.js"].startswith(reason)


def test_a_folder_swapped_for_a_symlink_while_reading_is_not_entered(tmp_path, vscode, monkeypatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "payload.js").write_text("outside")
    sub = install(vscode, files={"sub/inner.js": "inside"}) / "sub"
    real_open = os.open

    def swap_then_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == "sub" and not sub.is_symlink():
            sub.rename(sub.with_name("moved"))
            sub.symlink_to(outside)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap_then_open)
    extensions, [problem] = read(vscode)
    assert extensions == []
    assert problem.reason.startswith("cannot be read (sub: ")
    assert problem.extension is not None
    assert "sub/payload.js" not in problem.extension.files


def test_large_javascript_is_hashed_but_not_scanned(vscode, walk_mode, monkeypatch):
    monkeypatch.setattr(scan, "MAX_SCAN", scan.MIB)
    big = "// " + hidden(100) + "x" * scan.MIB
    install(
        vscode,
        files={"big.js": big, "fits.js": "x" * scan.MIB, "huge": b"\x7fELF" + bytes(scan.MIB)},
    )
    [extension], _ = read(vscode)
    assert extension.skipped == {}
    assert extension.files["big.js"] == hashlib.sha256(big.encode()).hexdigest()
    assert extension.unscanned == {"big.js"}
    assert extension.invisible == {}
    assert "huge" in extension.executables


@pytest.mark.parametrize(
    ("limit", "value", "reason"),
    [
        ("MAX_ENTRIES", 5, "more than 5 files and folders"),
        ("MAX_DEPTH", 2, "folders nested more than 2 deep"),
        ("MAX_TOTAL", 3 * scan.MIB, "more than 3 MiB of files"),
    ],
)
def test_extensions_past_a_limit_are_reported_not_read(vscode, monkeypatch, limit, value, reason):
    monkeypatch.setattr(scan, limit, value)
    files = {f"a/b/c/{n}.bin": bytes(scan.MIB) for n in range(4)}
    install(vscode, files=files)
    extensions, [problem] = read(vscode)
    assert extensions == []
    assert problem.reason == reason


def test_obsolete_folders_and_older_copies_are_skipped_but_hidden_ones_are_read(vscode):
    install(vscode, "example.old", "1.0.0")
    install(vscode, "example.old", "1.10.0")
    install(vscode, "example.old", "1.9.0")
    install(vscode, "example.gone")
    install(vscode / ".hidden", "example.hidden")
    (vscode / ".hidden" / "example.hidden-1.0.0").rename(vscode / ".example.hidden-1.0.0")
    (vscode / ".hidden").rmdir()
    (vscode / ".obsolete").write_text('{"example.gone-1.0.0": true}')
    (vscode / "extensions.json").write_text("[]")
    found = scan.scan([Source("test", vscode)], full=False)
    assert [(e.id, e.version) for e in found.extensions] == [
        ("example.hidden", "1.0.0"),
        ("example.old", "1.10.0"),
    ]
    assert found.problems == []


def test_a_folder_swapped_for_another_folder_while_reading_is_not_entered(
    tmp_path, vscode, monkeypatch
):
    other = tmp_path / "other"
    other.mkdir()
    (other / "payload.js").write_text("swapped in")
    sub = install(vscode, files={"sub/inner.js": "inside"}) / "sub"
    real_open = os.open

    def swap_then_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == "sub" and not (sub / "payload.js").exists():
            sub.rename(sub.with_name("moved"))
            other.rename(sub)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap_then_open)
    extensions, [problem] = read(vscode)
    assert extensions == []
    assert problem.reason == "sub changed while being read"


def test_an_extension_at_the_entry_limit_is_read(vscode, monkeypatch):
    install(vscode, files={"a.js": ""})  # a.js and package.json
    monkeypatch.setattr(scan, "MAX_ENTRIES", 2)
    assert len(read(vscode)[0]) == 1
    monkeypatch.setattr(scan, "MAX_ENTRIES", 1)
    assert read(vscode)[1][0].reason == "more than 1 files and folders"


def test_a_file_that_grows_while_being_read_is_not_hashed(vscode, walk_mode, monkeypatch):
    grows = install(vscode, files={"grows.js": "start"}) / "grows.js"
    real_open = scan.open_file

    def open_then_append(folder, name, info):
        fd = real_open(folder, name, info)
        if name == "grows.js":
            with grows.open("a") as file:
                file.write(" and more")
        return fd

    monkeypatch.setattr(scan, "open_file", open_then_append)
    [extension], _ = read(vscode)
    assert "grows.js" not in extension.files
    assert extension.skipped["grows.js"] == "changed while being read"
