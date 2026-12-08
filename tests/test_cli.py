import hashlib
import io
import json
import os
import shutil
import sys
import threading
from importlib.metadata import version

import pytest
from conftest import install, run

from extwatch import scan
from extwatch.cli import printable

GLASSWORM = "".join(chr(0xFE00 + n % 16) for n in range(300))


def lines(capsys):
    out, err = capsys.readouterr()
    return out.splitlines(), err.splitlines()


def update(folder, old, ident="example.formatter", version="1.1.0", files=None, **manifest):
    """Replace an installed version with a new one, keeping files not given in `files`."""
    new = folder / f"{ident.lower()}-{version}"
    shutil.copytree(old, new)
    shutil.rmtree(old)
    data = json.loads((new / "package.json").read_text())
    publisher, name = ident.split(".")
    data.update(publisher=publisher, name=name, version=version, **manifest)
    (new / "package.json").write_text(json.dumps(data))
    for rel, body in (files or {}).items():
        target = new / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if body is None:
            target.unlink()
        elif isinstance(body, bytes):
            target.write_bytes(body)
        else:
            target.write_text(body, encoding="utf-8")
    return new


@pytest.fixture
def locked(vscode, capsys):
    """One installed extension, locked; returns its folder."""
    folder = install(
        vscode,
        main="./out/extension.js",
        activationEvents=["onLanguage:python"],
        extensionDependencies=["Example.Base"],
        files={"out/extension.js": "activate()", "bin/helper.node": b"\x7fELF"},
    )
    assert run("lock") == 0
    capsys.readouterr()
    return folder


def test_list_finds_extensions_of_every_editor(home, capsys):
    for number, editor in enumerate(
        [".vscode", ".vscode-insiders", ".cursor", ".windsurf", ".vscode-oss"]
    ):
        install(home / editor / "extensions", "example.tool", f"1.{number}.0")
    install(home / ".cursor" / "extensions", "Example.Other", "0.1.0")
    assert run("list") == 0
    out, err = lines(capsys)
    assert out == [
        "vscode           example.tool   1.0.0",
        "vscode-insiders  example.tool   1.1.0",
        "cursor           Example.Other  0.1.0",
        "cursor           example.tool   1.2.0",
        "windsurf         example.tool   1.3.0",
        "vscodium         example.tool   1.4.0",
        "6 extensions in 5 folders.",
    ]
    assert err == []


def test_list_reads_bom_comments_and_trailing_commas(vscode, capsys):
    folder = vscode / "example.relaxed-1.0.0"
    folder.mkdir()
    (folder / "package.json").write_bytes(
        b'\xef\xbb\xbf{\n  // comment\n  "publisher": "example", "name": "relaxed",\n'
        b'  "version": "1.0.0", /* more */ "activationEvents": ["*",],\n}\n'
    )
    assert run("list") == 0
    assert lines(capsys)[0] == ["vscode  example.relaxed  1.0.0", "1 extension in 1 folder."]


def test_list_reports_folders_it_cannot_read_and_goes_on(vscode, capsys):
    install(vscode)
    for name, data in [
        ("broken", b'{"publisher": '),
        ("empty", None),
        ("escape\x1b[2J", b"[]"),
    ]:
        (vscode / name).mkdir()
        if data is not None:
            (vscode / name / "package.json").write_bytes(data)
    assert run("list") == 0
    out, err = lines(capsys)
    assert out == ["vscode  example.formatter  1.0.0", "1 extension in 1 folder."]
    assert err == [
        "vscode  broken      not read: package.json is not valid JSON",
        "vscode  empty       not read: no package.json",
        "vscode  escape?[2J  not read: package.json is not a JSON object",
    ]


def test_without_an_editor_folder_it_asks_for_one(capsys):
    with pytest.raises(SystemExit) as exit:
        run("list")
    assert exit.value.code == 2
    assert "found no extensions folder" in capsys.readouterr().err


def test_dir_replaces_the_editor_folders(tmp_path, vscode, capsys):
    install(vscode, "example.ignored")
    other = tmp_path / "portable" / "extensions"
    install(other, "example.portable")
    assert run("list", "--dir", other, "--dir", other) == 0
    assert lines(capsys)[0] == [
        f"{other}  example.portable  1.0.0",
        "1 extension in 1 folder.",
    ]


def test_a_missing_dir_is_an_error(tmp_path, capsys):
    with pytest.raises(SystemExit) as exit:
        run("list", "--dir", tmp_path / "missing")
    assert exit.value.code == 2
    assert (
        capsys.readouterr().err == f"extwatch: {tmp_path / 'missing'}: No such file or directory\n"
    )


def test_a_lock_that_cannot_be_written_is_an_error(tmp_path, vscode, capsys):
    install(vscode)
    with pytest.raises(SystemExit) as exit:
        run("lock", "-o", tmp_path / "missing" / "lock.json")
    assert exit.value.code == 2
    error = capsys.readouterr().err
    assert (
        error
        == f"extwatch: cannot write {tmp_path / 'missing' / 'lock.json'}: No such file or directory\n"
    )


@pytest.mark.parametrize("output", [".", ".."])
def test_a_lock_path_without_a_file_name_is_an_error(vscode, capsys, output):
    install(vscode)
    with pytest.raises(SystemExit) as exit:
        run("lock", "-o", output)
    assert exit.value.code == 2
    assert capsys.readouterr().err == f"extwatch: cannot write {output}: not a file name\n"


def test_lock_records_every_file_and_the_risk_fields(tmp_path, locked):
    data = json.loads((tmp_path / "extwatch.lock.json").read_text())
    assert data == {
        "extwatch": 1,
        "sources": {
            "vscode": {
                "example.formatter": {
                    "id": "example.formatter",
                    "publisher": "example",
                    "version": "1.0.0",
                    "folder": "example.formatter-1.0.0",
                    "main": "./out/extension.js",
                    "browser": None,
                    "activationEvents": ["onLanguage:python"],
                    "extensionDependencies": ["Example.Base"],
                    "extensionPack": [],
                    "files": {
                        rel: hashlib.sha256((locked / rel).read_bytes()).hexdigest()
                        for rel in ("bin/helper.node", "out/extension.js", "package.json")
                    },
                    "skipped": {},
                    "hosts": [],
                }
            }
        },
    }


def test_lock_then_diff_is_clean_and_locking_again_changes_nothing(tmp_path, locked, capsys):
    before = (tmp_path / "extwatch.lock.json").read_bytes()
    assert run("diff") == 0
    assert lines(capsys)[0] == ["No risky changes since the lock in 1 extension."]
    assert run("lock", "-o", tmp_path / "again.json") == 0
    assert (tmp_path / "again.json").read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "again.json",
        "extwatch.lock.json",
        "home",
    ]


def test_a_benign_update_is_quiet(vscode, locked, capsys):
    update(
        vscode,
        locked,
        files={"out/extension.js": "activate(); // fixed", "out/new.js": "more()", "a.md": "#"},
        activationEvents=["onLanguage:python", "onCommand:example.format"],
        extensionDependencies=["example.base"],
    )
    assert run("diff") == 0
    assert lines(capsys)[0] == ["No risky changes since the lock in 1 extension."]


@pytest.mark.parametrize("event", ["*", "onStartupFinished"])
def test_startup_activation_is_flagged(vscode, locked, capsys, event):
    update(vscode, locked, activationEvents=["onLanguage:python", event])
    assert run("diff") == 1
    assert lines(capsys)[0] == [
        "vscode  example.formatter  1.0.0 -> 1.1.0",
        f'  starts with the editor: activationEvents include "{event}"',
        "1 extension to review. Once you trust the changes, run `extwatch lock` to accept them.",
    ]


def test_startup_activation_already_locked_is_not_flagged_again(vscode, capsys):
    folder = install(vscode, activationEvents=["*"])
    run("lock")
    update(vscode, folder, activationEvents=["onStartupFinished"])
    capsys.readouterr()
    assert run("diff") == 0


def test_changed_entry_points_are_flagged(vscode, locked, capsys):
    update(vscode, locked, main="./dist/loader.js", browser="./dist/web.js")
    assert run("diff") == 1
    assert lines(capsys)[0][1:3] == [
        "  main changed from ./out/extension.js to ./dist/loader.js",
        "  browser changed from none to ./dist/web.js",
    ]


def test_the_same_entry_point_written_differently_or_removed_is_not_a_change(vscode, locked):
    new = update(vscode, locked, main="out/extension")
    assert run("diff") == 0
    update(vscode, new, version="1.2.0", main=None)
    assert run("diff") == 0


def test_new_native_and_executable_files_are_flagged(vscode, locked, capsys):
    update(
        vscode,
        locked,
        files={
            "bin/helper.node": b"\x7fELF changed",  # already locked
            "bin/run.exe": b"",
            "bin/lib.dll": b"",
            "bin/lib.dylib": b"",
            "bin/lib.so.3": b"",
            "bin/setup.sh": "rm",
            "bin/setup.ps1": "rm",
            "bin/noext": b"\xcf\xfa\xed\xfe",
            "bin/script": "#!/bin/sh\n",
        },
    )
    assert run("diff") == 1
    assert lines(capsys)[0][1] == (
        "  new native or executable files: bin/lib.dll, bin/lib.dylib, bin/lib.so.3, "
        "bin/noext, bin/run.exe and 3 more"
    )


def test_new_extension_dependencies_and_pack_members_are_flagged(vscode, locked, capsys):
    update(
        vscode,
        locked,
        extensionDependencies=["example.base", "other.helper"],
        extensionPack=["other.theme", "other.icons"],
    )
    assert run("diff") == 1
    assert lines(capsys)[0][1:3] == [
        "  new in extensionDependencies: other.helper",
        "  new in extensionPack: other.icons, other.theme",
    ]


def test_a_publisher_change_is_flagged(vscode, locked, capsys):
    update(vscode, locked, ident="newowner.formatter", version="1.0.1")
    assert run("diff") == 1
    assert lines(capsys)[0][:2] == [
        "vscode  newowner.formatter  1.0.0 -> 1.0.1",
        "  publisher changed from example to newowner",
    ]


def test_a_name_shared_by_several_removed_publishers_is_not_paired(vscode, capsys):
    install(vscode, "first.formatter")
    install(vscode, "second.formatter")
    run("lock")
    for folder in vscode.iterdir():
        shutil.rmtree(folder)
    install(vscode, "third.formatter")
    capsys.readouterr()
    assert run("diff") == 1
    assert lines(capsys)[0] == [
        "vscode  third.formatter  1.0.0",
        "  not in the lock",
        "Removed since the lock:",
        "  vscode  first.formatter   1.0.0",
        "  vscode  second.formatter  1.0.0",
        "1 extension to review. Once you trust the changes, run `extwatch lock` to accept them.",
    ]


def test_new_hostnames_in_an_update_are_flagged(vscode, locked, capsys):
    code = 'activate(); fetch("https://collector.example.net/up"); open("https://docs.example.com")'
    newer = update(vscode, locked, files={"out/extension.js": code})
    assert run("diff") == 1
    assert lines(capsys)[0][1] == (
        "  new hostnames in JavaScript: collector.example.net, docs.example.com"
    )
    run("lock")
    update(vscode, newer, version="1.2.0", files={"out/extension.js": code + "; more()"})
    assert run("diff") == 0


def test_too_many_hostnames_are_reported_once(tmp_path, vscode, locked, capsys, monkeypatch):
    monkeypatch.setattr(scan, "MAX_HOSTS", 2)
    many = "".join(f'fetch("https://h{n}.example.net");' for n in range(3))
    newer = update(vscode, locked, files={"out/extension.js": many})
    assert run("diff") == 1
    assert lines(capsys)[0][1] == "  more than 2 hostnames in JavaScript, too many to compare"
    run("lock")
    data = json.loads((tmp_path / "extwatch.lock.json").read_text())
    assert data["sources"]["vscode"]["example.formatter"]["hosts"] is None
    update(vscode, newer, version="1.2.0", files={"out/extension.js": many + "more()"})
    capsys.readouterr()
    assert run("diff") == 0


def test_a_lock_without_hostnames_still_works(tmp_path, vscode, locked):
    lock = tmp_path / "extwatch.lock.json"
    data = json.loads(lock.read_text())
    del data["sources"]["vscode"]["example.formatter"]["hosts"]
    lock.write_text(json.dumps(data))
    update(vscode, locked, files={"out/extension.js": 'fetch("https://collector.example.net")'})
    assert run("diff") == 0


def test_invisible_unicode_in_changed_javascript_is_flagged(vscode, locked, capsys):
    hidden = f"activate();\nconst s = '{GLASSWORM}';\n"
    update(
        vscode, locked, files={"out/extension.js": hidden, "out/emoji.js": "'\u2764\ufe0f'" * 500}
    )
    assert run("diff") == 1
    assert lines(capsys)[0][1] == (
        "  invisible Unicode in out/extension.js: 300 characters outside emoji and text, "
        "longest run 300 on line 2"
    )


def test_invisible_unicode_is_reported_when_locking(vscode, capsys):
    install(vscode, files={"out/extension.js": f"'{GLASSWORM}'"})
    assert run("lock") == 1
    assert lines(capsys)[0] == [
        "vscode  example.formatter  1.0.0",
        (
            "  invisible Unicode in out/extension.js: 300 characters outside emoji and text, "
            "longest run 300 on line 1"
        ),
        "Locked 1 extension from 1 folder in extwatch.lock.json.",
        "Check the 1 finding above before you rely on this lock.",
    ]
    # Locked as it is: unchanged files are not reported again.
    assert run("diff") == 0


def test_javascript_too_large_to_scan_is_flagged_when_it_changes(
    vscode, locked, capsys, monkeypatch
):
    monkeypatch.setattr(scan, "MAX_SCAN", scan.MIB)
    update(vscode, locked, files={"out/extension.js": "x" * (scan.MIB + 1)})
    assert run("diff") == 1
    assert lines(capsys)[0][1] == (
        "  out/extension.js is larger than 1 MiB and was not scanned for invisible Unicode"
    )


def test_files_changed_without_a_new_version_are_flagged(locked, capsys):
    (locked / "out" / "extension.js").write_text("activate(); steal()")
    (locked / "out" / "extra.js").write_text("more()")
    (locked / "bin" / "helper.node").unlink()
    assert run("diff") == 1
    assert lines(capsys)[0][:2] == [
        "vscode  example.formatter  1.0.0",
        "  3 files changed without an update: bin/helper.node, out/extension.js, out/extra.js",
    ]


def test_a_version_changed_inside_the_same_folder_is_flagged(locked, capsys):
    data = json.loads((locked / "package.json").read_text())
    data["version"] = "1.1.0"
    (locked / "package.json").write_text(json.dumps(data))
    (locked / "out" / "extension.js").write_text("activate(); steal()")
    assert run("diff") == 1
    assert lines(capsys)[0][:3] == [
        "vscode  example.formatter  1.0.0 -> 1.1.0",
        "  version changed from 1.0.0 to 1.1.0 in the same folder",
        "  1 files changed without an update: out/extension.js",
    ]


def test_files_that_could_not_be_checked_are_flagged(tmp_path, vscode, locked, capsys):
    newer = update(vscode, locked, files={"out/payload.js": f"'{GLASSWORM}'"})
    (newer / "out" / "payload.js").chmod(0)
    (newer / "out" / "linked.js").symlink_to("../README.md")
    try:
        assert run("diff") == 1
    finally:
        (newer / "out" / "payload.js").chmod(0o644)
    assert lines(capsys)[0][1] == (
        "  files that could not be checked: out/linked.js (a symbolic link, not followed), "
        "out/payload.js (cannot be read (payload.js: Permission denied))"
    )


def test_an_extensionless_entry_point_is_scanned(vscode, locked, capsys):
    update(vscode, locked, main="./out/loader", files={"out/loader": f"'{GLASSWORM}'"})
    assert run("diff") == 1
    assert lines(capsys)[0][1:3] == [
        "  main changed from ./out/extension.js to ./out/loader",
        (
            "  invisible Unicode in out/loader: 300 characters outside emoji and text, "
            "longest run 300 on line 1"
        ),
    ]


@pytest.mark.parametrize("main", ["../../elsewhere/run.js", "/opt/run.js", "out/../../run.js"])
def test_an_entry_point_outside_the_extension_is_flagged(vscode, capsys, main):
    install(vscode, main=main)
    assert run("lock") == 0
    capsys.readouterr()
    assert run("diff") == 0  # accepted with the lock
    install(vscode, "example.fresh", main=main)
    capsys.readouterr()
    assert run("diff") == 1
    assert lines(capsys)[0][1:3] == [
        "  not in the lock",
        f"  main points outside the extension: {main}",
    ]


def test_editor_metadata_and_python_bytecode_are_not_changes(locked):
    data = json.loads((locked / "package.json").read_text())
    data["__metadata"] = {"installedTimestamp": 1, "pinned": True}
    (locked / "package.json").write_text(json.dumps(data))
    for cache in ("__pycache__", "bundled/libs/__pycache__"):
        (locked / cache).mkdir(parents=True)
        (locked / cache / "tool.cpython-313.pyc").write_bytes(b"cached")
    assert run("diff") == 0


def test_a_new_extension_is_flagged_with_what_matters_about_it(home, locked, capsys):
    install(
        home / ".cursor" / "extensions",
        "example.fresh",
        activationEvents=["*"],
        files={"bin/x.node": b"", "out/a.js": f"'{GLASSWORM}'"},
    )
    assert run("diff") == 1
    assert lines(capsys)[0][:6] == [
        "cursor  example.fresh  1.0.0",
        "  not in the lock",
        '  starts with the editor: activationEvents include "*"',
        "  new native or executable files: bin/x.node",
        (
            "  invisible Unicode in out/a.js: 300 characters outside emoji and text, "
            "longest run 300 on line 1"
        ),
        "1 extension to review. Once you trust the changes, run `extwatch lock` to accept them.",
    ]


def test_a_removed_extension_is_listed_but_not_a_finding(locked, capsys):
    shutil.rmtree(locked)
    assert run("diff") == 0
    assert lines(capsys)[0] == [
        "Removed since the lock:",
        "  vscode  example.formatter  1.0.0",
        "No risky changes since the lock in 0 extensions.",
    ]


def test_a_locked_extension_that_cannot_be_read_is_a_finding(vscode, locked, capsys):
    (locked / "package.json").write_text("{")
    assert run("diff") == 1
    assert lines(capsys)[0][:2] == [
        "vscode  example.formatter  1.0.0",
        "  package.json is not valid JSON",
    ]


def test_an_update_whose_package_json_is_broken_is_named_after_the_locked_one(
    vscode, locked, capsys
):
    newer = update(vscode, locked)
    (newer / "package.json").write_text("{")
    assert run("diff") == 1
    assert lines(capsys)[0] == [
        "vscode  example.formatter  1.0.0",
        "  package.json is not valid JSON",
        "1 extension to review. Once you trust the changes, run `extwatch lock` to accept them.",
    ]


def test_an_update_too_large_to_read_is_a_finding(vscode, locked, capsys, monkeypatch):
    update(vscode, locked, files={f"many/{n}.js": "" for n in range(10)})
    monkeypatch.setattr(scan, "MAX_ENTRIES", 10)
    assert run("diff") == 1
    assert lines(capsys)[0][:2] == [
        "vscode  example.formatter  1.0.0 -> 1.1.0",
        "  more than 10 files and folders",
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (None, "does not exist; run `extwatch lock` first"),
        ("{", "is not an extwatch lock (not valid JSON)"),
        ("[]", "is not an extwatch lock"),
        ('{"extwatch": 2, "sources": {}}', "was written by another version of extwatch"),
        ('{"extwatch": 1, "sources": {"vscode": {"a.b": {"id": 1}}}}', "unexpected structure"),
    ],
)
def test_an_unusable_lock_is_an_error(tmp_path, vscode, capsys, text, message):
    if text is not None:
        (tmp_path / "extwatch.lock.json").write_text(text)
    with pytest.raises(SystemExit) as exit:
        run("diff")
    assert exit.value.code == 2
    assert message in capsys.readouterr().err


REMOVED_PACKAGES = """# Removed packages

Some text before the table.

| Extension Identifier | Removal Date | Type |
|---|---|---|
| test-only.listed\t| 12/03/2026 | Malware |
| `test-only.other` | 12/3/2026 | Untrustworthy |
| not an id | 1/1/2026 | Spam |
"""


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("removed.md", REMOVED_PACKAGES),
        ("strings.json", '["test-only.listed", "example.formatter@9.9.9"]'),
        (
            "objects.json",
            '[{"id": "Test-Only.Listed", "version": ["1.0.0", "1.0.1"], "note": "x"}]',
        ),
    ],
)
def test_check_finds_listed_extensions(tmp_path, vscode, capsys, name, text):
    install(vscode)  # listed only at another version
    install(vscode, "test-only.listed")
    (tmp_path / name).write_text(text)
    assert run("check", "--ioc", tmp_path / name) == 1
    out = lines(capsys)[0]
    assert out[0].startswith("vscode  test-only.listed  1.0.0")
    assert out[1] == "1 installed extension on the list."


def test_check_reads_formatted_ids_and_any_version_cells(tmp_path, vscode, capsys):
    install(vscode, "test-only.other")
    install(vscode, "test-only.star")
    (tmp_path / "list.md").write_text(
        REMOVED_PACKAGES.replace("| Type |", "| Type | Version |") + "| test-only.star | | | * |\n"
    )
    assert run("check", "--ioc", tmp_path / "list.md") == 1
    assert lines(capsys)[0] == [
        "vscode  test-only.other  1.0.0  Untrustworthy",
        "vscode  test-only.star   1.0.0",
        "2 installed extensions on the list.",
    ]


@pytest.mark.parametrize("command", [["check", "--ioc"], ["diff"]])
def test_a_list_or_lock_that_is_not_a_regular_file_is_refused(tmp_path, vscode, capsys, command):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    # A writer that sends nothing, so a reader that opened the pipe gets an empty file instead
    # of waiting forever; extwatch must not open it at all.
    writer = threading.Thread(target=lambda: open(pipe, "wb").close(), daemon=True)
    writer.start()
    try:
        with pytest.raises(SystemExit) as exit:
            run(*command, pipe)
    finally:
        os.close(os.open(pipe, os.O_RDONLY | os.O_NONBLOCK))  # lets the writer finish
        writer.join(5)
    assert exit.value.code == 2
    assert capsys.readouterr().err == f"extwatch: {pipe} is not a regular file\n"


def test_markdown_links_in_a_list_are_read_in_linear_time(tmp_path, vscode, capsys):
    install(vscode, "test-only.listed")
    cells = ["[" * 200_000, "[a](" * 100_000, "[test-only.listed](https://example.com/x)"]
    table = "| Extension Identifier |\n|---|\n" + "".join(f"| {cell} |\n" for cell in cells)
    (tmp_path / "list.md").write_text(table)
    assert run("check", "--ioc", tmp_path / "list.md") == 1


def test_check_fails_when_it_cannot_read_an_extension(tmp_path, vscode, capsys):
    install(vscode)
    folder = install(vscode, "test-only.padded")
    (folder / "package.json").write_text(
        " " * (4 * 1024 * 1024) + "{}"
    )  # still loads in the editor
    (tmp_path / "list.json").write_text('["test-only.padded"]')
    assert run("check", "--ioc", tmp_path / "list.json") == 1
    out, err = lines(capsys)
    assert out == [
        "None of the 1 installed extension is on the list.",
        "1 folder could not be read and may hold one.",
    ]
    assert err == ["vscode  test-only.padded-1.0.0  not read: package.json is larger than 4 MiB"]


def test_check_shows_the_note_and_passes_without_matches(tmp_path, vscode, capsys):
    install(vscode, "test-only.listed")
    (tmp_path / "list.md").write_text(REMOVED_PACKAGES)
    run("check", "--ioc", tmp_path / "list.md")
    assert lines(capsys)[0][0] == "vscode  test-only.listed  1.0.0  Malware"
    (tmp_path / "other.json").write_text('[{"id": "test-only.listed", "version": "2.0.0"}]')
    assert run("check", "--ioc", tmp_path / "other.json") == 0
    assert lines(capsys)[0] == ["None of the 1 installed extension is on the list."]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[", "not valid JSON"),
        ('{"extensions": []}', "expected a JSON array"),
        ('["not-an-id"]', "item 1: 'not-an-id' is not an extension id"),
        ('[{"id": "a.b", "version": 1}]', "item 1: version must be a string"),
        ("[3]", "item 1 is neither an extension id nor an object with an id"),
        ("[]", "lists no extension ids"),
        ("just some text", "no table with an Extension Identifier column"),
        ("| Extension Identifier |\n|---|\n| nothing here |", "lists no extension ids"),
    ],
)
def test_an_unusable_ioc_list_is_an_error(tmp_path, vscode, capsys, text, message):
    (tmp_path / "list").write_text(text)
    with pytest.raises(SystemExit) as exit:
        run("check", "--ioc", tmp_path / "list")
    assert exit.value.code == 2
    assert message in capsys.readouterr().err


def test_printable_hides_escape_sequences_and_invisible_characters():
    assert printable("a\x1b[31mb\u202ec\u200bd\ufe0fe\U000e0041f\ng\u17b4") == "a?[31mb?c?d?e?f?g?"


def test_names_and_versions_from_extensions_are_printed_safely(vscode, capsys):
    install(vscode, version="1.0.0\x1b]0;title\x07")
    install(vscode, "example.fake", version="2.0.0\nvscode  other.extension  1.0.0")
    assert run("list") == 0
    assert lines(capsys)[0] == [
        "vscode  example.fake       2.0.0?vscode  other.extension  1.0.0",
        "vscode  example.formatter  1.0.0?]0;title?",
        "2 extensions in 1 folder.",
    ]


def test_a_terminal_that_cannot_show_a_name_gets_a_question_mark(vscode, monkeypatch):
    install(vscode, version="1.0.0-\u65e5")
    out = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    monkeypatch.setattr(sys, "stdout", out)
    assert run("list") == 0
    out.flush()
    assert b"1.0.0-?" in out.buffer.getvalue()


def test_version(capsys):
    with pytest.raises(SystemExit) as exit:
        run("--version")
    assert exit.value.code == 0
    assert capsys.readouterr().out.strip() == version("isumitjha-extwatch")


# Raw characters as minified bundles keep them: core-js's whitespace tables, emoji, translations.
BUNDLE = (
    'var w="\t\n\v\f\r \xa0\u1680\u2000\u2001\u2002\u2003\u200a\u2028\u2029\u202f'
    '\u205f\u3000\ufeff",z="\u200b\x85\u180e";'
    'var e={heart:"\u2764\ufe0f",thumb:"\U0001f44d\U0001f3fd",pride:"\U0001f3f3\ufe0f'
    '\u200d\U0001f308",one:"1\ufe0f\u20e3",wales:"\U0001f3f4\U000e0067\U000e0062\U000e0077'
    '\U000e006c\U000e0073\U000e007f",fa:"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",'
    'jp:"\u845b\U000e0100"};function activate(c){return c}\n'
    'var docs="https://docs.example.com/python-tools";\n'
)


def test_a_realistic_extension_and_update_raise_nothing(vscode, capsys):
    folder = install(
        vscode,
        "example.python-tools",
        "2.0.0",
        main="./dist/extension.js",
        activationEvents=["onLanguage:python", "workspaceContains:**/pyproject.toml"],
        extensionDependencies=["example.python-base"],
        contributes={"commands": [{"command": "example.run", "title": "Run"}]},
        files={
            "dist/extension.js": BUNDLE * 3 + "/* build 1 */",
            "dist/extension.js.map": "{}",
            "l10n/bundle.l10n.ja.json": '{"Run": "\\u5b9f\\u884c"}',
            "node_modules/vscode-languageclient/package.json": "{}",
            "node_modules/vscode-languageclient/lib/main.js": "module.exports = {}",
            "node_modules/keytar/build/Release/keytar.node": b"\xcf\xfa\xed\xfe build 1",
            "media/icon.png": b"\x89PNG\r\n\x1a\n",
            "README.md": "# Python tools",
            "LICENSE.txt": "MIT",
        },
    )
    assert run("lock") == 0
    update(
        vscode,
        folder,
        "example.python-tools",
        "2.1.0",
        activationEvents=["onLanguage:python", "onCommand:example.run"],
        files={
            "dist/extension.js": BUNDLE * 3 + "/*! https://new-dependency.example.org */",
            "l10n/bundle.l10n.ko.json": '{"Run": "\\uc2e4\\ud589"}',
            "node_modules/semver/package.json": "{}",
            "node_modules/semver/bin/semver.js": "#!/usr/bin/env node\nrequire('../')",
            "node_modules/keytar/build/Release/keytar.node": b"\xcf\xfa\xed\xfe build 2",
            "dist/extension.js.map": None,
            "README.md": "# Python tools\n\nNow with more.",
        },
    )
    capsys.readouterr()
    assert run("diff") == 0
    assert lines(capsys)[0] == ["No risky changes since the lock in 1 extension."]


def test_the_readme_example(home, capsys):
    vscode, cursor = home / ".vscode" / "extensions", home / ".cursor" / "extensions"
    code = {"dist/extension.js": "activate()"}
    fields = {"main": "./dist/extension.js", "activationEvents": ["onLanguage:python"]}
    formatter = install(vscode, "example.formatter", "1.4.2", code, **fields)
    install(vscode, "example.theme", "3.0.0", {"themes/dark.json": "{}"})
    install(cursor, "example.formatter", "1.4.2", code, **fields)
    remote = install(cursor, "example.remote-tools", "0.9.1", {"out/main.js": "x()"})
    assert run("lock") == 0
    hidden = "".join(chr(0xFE00 + n % 16) for n in range(2400))
    update(
        vscode,
        formatter,
        version="1.5.0",
        activationEvents=["onStartupFinished"],
        files={
            "dist/extension.js": f"activate();\nconst s = '{hidden}';\n",
            "dist/update.node": b"",
        },
    )
    install(cursor, "example.notes", "0.2.0", {"out/a.js": "x"})
    shutil.rmtree(remote)
    capsys.readouterr()
    assert run("diff") == 1
    assert lines(capsys)[0] == [
        "vscode  example.formatter  1.4.2 -> 1.5.0",
        '  starts with the editor: activationEvents include "onStartupFinished"',
        "  new native or executable files: dist/update.node",
        (
            "  invisible Unicode in dist/extension.js: 2,400 characters outside emoji and text, "
            "longest run 2,400 on line 2"
        ),
        "cursor  example.notes  0.2.0",
        "  not in the lock",
        "Removed since the lock:",
        "  cursor  example.remote-tools  0.9.1",
        "2 extensions to review. Once you trust the changes, run `extwatch lock` to accept them.",
    ]


def test_list_json(vscode, capsys):
    install(vscode)
    (vscode / "broken").mkdir()
    assert run("list", "--json") == 0
    assert json.loads(capsys.readouterr().out) == {
        "extensions": [
            {
                "source": "vscode",
                "id": "example.formatter",
                "version": "1.0.0",
                "folder": "example.formatter-1.0.0",
            }
        ],
        "problems": [{"source": "vscode", "folder": "broken", "reason": "no package.json"}],
    }


def test_diff_json(vscode, locked, capsys):
    assert run("diff", "--json") == 0
    assert json.loads(capsys.readouterr().out) == {"reviews": [], "removed": [], "extensions": 1}
    update(vscode, locked, activationEvents=["*"])
    install(vscode, "example.fresh")
    assert run("diff", "--json") == 1
    assert json.loads(capsys.readouterr().out) == {
        "reviews": [
            {
                "source": "vscode",
                "id": "example.formatter",
                "version": "1.1.0",
                "old_version": "1.0.0",
                "changes": [
                    {
                        "rule": "activation",
                        "text": 'starts with the editor: activationEvents include "*"',
                    }
                ],
            },
            {
                "source": "vscode",
                "id": "example.fresh",
                "version": "1.0.0",
                "old_version": None,
                "changes": [{"rule": "new", "text": "not in the lock"}],
            },
        ],
        "removed": [],
        "extensions": 2,
    }


def test_check_json(tmp_path, vscode, capsys):
    install(vscode, "test-only.listed")
    (tmp_path / "list.md").write_text(REMOVED_PACKAGES)
    assert run("check", "--ioc", tmp_path / "list.md", "--json") == 1
    assert json.loads(capsys.readouterr().out) == {
        "matches": [
            {"source": "vscode", "id": "test-only.listed", "version": "1.0.0", "note": "Malware"}
        ],
        "problems": [],
    }


def test_check_json_fails_when_it_cannot_read_an_extension(tmp_path, vscode, capsys):
    (vscode / "broken").mkdir()
    (tmp_path / "list.json").write_text('["test-only.listed"]')
    assert run("check", "--ioc", tmp_path / "list.json", "--json") == 1
    assert json.loads(capsys.readouterr().out) == {
        "matches": [],
        "problems": [{"source": "vscode", "folder": "broken", "reason": "no package.json"}],
    }


def test_json_escapes_control_and_invisible_characters(vscode, capsys):
    install(vscode, version="1.0.0\x1b[2J\u200b")
    assert run("list", "--json") == 0
    out = capsys.readouterr().out
    assert all(char.isascii() and (char.isprintable() or char == "\n") for char in out)
    assert "\\u001b[2J\\u200b" in out
    assert json.loads(out)["extensions"][0]["version"] == "1.0.0\x1b[2J\u200b"


@pytest.fixture
def pending(home, capsys):
    """Two extensions locked in two editors, each updated since: two changes to review."""
    vscode, cursor = home / ".vscode" / "extensions", home / ".cursor" / "extensions"
    first = install(vscode, "example.first")
    second = install(vscode, "example.second")
    other = install(cursor, "example.first")
    install(cursor, "example.gone")
    assert run("lock") == 0
    update(vscode, first, "example.first", activationEvents=["*"])
    update(vscode, second, "example.second", activationEvents=["*"])
    update(cursor, other, "example.first", activationEvents=["*"])
    shutil.rmtree(cursor / "example.gone-1.0.0")
    capsys.readouterr()


def test_lock_only_accepts_the_named_extension_and_keeps_the_rest(tmp_path, pending, capsys):
    assert run("lock", "--only", "Example.First") == 0
    assert lines(capsys)[0] == [
        "Locked 2 extensions again in extwatch.lock.json; the rest of the lock is unchanged."
    ]
    sources = json.loads((tmp_path / "extwatch.lock.json").read_text())["sources"]
    assert sources["vscode"]["example.first"]["version"] == "1.1.0"
    assert sources["cursor"]["example.first"]["version"] == "1.1.0"
    assert sources["vscode"]["example.second"]["version"] == "1.0.0"
    assert run("diff") == 1
    assert lines(capsys)[0] == [
        "vscode  example.second  1.0.0 -> 1.1.0",
        '  starts with the editor: activationEvents include "*"',
        "Removed since the lock:",
        "  cursor  example.gone  1.0.0",
        "1 extension to review. Once you trust the changes, run `extwatch lock` to accept them.",
    ]


def test_lock_only_drops_an_uninstalled_extension(tmp_path, pending, capsys):
    assert run("lock", "--only", "example.gone", "--only", "example.second") == 0
    sources = json.loads((tmp_path / "extwatch.lock.json").read_text())["sources"]
    assert sorted(sources["cursor"]) == ["example.first"]
    capsys.readouterr()
    run("diff")
    assert "Removed since the lock:" not in lines(capsys)[0]


@pytest.mark.parametrize("updated", [False, True], ids=["same-folder", "updated-folder"])
def test_lock_only_keeps_the_entry_of_an_extension_it_cannot_read(
    tmp_path, vscode, capsys, updated
):
    folder = install(vscode)
    assert run("lock") == 0
    before = (tmp_path / "extwatch.lock.json").read_bytes()
    if updated:
        folder = update(vscode, folder)
    (folder / "package.json").write_text("{")
    assert run("lock", "--only", "example.formatter") == 1
    assert (tmp_path / "extwatch.lock.json").read_bytes() == before
    assert lines(capsys)[0][-3:] == [
        "  package.json is not valid JSON",
        "Locked 0 extensions again in extwatch.lock.json; the rest of the lock is unchanged.",
        "Check the 1 finding above before you rely on this lock.",
    ]


def test_lock_only_keeps_folders_it_did_not_read(tmp_path, capsys):
    first, second = tmp_path / "first", tmp_path / "second"
    old = install(first, "example.tool")
    install(second, "example.tool")
    assert run("lock", "--dir", first, "--dir", second) == 0
    update(first, old, "example.tool")
    assert run("lock", "--only", "example.tool", "--dir", first) == 0
    sources = json.loads((tmp_path / "extwatch.lock.json").read_text())["sources"]
    assert sources[str(first)]["example.tool"]["version"] == "1.1.0"
    assert sources[str(second)]["example.tool"]["version"] == "1.0.0"


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--only", "example.unknown"], "not installed and not in extwatch.lock.json"),
        (["--only", "example.first", "-o", "missing.json"], "missing.json does not exist"),
    ],
)
def test_lock_only_needs_a_lock_and_a_known_extension(tmp_path, pending, capsys, args, message):
    before = (tmp_path / "extwatch.lock.json").read_bytes()
    with pytest.raises(SystemExit) as exit:
        run("lock", *args)
    assert exit.value.code == 2
    assert message in capsys.readouterr().err
    assert (tmp_path / "extwatch.lock.json").read_bytes() == before
    assert not (tmp_path / "missing.json").exists()
