"""Command line: list, lock, diff and check installed editor extensions."""

import argparse
import io
import json
import os
import sys
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path
from typing import Any

from extwatch import ioc
from extwatch.lock import LockError, Review, content, diff, dump, load, unreadable, write
from extwatch.scan import INVISIBLE, Scan, Source, default_sources, scan

LOCK = "extwatch.lock.json"


class Failure(Exception):
    pass


def printable(text: str) -> str:
    """Replace control, format and invisible characters, newlines included, so names and paths
    read from extensions cannot send escape sequences, hide text or add lines of their own."""
    return "".join(
        "?" if not char.isprintable() or INVISIBLE.fullmatch(char) else char for char in text
    )


def count(number: int, noun: str) -> str:
    return f"{number:,} {noun}" if number == 1 else f"{number:,} {noun}s"


def say(text: str = "", error: bool = False) -> None:
    print(printable(text), file=sys.stderr if error else sys.stdout, flush=True)


def table(rows: list[tuple[str, ...]], indent: str = "", error: bool = False) -> None:
    rows = [tuple(printable(cell) for cell in row) for row in rows]
    if rows:
        widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]) - 1)]
        for row in rows:
            cells = [cell.ljust(width) for cell, width in zip(row, widths, strict=False)]
            say(indent + "  ".join([*cells, row[-1]]).rstrip(), error)


def show(reviews: list[Review]) -> None:
    for review in reviews:
        version = review.version or review.old_version or ""
        if review.old_version and review.version and review.old_version != review.version:
            version = f"{review.old_version} -> {review.version}"
        say(f"{review.source}  {review.id}  {version}".rstrip())
        for change in review.changes:
            say(f"  {change.text}")


def sources(folders: list[Path] | None) -> list[Source]:
    if folders:
        paths = dict.fromkeys(os.path.abspath(folder) for folder in folders)
        return [Source(path, Path(path)) for path in paths]
    if found := default_sources(Path.home()):
        return found
    raise Failure(
        "found no extensions folder of VS Code, VS Code Insiders, Cursor, Windsurf or VSCodium "
        "in your home folder; pass one with --dir"
    )


def problems_to_stderr(found: Scan) -> None:
    table([(p.source, p.folder, f"not read: {p.reason}") for p in found.problems], error=True)


def emit(data: dict[str, Any]) -> None:
    """Print JSON; ensure_ascii escapes every control and invisible character in names."""
    print(json.dumps(data, indent=2, ensure_ascii=True), flush=True)


def problems(found: Scan) -> list[dict[str, str]]:
    return [{"source": p.source, "folder": p.folder, "reason": p.reason} for p in found.problems]


def list_command(folders: list[Source], as_json: bool = False) -> int:
    found = scan(folders, full=False)
    if as_json:
        extensions = [
            {"source": e.source, "id": e.id, "version": e.version, "folder": e.folder}
            for e in found.extensions
        ]
        emit({"extensions": extensions, "problems": problems(found)})
        return 0
    table([(e.source, e.id, e.version) for e in found.extensions])
    problems_to_stderr(found)
    say(f"{count(len(found.extensions), 'extension')} in {count(len(folders), 'folder')}.")
    return 0


def lock_command(folders: list[Source], output: Path) -> int:
    found = scan(folders, full=True)
    write(output, dump(found.extensions))
    reviews = [unreadable(problem, {}) for problem in found.problems]
    for extension in found.extensions:
        flagged = extension.invisible.keys() | extension.unscanned | extension.skipped.keys()
        if changes := content(extension, sorted(flagged)):
            reviews.append(Review(extension.source, extension.id, extension.version, None, changes))
    show(reviews)
    locked = count(len(found.extensions), "extension")
    say(f"Locked {locked} from {count(len(folders), 'folder')} in {output}.")
    if reviews:
        say(f"Check the {count(len(reviews), 'finding')} above before you rely on this lock.")
    return 1 if reviews else 0


def diff_command(folders: list[Source], path: Path, as_json: bool = False) -> int:
    locked = load(path)
    found = scan(folders, full=True)
    result = diff(locked, found)
    if as_json:
        removed = [
            {"source": source, "id": item["id"], "version": item["version"]}
            for source, item in result.removed
        ]
        reviews = [asdict(review) for review in result.reviews]
        emit({"reviews": reviews, "removed": removed, "extensions": len(found.extensions)})
        return 1 if result.reviews else 0
    show(result.reviews)
    if result.removed:
        say("Removed since the lock:")
        table([(source, item["id"], item["version"]) for source, item in result.removed], "  ")
    if result.reviews:
        say(
            f"{count(len(result.reviews), 'extension')} to review. Once you trust the changes, "
            "run `extwatch lock` to accept them."
        )
        return 1
    say(f"No risky changes since the lock in {count(len(found.extensions), 'extension')}.")
    return 0


def check_command(folders: list[Source], path: Path, as_json: bool = False) -> int:
    indicators = ioc.load(path)
    found = scan(folders, full=False)
    hits = ioc.matches(indicators, found.extensions)
    if as_json:
        matches = [
            {"source": e.source, "id": e.id, "version": e.version, "note": note} for e, note in hits
        ]
        emit({"matches": matches, "problems": problems(found)})
        return 1 if hits or found.problems else 0
    table([(e.source, e.id, e.version, note) for e, note in hits])
    problems_to_stderr(found)
    if hits:
        say(f"{count(len(hits), 'installed extension')} on the list.")
    else:
        say(f"None of the {count(len(found.extensions), 'installed extension')} is on the list.")
    if found.problems:  # the editor may still load what extwatch cannot read
        say(f"{count(len(found.problems), 'folder')} could not be read and may hold one.")
    return 1 if hits or found.problems else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="extwatch",
        description="Record the editor extensions you have installed and flag updates that "
        "change them for the worse. Reads extension files; never runs them.",
        epilog="Exit status: 0 when nothing needs a look, 1 when something does (changes to "
        "review, a listed extension, an extension that could not be read), 2 on errors.",
    )
    parser.add_argument("--version", action="version", version=version("isumitjha-extwatch"))
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--dir",
        action="append",
        type=Path,
        metavar="DIR",
        help="read the extensions in DIR instead of the editors' own folders (repeatable)",
    )
    output = argparse.ArgumentParser(add_help=False)
    output.add_argument("--json", action="store_true", help="print the result as JSON")
    commands.add_parser("list", parents=[common, output], help="list installed extensions")
    locker = commands.add_parser(
        "lock", parents=[common], help="record installed extensions and a hash of every file"
    )
    locker.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path(LOCK),
        help=f"lock file to write (default: {LOCK})",
    )
    differ = commands.add_parser(
        "diff", parents=[common, output], help="flag risky changes since the lock"
    )
    differ.add_argument(
        "lock", nargs="?", type=Path, default=Path(LOCK), help=f"lock file (default: {LOCK})"
    )
    checker = commands.add_parser(
        "check", parents=[common, output], help="look for installed extensions on a list you supply"
    )
    checker.add_argument(
        "--ioc",
        required=True,
        type=Path,
        metavar="FILE",
        help="extension ids, with or without versions, as JSON or a Markdown table",
    )
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # a terminal that cannot show a name gets "?"
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="replace")
    try:
        folders = sources(args.dir)
        if args.command == "list":
            return list_command(folders, args.json)
        if args.command == "lock":
            return lock_command(folders, args.output)
        if args.command == "diff":
            return diff_command(folders, args.lock, args.json)
        return check_command(folders, args.ioc, args.json)
    except (Failure, LockError, ioc.IocError) as exc:
        parser.exit(2, printable(f"extwatch: {exc}") + "\n")
    except OSError as exc:
        where = f"{exc.filename}: " if exc.filename is not None else ""
        parser.exit(2, printable(f"extwatch: {where}{exc.strerror or exc}") + "\n")
    except KeyboardInterrupt:
        parser.exit(130, "extwatch: interrupted\n")


if __name__ == "__main__":
    raise SystemExit(main())
