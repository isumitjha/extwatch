"""Lists of extensions to look for: JSON, or a Markdown table like the VS Marketplace's."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from extwatch.scan import NAME, Extension, Unreadable, read_regular

ID = re.compile(rf"{NAME.pattern}\.{NAME.pattern}")
ID_COLUMNS = {"extension identifier", "identifier", "extension id", "id", "extension"}
VERSION_COLUMNS = {"version", "versions"}
NOTE_COLUMNS = {"type", "reason", "note"}
ANY_VERSION = {"", "*", "all", "any"}
SEPARATOR = re.compile(r":?-+:?")
LINK = re.compile(r"\[([^\[\]]*+)\]\([^()]*+\)")


class IocError(Exception):
    pass


@dataclass(frozen=True)
class Indicator:
    id: str  # lower case
    versions: frozenset[str] | None  # None: every version
    note: str = ""


def versions(value: str) -> frozenset[str] | None:
    found = frozenset(re.split(r"[,\s]+", value.strip())) - ANY_VERSION
    return found or None


def from_json(text: str) -> list[Indicator]:
    """`["publisher.name", "publisher.name@1.2.3", {"id": ..., "version": ..., "note": ...}]`"""
    try:
        items = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise IocError(f"not valid JSON: {exc}") from None
    if not isinstance(items, list):
        raise IocError("expected a JSON array of extension ids or objects with an id")
    found = []
    for number, item in enumerate(items, 1):
        if isinstance(item, str):
            ident, _, version = item.partition("@")
            pinned, note = versions(version), ""
        elif isinstance(item, dict) and isinstance(item.get("id"), str):
            ident, version, note = item["id"], item.get("version"), item.get("note", "")
            if version is None:
                pinned = None
            elif isinstance(version, str):
                pinned = versions(version)
            elif isinstance(version, list) and all(isinstance(v, str) for v in version):
                pinned = frozenset(version) or None
            else:
                raise IocError(f"item {number}: version must be a string or a list of strings")
            if not isinstance(note, str):
                raise IocError(f"item {number}: note must be a string")
        else:
            raise IocError(f"item {number} is neither an extension id nor an object with an id")
        if not ID.fullmatch(ident):
            raise IocError(f"item {number}: {ident!r} is not an extension id (publisher.name)")
        found.append(Indicator(ident.lower(), pinned, note))
    return found


def cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def from_table(text: str) -> list[Indicator]:
    """Rows of the first Markdown table with an extension id column; other lines are ignored."""
    rows = [cells(line) for line in text.splitlines() if "|" in line]
    header = next((i for i, row in enumerate(rows) if ID_COLUMNS & {c.lower() for c in row}), None)
    if header is None:
        raise IocError("found no JSON and no table with an Extension Identifier column")
    names = [cell.lower() for cell in rows[header]]
    column = next(i for i, name in enumerate(names) if name in ID_COLUMNS)
    version = next((i for i, name in enumerate(names) if name in VERSION_COLUMNS), None)
    note = next((i for i, name in enumerate(names) if name in NOTE_COLUMNS), None)
    found = []
    for row in rows[header + 1 :]:
        if len(row) <= column or all(SEPARATOR.fullmatch(cell) for cell in row):
            continue
        ident = LINK.sub(r"\1", row[column]).strip("`*_ ")
        if not ID.fullmatch(ident):
            continue
        pinned = versions(row[version]) if version is not None and version < len(row) else None
        text_note = row[note] if note is not None and note < len(row) else ""
        found.append(Indicator(ident.lower(), pinned, text_note))
    return found


def load(path: Path) -> list[Indicator]:
    try:
        text = read_regular(path).decode("utf-8-sig")
    except Unreadable as exc:
        raise IocError(str(exc)) from None
    except OSError as exc:
        raise IocError(f"cannot read {path}: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise IocError(f"{path} is not UTF-8 text") from None
    try:
        found = from_json(text) if text.lstrip()[:1] in ("[", "{") else from_table(text)
    except IocError as exc:
        raise IocError(f"{path}: {exc}") from None
    if not found:
        raise IocError(f"{path} lists no extension ids")
    return found


def matches(
    indicators: list[Indicator], extensions: list[Extension]
) -> list[tuple[Extension, str]]:
    """Each installed extension that is listed, with the list's note for it."""
    by_id: dict[str, list[Indicator]] = {}
    for indicator in indicators:
        by_id.setdefault(indicator.id, []).append(indicator)
    found = []
    for extension in extensions:
        for indicator in by_id.get(extension.key, []):
            if indicator.versions is None or extension.version in indicator.versions:
                found.append((extension, indicator.note))
                break
    return found
