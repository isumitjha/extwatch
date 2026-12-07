import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from extwatch.cli import main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """An empty home folder, so no test ever reads the extensions installed on this machine."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(tmp_path)
    return home


@pytest.fixture
def vscode(home):
    folder = home / ".vscode" / "extensions"
    folder.mkdir(parents=True)
    return folder


def install(
    folder: Path,
    ident: str = "example.formatter",
    version: str = "1.0.0",
    files: Mapping[str, str | bytes] | None = None,
    **manifest,
) -> Path:
    """An extension folder as editors unpack it: publisher.name-version with a package.json."""
    publisher, name = ident.split(".")
    path = folder / f"{ident.lower()}-{version}"
    path.mkdir(parents=True)
    data = {"publisher": publisher, "name": name, "version": version, **manifest}
    (path / "package.json").write_text(json.dumps(data, indent=2))
    for rel, body in (files or {}).items():
        target = path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            target.write_bytes(body)
        else:
            target.write_text(body, encoding="utf-8")
    return path


def run(*args) -> int:
    return main([str(arg) for arg in args])
