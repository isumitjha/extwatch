# extwatch

[![CI](https://github.com/isumitjha/extwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/isumitjha/extwatch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Editor extensions update themselves by default, and an update runs with the same access as the version you chose to install. That makes the update the easy way in: publish something harmless, wait until people trust it, then ship the payload as a normal update. Socket [tracked 73 such sleeper extensions](https://socket.dev/blog/73-open-vsx-sleeper-extensions-glassworm) on Open VSX in April 2026, aimed at VS Code, Cursor, Windsurf and VSCodium, whose payloads came as thin loaders, obfuscated JavaScript or bundled native binaries. The campaign behind them, GlassWorm, first appeared in October 2025 [hiding its code in Unicode variation selectors](https://www.paloaltonetworks.com/blog/security-operations/glassworm-first-self-propagating-worm-using-invisible-code-hits-openvsx-marketplace/), which editors and diff views show as nothing at all.

`extwatch` records the extensions you have installed, with a hash of every file, and tells you which ones changed since then in the ways that matter: they now start with the editor, load a different file, ship a new binary or script, pull in other extensions, come from another publisher, call servers they did not call before, or carry JavaScript with invisible characters in it. It only reads extension files; it never runs, imports or follows anything in them.

## Install

Requires Python 3.13+ on macOS or Linux.

```sh
uv tool install git+https://github.com/isumitjha/extwatch
```

## Usage

`list` shows what is installed in each editor it finds:

```console
$ extwatch list
vscode  example.formatter     1.4.2
vscode  example.theme         3.0.0
cursor  example.formatter     1.4.2
cursor  example.remote-tools  0.9.1
4 extensions in 2 folders.
```

`lock` records them in `extwatch.lock.json` (`-o FILE` for another name). The lock is sorted and has no timestamps, so it is easy to keep in a dotfiles repository and review with `git diff`:

```console
$ extwatch lock
Locked 4 extensions from 2 folders in extwatch.lock.json.
```

After the editors have updated, `diff` compares what is installed with the lock:

```console
$ extwatch diff
vscode  example.formatter  1.4.2 -> 1.5.0
  starts with the editor: activationEvents include "onStartupFinished"
  new native or executable files: dist/update.node
  invisible Unicode in dist/extension.js: 2,400 characters outside emoji and text, longest run 2,400 on line 2
cursor  example.notes  0.2.0
  not in the lock
Removed since the lock:
  cursor  example.remote-tools  0.9.1
2 extensions to review. Once you trust the changes, run `extwatch lock` to accept them.
```

An update that only changes its code and version, without any of the changes below, is not listed. When you have looked at what was flagged, run `extwatch lock` again to accept the new state, or accept only what you have reviewed:

```console
$ extwatch lock --only example.notes
Locked 1 extension again in extwatch.lock.json; the rest of the lock is unchanged.
```

`--only ID` (repeatable) records the named extension again in every editor that has it and leaves the rest of the lock as it was, so changes nobody has looked at stay flagged. A named extension that is no longer installed leaves the lock; one that cannot be read keeps its old entry. `diff LOCK` reads another lock file. Run `diff` from a scheduled job or a shell startup file to hear about changes soon after they arrive.

`check --ioc FILE` looks for installed extensions on a list of known-bad ids and versions that you supply. With a test list, `known-bad.json`, that holds `[{"id": "example.notes", "note": "test entry"}]`:

```console
$ extwatch check --ioc known-bad.json
cursor  example.notes  0.2.0  test entry
1 installed extension on the list.
```

`--json` prints the result of `list`, `diff` or `check` as JSON, for scripts and CI, with the same exit codes. Each change in `diff` has a `rule` (`new`, `publisher`, `entry-point`, `dependency`, `network`, `activation`, `executable`, `invisible-unicode`, `unscanned`, `unchecked`, `in-place` or `unreadable`) next to its text:

```console
$ extwatch diff --json
{
  "reviews": [
    {
      "source": "cursor",
      "id": "example.notes",
      "version": "0.2.0",
      "old_version": null,
      "changes": [
        {
          "rule": "new",
          "text": "not in the lock"
        }
      ]
    }
  ],
  "removed": [],
  "extensions": 4
}
```

`list --json` gives `extensions` (`source`, `id`, `version`, `folder`) and `problems` (`source`, `folder`, `reason`), and `check --json` gives `matches` (`source`, `id`, `version`, `note`) and `problems`. Control and invisible characters in names come out as JSON escapes such as `\u200b`.

`--dir DIR` (repeatable) reads the extensions in `DIR` instead of the editors' own folders, for a portable install, a remote server's `~/.vscode-server/extensions`, or a folder given to the editor with `--extensions-dir`. Use the same `--dir` for `lock` and `diff`.

| Exit code | Meaning |
| --------- | ------- |
| 0 | Nothing needs a look |
| 1 | Something does: changes to review (`diff`), a listed extension (`check`), or an extension or file that could not be checked (`lock`, `diff`, `check`) |
| 2 | Errors: no extensions folder found, an extensions folder that cannot be read, a missing or invalid lock or list, a lock that cannot be written |

## What `diff` flags

Extensions are matched by editor and id (`publisher.name`, ignoring case).

| Change | Flagged when |
| ------ | ------------ |
| Not in the lock | An extension was installed since the lock. The rules below for start-up, new files and invisible Unicode are checked against nothing, so a new extension that starts with the editor or ships binaries says so. |
| Starts with the editor | `activationEvents` now include `*` or `onStartupFinished` and did not include either before. Such an extension runs at every start, whether you use it or not. |
| Entry point | `main` or `browser` is set and points at another file, or at a file outside the extension's folder. `./out/main.js` and `out/main` count as the same file; a removed entry point is not flagged. |
| New native or executable files | A file that was not there before is a native module or program (`.node`, `.exe`, `.dll`, `.so`, `.dylib`, or an ELF, Mach-O or Windows binary by its first bytes) or a script (`.sh`, `.bash`, `.zsh`, `.command`, `.ps1`, `.bat`, `.cmd`, or a file other than JavaScript that starts with `#!`). Changed copies of files the lock already had are not flagged. |
| Dependencies | New ids in `extensionDependencies` or `extensionPack`, which the editor installs along with the extension. |
| New hostnames | A URL written out in a string in the extension's JavaScript (`"https://host/..."`, or `http`, `ws`, `wss`, in any case, and with the slashes also escaped as `\/`) names a host or IPv4 address that none did in the locked version. Links in comments do not count. An extension with more than 1,000 hostnames is reported once as having too many to compare. An extension in a lock written by extwatch 0.1.0 is checked once it has been locked again. |
| Publisher | A locked extension is gone and one with the same name from another publisher took its place. |
| Invisible Unicode | A JavaScript file that is new or changed hides invisible characters, as defined below. JavaScript means `.js`, `.mjs` and `.cjs` files and whatever file `main` or `browser` loads, which Node finds even without the `.js`. |
| Too large to scan | A new or changed JavaScript file is over 64 MiB, so it was hashed but not scanned. |
| Could not be checked | A new or changed file could not be read: a symlink, which is never followed, a FIFO or device, or a file without read permission. |
| In place | Files changed but the extension is still in the folder it was locked in, with the same version or a version edited in its `package.json`. Editors install every version into a new folder named after it, so this is how tampering with an installed extension shows up. The metadata editors write into `package.json` and Python's `__pycache__` folders are not counted. |
| Cannot be read | An extension's folder or `package.json` could not be read, or it is past one of the limits under [Safety](#safety). It cannot be checked, so it is reported. |

`lock` also reports JavaScript with invisible Unicode or too large to scan, files it could not check and folders it could not read, and exits 1 if there are any, so that you do not accept something you have not seen. The lock is written either way.

## Invisible Unicode

These characters show as nothing in editors, terminals and code review:

- zero-width characters: U+200B to U+200D, U+2060 to U+2064, U+FEFF, the combining grapheme joiner U+034F and the Khmer inherent vowels U+17B4 and U+17B5;
- variation selectors: U+FE00 to U+FE0F, U+E0100 to U+E01EF, and the Mongolian U+180B to U+180F;
- tag characters: U+E0000 to U+E007F;
- characters that show as blank space: the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, and the blank braille pattern U+2800.

Real text uses some of them. A red heart emoji is U+2764 followed by the selector U+FE0F, families and rainbow flags join emoji with U+200D, Persian puts U+200C between letters, and the flags of England, Scotland and Wales are U+1F3F4 followed by tag letters. So these are not counted: U+FE0E or U+FE0F alone after a visible character outside ASCII (other than a combining mark) or before a keycap mark (U+20E3); U+200C, U+200D or U+FE0F U+200D alone after a visible character outside ASCII; and the tag letters of a subdivision flag. Everything else counts, including the selectors from U+E0100 that Japanese names sometimes add to an ideograph: each of them can carry a byte, and a few in a file stay far below the limit. A file is flagged when what is left has a run of **16 or more in a row**, or **64 or more in all**. A file full of emoji or translations stays quiet; GlassWorm's loader, a string of thousands of selectors, does not.

## Lists of known-bad extensions

`extwatch` does not ship such a list. Which versions are malicious is a judgment that changes quickly and that the people who investigate them make and correct, so `check` reads a list you choose:

- Microsoft keeps [RemovedPackages.md](https://github.com/microsoft/vsmarketplace/blob/main/RemovedPackages.md), the extensions removed from the Visual Studio Marketplace with the date and a type such as malware or untrustworthy. Save the raw file and pass it as is.
- Security researchers usually publish the ids and versions they found with their reports, such as the ones linked at the top. Copy them into a JSON file.

`check` accepts either form:

- **A Markdown table** with an `Extension Identifier` (or `Identifier`, `ID`) column, like Microsoft's. An optional `Version` column limits a row to the listed versions, separated by commas; a `Type`, `Reason` or `Note` column is shown next to each match. Other lines and rows without a valid id are ignored.
- **A JSON array** of `"publisher.name"` (every version), `"publisher.name@1.2.3"`, or objects such as `{"id": "publisher.name", "version": ["1.2.3", "1.2.4"], "note": "where this came from"}`.

Versions are compared exactly; there are no ranges.

## Where editors keep extensions

Every one of these folders that exists is read. They are the same on macOS, Linux and Windows, under the home folder.

| Editor | Folder |
| ------ | ------ |
| VS Code (`vscode`) | `~/.vscode/extensions` |
| VS Code Insiders (`vscode-insiders`) | `~/.vscode-insiders/extensions` |
| Cursor (`cursor`) | `~/.cursor/extensions` |
| Windsurf (`windsurf`) | `~/.windsurf/extensions` |
| VSCodium (`vscodium`) | `~/.vscode-oss/extensions` |

Each extension is a folder with a `package.json`. Folders listed in the editor's `.obsolete` file are skipped, since the editor no longer loads them; when an update left the previous version's folder behind, the newest version is the one read.

## Safety

- **Read-only.** Extension code is never run or imported. The only file written is the lock, through a temporary file renamed into place.
- **No symlinks followed.** A symlink inside an extension is recorded as one and never followed; an extension folder that is itself a symlink is reported and not read. Each folder and file is opened relative to its parent folder with `O_NOFOLLOW` and checked to be the same file that was listed, so one swapped for a symlink while `extwatch` runs is not followed either.
- **No FIFOs, sockets or devices.** Files are checked before they are opened, and opened without blocking.
- **Limits.** `package.json` up to 4 MiB. JavaScript over 64 MiB is hashed but not scanned. An extension with more than 100,000 files and folders, more than 4 GiB of files or folders nested more than 64 deep is reported instead of read.
- **Lenient manifests.** A byte order mark, comments and trailing commas in `package.json` are accepted, as the editors accept them. An extension whose `package.json` still cannot be parsed is reported as one that cannot be checked.
- **Safe output.** Every name, version and path from an extension or a list is printed with control characters (newlines included), escape sequences, bidirectional controls and the invisible characters above replaced by `?`, or escaped in `--json` output. Characters the terminal's encoding cannot show are printed as `?` too.

## Limits

- **Platforms.** Tested on macOS and Linux. On Windows the same folders are read, but without directory descriptors, so a folder swapped for a link while `extwatch` runs could be followed; CI does not run on Windows.
- **Clues, not verdicts.** Every rule flags a change worth a look, not proof of harm, and an extension can do harm without tripping any of them, for example by downloading its payload at run time. Read what `diff` points at before you accept it.
- **One file type.** Only JavaScript is scanned for invisible characters and hostnames; a payload in another file that the code reads at run time is not, and neither is an address put together at run time. Tricks that need only a few characters, such as the bidirectional overrides of Trojan Source, are below the thresholds, and so is data hidden one bit at a time by putting or leaving out the usual U+FE0F after emoji, which cannot be told apart from real emoji.
- **Only the extensions folder.** Built-in extensions inside the editor's application folder are not read; they change with the editor. Neither is an extension that the editor's `extensions.json` registers at a path outside the extensions folder.
- **Locks and `--dir`.** A lock names the editors' own folders by editor, so it can be compared on another machine, but `--dir` folders by absolute path.

## Development

```sh
uv sync
uv run ruff check . && uv run ruff format --check . && uv run ty check
uv run pytest
```

Tests build extension folders in a temporary directory, with an empty home folder, so they never read the extensions installed on the machine that runs them and need no network. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
