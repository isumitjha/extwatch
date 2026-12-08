# Changelog

Notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0]

### Added

- `--json` for `list`, `diff` and `check` prints the result as JSON, with a rule name for each change `diff` reports and the same exit codes.
- `lock --only ID` (repeatable) accepts the reviewed extensions only: it records them again and keeps the rest of the existing lock, so changes not yet reviewed stay flagged.
- `diff` flags hostnames and IPv4 addresses that an update adds to the URLs in an extension's JavaScript strings. `lock` records them; extensions locked before are checked once locked again.

## [0.1.0]

### Added

- `list` shows the extensions installed for VS Code, VS Code Insiders, Cursor, Windsurf and VSCodium, read from each editor's per-user extensions folder, or from the folders given with `--dir`.
- `lock` writes `extwatch.lock.json` (or `-o FILE`): each extension's id, version, publisher, `main`, `browser`, `activationEvents`, `extensionDependencies` and `extensionPack`, and the SHA-256 of every file. The file is sorted and has no timestamps.
- `diff [LOCK]` flags what changed since the lock in ways worth a look: extensions that are new, now start with the editor, point at another entry file or one outside their folder, add native or executable files, add extension dependencies or pack members, changed publisher, carry invisible Unicode in new or changed JavaScript, have new or changed files that could not be checked, or had files changed in place, with no new version or no new folder. Removed extensions are listed but not flagged.
- `check --ioc FILE` matches installed ids and versions against a list you supply, as JSON or as a Markdown table such as the VS Marketplace's RemovedPackages.md. No list is bundled.
- Invisible Unicode: zero-width characters, variation selectors, tag characters and blank-looking fillers in JavaScript and in the files `main` and `browser` load, flagged at a run of 16 or 64 in a file, not counting the ones that emoji and some scripts need.
- Exit codes: 0 when nothing needs a look, 1 when something does, 2 on errors.
- Read-only and safe by default: nothing in an extension is run or imported, symlinks are never followed, FIFOs and devices are never opened, file sizes and counts are capped, and every name is printed with control and invisible characters replaced.
