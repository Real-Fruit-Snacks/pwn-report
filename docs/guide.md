# pwn-report guide

## Install

Pwn Report runs on Python 3.11 or newer on Windows, macOS and Linux. Download the wheel (`pwn_report-0.1.3-py3-none-any.whl`) and `SHA256SUMS.txt` from the [v0.1.3 release](https://github.com/Real-Fruit-Snacks/pwn-report/releases/tag/v0.1.3). The source archive is optional.

In the download directory, check that the digest on the wheel’s line in `SHA256SUMS.txt` matches the output of one of these commands. If they differ, discard the download. This checks for damaged or mismatched files. A checksum hosted with the download cannot authenticate its publisher.

**Windows PowerShell**

```powershell
Get-FileHash -Algorithm SHA256 .\pwn_report-0.1.3-py3-none-any.whl
```

**macOS or Linux**

```sh
shasum -a 256 pwn_report-0.1.3-py3-none-any.whl
```

On Linux, `sha256sum` also works. Create a dedicated virtual environment with `py -m venv .venv` on Windows or `python3 -m venv .venv` on macOS and Linux. Activate it with `.\.venv\Scripts\Activate.ps1` in PowerShell or `. .venv/bin/activate` in a POSIX shell. You can also call the executables inside the environment directly.

```sh
python -m pip install --no-index ./pwn_report-0.1.3-py3-none-any.whl
pwn-report --version
```

Expect `pwn-report 0.1.3`. To upgrade an existing installation in that environment, add `--upgrade` after `install`. Remove the package with `python -m pip uninstall pwn-report`. Upgrades and removal leave existing report folders alone. Create a fresh folder to read an old archive with the new layout.

`pipx` and `uv` can make the environment for you and put `pwn-report` on your PATH. With the digest from the wheel's line in `SHA256SUMS.txt` after `#sha256=`, `pipx` refuses a download that differs:

```sh
pipx install "https://github.com/Real-Fruit-Snacks/pwn-report/releases/download/v0.1.3/pwn_report-0.1.3-py3-none-any.whl#sha256=<digest>"
```

`uv tool install` takes the same address but does not check the digest in it. To check first with `uv`, download the wheel, compare its digest as above, then run `uv tool install ./pwn_report-0.1.3-py3-none-any.whl`. Upgrade by running the line for the newer release with `--force`. Remove it with `pipx uninstall pwn-report` or `uv tool uninstall pwn-report`.

## The command

```text
pwn-report build <archive> [-o <folder>] [--select <file>]
pwn-report --version
pwn-report --help
```

- `<archive>`: a `<box>.finished.tar.gz` or `<box>.exported.tar.gz` that pwn-broker wrote, from `~/pwn-broker/wrapped/` or wherever it was copied.
- `-o`, `--output`: the report folder to make. Its parent must exist and it must not. Without it, the folder is beside the archive and named after it: `.tar.gz` becomes `.report`, so `2026-11-14_htb_forest.finished.tar.gz` gives `2026-11-14_htb_forest.finished.report/`.
- `--select`: a selection file, below.

What it prints, and the exit status:

| Outcome | Output | Status |
|---|---|---|
| A report was written | `ok    report <folder>` on stdout | 0 |
| Anything went wrong | `fail  <reason>` on stderr, and nothing was written | 1 |
| Ctrl-C | `fail  interrupted; no report was written` on stderr | 130 |
| A mistake on the command line | the usage, on stderr | 2 |

A build always prints exactly one line, and a control or format character from a crafted name is shown as `?`, so the line stays one line. A path that the terminal's encoding cannot show is printed with the character escaped, as `\xe9`, rather than failing after the report was written.

## What a report folder holds

```text
<name>.report/
  report.md       what to read
  report.html     the same report as a page, to read in a browser
  report.json     the model: every fact in report.md, with its source path and SHA-256
  report.toml     how it was built
  SHA256SUMS      the SHA-256 of every other file in the folder
  evidence/       the copied files, at their paths inside the box, and notes.md
```

`report.md` has these sections, in this order:

1. **Review status**: a draft, with nothing reviewed or approved, and what the report never reads.
2. **Box summary**: name, platform, OS, difficulty, status, start and finish times, and whether the archive was finished or exported. An OS or difficulty left empty when the box was made reads `Not recorded`.
3. **Targets**: each target's scope, addresses, hostnames and when it was added, by name.
4. **Flags**: each flag's value and when it was recorded.
5. **Timeline**: targets added, flags recorded and files first seen, in the order they happened. The times are the ones pwn-broker recorded, with their own offsets; the order is by the instant, so a box that crosses a change of clock is still in order.
6. **Evidence index**: by target and folder, each file with its ID, the targets it concerns, when it was first seen, its size and SHA-256, and either a link to its copy or why it was not copied.
7. **Not in the index**: the places held back, with how many files each holds, and every other listed file, by path.
8. **Notes**: a link to the box's `notes.md`, copied unchanged.

Every string from the archive is shown as text: Markdown and HTML in a file name, a caption or a flag value are escaped, at the start of a line too, where `#`, `-`, `1.` or four spaces would begin a heading, a list or a code block, template syntax such as `{{ }}` is left as plain text and never evaluated, and a control or format character, or a line or paragraph separator, such as a terminal escape or a right-to-left override, is shown as `?`.

`report.toml` holds `generator`, `generator_version`, `schema_version`, `profile`, `box_id`, `archive_kind`, `source_archive_sha256`, `selection_sha256` when a selection was given, and `status`. A control or format character in the box's ID is written as a `\u` escape, as in `report.json`. `SHA256SUMS` has one `<sha256>  <path>` line for each file in the folder but itself, sorted by path, with a final newline.

### report.html

Open `report.html` in the report folder. Its sections follow `report.md` in order. The contents stay beside the document on wide screens. Timeline links jump to the corresponding file entries.

The reader opens in dark mode. Select **Light theme** to change the current page. The reader uses the fonts already on your device, runs no JavaScript and saves no theme preference. On an older browser without support for the theme control, the document remains readable in dark mode.

Open the text previews you want to include before you print. Print uses dark ink on white paper, with a reminder where a file’s text stayed folded. Check print preview for private notes, file names, paths and any browser headers before sharing a copy.

- **Screenshots** are shown as pictures: a PNG, JPEG, GIF or WebP under a `screenshots/` folder whose first bytes are that format's own. The selection's caption is under it, and its alt text, or the file's path, is the picture's.
- **Other copied text**, a scan or an exploit, is in a closed "Show the text" block: its first 256 KiB, with a link to the whole copy when there is more. A file that is not UTF-8, or that holds a NUL, gets its link only. The page shows at most 16 MiB of such text in all; a file past that gets its link and a line saying so. Terminal colour codes are taken out of what the page shows, and any other control or format character is shown as `?`. The copies stay as they were.
- **The notes** are shown as typed, up to 4 MiB, with a link to the copy.
- **A copy a browser would run is never linked**: a name ending in `.html`, `.htm`, `.ehtml`, `.shtml`, `.shtm`, `.xhtml`, `.xhtm`, `.xht`, `.svg`, `.svgz`, `.xml`, `.xsl`, `.xslt`, `.xbl`, `.xul`, `.rdf`, `.mml`, `.atom`, `.mht`, `.mhtml` or `.pdf`, or a file whose first character other than blank space is `<`, or that starts with `%PDF-` or a UTF-16 byte order mark. Opened from the disk, Firefox runs such a file with its scripts, and it guesses the type of a name it does not know, so `exploits/xss` holding `<html>` would run too. The file's text is still in its block, and its path in the report is given as text, to open in an editor.

The page runs nothing and loads nothing from the network. It has no script, and its Content-Security-Policy, `default-src 'none'`, runs none and fetches nothing but its pictures from the disk. Every string from the archive is text. Before the page is placed it is checked: only the elements and attributes its renderer writes, and every link either to a place on the page or to a copied file in the report that a browser shows as it is. In Firefox and Chromium the policy lets a picture from anywhere on the disk load, so it is this check that holds every picture to a copy in the report. The page works inside its report folder; moved out on its own, its pictures and links break.

### report.json

The model, in schema version 1, with sorted keys, two-space indents and a final newline. Text in any script is written as it is. A control or format character, or a line or paragraph separator, is written as a `\u` escape, `\u009b` or `\u202e`, which loads back as the character it was, so printing the file sends no terminal escape and no right-to-left override to the terminal:

| Key | What it holds |
|---|---|
| `schema_version`, `profile`, `status` | `1`, `"private-technical"`, `"draft"` |
| `box` | `id`, `name`, `platform`, `os`, `difficulty`, `status`, `started`, `finished` if the box has one, and `source` (`box.toml`'s path and SHA-256) |
| `source` | the archive's `kind`, `packed` time and SHA-256, the manifest's SHA-256, and the selection's name and SHA-256 if one was given |
| `targets` | each target from its `target.toml`, sorted by name, with its source |
| `flags` | each flag, sorted by name |
| `timeline` | `target_added`, `flag_recorded` and `file_first_seen` events, each with its source |
| `evidence` | each indexed file: `id`, `path`, `target`, `target_refs`, `first_seen`, `size`, `mtime`, `sha256`, `kind`, `output` (`copied`, `reason`, and `path` when copied), `source`, and `caption` and `alt_text` when a selection gives them |
| `held_back` | each held-back place with its count of listed files |
| `other` | every other listed file, by path |
| `findings` | always empty in schema 1 |
| `notes` | `notes.md`'s source, size and path in the report, when the archive lists it |

An evidence ID is `ev_` and the SHA-256 of the box's ID, the file's path and its SHA-256, so the same file in the same box always has the same ID.

## What goes in

| Where in the box | What happens |
|---|---|
| `scans/`, `screenshots/` and `exploits/`, in a target or at the box's root | indexed and copied |
| `loot/` and `recordings/`, in a target or at the box's root | indexed; copied only when a selection includes the file |
| `files/` and `upload/` in a target | indexed; copied only when a selection includes the file |
| `creds.toml`, `lists/`, `targets/<t>/creds/`, `tooldata/` | held back: never read or copied, never selectable, shown only as a count of files |
| `box.toml`, `notes.md`, `manifest.toml`, `targets/<t>/target.toml` | read for the report itself; `notes.md` is copied |
| anything else the manifest lists | shown by path under `Not in the index`, never read |

A folder under `targets/` is a target only if it has its `target.toml`; files in one without it are listed under `Not in the index`. So is a file whose name holds a backslash, a control or format character, such as a zero-width joiner or a right-to-left override, or a line or paragraph separator. Neither stops the report. A name that leaves the box stops the build, as [How the archive is checked](#how-the-archive-is-checked) says: one that climbs out with `..` by either kind of slash, such as `targets/dc01/loot/..\..\windows\win.ini`, and a file or folder at the box's root whose name starts with a backslash, or with a letter and a colon as a drive does, such as `\x` or `C:x`. So does a NUL character in a name, which no file system allows.

`notes.md` and every copied file are copied as they were. pwn-broker's note keys can paste a credential into the note, tool output in `scans/` often shows the passwords it found, a screenshot can show one, and loot a selection copies can hold them, so a report can hold passwords even though it never reads the credential files. It is private, and it says so at the top.

## A selection file

TOML, schema 1, a list of rules, each for one indexed file:

```toml
schema = 1

[[rule]]
path = "scans/palette.txt"
include = false
caption = "Keep the palette in the index without copying it."
```

- `path` is required and must be a file in the evidence index; each path appears once.
- `include` overrides the default for that file, and the report records `selection-include` or `selection-exclude` as the reason.
- `caption` and `alt_text`, if given, must not be empty.
- `target_refs` must name targets the box has.
- A held-back path, a file the archive does not list, and any other key are refused, with nothing written.

The selection file's SHA-256 is recorded in `report.toml` and `report.json`. [selection.example.toml](selection.example.toml) is a complete one.

## How the archive is checked

The archive is untrusted input, read front to back and never unpacked to disk. An archive pwn-broker wrote is decompressed four or five times: to list its members, to check the files the report uses against the manifest, and, for the copy, to list its members again and to copy the evidence; reading the manifest takes the fifth when large files sort before it, as `exploits/`, `lists/` and `loot/` at the box's root do. A crafted archive laid out otherwise can take a sixth.

- **Members**: regular files and folders only. Links, devices, pipes and sparse files are refused, as is a name that is absolute, starts with a drive letter, or climbs out with `..` by either kind of slash. One box folder holds everything.
- **Limits**, the same as pwn-broker's own: at most 300,000 members, 4,096 bytes for a name and 64 MiB for all names together, a manifest of at most 64 MiB and `box.toml`, `target.toml` and a selection of at most 1 MiB each, and per-member header limits. One more of pwn-report's own: all of a box's `target.toml` files together at most 4 MiB, room for thousands of targets of a few hundred bytes each, since every address and host name in them is kept.
- **The manifest**: every file the report uses must be listed with the size and SHA-256 it has; a changed or missing file stops the build. Held-back files are counted from the manifest alone.
- **Writing**: the report is built in a hidden folder beside the output, checked file by file against the model and `SHA256SUMS`, and renamed into place only when everything matches and the archive's SHA-256 is still the one read at the start. On Linux and macOS the folder is readable only by its owner, mode 0700, and keeps that mode once renamed. On any failure, Ctrl-C included, and on Linux and macOS SIGTERM and SIGHUP too, the hidden folder is removed, and a stop during the removal does not cut it short; if it cannot be removed, the `fail` line names it, since it holds copied evidence. A signal the caller ignores, as `nohup` ignores SIGHUP, stays ignored.
- **Names the system cannot hold**: on Windows, a name Windows refuses (`CON`, `aux.txt`, a trailing dot or space, `<>:"|?*`), and on Windows and macOS, two names that differ only in case or in Unicode form, stop the build before anything is written, naming the files. Leave one out with a selection rule, or build on Linux. So do a copied file and a folder of the same name, on every system, and on Windows a report folder name Windows refuses or changes.

## The same report every time

The same archive, selection and pwn-report version give a byte-identical folder: everything is sorted explicitly, every line ends in LF, no time is taken from the clock, and nothing random is used. The only times in a report are the ones in the archive.

## When it fails

Every failure is one line naming what is wrong. The common ones:

| The line says | What to do |
|---|---|
| `no archive at <path>` | check the path |
| `output already exists and will not be replaced` | move the old report, or give `-o` |
| `output parent is not an existing directory` | make the folder that `-o` names the parent of |
| `<path> checksum differs from manifest.toml` | the archive was changed after pwn-broker wrote it |
| `selection names <path>, which is held back` | remove that rule |
| `... differ only in case ...` or `Windows refuses the name ...` | leave one file out with a selection rule, or build on Linux |
| `cannot build report model: ...` | the archive is damaged or not one pwn-broker wrote |
