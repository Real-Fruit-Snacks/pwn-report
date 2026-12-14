# Reading a private report

[Open the fictional Alpine report](https://real-fruit-snacks.github.io/pwn-report/example/report.html) or [review the installation guide](guide.md#install).

## What a Report Holds

Open `report.html` from the report folder. Use the contents to jump to a section or follow a timeline entry to the file it describes. Select **Show the text** to expand the preview. Keep the copied files in their original locations so the links continue to work.

In the sample, the timeline links to `scans/palette.txt`. The file’s entry shows a byte count, a SHA-256 digest and a link to its copy. The preview reads as follows.

```text
Alpine palette

Glacial Steel         #1F547A
Maritime Beacon Orange #F06E2B
```

The reader runs without JavaScript and opens in dark mode. The light setting applies to the current document. Printing always uses a light layout. Open the text previews you want to include, then check your browser’s print preview for any local paths.

| File | What to use it for |
| --- | --- |
| `report.md` | Read the same sections in a text editor |
| `report.json` | Inspect the structured records |
| `report.toml` | Identify the generator, schema and source checksums |
| `SHA256SUMS` | Check whether a file has changed since the build |
| `evidence/` | Follow relative links to the original copies |

## What It Reads, and What It Never Does

- **Every file the archive lists is accounted for.** Scans, screenshots and exploits are indexed and copied. Loot, recordings and a target's `files/` and `upload/` are indexed and not copied unless a selection file includes them. Anything else is listed by its path under `Not in the index`.
- **Credential files stay out.** It never reads `creds.toml`, `lists/`, `targets/*/creds/` or `tooldata/`. `notes.md` and every copied file are as they were and can hold passwords; keep this report private. Each held-back place is named with its count of files, nothing more, and a selection file that names one is refused.
- **The archive is checked, not trusted.** Every file the report uses has the size and SHA-256 the archive's manifest gives, or the build stops. Links, devices, paths that leave the box and archives past pwn-broker's own limits are refused before anything is read.
- **Nothing runs and nothing leaves the machine.** Archived files are read as bytes. There is no network code at all.

## Choosing What Goes In

A selection can keep a named file in the index while leaving its contents out of the report folder. This example applies to the fictional palette above.

```toml
schema = 1

[[rule]]
path = "scans/palette.txt"
include = false
```

See the [selection rules](guide.md#a-selection-file) and [example file](selection.example.toml). A selection cannot override the privacy exclusions.

## Tested On

- Unit suite on Windows 11 (Python 3.13, warnings as errors) and Kali Rolling under WSL 2 (Python 3.14), including reports from real `pwn-broker` archives, README panel tests, and SIGTERM/SIGHUP cleanup.
- CI on the main branch and release candidates: Ubuntu (Python 3.11–3.14), Windows Server 2025, macOS 15, `pwn-broker` compatibility job, panel job, and two reproducible builds.
- The reading sample covers desktop, tablet and mobile widths, light and dark themes, keyboard navigation and printing.

See [tested.md](tested.md) for the full record.

## Known Issues

- A private report by design: there is no public writeup mode, no redaction of notes or scans, and no secret scanning. Read [What it reads, and what it never does](#what-it-reads-and-what-it-never-does) before sharing one.
- No findings, severities or narrative: the report states what the archive records.
- On Windows, a path longer than 260 characters fails with the system's own message.
- Files in the archive that its manifest does not list leave no trace in the report.

See the full [record of testing and limits](tested.md#known-limits) for details.
