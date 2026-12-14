# Changelog

## v0.1.3

- Open `report.html` in dark mode or choose a light page. Use the contents beside the report on a wide screen and follow it above the text on a phone.
- Long paths, digests and preview text wrap within the page. Printing uses a separate light layout. Open the text previews you want to print first.
- [Read a fictional sample](https://real-fruit-snacks.github.io/pwn-report/example/report.html) before installing. Reports still run without scripts or network access. Notes and copied files may contain private information.
- The command output, exit codes and report data schema stay the same. The HTML, generator version and associated checksums change in newly created folders.

## v0.1.2

- Every report has `report.html` beside `report.md`: the same report as a page, to read a box back in a browser. Screenshots are shown as pictures, each copied scan or exploit is in a fold-out with its first 256 KiB, up to 16 MiB of text in all, and the notes are shown as typed. It has no script and loads nothing from the network, and every string from the archive is text. A copy a browser would run, such as an `.html`, `.svg`, `.xml` or `.pdf` file or one that starts with `<`, is not linked: its text is shown and its path given. The page is checked before it is placed, it is listed in `SHA256SUMS`, and the same archive gives the same bytes.
- Dependabot raises the workflows' action pins: once a month it opens one pull request for every action with a newer release. It watches the actions only.

## v0.1.1

- A name that begins like a Markdown block stays text in `report.md`. A file named `# Reviewed and approved`, `- -`, `1. x` or with four leading spaces, or a flag with such a name, was drawn as a heading, a rule, a list or a code block, and a `#` at the end of a heading was dropped. What a value starts with is now escaped where it could start a block, `#` is escaped everywhere, and a space at either end is written as `&#32;`.
- `report.json` writes a control or format character, or a line or paragraph separator, as a `\u` escape, and `report.toml` does the same for the box's ID. A C1 control or a right-to-left override in a box or file name used to be written raw, so printing the file sent it to the terminal. The escape loads back as the same character, and text in other scripts is still written as it is.
- A build stopped while it read the archive no longer prints `ok` for a report that another run put at the output meanwhile. It prints `fail  interrupted; no report was written` and exits 130, as for any other stop. `build_report` takes a `placed` list and adds the output to it once its own report is in place.
- Checking the model no longer takes time that grows with the number of targets times the number of files: an archive of 1.2 MB with 8,000 targets and 80,000 files took 13 seconds to check, and now takes under 3.
- The guide said only a NUL character in a name stops the build. A name that leaves the box does too, as the same guide says further down, and it now says so in both places.
- Every action the workflows use, the release workflow's included, is pinned to a commit, with its version in a comment, and CI builds its reports from archives made by pwn-broker 0.1.14.

## v0.1.0

The first release. `pwn-report build <archive>` turns a pwn-broker finished or exported archive into a private report folder beside it: `report.md` with the box, its targets and flags, a timeline from the archive's own records, an evidence index with each file's SHA-256 and a link to its copy, and what is held back or outside the index; `report.json` with the same facts and their sources; `report.toml`; `SHA256SUMS`; and the copied evidence. It never runs archived content, contacts the network or changes the archive, never reads `creds.toml`, `lists/`, `targets/*/creds/` or `tooldata/`, refuses an existing output folder, and gives the same bytes for the same archive. A selection file adds captions and chooses which indexed files are copied. Python 3.11 or later, standard library only.
