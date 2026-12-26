# Security

## Supported versions

The latest release only. Fixes ship as a new SemVer tag; there are no backports.

## Reporting

Keep sensitive details private. Leave identifying information, logs and attachments out of public issues and pull requests. Report privately anything that could write outside a report folder or put a credential into a report.

Open the affected repository’s **Security** tab and choose [**Report a vulnerability**](https://github.com/Real-Fruit-Snacks/pwn-report/security/advisories/new) if it’s available. Otherwise, [request a private contact](https://github.com/Real-Fruit-Snacks/.github/issues/new?template=contact.yml). That request is public, so leave out the details.

Once you have a private channel, include `pwn-report --version`, your Python version and system, and the command that shows the problem. Never attach a real archive or report: describe the archive's shape, or build a synthetic one, and use placeholder credentials and flags.

This is a one-person project. Expect an acknowledgement within seven days. Once the issue is confirmed, the maintainer will explain the planned fix or mitigation. The changelog entry for the fix names the problem plainly.

## What counts

- An archive that makes pwn-report write, link or overwrite anything outside the report folder it was asked to make, or replace a folder that already exists.
- Anything from `creds.toml`, `lists/`, `targets/*/creds/` or `tooldata/` that is read, copied, or reaches a report file, including the names of the files inside those folders.
- A failure that leaves a partial report folder in place, or that leaves its hidden staging folder behind without naming it.
- Archived content that is run, imported, evaluated or rendered as anything but text: a template, Markdown, HTML or a terminal escape in a file name, caption or value that takes effect in `report.md` or `report.html`.
- A link or picture in `report.html` to anything outside the report folder, or a link to a copy that a browser would open as a page.
- An archive past the documented limits, or one with a link, a device or a path that leaves the box, that is read anyway.
- A network request of any kind.

## What this tool handles

- The archive is untrusted. Every member is checked before anything is read: regular files and folders only, names inside one box folder, and pwn-broker's own limits on counts and sizes. Every file the report uses must match the size and SHA-256 its manifest lists.
- Held-back places are counted from the manifest and never opened.
- `report.html` has no script and a policy that runs none. Before it is placed it is checked: only the markup its renderer writes, and every link to a place on the page or to a copy in the report that a browser shows as it is.
- The report is built in a hidden folder beside the output and renamed into place only after every file has been checked against the model and `SHA256SUMS`.

## What it does not handle

- The report is private. `notes.md` and every copied file are as they were and can hold passwords: one typed into the note, one a tool printed into a scan, one on a screenshot, or one in loot a selection copied. pwn-report does not redact or scan for secrets, and never claims a report is safe to publish.
- The manifest is not signed. The checks prove an archive is the one its manifest describes, not who made it.
- Release files are checked against `SHA256SUMS.txt` from the same release, which catches a damaged download, not a replaced release.
