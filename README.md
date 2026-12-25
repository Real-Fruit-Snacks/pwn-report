# pwn-report

Build private, offline reports from pwn-broker archives

<picture>
  <source media="(max-width: 640px) and (prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="docs/assets/panel-dark.png">
  <source media="(max-width: 640px) and (prefers-reduced-motion: reduce)" srcset="docs/assets/panel-light.png">
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="docs/assets/cover-dark.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/cover-light.png">
  <source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/assets/panel-dark.svg">
  <source media="(max-width: 640px)" srcset="docs/assets/panel-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cover-dark.svg">
  <img src="docs/assets/cover-light.svg" alt="Pwn Report. A steel fountain pen rests beside a checked list and a mountain sketch in a field notebook." width="100%">
</picture>

[Open the sample report](https://real-fruit-snacks.github.io/pwn-report/example/report.html) · [Read the guide](docs/guide.md) · [Releases](https://github.com/Real-Fruit-Snacks/pwn-report/releases)

## Quick start

Use Python 3.11 or newer on Windows, macOS or Linux.
Download the [wheel and checksums](https://github.com/Real-Fruit-Snacks/pwn-report/releases/tag/v0.1.3).
[Check the wheel](docs/guide.md#install), then run this in an active virtual environment.

```sh
python -m pip install --no-index ./pwn_report-0.1.3-py3-none-any.whl
pwn-report --version
```

Or let [uv](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/) download it into an environment of its own, with one of these lines. They do not check the download; [the guide](docs/guide.md#install) has a pipx line that does.

```sh
uv tool install https://github.com/Real-Fruit-Snacks/pwn-report/releases/download/v0.1.3/pwn_report-0.1.3-py3-none-any.whl
pipx install https://github.com/Real-Fruit-Snacks/pwn-report/releases/download/v0.1.3/pwn_report-0.1.3-py3-none-any.whl
```

Give it a finished or exported archive you have permission to review.

```text
pwn-report build <archive> [-o <folder>] [--select <file>]
```

## Review the folder

- Open `report.html` in a browser to read the draft offline or print it.
- Use `report.md` for text and `report.json` for the structured record.
- Compare the files with `SHA256SUMS`. The original archive stays unchanged.
- Choose a new folder for each run. Existing reports are never overwritten.

It never reads `creds.toml`, `lists/`, `targets/*/creds/` or `tooldata/`. `notes.md` and every copied file are as they were and can hold passwords; keep this report private.

## Pwn handbook

[Broker](https://real-fruit-snacks.github.io/pwn-broker/) · [Term](https://real-fruit-snacks.github.io/pwn-term/) · [Shop](https://real-fruit-snacks.github.io/pwn-shop/) · [Playbooks](https://real-fruit-snacks.github.io/pwn-playbooks/) · **Report**

You can read reports offline in a browser. For a desktop terminal, see [pwn-term](https://real-fruit-snacks.github.io/pwn-term/#downloads).

## Help

[Usage and limits](docs/USAGE.md) · [Changes](CHANGELOG.md) · [Issues](https://github.com/Real-Fruit-Snacks/pwn-report/issues) · [Report a security issue](SECURITY.md)

## License

[MIT](LICENSE)
