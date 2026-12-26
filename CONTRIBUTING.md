# Contributing

Small project, light process.

## Reporting a problem

Use the bug form, with `pwn-report --version`, your Python version and system, the command, and what it printed. Remove real credentials, flags, addresses and file names first, and never attach a real archive or report.

## Setting up and testing

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest -q -W error
```

The suite blocks the network in every test and uses only synthetic archives with canary values. Never add real box data to it. The tests that read `report.md` back as a Markdown viewer would use markdown-it-py, which `.[dev]` installs, and skip without it. CI also runs `ruff check .` with the rules in `pyproject.toml`, which look for faults, not style; `uvx ruff@0.17.8 check .` runs the same version. It checks the types in `src` too, with `mypy`; `uvx mypy@2.5.0` does the same.

The archive compatibility tests use fixtures from a pinned writer in CI. They skip when that extra checkout is absent. The standalone suite, site checks and sample generator work from this repository alone.

## Changing something

1. Branch from `main`.
2. Write the test first. A change to behaviour comes with a test that fails without it.
3. No dependencies: the package uses the standard library only, and stays that way.
4. Add a line to `CHANGELOG.md` under the version being worked on.

Rules that matter to a change:

- The archive is untrusted. Read it as bytes, check before reading, and never extract it to disk or run, import or evaluate anything in it.
- `creds.toml`, `lists/`, `targets/*/creds/` and `tooldata/` are never opened.
- The same inputs give the same bytes: sort explicitly, write LF, take no time from the clock, use nothing random.
- A failure leaves nothing behind and prints one line. Status lines are lowercase and plain, start with `ok` or `fail`, and name the next step when there is one.
- A change to what a report holds changes the model's schema tests, `docs/guide.md` and the README together.

## Commits

One short, plain line in the imperative: `Keep a target's repeated addresses as recorded`. No prefix such as `docs:` or `fix:`, though a few commits in the history carry one, and no trailing full stop. Say more in the PR if it needs it.

## Cutting a release

1. Update the package version, version assertions, README, install guide, bug template and site. Add release notes under a bare `## vX.Y.Z` heading in `CHANGELOG.md`. Regenerate the [sample and artwork](docs/DESIGN.md) and run the tests.
2. Push a candidate branch ending in `/release-X.Y.Z`. Check the platform matrix, package tests and reproducible build. Dispatch the `release` workflow on the same commit. Wait for the build and the independent artifact verification.
3. Download `release-files` from that run. Compare the wheel and source archive with the recorded digests in the job log and `SHA256SUMS.txt`. Check the package in an empty environment and compare `notes.md` with the changelog.
4. Use the maintainer account to create a stable release targeting that exact commit. Attach only the wheel, source archive and `SHA256SUMS.txt`. Use `notes.md` for the release text. Verify the release author, tag, file uploaders and downloaded bytes.
5. Fast-forward `main` to the verified commit. Check the live site, sample, downloads and workflow results.
6. Move [pwn-shop's `report` recipe](https://github.com/Real-Fruit-Snacks/pwn-shop/tree/main/recipes/report) to the release, or `tool install report` keeps giving the old version. Set `version`, `url`, `size` and `sha256` in `recipe.toml` from the source archive and its line in `SHA256SUMS.txt`, and set `build` back to 1. Change the version in `requirements.in`, run `python build.py lock report`, and update the version in `docs/PACKAGES.md` and `docs/index.html` there.
7. When pwn-shop has published it, set the `report` version pwn-broker's Kali job expects, in `.github/scripts/kali-cycle.sh` and `kali-cycle.py`. `kali-cycle.sh` also pins the package's address, file name, size and SHA-256: take them from pwn-shop's index.

Both workflow jobs are read-only. The tag run verifies the same version and bytes again. It never publishes files or needs an account token with write access.
