"""Check the public examples against the actual CLI and its fictional test archive."""

from __future__ import annotations

import contextlib
import hashlib
import html
import io
import os
import re
import shutil
import tempfile
from pathlib import Path

import pytest

import fixtures
from pwn_report import __version__, cli, output
from pwn_report.output import PRIVACY_NOTE

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
PAGE = (DOCS / "index.html").read_text(encoding="utf-8")

# Keep the page proof out of the artwork generator. Import the installed package in wheel tests.
CUT = "…"
GREP = "held"
PROMPT = "$ "
WRAPPED = "~/reports"


def real_run():
    """Build the report from the full test archive, twice, in a folder of its own, and read it.

    Returns the archive's and the report's names, the line each build printed, the hidden
    folder's name with its random end cut, the report's files in the order the build wrote them,
    report.md, and the lines of it that hold GREP."""
    work = Path(tempfile.mkdtemp())
    start = os.getcwd()
    wrapped = work / "reports"
    wrapped.mkdir()
    archive = f"{fixtures.BOX_ID}.finished.tar.gz"
    fixtures.make_archive(wrapped / archive, full=True, kind="finished")
    report = cli.default_output(Path(archive)).name

    # watch the build: the hidden folder it makes, and each file it writes there, in order
    stages, writes = [], []
    mkdtemp, output_path = tempfile.mkdtemp, output._output_path

    def watched_mkdtemp(*args, **kwargs):
        path = mkdtemp(*args, **kwargs)
        stages.append(Path(path))
        return path

    def watched_output_path(root, relative):
        if stages and Path(root) == stages[0] and relative not in writes:
            writes.append(relative)
        return output_path(root, relative)

    said = []
    try:
        os.chdir(wrapped)
        tempfile.mkdtemp, output._output_path = watched_mkdtemp, watched_output_path
        for status, stream in ((0, "stdout"), (1, "stderr")):
            streams = {"stdout": io.StringIO(), "stderr": io.StringIO()}
            with contextlib.redirect_stdout(streams["stdout"]), contextlib.redirect_stderr(streams["stderr"]):
                code = cli.main(["build", archive])
            lines = streams[stream].getvalue().splitlines()
            other = streams["stderr" if stream == "stdout" else "stdout"].getvalue()
            if code != status or len(lines) != 1 or other:
                raise AssertionError(f"pwn-report build exited {code}, printing {streams['stdout'].getvalue()!r} "
                      f"and {streams['stderr'].getvalue()!r}")
            said.append(lines[0])
        folder = wrapped / report
        markdown = (folder / "report.md").read_text(encoding="utf-8")
        files = sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())
    finally:
        tempfile.mkdtemp, output._output_path = mkdtemp, output_path
        os.chdir(start)
        shutil.rmtree(work)

    if len(stages) != 1:
        raise AssertionError(f"the build made {len(stages)} hidden folders, not one")
    stage = stages[0].name
    if not stage.startswith(f".{report}.tmp-"):
        raise AssertionError(f"the hidden folder is {stage!r}, not .{report}.tmp-...")
    if sorted(writes) != files:
        raise AssertionError(f"the build wrote {writes}, but the report holds {files}")
    held = [line for line in markdown.splitlines() if GREP in line]
    if not held:
        raise AssertionError(f"no line of report.md holds {GREP!r}")
    return {
        "archive": archive,
        "report": report,
        "ok": said[0],
        "fail": said[1],
        "staging": f".{report}.tmp-{CUT}",
        "writes": writes,
        "markdown": markdown,
        "held": held,
    }


def session(run):
    """What the terminal shows, in order: ("cmd", what is typed) or ("out", a line printed)."""
    build = f"pwn-report build {run['archive']}"
    return [
        ("cmd", f"cd {WRAPPED}"),
        ("cmd", build),
        ("out", run["ok"]),
        ("cmd", build),
        ("out", run["fail"]),
        ("cmd", f"cd {run['report']}"),
        ("cmd", f"grep {GREP} report.md"),
        *[("out", line) for line in run["held"]],
    ]


def transcript(run):
    """The terminal's lines, unwrapped, as the project page shows them, without the last prompt."""
    return [PROMPT + text if kind == "cmd" else text for kind, text in session(run)]


@pytest.fixture(scope="module")
def run():
    return real_run()


def _block(cls: str) -> str:
    (found,) = re.findall(rf'<pre class="{cls}"[^>]*><code>(.*?)</code></pre>', PAGE, re.S)
    return found


def _text(fragment: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", fragment))


def test_the_session_is_the_real_run(run):
    lines = re.findall(r'<span class="ln( [a-z ]+)?"[^>]*>(.*?)</span>\n', _block("screen") + "\n", re.S)
    shown = [_text(body) for kind, body in lines if "end" not in kind]
    assert shown == transcript(run)


def test_each_checklist_step_is_ticked_by_the_line_that_proves_it(run):
    steps = dict(re.findall(r'<span class="ln[^"]*" data-step="(\d)">(.*?)</span>', _block("screen")))
    assert {step: _text(body) for step, body in steps.items()} == {
        "2": run["ok"], "3": run["fail"], "4": run["held"][-1],
    }
    assert re.findall(r'<li data-step="(\d)"', PAGE) == ["2", "3", "4"]


def test_the_report_md_lines_are_the_real_reports_in_order(run):
    lines = _block("md-buf").split("\n")
    shown = [_text(line) for line in lines if 'class="eob"' not in line]
    report = iter(run["markdown"].splitlines())
    for line in shown:
        assert any(line == candidate for candidate in report), f"{line!r} is not in report.md, in this order"
    assert sum('class="eob"' in line for line in lines) >= 1


def test_the_page_says_the_reports_privacy_line():
    prose = " ".join(_text(PAGE.replace(_block("md-buf"), "")).split())
    assert PRIVACY_NOTE.replace("`", "") in prose
    assert PRIVACY_NOTE in _text(_block("md-buf"))


def test_the_install_lines_name_this_version():
    named = set(re.findall(r"releases/download/v([0-9.]+)/", PAGE)) | set(re.findall(r"pwn_report-([0-9.]+)-py3", PAGE))
    assert named == {__version__}
    assert f"pwn-report {__version__}" in PAGE


def test_the_tabs_link_the_five_handbook_pages():
    (nav,) = re.findall(r'<ul class="tabs">(.*?)</ul>', PAGE, re.S)
    tabs = re.findall(
        r'<a class="t-([a-z]+)" href="([^"]+)"( aria-current="page")?>'
        r'<svg [^>]*>.*?</svg><span>([A-Za-z]+)<small>', nav,
    )
    base = "https://real-fruit-snacks.github.io/"
    assert nav.count("<a ") == 5
    assert PAGE.index('class="pwn-switch"') < PAGE.index("<main ")
    assert tabs == [
        ("broker", base + "pwn-broker/", "", "Broker"),
        ("term", base + "pwn-term/", "", "Term"),
        ("shop", base + "pwn-shop/", "", "Shop"),
        ("books", base + "pwn-playbooks/", "", "Playbooks"),
        ("report", "./", ' aria-current="page"', "Report"),
    ]
    assert f'<link rel="canonical" href="{base}pwn-report/">' in PAGE


def test_every_file_the_page_and_its_sheet_use_is_there():
    used = re.findall(r'(?:href|src)="(?!https?:|#|\./|mailto:)([^"]+)"', PAGE)
    used += re.findall(r"url\(([^)]+)\)", (DOCS / "styles.css").read_text(encoding="utf-8"))
    assert used
    for name in used:
        path, _, fragment = name.partition("#")
        file, _, query = path.partition("?")
        assert (DOCS / file).is_file(), name
        if file in {"styles.css", "script.js"}:
            content = (DOCS / file).read_text(encoding="utf-8").encode("utf-8")
            assert query == "v=" + hashlib.sha256(content).hexdigest()[:12], name
        if fragment:
            assert f'id="{fragment}"' in (DOCS / file).read_text(encoding="utf-8"), name


def test_the_readme_panel_is_there():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    panels = re.findall(r'(?:srcset|src)="(docs/assets/panel-[a-z]+\.svg)"', readme)
    assert sorted(panels) == ["docs/assets/panel-dark.svg", "docs/assets/panel-light.svg"]
    for name in panels:
        assert (ROOT / name).is_file(), name


def test_importing_the_panel_script_leaves_the_import_path_alone():
    import importlib.util
    import sys

    before = list(sys.path)
    spec = importlib.util.spec_from_file_location("make_panel_again", DOCS / "art" / "make-panel.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert sys.path == before


def test_the_public_example_is_synthetic_and_fresh():
    import subprocess
    import sys

    script = DOCS / "art" / "make-example.py"
    subprocess.run([sys.executable, "-I", str(script), "--check"], cwd=ROOT, check=True, timeout=30)
    example = DOCS / "example"
    assert {p.relative_to(example).as_posix() for p in example.rglob("*") if p.is_file()} == {
        "report.html", "evidence/notes.md", "evidence/scans/palette.txt"
    }
    sample = (example / "report.html").read_text(encoding="utf-8")
    assert '<meta name="robots" content="noindex">' in sample
    assert "fictional reading sample" in sample
    assert "<script" not in sample
    assert "CANARY" not in sample


def test_views_are_visible_without_script_and_controls_match_their_targets():
    ids = set(re.findall(r'\bid="([^"]+)"', PAGE))
    for target in re.findall(r'(?:aria-controls="|href="#)([\w-]+)"', PAGE):
        assert target in ids, target
    assert '<a class="rfs-skip" href="#main" tabindex="0">' in PAGE
    assert '<div class="choose" role="group" aria-label="Report view" hidden>' in PAGE
    for view in ("files", "markdown", "session"):
        assert f'aria-controls="{view}"' in PAGE
        assert re.search(rf'<div class="proof[^"]*" id="{view}">', PAGE)


def test_the_documented_selection_applies_to_the_fictional_sample(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("sample", DOCS / "art" / "make-example.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sample = module.example(tmp_path)
    palette = "evidence/scans/palette.txt"
    assert palette in sample
    assert sample[palette].decode() in (DOCS / "USAGE.md").read_text(encoding="utf-8")
    selected = tmp_path / "selected"
    output.build_report(tmp_path / "alpine.tar.gz", selected, DOCS / "selection.example.toml")
    assert not (selected / palette).exists()
    assert "scans/palette.txt" in (selected / "report.md").read_text(encoding="utf-8")
