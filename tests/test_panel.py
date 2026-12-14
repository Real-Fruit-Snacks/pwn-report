"""docs/art/make-panel.py: the same bytes on every run, the committed SVG files are its output, and
its check mode fails when they are not."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

PANELS = ("panel-dark.svg", "panel-light.svg")


def run(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(root / "docs" / "art" / "make-panel.py"), *args],
        cwd=root, capture_output=True, text=True, timeout=300,
    )  # fmt: skip


def draw(root: Path) -> dict[str, bytes]:
    done = run(root)
    assert done.returncode == 0, done.stdout + done.stderr
    return {name: (root / "docs" / "assets" / name).read_bytes() for name in PANELS}


@pytest.fixture
def copy(tmp_path):
    """Only the generator and both master drawings are needed."""
    shutil.copytree(ROOT / "docs/art", tmp_path / "docs/art")
    assets = tmp_path / "docs/assets"
    assets.mkdir()
    for theme in ("dark", "light"):
        shutil.copy(ROOT / "docs/assets" / f"cover-{theme}.svg", assets)
    return tmp_path


def test_the_script_writes_the_same_bytes_twice(copy):
    assert draw(copy) == draw(copy)


def test_the_committed_panels_are_what_the_script_writes(copy):
    drawn = draw(copy)
    for name in PANELS:
        assert drawn[name] == (ROOT / "docs" / "assets" / name).read_bytes(), name


def test_the_check_passes_on_fresh_panels_and_fails_on_stale_ones(copy):
    draw(copy)
    assert run(copy, "--check").returncode == 0
    stale = copy / "docs" / "assets" / "panel-light.svg"
    stale.write_bytes(stale.read_bytes().replace(b'role="img"', b'role="image"', 1))
    done = run(copy, "--check")
    assert done.returncode == 1
    assert done.stderr == "fail  docs/assets/panel-light.svg is out of date: run python docs/art/make-panel.py\n"
    assert b'role="image"' in stale.read_bytes(), "the check must not rewrite the panel"
    stale.unlink()
    assert run(copy, "--check").returncode == 1

def test_the_panels_are_self_contained():
    from xml.etree import ElementTree as ET

    for name in PANELS:
        panel = ET.parse(ROOT / "docs" / "assets" / name).getroot()
        assert panel.get("viewBox") == "0 0 820 328"
        assert panel.find(".//*[@id='lettering']") is not None
        assert panel.find(".//*[@id='art-object']") is not None
        assert not any(e.tag.split("}")[-1] in {"script", "image", "text", "use"} for e in panel.iter())
