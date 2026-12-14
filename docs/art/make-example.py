"""Build the public reading sample from a fictional archive, without accepting external input."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / "docs" / "example"
PUBLISHED = ("report.html", "evidence/notes.md", "evidence/scans/palette.txt")


def example(work: Path) -> dict[str, bytes]:
    from fixtures import file_record, make_archive, manifest_bytes, write_archive
    from pwn_report import build_report
    from pwn_report.htmlpage import check_html

    # A minimal fixture, with two literal text files. Never reuse a report from a checkout.
    info = {"name": "alpine", "os": "linux", "difficulty": ""}
    seed = make_archive(work / "seed.tar.gz", kind="finished", box=info)
    members = {
        "box.toml": seed.members["box.toml"],
        "notes.md": (
            "# Alpine review\n\n"
            "This is a fictional reading sample. Both text files were created for this page.\n"
            "Check the sunrise illustration at small sizes and print one copy for review.\n"
        ).encode(),
        "scans/palette.txt": b"Alpine palette\n\nGlacial Steel         #1F547A\nMaritime Beacon Orange #F06E2B\n",
    }
    records = [file_record(name, content) for name, content in members.items()]
    members["manifest.toml"] = manifest_bytes(records, kind=seed.kind, box=info)
    archive = write_archive(work / "alpine.tar.gz", members)
    folder = work / "report"
    build_report(archive, folder)
    files = {name: (folder / name).read_bytes() for name in PUBLISHED}
    page = files["report.html"]
    check_html(folder, page)
    # Web-only metadata. The body, styles, file links and content policy are the real output.
    title = b"<title>alpine"
    if page.count(title) != 1:
        raise ValueError("The sample title has changed")
    files["report.html"] = page.replace(title, (
        '<meta name="robots" content="noindex">\n'
        '<meta name="description" content="Read a fictional pwn-report example with two local text files.">\n'
        '<link rel="canonical" href="https://real-fruit-snacks.github.io/pwn-report/example/report.html">\n'
        '<link rel="icon" href="../favicon.ico" sizes="16x16 32x32 48x48">\n'
        '<link rel="icon" href="../icon.svg" type="image/svg+xml">\n'
        '<title>pwn-report sample · alpine'
    ).encode())
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify all sample files without writing them")
    check = parser.parse_args().check
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "src")]
    with TemporaryDirectory() as work:
        files = example(Path(work))
    for name, content in files.items():
        path = DEST / name
        if check:
            if not path.is_file() or path.read_bytes() != content:
                print(f"fail  {name} differs from the sample", file=sys.stderr)
                return 1
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
    print("ok    sample report and two text files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
