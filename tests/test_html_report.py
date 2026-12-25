"""report.html: what it may show of each copied file, how it renders the report, and the check
that holds it to the markup and the links its renderer writes."""

from __future__ import annotations

import html as html_module
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

import pytest

from pwn_report import build_report, htmlpage, output
from pwn_report.htmlpage import FOLD_BYTES, is_live, is_picture, notes_text, render_html, shown_text, text_of
from pwn_report.report import ReportError, build_model
from pwn_report.validate import validate_model
from pwn_report.wording import PRIVACY_NOTE

from fixtures import NOTES, NOW, _toml_value, add_members, file_record, make_archive, manifest_bytes, write_raw_archive

PNG = b"\x89PNG\r\n\x1a\n" + b"rest"
JPEG = b"\xff\xd8\xff\xe0" + b"rest"
SECTIONS = ["review-status", "contents", "box-summary", "targets", "flags", "timeline", "evidence", "not-in-the-index", "notes"]
WRITTEN_TAGS = {
    "html", "head", "meta", "title", "style", "body", "header", "nav", "main", "section", "article",
    "h1", "h2", "h3", "h4", "p", "ul", "li", "dl", "dt", "dd", "a", "img", "figure", "figcaption",
    "details", "summary", "pre", "code", "strong",
}  # fmt: skip
HOSTILE = ["<script>x</script>", '"><img src=x onerror=alert(1)>', "javascript:alert(1)", "</pre></details><b>"]


# --- what the page may show of a copied file ---------------------------------------------------


def test_the_shared_wording_is_still_importable_from_output():
    from pwn_report import wording

    assert output.PRIVACY_NOTE == wording.PRIVACY_NOTE
    assert output._LEFT_OUT == wording.LEFT_OUT
    assert output._md_link("a b/森林#1.png") == wording.link_path("a b/森林#1.png")
    assert wording.link_path("a b/森林#1.png") == "a%20b/%E6%A3%AE%E6%9E%97%231.png"


@pytest.mark.parametrize(
    "path",
    ["x.html", "x.HTM", "x.shtml", "x.xht", "x.svg", "x.svgz", "x.xml", "x.xsl", "x.xslt", "x.mht", "x.mhtml", "x.pdf", "x.XHTML",
     "x.ehtml", "x.shtm", "x.xhtm", "x.xbl", "x.xul", "x.rdf", "x.mml", "x.atom"],
)
def test_a_live_name_is_live_whatever_it_holds(path):
    assert is_live(path, b"plain text")


@pytest.mark.parametrize(
    "head",
    [b"<html><script>x</script>", b"  \n\t<svg>", b"\xef\xbb\xbf <?xml", b"\xff\xfe<\x00", b"\xfe\xff\x00<", b"%PDF-1.7"],
)
def test_content_a_browser_would_take_for_a_page_is_live(head):
    assert is_live("exploits/payload", head)
    assert is_live("scans/out.txt", head)


@pytest.mark.parametrize("head", [b"", b"SYN scan\n", b"# notes", b"x <html>", b"PDF-1.7"])
def test_other_content_is_not_live(head):
    assert not is_live("scans/out.txt", head)


@pytest.mark.parametrize(
    "path, head",
    [
        ("a/screenshots/x.png", PNG),
        ("a/screenshots/x.PNG", PNG),
        ("a/screenshots/x.jpg", JPEG),
        ("a/screenshots/x.JPEG", JPEG),
        ("a/screenshots/x.gif", b"GIF89a.."),
        ("a/screenshots/x.gif", b"GIF87a.."),
        ("a/screenshots/x.webp", b"RIFF\0\0\0\0WEBPVP8 "),
    ],
)
def test_a_screenshot_with_its_formats_signature_is_a_picture(path, head):
    assert is_picture(path, "screenshots", head)


@pytest.mark.parametrize(
    "path, kind, head",
    [
        ("a/screenshots/x.png", "screenshots", JPEG),
        ("a/screenshots/x.png", "screenshots", b"<html>"),
        ("a/screenshots/x.jpg", "screenshots", PNG),
        ("a/screenshots/x.svg", "screenshots", b"<svg>"),
        ("a/screenshots/x.webp", "screenshots", b"RIFF\0\0\0\0WAVEfmt "),
        ("a/scans/x.png", "scans", PNG),
        ("a/screenshots/x.bmp", "screenshots", b"BM"),
        ("a/screenshots/x.png", "screenshots", b""),
    ],
)
def test_anything_else_is_not_a_picture(path, kind, head):
    assert not is_picture(path, kind, head)


def test_text_is_utf8_without_nul_and_a_cut_character_is_dropped():
    assert text_of("森".encode()[:2], cut=True) == ""
    assert text_of(b"ok\xe6\xa3", cut=True) == "ok"
    assert text_of(b"ok\xe6\xa3", cut=False) is None
    assert text_of(b"a\0b", cut=False) is None
    assert text_of(b"\xff", cut=False) is None
    assert text_of(b"\xffok", cut=True) is None
    assert text_of(b"", cut=False) == ""
    assert text_of("Résumé — 森林".encode(), cut=False) == "Résumé — 森林"


def test_notes_that_are_not_utf8_are_shown_with_replacement_characters():
    assert notes_text(b"a\xffb", cut=False) == "a�b"
    assert notes_text(b"ok\xe6\xa3", cut=True) == "ok"
    assert notes_text(b"ok\xe6\xa3", cut=False) == "ok�"


def test_shown_text_drops_terminal_escapes_and_marks_other_controls():
    assert shown_text("\x1b[1;32m[+]\x1b[0m ok\r\nnext\rlast") == "[+] ok\nnext\nlast"
    assert shown_text("\x1b]0;title\x07a\x1b]8;;u\x1b\\b") == "ab"
    assert shown_text("\x1b7saved\x1b8") == "saved"
    assert shown_text("\x1bcreset") == "reset"
    assert shown_text("a\tb\x00c\u202ed e\x9bf\x1b") == "a\tb?c?d?e?f?"



def test_charset_escapes_and_a_leading_byte_order_mark_are_dropped():
    # tput sgr0 is ESC ( B ESC [ m on Kali; ESC ) 0 and ESC # 8 have the same shape
    assert shown_text("\x1b[1;31mred\x1b(B\x1b[m plain") == "red plain"
    assert shown_text("a\x1b)0b\x1b#8c") == "abc"
    assert shown_text("\ufeffWrite-Host x") == "Write-Host x"
    assert shown_text("a\ufeffb") == "a?b"

# --- rendering ---------------------------------------------------------------------------------


class _Parsed(HTMLParser):
    def __init__(self, page: bytes):
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict]] = []
        self.parts: list[str] = []
        self.feed(page.decode("utf-8"))
        self.close()
        self.text = "".join(self.parts)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.parts.append(data)

    def attributes(self):
        return [(tag, name, value) for tag, attrs in self.tags for name, value in attrs.items()]

    def links(self):
        return [value for _tag, name, value in self.attributes() if name in {"href", "src"}]


def _archive(tmp_path, name="box", *, box=None, flags=None, files=None, drop=(), notes=None):
    """The full fixture with flags, files and notes of a test's own, at a name of its own."""
    base = make_archive(tmp_path / f"{name}-base.tar.gz", full=True, box=box)
    left_out = {"manifest.toml", "unlisted.txt", *drop}
    members = {path: data for path, data in base.members.items() if path not in left_out}
    for flag, value in (flags or {}).items():
        members["box.toml"] += f"\n[flags.{_toml_value(flag)}]\nvalue = {_toml_value(value)}\nat = {_toml_value(NOW)}\n".encode()
    if notes is not None:
        members["notes.md"] = notes
    members.update(files or {})
    kept = {record.path: record for record in base.records if record.path not in {"box.toml", "notes.md"}}
    records = [
        kept.get(path) or file_record(path, data, target=path.split("/")[1] if path.startswith("targets/") else "")
        for path, data in sorted(members.items())
    ]
    members["manifest.toml"] = manifest_bytes(records, kind=base.kind, box=box)
    archive = write_raw_archive(tmp_path / f"{name}.tar.gz", lambda tar: add_members(tar, members))
    return archive, members


def _selection(tmp_path, rules: list[dict]) -> Path:
    lines = ["schema = 1"]
    for rule in rules:
        lines.append("\n[[rule]]")
        lines.extend(f"{key} = {_toml_value(value)}" for key, value in rule.items())
    path = tmp_path / "selection.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return path


def _render(archive, members, selection=None):
    model = validate_model(build_model(archive, selection))

    def head(relative: str, limit: int) -> bytes:
        return members[relative.removeprefix("evidence/")][:limit]

    return model, render_html(model, head)


def _entry(page: bytes, path: str) -> str:
    """One evidence entry's markup, from its heading to the next entry or the section's end."""
    text = page.decode("utf-8")
    start = text.index(f"<h4>{html_module.escape(path)}</h4>")
    ends = [i for i in (text.find("<article", start), text.find("</section>", start)) if i != -1]
    return text[start : min(ends)]


def test_the_page_has_report_mds_sections_in_order(tmp_path):
    archive, members = _archive(tmp_path)
    _model, page = _render(archive, members)
    parsed = _Parsed(page)
    ids = [attrs["id"] for _tag, attrs in parsed.tags if "id" in attrs and not attrs["id"].startswith("ev_")]
    assert ids == SECTIONS
    assert page.startswith(b'<!doctype html>\n<html lang="en">\n')
    assert "forest — private technical report" in parsed.text
    assert "Draft / unreviewed." in parsed.text
    assert PRIVACY_NOTE.replace("`", "") in parsed.text
    for value in ("dc01", "10.10.10.161", "forest.htb.local", "user", "root", "USER-FLAG-PRIVATE-CANARY"):
        assert value in parsed.text
    contents = [attrs["href"] for tag, attrs in parsed.tags if tag == "a" and attrs.get("href", "").startswith("#")][:7]
    assert contents == ["#" + section for section in SECTIONS[2:]]


def test_a_screenshot_is_a_picture_and_a_scan_is_a_fold_out(tmp_path):
    archive, members = _archive(tmp_path)
    _model, page = _render(archive, members)
    parsed = _Parsed(page)
    pictures = [attrs for tag, attrs in parsed.tags if tag == "img"]
    assert [attrs["src"] for attrs in pictures] == [
        "evidence/screenshots/root.png",
        "evidence/targets/dc01/screenshots/proof.png",
    ]
    assert all(attrs["alt"] for attrs in pictures)
    scan = _entry(page, "targets/dc01/scans/nmap.txt")
    assert "<details><summary>Show the text</summary><pre>\nSYN scan\n</pre></details>" in scan
    assert '<a href="evidence/targets/dc01/scans/nmap.txt">copied</a>' in scan


def test_a_timeline_file_event_links_to_its_entry(tmp_path):
    archive, members = _archive(tmp_path)
    model, page = _render(archive, members)
    parsed = _Parsed(page)
    entries = {attrs["id"] for _tag, attrs in parsed.tags if attrs.get("id", "").startswith("ev_")}
    assert entries == {item["id"] for item in model["evidence"]}
    linked = {value[1:] for value in parsed.links() if value.startswith("#ev_")}
    assert linked == {event["evidence_id"] for event in model["timeline"] if event["kind"] == "file_first_seen"}


def test_hostile_values_stay_text(tmp_path):
    archive, members = _archive(
        tmp_path,
        box={"name": HOSTILE[0] + "\u202e"},
        flags={"f1": HOSTILE[1], "f2": HOSTILE[2]},
        files={"targets/dc01/scans/hostile.txt": "\n".join(HOSTILE).encode()},
        notes="\n".join(HOSTILE).encode(),
    )
    selection = _selection(
        tmp_path,
        [{"path": "targets/dc01/screenshots/proof.png", "caption": HOSTILE[3], "alt_text": HOSTILE[1]}],
    )
    _model, page = _render(archive, members, selection)
    parsed = _Parsed(page)
    assert {tag for tag, _attrs in parsed.tags} <= WRITTEN_TAGS
    assert not [name for _tag, name, _value in parsed.attributes() if name.startswith("on")]
    assert not [value for value in parsed.links() if "javascript:" in value]
    for value in HOSTILE:
        assert value in parsed.text, value
    assert "\u202e" not in page.decode("utf-8")
    assert [attrs["alt"] for tag, attrs in parsed.tags if tag == "img" and "proof" in attrs["src"]] == [HOSTILE[1]]


def test_the_page_has_no_script_no_remote_url_and_its_policy(tmp_path):
    archive, members = _archive(tmp_path, files={"targets/dc01/scans/urls.txt": b"https://example.invalid/ http://x/\n"})
    _model, page = _render(archive, members)
    parsed = _Parsed(page)
    assert b"<script" not in page.lower()
    for value in parsed.links():
        assert not value.lower().startswith(("http:", "https:", "data:", "javascript:", "//", "file:")), value
    policies = [
        attrs["content"]
        for tag, attrs in parsed.tags
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy"
    ]
    assert policies == [htmlpage.CSP]
    assert "default-src 'none'" in htmlpage.CSP and "script-src" not in htmlpage.CSP
    assert "url(" not in htmlpage.STYLE


def test_a_fold_out_of_exactly_256_kib_is_whole_and_one_byte_more_is_cut(tmp_path):
    whole, cut = b"a" * FOLD_BYTES, b"a" * FOLD_BYTES + b"b"
    archive, members = _archive(tmp_path, files={"targets/dc01/scans/whole.txt": whole, "targets/dc01/scans/cut.txt": cut})
    _model, page = _render(archive, members)
    shown_whole = _entry(page, "targets/dc01/scans/whole.txt")
    assert "<pre>\n" + "a" * FOLD_BYTES + "</pre>" in shown_whole
    assert "The first 256 KiB" not in shown_whole
    shown_cut = _entry(page, "targets/dc01/scans/cut.txt")
    assert "<pre>\n" + "a" * FOLD_BYTES + "</pre>" in shown_cut and "b</pre>" not in shown_cut
    assert (
        '<p>The first 256 KiB of 262145 bytes. <a href="evidence/targets/dc01/scans/cut.txt">Open the whole copy</a>.</p>'
        in shown_cut
    )


def test_an_empty_file_says_so_and_a_binary_file_is_not_shown(tmp_path):
    archive, members = _archive(
        tmp_path, files={"targets/dc01/scans/empty.txt": b"", "targets/dc01/exploits/tool.bin": b"MZ\x90\x00\x03"}
    )
    _model, page = _render(archive, members)
    empty = _entry(page, "targets/dc01/scans/empty.txt")
    assert "<p>The file is empty.</p>" in empty and "<details>" not in empty
    binary = _entry(page, "targets/dc01/exploits/tool.bin")
    assert "<p>Not shown: not text.</p>" in binary and "<details>" not in binary
    assert '<a href="evidence/targets/dc01/exploits/tool.bin">copied</a>' in binary


@pytest.mark.parametrize(
    "path, data",
    [
        ("targets/dc01/exploits/xss.html", b"<script>alert(1)</script>"),
        ("targets/dc01/exploits/payload", b"<html>x"),
        ("targets/dc01/exploits/x.ehtml", b"hello <script>alert(1)</script>"),
        ("targets/dc01/exploits/x.shtm", b"hello <script>alert(1)</script>"),
    ],
)
def test_a_live_copy_is_not_linked_and_its_text_is_shown(tmp_path, path, data):
    archive, members = _archive(tmp_path, files={path: data})
    _model, page = _render(archive, members)
    assert "evidence/" + path not in _Parsed(page).links()
    entry = _entry(page, path)
    assert "<pre>\n" + html_module.escape(data.decode(), quote=False) + "</pre>" in entry
    assert "<dt>File</dt><dd>copied, not linked</dd>" in entry
    assert (
        f"<p>Not linked: a browser would open it as a page. Its copy is <code>evidence/{path}</code>; "
        "open it in an editor.</p>"
    ) in entry


def test_the_budget_is_spent_in_index_order_and_smaller_files_still_fit(tmp_path, monkeypatch):
    monkeypatch.setattr(htmlpage, "FOLD_BUDGET", 10)
    archive, members = _archive(
        tmp_path,
        files={"targets/dc01/scans/a.txt": b"aaaaaa", "targets/dc01/scans/b.txt": b"bbbbbb", "targets/dc01/scans/c.txt": b"cccc"},
        drop=("targets/dc01/scans/nmap.txt", "targets/dc01/exploits/poc.py"),
    )
    _model, page = _render(archive, members)
    assert "<pre>\naaaaaa</pre>" in _entry(page, "targets/dc01/scans/a.txt")
    assert "<p>Not shown: the page already shows 16 MiB of text.</p>" in _entry(page, "targets/dc01/scans/b.txt")
    assert "<pre>\ncccc</pre>" in _entry(page, "targets/dc01/scans/c.txt")


def test_notes_are_shown_as_typed(tmp_path):
    marked = (
        b"forest\n<!-- pwn-broker:section -->\n##########@@@@@@@@@@\nTarget: dc01\n\n"
        b"## enumeration\n\x1b[31mred\x1b[0m\n@@@@@@@@@@##########\n"
    )
    for name, notes in (("plain", NOTES), ("marked", marked)):
        archive, members = _archive(tmp_path, name, notes=notes)
        _model, page = _render(archive, members)
        text = page.decode("utf-8")
        section = text[text.index('<section id="notes">') :]
        shown = shown_text(notes.decode("utf-8"))
        assert '<pre class="notes">\n' + html_module.escape(shown, quote=False) + "</pre>" in section
        assert '<p><a href="evidence/notes.md">Open the copy</a></p>' in section
    assert "&lt;!-- pwn-broker:section --&gt;" in section and "\nred\n" in section


def test_notes_past_their_limit_are_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(htmlpage, "NOTES_BYTES", 8)
    archive, members = _archive(tmp_path, notes=b"0123456789")
    _model, page = _render(archive, members)
    text = page.decode("utf-8")
    assert '<pre class="notes">\n01234567</pre>' in text
    assert "<p>The first 4 MiB of 10 bytes.</p>" in text


def test_no_notes_reads_so(tmp_path):
    archive, members = _archive(tmp_path, drop=("notes.md",))
    _model, page = _render(archive, members)
    assert "<p>No listed notes file is recorded.</p>" in page.decode("utf-8")


def test_the_same_model_gives_the_same_page(tmp_path):
    archive, members = _archive(tmp_path)
    assert _render(archive, members)[1] == _render(archive, members)[1]


# --- the check ---------------------------------------------------------------------------------


def _staged(tmp_path, **archive):
    """A staging folder holding a box's copies, as the build leaves it, and its rendered page."""
    source, members = _archive(tmp_path, **archive)
    model, page = _render(source, members)
    stage = tmp_path / "stage"
    copies = [item["output"]["path"] for item in model["evidence"] if item["output"]["copied"]]
    if "notes" in model:
        copies.append(model["notes"]["report_path"])
    for relative in copies:
        target = stage.joinpath(*Path(relative).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(members[relative.removeprefix("evidence/")])
    return stage, page


def test_a_rendered_page_passes_its_check(tmp_path):
    stage, page = _staged(tmp_path, files={"targets/dc01/exploits/xss.html": b"<script>alert(1)</script>"})
    htmlpage.check_html(stage, page)


@pytest.mark.parametrize(
    "bad",
    [
        b'<a href="https://example.invalid/">x</a>',
        b'<a href="//example.invalid/x">x</a>',
        b'<a href="/etc/passwd">x</a>',
        b'<a href="evidence/../../x">x</a>',
        b'<a href="evidence/./notes.md">x</a>',
        b'<a href="evidence//notes.md">x</a>',
        b'<a href="evidence/missing.txt">x</a>',
        b'<a href="evidence">x</a>',
        b'<a href="#nowhere">x</a>',
        b'<a href="javascript:alert(1)">x</a>',
        b'<a href="evidence\\notes.md">x</a>',
        b'<a href="C:x">x</a>',
        b'<a href="evidence/%ff.txt">x</a>',
        b'<a href="evidence/targets/dc01/exploits/xss.html">x</a>',
        b'<img src="evidence/targets/dc01/exploits/xss.html">',
        b'<img src="evidence/targets/dc01/scans/nmap.txt">',
        b'<p src="evidence/screenshots/root.png">x</p>',
        b'<p onclick="x">x</p>',
        b'<p style="color:red">x</p>',
        b'<p id="Main">x</p>',
        b'<p id="notes">x</p>',
        b"<script>alert(1)</script>",
        b'<iframe src="evidence/notes.md"></iframe>',
        b'<base href="https://example.invalid/">',
        b'<meta http-equiv="refresh" content="0;url=https://example.invalid/">',
        b"<style>body { background: url(https://example.invalid/x) }</style>",
        b"<!-- a comment -->",
        b'<a href="evidence/notes.md" href="https://example.invalid/">x</a>',
        b"<!DOCTYPE foo>",
        b"<?xml version='1.0'?>",
        b"<![CDATA[x]]>",
    ],
)
def test_the_check_refuses_markup_the_renderer_never_writes(tmp_path, bad):
    stage, page = _staged(tmp_path, files={"targets/dc01/exploits/xss.html": b"<script>alert(1)</script>"})
    assert page.count(b"</main>") == 1
    with pytest.raises(ReportError, match=r"^report\.html "):
        htmlpage.check_html(stage, page.replace(b"</main>", bad + b"\n</main>"))


def test_the_check_refuses_a_link_to_a_copy_that_turned_live(tmp_path):
    stage, page = _staged(tmp_path)
    (stage / "evidence" / "targets" / "dc01" / "scans" / "nmap.txt").write_bytes(b"<html>")
    with pytest.raises(ReportError, match=r"^report\.html "):
        htmlpage.check_html(stage, page)


def test_the_check_refuses_a_link_to_a_folder(tmp_path):
    stage, page = _staged(tmp_path)
    bad = b'<a href="evidence/targets">x</a>'
    with pytest.raises(ReportError, match=r"^report\.html "):
        htmlpage.check_html(stage, page.replace(b"</main>", bad + b"\n</main>"))


# --- in the build ------------------------------------------------------------------------------


def test_a_report_with_awkward_names_links_every_copy(tmp_path):
    names = {
        "targets/dc01/scans/nmap 10.10.10.1.txt": b"scan\n",
        "targets/dc01/screenshots/森林#1.png": PNG,
        "targets/dc01/scans/100% & more.txt": b"x\n",
    }
    archive, _members = _archive(tmp_path, files=names)
    destination = tmp_path / "out"
    build_report(archive, destination)
    page = (destination / "report.html").read_bytes()
    htmlpage.check_html(destination, page)
    links = [unquote(value) for value in _Parsed(page).links() if not value.startswith("#")]
    for name in names:
        assert "evidence/" + name in links, name
    for relative in links:
        assert destination.joinpath(*relative.split("/")).is_file(), relative


def test_an_empty_exported_box_gives_a_page_that_passes_its_check(tmp_path):
    fixture = make_archive(tmp_path / "empty.tar.gz")
    destination = tmp_path / "out"
    build_report(fixture.path, destination)
    page = (destination / "report.html").read_bytes()
    htmlpage.check_html(destination, page)
    for line in ("No targets are recorded.", "No flags are recorded.", "No evidence is recorded.", "No listed notes file is recorded."):
        assert f"<p>{line}</p>".encode() in page, line


def test_a_leading_blank_line_survives_the_page(tmp_path):
    archive, members = _archive(tmp_path, files={"targets/dc01/scans/blank.txt": b"\nPORT STATE\n"}, notes=b"\nfirst\n")
    _model, page = _render(archive, members)
    assert "<pre>\n\nPORT STATE\n</pre>" in _entry(page, "targets/dc01/scans/blank.txt")
    assert '<pre class="notes">\n\nfirst\n</pre>' in page.decode("utf-8")
    parsed = _Parsed(page)
    assert "\nPORT STATE\n" in parsed.text


def test_a_live_copy_past_256_kib_is_cut_with_no_link(tmp_path):
    big = b"<x>" + b"a" * FOLD_BYTES
    archive, members = _archive(tmp_path, files={"targets/dc01/scans/big.xml": big})
    _model, page = _render(archive, members)
    entry = _entry(page, "targets/dc01/scans/big.xml")
    assert f"<p>The first 256 KiB of {len(big)} bytes.</p>" in entry
    assert "evidence/targets/dc01/scans/big.xml" not in _Parsed(page).links()
    assert "<code>evidence/targets/dc01/scans/big.xml</code>" in entry


def test_notes_a_browser_would_open_as_a_page_are_not_linked(tmp_path):
    archive, members = _archive(tmp_path, notes=b"<b>first</b>\n")
    _model, page = _render(archive, members)
    text = page.decode("utf-8")
    section = text[text.index('<section id="notes">') :]
    assert "evidence/notes.md" not in _Parsed(page).links()
    assert "Open the copy" not in section
    assert "Its copy is <code>evidence/notes.md</code>" in section


def test_the_check_does_not_parse_the_text_inside_fold_outs(tmp_path, monkeypatch):
    stage, page = _staged(tmp_path, files={"targets/dc01/scans/amp.txt": b"&" * 1000})
    assert "&amp;" * 1000 in page.decode("utf-8")
    fed = []
    feed = htmlpage._Markup.feed
    monkeypatch.setattr(htmlpage._Markup, "feed", lambda self, data: (fed.append(data), feed(self, data))[1])
    htmlpage.check_html(stage, page)
    assert "&amp;&amp;" not in "".join(fed)


@pytest.mark.parametrize(
    "pre, inside",
    [("<pre>\nSYN scan\n</pre>", "<script>x</script>"), ('<pre class="notes">\n', '<img src="https://example.invalid/">')],
)
def test_the_check_still_refuses_a_tag_inside_a_fold_out(tmp_path, pre, inside):
    stage, page = _staged(tmp_path)
    text = page.decode("utf-8")
    assert text.count(pre) == 1
    bad = text.replace(pre, pre.replace("</pre>", "") + inside + ("</pre>" if pre.endswith("</pre>") else ""))
    with pytest.raises(ReportError, match=r"^report\.html "):
        htmlpage.check_html(stage, bad.encode("utf-8"))


def test_the_reader_stays_self_contained_in_both_themes_and_in_print(tmp_path):
    archive, members = _archive(tmp_path)
    _model, page = _render(archive, members)
    text = page.decode("utf-8")
    assert '<meta name="color-scheme" content="dark">' in text
    assert '<details class="theme"><summary>' in text
    assert "Light theme" in text and "Dark theme" in text
    assert "white-space: pre-wrap" in htmlpage.STYLE
    assert "@media print" in htmlpage.STYLE
    assert 'href="#review-status"' in text
    assert '<link' not in text and '<script' not in text
    assert "@import" not in htmlpage.STYLE and "url(" not in htmlpage.STYLE
