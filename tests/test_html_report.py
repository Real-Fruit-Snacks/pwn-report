"""report.html: what it may show of each copied file, how it renders the report, and the check
that holds it to the markup and the links its renderer writes."""

from __future__ import annotations

import pytest

from pwn_report import output
from pwn_report.htmlpage import is_live, is_picture, notes_text, shown_text, text_of

PNG = b"\x89PNG\r\n\x1a\n" + b"rest"
JPEG = b"\xff\xd8\xff\xe0" + b"rest"


def test_the_shared_wording_is_still_importable_from_output():
    from pwn_report import wording

    assert output.PRIVACY_NOTE == wording.PRIVACY_NOTE
    assert output._LEFT_OUT == wording.LEFT_OUT
    assert output._md_link("a b/森林#1.png") == wording.link_path("a b/森林#1.png")
    assert wording.link_path("a b/森林#1.png") == "a%20b/%E6%A3%AE%E6%9E%97%231.png"


@pytest.mark.parametrize(
    "path",
    ["x.html", "x.HTM", "x.shtml", "x.xht", "x.svg", "x.svgz", "x.xml", "x.xsl", "x.xslt", "x.mht", "x.mhtml", "x.pdf", "x.XHTML"],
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
    assert shown_text("a\tb\x00c‮d e\x9bf\x1b") == "a\tb?c?d?e?f?"
