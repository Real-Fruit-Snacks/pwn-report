"""report.html: a page for reading a box back in a browser.

It is rendered from the checked model and from the copies already in the report, and then held
to the markup and the links its renderer writes. It runs nothing: there is no script, every
archived string is text, and every link stays inside the report."""

from __future__ import annotations

import codecs
import re
import unicodedata
from pathlib import PurePosixPath

from .report import UNSAFE_CATEGORIES

FOLD_BYTES = 256 * 1024  # the most of one copied file a fold-out shows
FOLD_BUDGET = 16 * 1024 * 1024  # the most file text the fold-outs of one page show together
NOTES_BYTES = 4 * 1024 * 1024  # the most of notes.md the page shows

# names a browser opens as a page or a document that can run, from file:// with nothing to stop it
LIVE_SUFFIXES = frozenset(
    {".html", ".htm", ".xhtml", ".xht", ".shtml", ".svg", ".svgz", ".xml", ".xsl", ".xslt", ".mht", ".mhtml", ".pdf"}
)
_WHITESPACE = b" \t\n\r\f\v"
_UTF8_BOM = b"\xef\xbb\xbf"
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")

_PICTURES = {
    ".png": lambda head: head.startswith(b"\x89PNG\r\n\x1a\n"),
    ".jpg": lambda head: head.startswith(b"\xff\xd8\xff"),
    ".jpeg": lambda head: head.startswith(b"\xff\xd8\xff"),
    ".gif": lambda head: head.startswith((b"GIF87a", b"GIF89a")),
    ".webp": lambda head: head[:4] == b"RIFF" and head[8:12] == b"WEBP",
}

# terminal escapes: CSI (colours, cursor moves), OSC (titles, hyperlinks), and the two-byte ones
_ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[0-~]")


def _suffix(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def is_live(path: str, head: bytes) -> bool:
    """Whether a browser would open this copy as a page, by its name or by what it starts with:
    Firefox sniffs a file:// file whose name it does not know, so `<html>` in `exploits/xss`
    would run as a page."""
    if _suffix(path) in LIVE_SUFFIXES or head.startswith(_UTF16_BOMS) or head.startswith(b"%PDF-"):
        return True
    return head.removeprefix(_UTF8_BOM).lstrip(_WHITESPACE).startswith(b"<")


def is_picture(path: str, kind: str, head: bytes) -> bool:
    """Whether this copy is a screenshot the page shows: a PNG, JPEG, GIF or WebP under a
    screenshots/ folder that starts with its format's signature. SVG never is."""
    check = _PICTURES.get(_suffix(path))
    return kind == "screenshots" and check is not None and check(head)


def _decoded(head: bytes, *, cut: bool, errors: str) -> str:
    # with cut, a character the limit split at the end is held back by the decoder, not refused
    return codecs.getincrementaldecoder("utf-8")(errors).decode(head, final=not cut)


def text_of(head: bytes, *, cut: bool) -> str | None:
    """The copy's text, or None when it is not text: a NUL, or bytes that are not UTF-8."""
    if b"\0" in head:
        return None
    try:
        return _decoded(head, cut=cut, errors="strict")
    except UnicodeDecodeError:
        return None


def notes_text(head: bytes, *, cut: bool) -> str:
    """notes.md's text, whatever it holds: bytes that are not UTF-8 are shown as U+FFFD."""
    return _decoded(head, cut=cut, errors="replace")


def shown_text(text: str) -> str:
    """Text as the page shows it: CR LF and CR as LF, terminal escapes removed, and every other
    control or format character, and every line or paragraph separator, but tab and LF, as ?."""
    text = _ESCAPES.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    # found among the distinct characters and replaced in one pass: a page holds up to 20 MiB
    unsafe = sorted(
        character
        for character in set(text)
        if character not in "\t\n" and unicodedata.category(character) in UNSAFE_CATEGORIES
    )
    if not unsafe:
        return text
    return re.sub("[" + "".join(re.escape(character) for character in unsafe) + "]", "?", text)
