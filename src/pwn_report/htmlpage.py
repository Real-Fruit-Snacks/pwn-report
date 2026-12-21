"""report.html: a page for reading a box back in a browser.

It is rendered from the checked model and from the copies already in the report, and then held
to the markup and the links its renderer writes. It runs nothing: there is no script, every
archived string is text, and every link stays inside the report."""

from __future__ import annotations

import codecs
import html
import re
import unicodedata
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

from .report import UNSAFE_CATEGORIES, ReportError, shown
from .wording import LEFT_OUT, PRIVACY_NOTE, link_path

FOLD_BYTES = 256 * 1024  # the most of one copied file a fold-out shows
FOLD_BUDGET = 16 * 1024 * 1024  # the most file text the fold-outs of one page show together
NOTES_BYTES = 4 * 1024 * 1024  # the most of notes.md the page shows

# names a browser opens as a page or a document that can run, from file:// with nothing to stop it:
# HTML (with .ehtml, which Firefox maps to it, and .shtm, which Chromium does), XHTML, SVG, the XML
# kinds browsers or /etc/mime.types know (XSLT, XBL, XUL, RDF, MathML, Atom), saved web pages, PDF
LIVE_SUFFIXES = frozenset(
    {
        ".html", ".htm", ".ehtml", ".shtml", ".shtm", ".xhtml", ".xhtm", ".xht", ".svg", ".svgz",
        ".xml", ".xsl", ".xslt", ".xbl", ".xul", ".rdf", ".mml", ".atom", ".mht", ".mhtml", ".pdf",
    }
)  # fmt: skip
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

# terminal escapes: CSI (colours, cursor moves), OSC (titles, hyperlinks), and the rest, with
# their intermediate bytes, such as the ESC ( B that tput sgr0 sends
_ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[ -/]*[0-~]")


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
    # a byte order mark that starts the file, as many PowerShell scripts carry, is not shown
    text = text.removeprefix("\ufeff")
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


# no script-src, so no script runs; pictures load only from beside the page
CSP = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

STYLE = """\
:root {
  color-scheme: dark;
  --paper: #050507; --panel: #0D0E12; --ink: #F5F7F9; --mute: #B3BAC6; --rule: #30343E;
  --steel: #74B8E8; --beacon: #FF9254; --wash: #0C1925; --ridge: #245D85;
  --sans: system-ui, -apple-system, "Segoe UI", "Noto Sans", "DejaVu Sans", sans-serif;
  --mono: ui-monospace, "Cascadia Mono", "DejaVu Sans Mono", Menlo, Consolas, monospace;
}
:root:has(.theme[open]) {
  color-scheme: light;
  --paper: #F5F7F9; --panel: #FFF; --ink: #11151A; --mute: #495360; --rule: #C9D3DE;
  --steel: #164669; --beacon: #AD3D0A; --wash: #E3F0F9; --ridge: #74B8E8;
}
* { box-sizing: border-box; }
html { background: var(--paper); color: var(--ink); font: 100%/1.55 var(--sans); }
body {
  max-width: 72rem; margin: auto; padding: 0 clamp(1rem, 4vw, 3rem) 5rem;
  overflow-wrap: anywhere; font-variant-numeric: tabular-nums;
}
p, h1, h2, h3, h4, ul, figure, pre, dl, dd { margin: 0; }
a { color: var(--steel); text-decoration-thickness: .08em; text-underline-offset: .21em; }
a:hover, summary:hover { color: var(--beacon); }
:focus-visible { outline: 3px solid var(--beacon); outline-offset: 3px; }
:target { scroll-margin-top: 1.25rem; }
code, pre, h4, .label { font-family: var(--mono); }
code { color: var(--ink); font-size: .92em; }
header { position: relative; padding: 1.2rem 0 1.75rem; border-bottom: 1px solid var(--rule); }
.label { font-size: .8rem; font-weight: 650; text-transform: uppercase; letter-spacing: .065em; color: var(--steel); }
.mast { display: flex; align-items: center; gap: .7rem; min-height: 2.75rem; padding-right: 9.4rem; }
.mast::before {
  content: ""; display: block; width: 1.75rem; height: 1rem; flex: none;
  background: repeating-linear-gradient(90deg in oklab, var(--beacon) 0 22%, transparent 22% 39%);
  transform: skewX(-23deg); margin-inline: .22rem;
}
.theme { display: none; position: absolute; top: 1.2rem; right: 0; }
@supports selector(:has(details[open])) {
  .theme { display: block; }
  .theme[open] .night { display: inline; }
  .night, .theme[open] .day { display: none; }
}
.theme summary {
  border: 1px solid var(--steel); border-radius: 4px; min-width: 7rem; justify-content: center; padding: .65rem 1rem; font: .9rem/1.4 var(--sans);
  list-style: none; color: var(--ink); background: var(--panel);
}
.theme summary::-webkit-details-marker { display: none; }
.theme summary:hover { border-color: var(--beacon); color: var(--beacon); }
h1 { font-size: clamp(2rem, 5.5vw, 3.8rem); line-height: 1.1; margin: 1.5rem 0; letter-spacing: -.035em; }
h1 strong { display: block; margin-bottom: .5rem; color: var(--mute); font: 600 .95rem/1.5 var(--sans); letter-spacing: 0; }
.draft, .privacy { font-size: .95rem; line-height: 1.6; max-width: 78ch; }
.draft strong { color: var(--beacon); }
.privacy { margin-top: .55rem; color: var(--mute); }
nav { padding-top: 1.5rem; }
nav ul { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 10rem), 1fr)); }
nav ul, #timeline ul { margin: .6rem 0 0; padding: 0; list-style: none; }
nav li { counter-increment: link; }
nav a, .return a, summary { display: flex; align-items: center; gap: .7rem; min-height: 2.75rem; padding: .4rem 0; }
nav a::before, h2::before { color: var(--mute); font: 500 .82rem/1.3 var(--mono); }
nav a::before { content: counter(link, decimal-leading-zero); display: inline-block; }
nav a:hover, nav a:focus-visible { background: var(--wash); }
main { counter-reset: part; }
section { padding: 1.85rem 0; counter-increment: part; }
section + section { border-top: 1px solid var(--rule); }
h2 { display: flex; align-items: baseline; gap: .75rem; font-size: 1.42rem; line-height: 1.25; margin-bottom: 1rem; }
h2::before { content: counter(part, decimal-leading-zero); color: var(--beacon); font-size: .95rem; }
section:target h2 { color: var(--steel); }
h3 { font-size: 1.1rem; margin: 1.5rem 0 .8rem; color: var(--steel); }
h4 { font-weight: 600; font-size: 1rem; line-height: 1.5; margin-bottom: 1rem; }
ul { padding-left: 1.3rem; }
section li { margin-block: .4rem; }
section p + ul { margin-block: .5rem; }
section > p:only-of-type { color: var(--mute); }
#timeline li { padding: .65rem 0 .65rem 1rem; margin: 0; border-left: 3px solid var(--ridge); }
dl { display: grid; grid-template-columns: minmax(8.8rem, 25%) minmax(0, 1fr); }
dt, dd { padding: .5rem 0; }
dt { color: var(--mute); padding-right: .7rem; }
dt:not(:first-child), dd:not(:first-of-type) { border-top: 1px solid var(--rule); }
article {
  margin-top: 1rem; padding: clamp(.9rem, 2.5vw, 1.45rem); background: var(--panel);
  border: 1px solid var(--rule); border-radius: 8px;
}
article:target { border-color: var(--beacon); }
article p, figure, article details, pre + p { margin-top: .75rem; }
article dl { font-size: .925rem; }
article dd:first-of-type, article dd:nth-of-type(5) { font: .9rem/1.6 var(--mono); }
img { display: block; max-width: 100%; height: auto; border: 1px solid var(--rule); }
figcaption { margin-top: .35rem; color: var(--mute); font-size: .94rem; }
summary { cursor: pointer; color: var(--steel); font-weight: 600; }
article summary { display: list-item; padding-block: .7rem; }
pre {
  white-space: pre-wrap; overflow-wrap: anywhere; padding: 1rem; font-size: .9rem; line-height: 1.55;
  background: var(--paper); border-left: 3px solid var(--ridge); tab-size: 8; unicode-bidi: plaintext;
}
pre.notes { background: var(--panel); }
.return { border-top: 1px solid var(--rule); padding-top: 1rem; }
.return a { width: fit-content; }
@media screen and (min-width: 54em) {
  body { display: grid; grid-template-columns: 12.5rem minmax(0, 1fr); column-gap: clamp(2rem, 5vw, 4rem); }
  header { grid-column: 1 / -1; container-type: inline-size; isolation: isolate; }
  nav { align-self: start; }
  nav ul { grid-template-columns: 1fr; }
  header h1, .draft, .privacy { width: 72%; }
  header::before, header::after, .mast::after {
    content: ""; position: absolute; z-index: -1; right: 0; bottom: 0; width: 25%; aspect-ratio: 1.5;
  }
  header::before {
    aspect-ratio: 1; width: 13%; right: 5%; bottom: 5.25cqw; border-radius: 50%;
    background: #F06E2B;
    background: linear-gradient(in oklab, #FFCF7D, #F06E2B 85%);
    mask-image: linear-gradient(in oklab, black 52%, transparent 52% 54%, black 54% 60%, transparent 60% 63%,
      black 63% 68%, transparent 68% 72%, black 72% 76%, transparent 76% 81%, black 81%);
  }
  .mast::after {
    clip-path: polygon(0 100%, 8% 74%, 18% 62%, 30% 39%, 45% 59%, 48% 57%, 57% 71%, 76% 50%, 100% 100%);
    background: var(--ridge);
    background: linear-gradient(116deg in oklab, #74B8E8 35%, var(--ridge) 35% 48%, #4884B2 48%);
  }
  header::after {
    clip-path: polygon(0 100%, 18% 83%, 26% 86%, 36% 70%, 47% 81%, 61% 57%, 65% 58%,
      78% 31%, 90% 54%, 93% 53%, 100% 65%, 100% 100%);
    background: #164669;
    background: linear-gradient(119deg in oklab, #164669 47%, #366E97 47% 54%,
      #245D85 54% 70%, #164669 70% 80%, #103655 80%);
  }
}
@media screen and (min-width: 54em) and (min-height: 30em) {
  nav { position: sticky; top: .4rem; }
}
@media (max-width: 38em) {
  dl { display: block; }
  dt { font-size: .875rem; padding-bottom: .1rem; }
  dd, dd:not(:first-of-type) { padding-top: 0; border: 0; }
  nav ul { grid-template-columns: 1fr 1fr; gap: 0 .6rem; }
  nav a { font-size: .92rem; gap: .4rem; }
  nav a::before { display: none; }
  .mast { padding-right: 7.25rem; gap: .4rem; }
  .mast::before { width: 1rem; }
  .theme summary { padding-inline: .6rem; min-width: 6.7rem; font-size: .85rem; }
}
/* A larger reading size can leave too little room for the label and theme control
   even when the viewport is wider than the small-screen breakpoint. */
@media screen {
  header { container-type: inline-size; }
  @container (max-width: 19rem) {
    .mast { padding-right: 0; }
    .theme { position: static; width: fit-content; margin-top: .5rem; }
  }
}
@media (max-width: 18em) {
  .mast { padding-right: 0; }
  .theme { position: static; width: fit-content; }
  nav ul { grid-template-columns: 1fr; }
}
@media (forced-colors: active) {
  header::before, header::after, .mast::before, .mast::after { display: none; }
  summary { color: ButtonText; }
}
@page { margin: 14mm; }
@media print {
  :root, :root:has(.theme[open]) {
    color-scheme: light;
    --paper: white; --panel: white; --ink: #000; --mute: #363E47; --rule: #BDC5CD;
    --steel: #164669; --beacon: #933409; --ridge: #164669;
  }
  body { padding: 0; font-size: 10pt; max-width: none; line-height: 1.35; }
  :focus-visible { outline: none; }
  .theme, nav, .return, .mast::before { display: none; }
  header { padding-block: 0 1rem; }
  h1 { margin-block: .5rem; font-size: 24pt; }
  .mast { padding-right: 0; min-height: 0; }
  .draft, .privacy { max-width: none; font-size: 10pt; }
  section { padding-block: .7rem; }
  h2, h3, h4, dt, summary, header { break-after: avoid; }
  header, figure, li, article, dd { break-inside: avoid; }
  h2 { margin-bottom: .4rem; font-size: 14pt; }
  h3 { margin: .6rem 0; font-size: 12pt; }
  article { padding: .7rem; margin-top: .6rem; }
  h4 { margin-bottom: .4rem; }
  dt, dd, #timeline li { padding-block: .17rem; }
  pre, article dl, article dd:first-of-type, article dd:nth-of-type(5) { font-size: 9pt; }
  pre { orphans: 3; widows: 3; padding: 0 0 0 .6rem; }
  img { max-height: 10cm; object-fit: contain; object-position: left; }
  article summary { display: none; }
  article details:not([open])::before { content: "Text folded in the original report."; font-style: italic; }
}
"""

# the page's own sections after the review status and the contents, by id and heading
_SECTIONS = (
    ("box-summary", "Box summary"),
    ("targets", "Targets"),
    ("flags", "Flags"),
    ("timeline", "Timeline"),
    ("evidence", "Evidence index"),
    ("not-in-the-index", "Not in the index"),
    ("notes", "Notes"),
)
_DRAFT = (
    '<p class="draft"><strong>Draft / unreviewed.</strong> '
    "No publication approval, severity rating, or finding validity is implied.</p>"
)
_LIVE = "<p>Not linked: a browser would open it as a page. Its copy is <code>{path}</code>; open it in an editor.</p>"


def _text(value: str) -> str:
    """A value from the model as the page shows it, in an element or an attribute: its line
    breaks as spaces, as report.md has them, each unsafe character as ?, and escaped."""
    value = value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return html.escape(shown(value), quote=True)


def _href(path: str) -> str:
    return html.escape(link_path(path), quote=True)


def _rows(rows: list[tuple[str, str]]) -> list[str]:
    return ["<dl>", *(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows), "</dl>"]


def _shown(item: dict, relative: str, data: bytes, live: bool, budget: list[int]) -> list[str]:
    """What an entry shows of its copy: a picture, a fold-out of its text, or why neither."""
    if not live and is_picture(relative, item["kind"], data):
        caption = f"<figcaption>{_text(item['caption'])}</figcaption>" if "caption" in item else ""
        alt = _text(item.get("alt_text", item["path"]))
        return [f'<figure><img src="{_href(relative)}" alt="{alt}">{caption}</figure>']
    size = item["size"]
    cut = size > FOLD_BYTES
    text = text_of(data, cut=cut)
    lines = []
    if text is None:
        lines.append("<p>Not shown: not text.</p>")
    elif size == 0:
        lines.append("<p>The file is empty.</p>")
    elif len(data) > budget[0]:
        lines.append("<p>Not shown: the page already shows 16 MiB of text.</p>")
    else:
        budget[0] -= len(data)
        shown_part = html.escape(shown_text(text), quote=False)
        lines.append(f"<details><summary>Show the text</summary><pre>\n{shown_part}</pre></details>")
        if cut:
            whole = "" if live else f' <a href="{_href(relative)}">Open the whole copy</a>.'
            lines.append(f"<p>The first 256 KiB of {size} bytes.{whole}</p>")
    if live:
        lines.append(_LIVE.format(path=_text(relative)))
    return lines


def _entry(item: dict, head: Callable[[str, int], bytes], budget: list[int]) -> list[str]:
    output = item["output"]
    rows = [
        ("ID", _text(item["id"])),
        ("Target references", _text(", ".join(item["target_refs"]) or "None")),
        ("First seen", _text(item["first_seen"])),
        ("Size", f"{item['size']} {'byte' if item['size'] == 1 else 'bytes'}"),
        ("SHA-256", _text(item["sha256"])),
    ]
    shown_lines: list[str] = []
    if output["copied"]:
        relative = output["path"]
        data = head(relative, min(item["size"], FOLD_BYTES))
        live = is_live(relative, data)
        asks = ", as the selection asks" if output["reason"] == "selection-include" else ""
        rows.append(("File", f"copied, not linked{asks}" if live else f'<a href="{_href(relative)}">copied</a>{asks}'))
        shown_lines = _shown(item, relative, data, live, budget)
    else:
        rows.append(("File", f"not copied; {html.escape(LEFT_OUT[output['reason']])}"))
    if "caption" in item:
        rows.append(("Caption", _text(item["caption"])))
    if "alt_text" in item:
        rows.append(("Alt text", _text(item["alt_text"])))
    return [f'<article id="{_text(item["id"])}">', f"<h4>{_text(item['path'])}</h4>", *_rows(rows), *shown_lines, "</article>"]


def _notes(model: dict, head: Callable[[str, int], bytes]) -> list[str]:
    if "notes" not in model:
        return ["<p>No listed notes file is recorded.</p>"]
    relative, size = model["notes"]["report_path"], model["notes"]["size"]
    data = head(relative, min(size, NOTES_BYTES))
    cut = size > NOTES_BYTES
    lines = [f'<pre class="notes">\n{html.escape(shown_text(notes_text(data, cut=cut)), quote=False)}</pre>']
    if cut:
        lines.append(f"<p>The first 4 MiB of {size} bytes.</p>")
    if is_live(relative, data):
        lines.append(_LIVE.format(path=_text(relative)))
    else:
        lines.append(f'<p><a href="{_href(relative)}">Open the copy</a></p>')
    lines.append("<p>Notes are copied unchanged; no summary or generated narrative is supplied.</p>")
    return lines


def render_html(model: dict, head: Callable[[str, int], bytes]) -> bytes:
    """The page for a checked model. `head(path, limit)` gives the first `limit` bytes of the copy
    at `path` inside the report (`evidence/...`): the copies already checked against their
    SHA-256, so the page shows exactly what the report holds."""
    box = model["box"]
    title = f"{_text(box['name'])} — private technical report"
    privacy = re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(PRIVACY_NOTE, quote=True))
    lines = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{html.escape(CSP, quote=True)}">',
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="color-scheme" content="dark">',
        f"<title>{title}</title>",
        f"<style>\n{STYLE}</style>",
        "</head>",
        "<body>",
        '<header id="review-status">',
        '<p class="label mast">Pwn Report</p>',
        '<details class="theme"><summary><strong class="day">Light theme</strong>'
        '<strong class="night">Dark theme</strong></summary></details>',
        f"<h1><strong>Private technical report</strong>{_text(box['name'])}</h1>",
        _DRAFT,
        f'<p class="privacy">{privacy}</p>',
        "</header>",
        '<nav id="contents">',
        '<p class="label">Contents</p>',
        "<ul>",
        *(f'<li><a href="#{key}">{label}</a></li>' for key, label in _SECTIONS),
        "</ul>",
        "</nav>",
        "<main>",
    ]

    summary = [
        ("Name", _text(box["name"])),
        ("Platform", _text(box["platform"])),
        ("OS", _text(box["os"] or "Not recorded")),
        ("Difficulty", _text(box["difficulty"] or "Not recorded")),
        ("Status", _text(box["status"])),
        ("Started", _text(box["started"])),
    ]
    if "finished" in box:
        summary.append(("Finished", _text(box["finished"])))
    summary.append(("Archive kind", _text(model["source"]["archive"]["kind"])))
    lines.extend(('<section id="box-summary">', "<h2>Box summary</h2>", *_rows(summary), "</section>"))

    lines.extend(('<section id="targets">', "<h2>Targets</h2>"))
    if not model["targets"]:
        lines.append("<p>No targets are recorded.</p>")
    for target in model["targets"]:
        lines.append(f"<h3>{_text(target['name'])}</h3>")
        lines.extend(
            _rows(
                [
                    ("Scope", _text(target["scope"])),
                    ("Addresses", _text(", ".join(target["ips"]) or "None recorded")),
                    ("Hostnames", _text(", ".join(target["hostnames"]) or "None recorded")),
                    ("Added", _text(target["added"])),
                ]
            )
        )
    lines.append("</section>")

    lines.extend(('<section id="flags">', "<h2>Flags</h2>"))
    if not model["flags"]:
        lines.append("<p>No flags are recorded.</p>")
    else:
        lines.append("<ul>")
        for flag in model["flags"]:
            lines.append(
                f"<li><strong>{_text(flag['name'])}</strong>: <code>{_text(flag['value'])}</code> — {_text(flag['at'])}</li>"
            )
        lines.append("</ul>")
    lines.append("</section>")

    lines.extend(('<section id="timeline">', "<h2>Timeline</h2>"))
    evidence_by_id = {item["id"]: item for item in model["evidence"]}
    if not model["timeline"]:
        lines.append("<p>No timeline events are recorded.</p>")
    else:
        lines.append("<ul>")
        for event in model["timeline"]:
            if event["kind"] == "target_added":
                detail = f"Target added: {_text(event['target'])}"
            elif event["kind"] == "flag_recorded":
                detail = f"Flag recorded: {_text(event['flag'])}"
            else:
                item = evidence_by_id[event["evidence_id"]]
                detail = f'File first seen: <a href="#{_text(item["id"])}">{_text(item["path"])}</a>'
            lines.append(f"<li>{_text(event['at'])} — {detail}</li>")
        lines.append("</ul>")
    lines.append("</section>")

    lines.extend(('<section id="evidence">', "<h2>Evidence index</h2>"))
    if not model["evidence"]:
        lines.append("<p>No evidence is recorded.</p>")
    groups: dict[tuple[str, str], list[dict]] = {}
    for item in model["evidence"]:
        groups.setdefault((item["target"], item["kind"]), []).append(item)
    budget = [FOLD_BUDGET]
    for (target, kind), items in sorted(groups.items()):
        lines.append(f"<h3>{_text(target or 'Unassigned')} / {_text(kind)}</h3>")
        for item in items:
            lines.extend(_entry(item, head, budget))
    lines.append("</section>")

    lines.extend(('<section id="not-in-the-index">', "<h2>Not in the index</h2>"))
    if not model["held_back"] and not model["other"]:
        lines.append("<p>No files are held back or outside the index.</p>")
    if model["held_back"]:
        lines.extend(("<p>Held back, never read or copied:</p>", "<ul>"))
        for group in model["held_back"]:
            count = group["files"]
            if group["path"].endswith("/"):
                lines.append(f"<li>{_text(group['path'])}: {count} file{'' if count == 1 else 's'}, held back</li>")
            else:
                lines.append(f"<li>{_text(group['path'])}: held back</li>")
        lines.append("</ul>")
    if model["other"]:
        lines.extend(("<p>Listed in the archive, outside the index:</p>", "<ul>"))
        lines.extend(f"<li>{_text(path)}</li>" for path in model["other"])
        lines.append("</ul>")
    lines.append("</section>")

    lines.extend(('<section id="notes">', "<h2>Notes</h2>", *_notes(model, head), "</section>"))
    lines.append('<p class="return"><a href="#review-status">Back to report title</a></p>')
    lines.extend(("</main>", "</body>", "</html>"))
    return ("\n".join(lines) + "\n").encode("utf-8")


# what the renderer writes, and so all the check lets through
_TAGS = frozenset(
    {
        "html", "head", "meta", "title", "style", "body", "header", "nav", "main", "section", "article",
        "h1", "h2", "h3", "h4", "p", "ul", "li", "dl", "dt", "dd", "a", "img", "figure", "figcaption",
        "details", "summary", "pre", "code", "strong",
    }
)  # fmt: skip
_ATTRIBUTES = frozenset({"lang", "charset", "http-equiv", "content", "name", "id", "class", "href", "src", "alt"})
_METAS = [
    {"charset": "utf-8"},
    {"http-equiv": "Content-Security-Policy", "content": CSP},
    {"name": "referrer", "content": "no-referrer"},
    {"name": "viewport", "content": "width=device-width, initial-scale=1"},
    {"name": "color-scheme", "content": "dark"},
]
_ID = re.compile(r"[a-z][a-z0-9_-]*")
# the text of a fold-out or of the notes, which the renderer escapes, so it holds no <: the check
# leaves it out rather than unescape up to 20 MiB of it, and text that holds a tag is not left out
_PRE_TEXT = re.compile(r'(<pre(?: class="notes")?>)[^<]*(</pre>)')


class _Markup(HTMLParser):
    """The page's elements, ids, links, metas and stylesheets, and the first thing in it that its
    renderer never writes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problem: str | None = None
        self.ids: list[str] = []
        self.links: list[tuple[str, str, str]] = []
        self.metas: list[dict[str, str | None]] = []
        self.styles: list[str] = []
        self._in_style = False

    def _refuse(self, problem: str) -> None:
        if self.problem is None:
            self.problem = problem

    def handle_starttag(self, tag, attrs):
        if tag not in _TAGS:
            self._refuse(f"has an element its renderer never writes: <{tag}>")
            return
        names = [name for name, _value in attrs]
        if len(names) != len(set(names)):
            self._refuse(f"has a <{tag}> element with an attribute given twice")
        for name in names:
            if name not in _ATTRIBUTES:
                self._refuse(f"has an attribute its renderer never writes: {name} on <{tag}>")
        attributes = dict(attrs)
        if tag == "meta":
            self.metas.append(attributes)
        if "id" in attributes:
            self.ids.append(attributes["id"] or "")
        for name in ("href", "src"):
            if name in attributes:
                self.links.append((tag, name, attributes[name] or ""))
        if tag == "style":
            self._in_style = True
            self.styles.append("")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag == "style":
            self._in_style = False

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self.styles[-1] += data

    def handle_decl(self, decl):
        if decl.lower() != "doctype html":
            self._refuse(f"has a <!{decl}> declaration, which its renderer never writes")

    def handle_comment(self, data):
        self._refuse("has a comment, which its renderer never writes")

    def handle_pi(self, data):
        self._refuse("has a processing instruction, which its renderer never writes")

    def unknown_decl(self, data):
        self._refuse("has a declaration its renderer never writes")


def _copy_problem(stage: Path, tag: str, name: str, value: str) -> str | None:
    """Why this href or src is not a link to a copy in the report that a browser shows as it is,
    or None."""
    first = value.split("/", 1)[0]
    try:
        relative = unquote(value, encoding="utf-8", errors="strict")
    except UnicodeError:
        return "is not valid UTF-8"
    parts = relative.split("/")
    if (
        not relative
        or ":" in first
        or ":" in parts[0]
        or relative.startswith("/")
        or "\\" in relative
        or any(part in {"", ".", ".."} for part in parts)
    ):
        return "is not a relative path inside the report"
    target = stage.joinpath(*parts)
    if target.is_symlink() or not target.is_file():
        return "is not a copied file in the report"
    with target.open("rb") as copy:
        head = copy.read(FOLD_BYTES)
    if is_live(relative, head):
        return "is a copy a browser would open as a page"
    if name == "src" and (tag != "img" or _suffix(relative) not in _PICTURES):
        return "is not a picture"
    return None


def check_html(stage: Path, page: bytes) -> None:
    """Refuse the staged page unless it holds only the markup its renderer writes: its own
    elements, attributes, metas and stylesheet, ids made by it, and every href and src either a
    link to an id on the page or a copy in the report that a browser shows as it is."""
    markup = _Markup()
    markup.feed(_PRE_TEXT.sub(r"\1\2", page.decode("utf-8")))
    markup.close()
    if markup.problem is not None:
        raise ReportError(f"report.html {markup.problem}")
    if markup.metas != _METAS:
        raise ReportError("report.html has metas other than the ones its renderer writes")
    if markup.styles != ["\n" + STYLE]:
        raise ReportError("report.html has a stylesheet other than the one its renderer writes")
    ids = set(markup.ids)
    if len(ids) != len(markup.ids) or not all(_ID.fullmatch(value) for value in ids):
        raise ReportError("report.html has an id that is repeated or not one its renderer makes")
    for tag, name, value in markup.links:
        if tag != ("img" if name == "src" else "a"):
            raise ReportError(f"report.html has an attribute its renderer never writes: {name} on <{tag}>")
        if name == "href" and value.startswith("#"):
            if value[1:] not in ids:
                raise ReportError(f"report.html links {value!r}, which is no id on the page")
            continue
        problem = _copy_problem(stage, tag, name, value)
        if problem is not None:
            raise ReportError(f"report.html links {value!r}, which {problem}")
