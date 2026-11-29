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
  color-scheme: light dark;
  --bg: #F5F7F9; --panel: #FFFFFF; --ink: #12161B; --mute: #4A5562; --rule: #D3DBE3;
  --steel: #1F547A; --beacon: #AD3D0A;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", "DejaVu Sans", sans-serif;
  --mono: ui-monospace, "Cascadia Mono", "DejaVu Sans Mono", "Liberation Mono", Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #050507; --panel: #0D1015; --ink: #E4E9EE; --mute: #9AA6B2; --rule: #232A33;
    --steel: #74B8E8; --beacon: #FF9254;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.55 var(--sans); }
header, nav, main { max-width: 72rem; margin: 0 auto; padding: 0 1rem; }
header { padding-top: 2rem; }
main { padding-bottom: 4rem; }
h1 { font-size: 1.9rem; line-height: 1.2; margin: 0 0 1rem; overflow-wrap: anywhere; }
h2 { font-size: 1.35rem; margin: 2.5rem 0 1rem; padding-bottom: .35rem; border-bottom: 2px solid var(--steel); }
h3 { font-size: 1.1rem; margin: 1.75rem 0 .75rem; color: var(--steel); overflow-wrap: anywhere; }
h4 { font: 600 .95rem/1.4 var(--mono); margin: 0 0 .75rem; overflow-wrap: anywhere; }
a { color: var(--steel); }
code, pre { font-family: var(--mono); font-size: .9em; }
.draft { margin: 0 0 .75rem; padding: .6rem .9rem; border-left: 4px solid var(--beacon); background: var(--panel); }
nav ul { display: flex; flex-wrap: wrap; gap: .35rem 1.25rem; margin: 1.5rem 0 0; padding: .75rem 0;
  list-style: none; border-top: 1px solid var(--rule); border-bottom: 1px solid var(--rule); }
ul { padding-left: 1.25rem; }
li { margin: .2rem 0; overflow-wrap: anywhere; }
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .2rem 1rem; margin: 0 0 .75rem; }
dt { color: var(--mute); }
dd { margin: 0; overflow-wrap: anywhere; }
article { margin: 0 0 1rem; padding: 1rem; background: var(--panel); border: 1px solid var(--rule); border-radius: 4px; }
article p { margin: .5rem 0 0; }
figure { margin: .75rem 0 0; }
img { display: block; max-width: 100%; height: auto; border: 1px solid var(--rule); }
figcaption { margin-top: .35rem; color: var(--mute); font-size: .9rem; }
details { margin-top: .75rem; }
summary { cursor: pointer; color: var(--steel); }
pre { margin: .5rem 0 0; padding: .75rem; max-height: 70vh; overflow: auto; background: var(--bg);
  border: 1px solid var(--rule); border-radius: 4px; line-height: 1.4; tab-size: 8; }
pre.notes { max-height: none; white-space: pre-wrap; overflow-wrap: anywhere; }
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
        f"<title>{title}</title>",
        f"<style>\n{STYLE}</style>",
        "</head>",
        "<body>",
        '<header id="review-status">',
        f"<h1>{title}</h1>",
        _DRAFT,
        f"<p>{privacy}</p>",
        "</header>",
        '<nav id="contents">',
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
