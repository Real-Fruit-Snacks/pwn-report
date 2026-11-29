"""What report.md and report.html both say, and how both link a copied file."""

from __future__ import annotations

from urllib.parse import quote

# what the report never reads, and what it keeps as it was; the README quotes it word for word
PRIVACY_NOTE = (
    "It never reads `creds.toml`, `lists/`, `targets/*/creds/` or `tooldata/`. "
    "`notes.md` and every copied file are as they were and can hold passwords; keep this report private."
)

# what the report says for each reason report.json records; the codes stay in report.json
LEFT_OUT = {
    "default-exclude-loot": "loot is indexed only unless a selection includes it",
    "default-exclude-recording": "recordings are indexed only unless a selection includes them",
    "default-exclude-files": "files/ is indexed only unless a selection includes it",
    "default-exclude-upload": "upload/ is indexed only unless a selection includes it",
    "selection-exclude": "the selection leaves it out",
}


def link_path(path: str) -> str:
    """A path inside the report as a relative link: each part percent-encoded, / kept."""
    return quote(path, safe="/", encoding="utf-8", errors="strict")
