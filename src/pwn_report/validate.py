"""Standard-library structural and semantic validation for canonical v1 models."""

from __future__ import annotations

import hashlib
import math
import re
from datetime import datetime
from typing import NoReturn

from .report import (
    ALL_KINDS, DEFAULT_OMITTED, MAY_BE_EMPTY, METADATA, ReportError, _event_key, _evidence_location,
    _leaves_the_box, has_unsafe_character, held_back_group, is_portable, is_target_toml,
)  # fmt: skip

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_EVIDENCE_ID = re.compile(r"^ev_[0-9a-f]{64}$")
_DATETIME = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)
_MISSING = object()
# the field that names what each kind of timeline event is about
_EVENT_REFERENCE = {"target_added": "target", "flag_recorded": "flag", "file_first_seen": "evidence_id"}
_HELD_BACK_PATH = re.compile(r"^(?:creds\.toml|lists/|tooldata/|targets/[^/]+/creds/)$")


def _fail(label: str, message: str) -> NoReturn:
    raise ReportError(f"{label} {message}")


def _object(value, label: str, required: set[str], optional: set[str] | None = None) -> dict:
    if not isinstance(value, dict):
        _fail(label, "must be an object")
    optional = optional or set()
    missing = required - set(value)
    unknown = set(value) - required - optional
    if missing:
        _fail(label, f"is missing required properties: {', '.join(sorted(missing))}")
    if unknown:
        _fail(label, f"contains unsupported properties: {', '.join(sorted(unknown))}")
    return value


def _string(value, label: str, *, empty: bool = False) -> str:
    if not isinstance(value, str) or (not empty and not value):
        _fail(label, f"must be a {'string' if empty else 'nonempty string'}")
    try:
        value.encode("utf-8")
    except UnicodeError:
        _fail(label, "must contain valid Unicode")
    return value


def _integer(value, label: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(label, "must be an integer")
    if minimum is not None and value < minimum:
        _fail(label, f"must be at least {minimum}")
    return value


def _number(value, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(label, "must be a number")
    try:
        converted = float(value)
    except (ValueError, OverflowError):
        _fail(label, "must be finite")
    if not math.isfinite(converted):
        _fail(label, "must be finite")
    return converted


def _sha256(value, label: str) -> str:
    _string(value, label)
    if not _SHA256.fullmatch(value):
        _fail(label, "must be a lowercase SHA-256")
    return value


def _path(value, label: str) -> str:
    # the reader's own rule, so the two cannot disagree
    _string(value, label)
    if not is_portable(value):
        _fail(label, "must be a portable relative path")
    return value


def _datetime(value, label: str) -> str:
    _string(value, label)
    if not _DATETIME.fullmatch(value):
        _fail(label, "must be an RFC 3339 datetime with seconds and an offset")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        _fail(label, "must be a valid datetime")
    if parsed.utcoffset() is None:
        _fail(label, "must have a valid offset")
    return value


def _source(value, label: str) -> dict:
    _object(value, label, {"path", "sha256"})
    _path(value["path"], f"{label}.path")
    _sha256(value["sha256"], f"{label}.sha256")
    return value


def _strings(value, label: str, *, unique: bool = True, nonempty: bool = False) -> list[str]:
    if not isinstance(value, list):
        _fail(label, "must be an array")
    for index, item in enumerate(value):
        _string(item, f"{label}[{index}]", empty=not nonempty)
    if unique and len(set(value)) != len(value):
        _fail(label, "must not contain duplicates")
    return value


def _evidence_id(box_id: str, path: str, digest: str) -> str:
    payload = b"\0".join(
        (b"pwn-report", b"evidence", b"v1", box_id.encode(), path.encode(), digest.encode("ascii"))
    )
    return "ev_" + hashlib.sha256(payload).hexdigest()


def _check_box(box) -> dict:
    """The box, whose source every flag repeats."""
    _object(
        box,
        "model.box",
        {"id", "name", "platform", "os", "difficulty", "status", "started", "source"},
        {"finished"},
    )
    for field in ("id", "name", "platform", "os", "difficulty", "status"):
        _string(box[field], f"model.box.{field}", empty=field in MAY_BE_EMPTY)
    _datetime(box["started"], "model.box.started")
    if "finished" in box:
        _datetime(box["finished"], "model.box.finished")
    box_source = _source(box["source"], "model.box.source")
    if box_source["path"] != "box.toml":
        _fail("model.box.source.path", "must be 'box.toml'")
    return box


def _check_provenance(provenance) -> None:
    _object(provenance, "model.source", {"archive", "manifest"}, {"selection"})
    archive = _object(provenance["archive"], "model.source.archive", {"kind", "packed", "sha256"})
    if not isinstance(archive["kind"], str) or archive["kind"] not in {"finished", "exported"}:
        _fail("model.source.archive.kind", "must be 'finished' or 'exported'")
    _datetime(archive["packed"], "model.source.archive.packed")
    _sha256(archive["sha256"], "model.source.archive.sha256")
    manifest_source = _source(provenance["manifest"], "model.source.manifest")
    if manifest_source["path"] != "manifest.toml":
        _fail("model.source.manifest.path", "must be 'manifest.toml'")
    if "selection" in provenance:
        selection = _object(provenance["selection"], "model.source.selection", {"name", "sha256"})
        name = _string(selection["name"], "model.source.selection.name")
        if name in {".", ".."} or "/" in name or "\\" in name or has_unsafe_character(name):
            _fail("model.source.selection.name", "must be a portable basename")
        _sha256(selection["sha256"], "model.source.selection.sha256")


def _check_flags(flags, box_source: dict) -> dict[str, dict]:
    if not isinstance(flags, list):
        _fail("model.flags", "must be an array")
    flag_by_name = {}
    for index, flag in enumerate(flags):
        label = f"model.flags[{index}]"
        _object(flag, label, {"name", "value", "at", "source"})
        name = _string(flag["name"], f"{label}.name")
        _string(flag["value"], f"{label}.value", empty=True)
        _datetime(flag["at"], f"{label}.at")
        source = _source(flag["source"], f"{label}.source")
        if source != box_source:
            _fail(f"{label}.source", "must match the box source")
        if name in flag_by_name:
            _fail(label, f"duplicates flag {name!r}")
        flag_by_name[name] = flag
    if [flag["name"] for flag in flags] != sorted(flag_by_name):
        _fail("model.flags", "must be sorted by name")
    return flag_by_name


def _check_targets(targets, box: dict) -> dict[str, dict]:
    if not isinstance(targets, list):
        _fail("model.targets", "must be an array")
    target_by_name = {}
    for index, target in enumerate(targets):
        label = f"model.targets[{index}]"
        _object(target, label, {"box_id", "box", "name", "ips", "hostnames", "scope", "added", "source"})
        name = _string(target["name"], f"{label}.name")
        if target["box_id"] != box["id"] or target["box"] != box["name"]:
            _fail(label, "must belong to the model box")
        _string(target["box_id"], f"{label}.box_id")
        _string(target["box"], f"{label}.box")
        _strings(target["ips"], f"{label}.ips", unique=False)
        _strings(target["hostnames"], f"{label}.hostnames", unique=False)
        _string(target["scope"], f"{label}.scope")
        _datetime(target["added"], f"{label}.added")
        source = _source(target["source"], f"{label}.source")
        if source["path"] != f"targets/{name}/target.toml":
            _fail(f"{label}.source.path", "must match the target name")
        if name in target_by_name:
            _fail(label, f"duplicates target {name!r}")
        target_by_name[name] = target
    if [target["name"] for target in targets] != sorted(target_by_name):
        _fail("model.targets", "must be sorted by name")
    return target_by_name


def _check_output(output, label: str, path: str, output_paths: set[str], *, selected: bool) -> None:
    """Whether the report holds a copy of the file at path, where, and which rule decided it."""
    _object(output, label, {"copied", "reason"}, {"path"})
    if not isinstance(output["copied"], bool):
        _fail(f"{label}.copied", "must be boolean")
    reason = output["reason"]
    if not isinstance(reason, str):
        _fail(f"{label}.reason", "must be a string")
    if output["copied"]:
        if reason not in {"default-include", "selection-include"}:
            _fail(f"{label}.reason", "is invalid for copied evidence")
        if output.get("path", _MISSING) == _MISSING:
            _fail(f"{label}.path", "is required for copied evidence")
        if _path(output["path"], f"{label}.path") != "evidence/" + path:
            _fail(f"{label}.path", "must match the evidence path")
        if output["path"] in output_paths:
            _fail(f"{label}.path", "is duplicated")
        output_paths.add(output["path"])
    else:
        if reason not in {*DEFAULT_OMITTED.values(), "selection-exclude"}:
            _fail(f"{label}.reason", "is invalid for omitted evidence")
        if "path" in output:
            _fail(f"{label}.path", "must be absent for omitted evidence")
    if reason.startswith("selection-") and not selected:
        _fail(f"{label}.reason", "requires selection provenance")


def _check_evidence_item(
    item, label: str, box: dict, target_by_name: dict[str, dict], output_paths: set[str], *, selected: bool
) -> None:
    _object(
        item,
        label,
        {"id", "path", "target", "target_refs", "first_seen", "size", "mtime", "sha256", "kind", "output", "source"},
        {"caption", "alt_text"},
    )
    identifier = _string(item["id"], f"{label}.id")
    if not _EVIDENCE_ID.fullmatch(identifier):
        _fail(f"{label}.id", "must be a valid evidence ID")
    path = _path(item["path"], f"{label}.path")
    digest = _sha256(item["sha256"], f"{label}.sha256")
    if identifier != _evidence_id(box["id"], path, digest):
        _fail(f"{label}.id", "does not match its box, path, and content hash")
    location = _evidence_location(path)
    if location is None or location[1] not in ALL_KINDS:
        _fail(f"{label}.path", "is not a supported evidence path")
    expected_target, expected_kind = location
    if item["kind"] != expected_kind or not isinstance(item["kind"], str):
        _fail(f"{label}.kind", "must match its evidence path")
    _string(item["target"], f"{label}.target", empty=True)
    if item["target"] != expected_target:
        _fail(f"{label}.target", "must match its evidence path")
    if expected_target and expected_target not in target_by_name:
        _fail(f"{label}.target", "references an unknown target")
    references = _strings(item["target_refs"], f"{label}.target_refs", nonempty=True)
    if references != sorted(references):
        _fail(f"{label}.target_refs", "must be sorted")
    # one lookup for each reference: a set of every target, made again for each file, cost
    # the number of targets times the number of files
    if any(reference not in target_by_name for reference in references):
        _fail(f"{label}.target_refs", "references an unknown target")
    if expected_target and expected_target not in references:
        _fail(f"{label}.target_refs", "must include the original target")
    _datetime(item["first_seen"], f"{label}.first_seen")
    _integer(item["size"], f"{label}.size", minimum=0)
    _number(item["mtime"], f"{label}.mtime")
    for field in ("caption", "alt_text"):
        if field in item:
            _string(item[field], f"{label}.{field}")
    source = _source(item["source"], f"{label}.source")
    if source != {"path": path, "sha256": digest}:
        _fail(f"{label}.source", "must match the evidence path and hash")
    _check_output(item["output"], f"{label}.output", path, output_paths, selected=selected)


def _check_evidence(evidence, box: dict, target_by_name: dict[str, dict], *, selected: bool) -> dict[str, dict]:
    if not isinstance(evidence, list):
        _fail("model.evidence", "must be an array")
    evidence_by_id = {}
    evidence_paths = set()
    output_paths: set[str] = set()
    for index, item in enumerate(evidence):
        label = f"model.evidence[{index}]"
        _check_evidence_item(item, label, box, target_by_name, output_paths, selected=selected)
        if item["id"] in evidence_by_id or item["path"] in evidence_paths:
            _fail(label, "duplicates an evidence ID or path")
        evidence_by_id[item["id"]] = item
        evidence_paths.add(item["path"])
    if [item["path"] for item in evidence] != sorted(evidence_paths):
        _fail("model.evidence", "must be sorted by path")
    return evidence_by_id


def _source_events(flags: list[dict], targets: list[dict], evidence: list[dict]) -> list[dict]:
    # made here again, not taken from the builder, so a fault in one shows against the other
    events = [
        {"at": flag["at"], "kind": "flag_recorded", "flag": flag["name"], "source": flag["source"]}
        for flag in flags
    ]
    events.extend(
        {"at": target["added"], "kind": "target_added", "target": target["name"], "source": target["source"]}
        for target in targets
    )
    events.extend(
        {"at": item["first_seen"], "kind": "file_first_seen", "evidence_id": item["id"], "source": item["source"]}
        for item in evidence
    )
    events.sort(key=_event_key)
    return events


def _check_timeline(timeline, known: dict[str, dict[str, dict]], expected: list[dict]) -> None:
    """known holds, for each kind of event, what its reference may name."""
    if not isinstance(timeline, list):
        _fail("model.timeline", "must be an array")
    for index, event in enumerate(timeline):
        label = f"model.timeline[{index}]"
        if (
            not isinstance(event, dict)
            or not isinstance(event.get("kind"), str)
            or event.get("kind") not in _EVENT_REFERENCE
        ):
            _fail(label, "has an unknown timeline variant")
        kind = event["kind"]
        reference_field = _EVENT_REFERENCE[kind]
        _object(event, label, {"at", "kind", reference_field, "source"})
        _datetime(event["at"], f"{label}.at")
        _string(event[reference_field], f"{label}.{reference_field}")
        _source(event["source"], f"{label}.source")
        if event[reference_field] not in known[kind]:
            _fail(f"{label}.{reference_field}", "is a dangling reference")
    if timeline != expected:
        _fail("model.timeline", "must contain exactly the canonically ordered source events")


def _check_held_back(held_back) -> None:
    if not isinstance(held_back, list):
        _fail("model.held_back", "must be an array")
    for index, group in enumerate(held_back):
        label = f"model.held_back[{index}]"
        _object(group, label, {"path", "files"})
        path = _string(group["path"], f"{label}.path")
        if not _HELD_BACK_PATH.fullmatch(path):
            _fail(f"{label}.path", "is not a held-back location")
        # the shape is right; the target name in targets/<t>/creds/ must also be portable
        _path(path.rstrip("/"), f"{label}.path")
        _integer(group["files"], f"{label}.files", minimum=1)
    paths = [group["path"] for group in held_back]
    if paths != sorted(set(paths)):
        _fail("model.held_back", "must be sorted by path without duplicates")


def _check_other(other, target_by_name: dict[str, dict]) -> None:
    _strings(other, "model.other", nonempty=True)
    for index, path in enumerate(other):
        label = f"model.other[{index}]"
        # other holds any listed name inside the box, odd ones too; only the classified ones are wrong here
        if _leaves_the_box(path):
            _fail(label, "is not a path inside the box")
        if held_back_group(path) is not None or path in METADATA:
            _fail(label, "is held back or metadata, not other")
        if is_portable(path):
            location = _evidence_location(path)
            if is_target_toml(path) or (
                location is not None and (not location[0] or location[0] in target_by_name)
            ):
                _fail(label, "is evidence or a target, not other")
    if other != sorted(other):
        _fail("model.other", "must be sorted")


def _check_notes(notes) -> None:
    _object(notes, "model.notes", {"source", "report_path", "size"})
    _integer(notes["size"], "model.notes.size", minimum=0)
    source = _source(notes["source"], "model.notes.source")
    if source["path"] != "notes.md":
        _fail("model.notes.source.path", "must be 'notes.md'")
    if notes["report_path"] != "evidence/notes.md":
        _fail("model.notes.report_path", "must be 'evidence/notes.md'")


def validate_model(model: dict) -> dict:
    """Validate schema 1 structure, canonical ordering, and all internal references."""
    _object(
        model,
        "model",
        {
            "schema_version", "profile", "status", "box", "source", "flags", "targets", "timeline",
            "evidence", "findings", "held_back", "other",
        },  # fmt: skip
        {"notes"},
    )
    if _integer(model["schema_version"], "model.schema_version") != 1:
        _fail("model.schema_version", "must be 1")
    if model["profile"] != "private-technical" or not isinstance(model["profile"], str):
        _fail("model.profile", "must be 'private-technical'")
    if model["status"] != "draft" or not isinstance(model["status"], str):
        _fail("model.status", "must be 'draft'")

    box = _check_box(model["box"])
    _check_provenance(model["source"])
    flags = _check_flags(model["flags"], box["source"])
    targets = _check_targets(model["targets"], box)
    evidence = _check_evidence(model["evidence"], box, targets, selected="selection" in model["source"])
    _check_timeline(
        model["timeline"],
        {"flag_recorded": flags, "target_added": targets, "file_first_seen": evidence},
        _source_events(model["flags"], model["targets"], model["evidence"]),
    )
    _check_held_back(model["held_back"])
    _check_other(model["other"], targets)
    if not isinstance(model["findings"], list) or model["findings"]:
        _fail("model.findings", "must be an empty array in schema version 1")
    if "notes" in model:
        _check_notes(model["notes"])
    return model
