"""The last check before a report is put in place: a staged file, link or checksum that is not what
the model says stops the build, and nothing is left behind."""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
from pathlib import Path

import pytest

import pwn_report.output as output_module
from pwn_report import ReportError, build_report

from fixtures import make_archive


def _sums(stage: Path) -> list[str]:
    return (stage / "SHA256SUMS").read_text(encoding="utf-8").splitlines()


def _write_sums(stage: Path, rows: list[str]) -> None:
    (stage / "SHA256SUMS").write_bytes(("\n".join(rows) + "\n").encode("utf-8"))


def _a_copy(stage: Path) -> Path:
    return next(path for path in sorted((stage / "evidence").rglob("*")) if path.is_file() and path.name != "notes.md")


def _add_a_file(stage: Path) -> None:
    (stage / "evidence" / "stray.txt").write_bytes(b"left by something else\n")


def _lose_a_copy(stage: Path) -> None:
    _a_copy(stage).unlink()


def _change_the_text(stage: Path) -> None:
    with (stage / "report.md").open("ab") as text:
        text.write(b"one more line\n")


def _change_a_copy(stage: Path) -> None:
    copy = _a_copy(stage)
    data = copy.read_bytes()
    copy.write_bytes(bytes([data[0] ^ 1]) + data[1:])


def _drop_the_last_newline(stage: Path) -> None:
    sums = stage / "SHA256SUMS"
    sums.write_bytes(sums.read_bytes()[:-1])


def _drop_a_row(stage: Path) -> None:
    _write_sums(stage, _sums(stage)[1:])


def _spoil_a_row(stage: Path) -> None:
    rows = _sums(stage)
    _write_sums(stage, [rows[0].replace("  ", " ", 1), *rows[1:]])


def _name_another_file(stage: Path) -> None:
    rows = _sums(stage)
    _write_sums(stage, [f"{rows[0][:64]}  ../outside.txt", *rows[1:]])


def _give_a_wrong_checksum(stage: Path) -> None:
    rows = _sums(stage)
    _write_sums(stage, [f"{'0' * 64}{rows[0][64:]}", *rows[1:]])


def _swap_two_rows(stage: Path) -> None:
    rows = _sums(stage)
    _write_sums(stage, [rows[1], rows[0], *rows[2:]])


def _repeat_a_row(stage: Path) -> None:
    rows = _sums(stage)
    _write_sums(stage, [rows[0], rows[0], *rows[2:]])


@pytest.mark.parametrize(
    ("spoil", "message"),
    [
        (_add_a_file, "file set differs"),
        (_lose_a_copy, "file set differs"),
        (_change_the_text, "staged report.md differs"),
        (_change_a_copy, "has the wrong checksum"),
        (_drop_the_last_newline, "incomplete or lacks its final LF"),
        (_drop_a_row, "incomplete or lacks its final LF"),
        (_spoil_a_row, "contains an invalid row"),
        (_name_another_file, "covers an unknown or forbidden path"),
        (_give_a_wrong_checksum, "checksum differs for"),
        (_swap_two_rows, "not complete, unique, and sorted"),
        (_repeat_a_row, "not complete, unique, and sorted"),
    ],
)
def test_a_staged_report_that_is_not_as_built_is_refused(tmp_path, monkeypatch, spoil, message):
    fixture = make_archive(tmp_path / "source" / "forest.tar.gz", full=True)
    destination = tmp_path / "report"
    check = output_module._validate_staging

    def spoil_then_check(stage, *args):
        spoil(stage)
        check(stage, *args)

    monkeypatch.setattr(output_module, "_validate_staging", spoil_then_check)
    with pytest.raises(ReportError, match=message):
        build_report(fixture.path, destination)
    assert not os.path.lexists(destination)
    assert not list(tmp_path.glob(".report.tmp-*"))


@pytest.mark.parametrize("which", ["source archive", "selection"])
def test_an_input_that_changes_during_the_build_is_refused(tmp_path, monkeypatch, which):
    fixture = make_archive(tmp_path / "source" / "forest.tar.gz", full=True)
    selection = tmp_path / "selection.toml"
    selection.write_bytes(b"schema = 1\n")
    destination = tmp_path / "report"
    check = output_module._validate_staging

    def check_then_change(*args):
        check(*args)
        with (fixture.path if which == "source archive" else selection).open("ab") as changed:
            changed.write(b"\n")

    monkeypatch.setattr(output_module, "_validate_staging", check_then_change)
    with pytest.raises(ReportError, match=f"{which} changed during report generation"):
        build_report(fixture.path, destination, selection)
    assert not os.path.lexists(destination)
    assert not list(tmp_path.glob(".report.tmp-*"))


@pytest.mark.parametrize(
    ("link", "message"),
    [
        ("../outside.txt", "not a safe relative path"),
        ("%2e%2e/outside.txt", "not a safe relative path"),
        ("/etc/hosts", "not a safe relative path"),
        ("evidence//notes.md", "not a safe relative path"),
        ("evidence%5Cnotes.md", "not a safe relative path"),
        ("C:/notes.md", "not a safe relative path"),
        ("evidence/%FF.txt", "not valid UTF-8"),
        ("evidence/gone.txt", "does not resolve to a copied file"),
        ("evidence", "does not resolve to a copied file"),
    ],
)
def test_a_link_that_leaves_the_folder_or_leads_nowhere_is_refused(tmp_path, link, message):
    stage = tmp_path / "stage"
    (stage / "evidence").mkdir(parents=True)
    (stage / "evidence" / "notes.md").write_bytes(b"notes\n")
    (tmp_path / "outside.txt").write_bytes(b"outside\n")
    output_module._validate_links(stage, b"[notes](evidence/notes.md)\n")
    with pytest.raises(ReportError, match=message):
        output_module._validate_links(stage, f"[notes](evidence/notes.md) and [this]({link})\n".encode())


def _one_member(data: bytes, *, listed: int | None = None) -> tarfile.TarFile:
    """An archive of one file, whose header says `listed` bytes when given."""
    member = tarfile.TarInfo("box/scans/nmap.txt")
    member.size = len(data) if listed is None else listed
    return tarfile.open(fileobj=io.BytesIO(member.tobuf() + data), mode="r:", ignore_zeros=False)


@pytest.mark.parametrize(
    ("listed", "size", "sha256", "message"),
    [
        (None, 6, None, "changed before evidence copying"),
        (None, 5, "0" * 64, "checksum changed before evidence copying"),
        # tarfile says this one itself, and build_report() makes a ReportError of it
        (9, 9, None, "unexpected end of data"),
    ],
)
def test_a_member_that_is_not_what_was_listed_is_refused(tmp_path, listed, size, sha256, message):
    data = b"ports"
    with _one_member(data, listed=listed) as tar:
        member = tar.next()
        with pytest.raises((ReportError, tarfile.ReadError), match=message):
            output_module._copy_member(
                tar, member, tmp_path / "copy" / "nmap.txt", size=size,
                sha256=sha256 or hashlib.sha256(data).hexdigest(), label="scans/nmap.txt",
            )
