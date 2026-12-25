"""Defects found in review, each pinned by the input that showed it."""

from __future__ import annotations

import gzip
import os
import sys
import hashlib
import zlib

import pytest

from fixtures import BOX_ID, NOW, _toml_value, add_members, file_record, make_archive, manifest_bytes, write_raw_archive
from pwn_report import ReportError, build_model, build_report, cli


def _flipped_inside_the_deflate_stream(tmp_path):
    """An archive whose deflate stream breaks inside a large member's data, past every header:
    tarfile wraps a zlib error met while reading headers, but not one met while reading data."""
    fixture = make_archive(tmp_path / "good.tar.gz", full=True)
    members = {path: data for path, data in fixture.members.items() if path != "manifest.toml"}
    # incompressible, so its data fills most of the compressed stream
    big = b"".join(hashlib.sha256(str(n).encode()).digest() for n in range(12_000))
    members["targets/dc01/scans/zz-big.bin"] = big
    listed = {record.path: record for record in fixture.records}
    records = sorted(
        [*listed.values(), file_record("targets/dc01/scans/zz-big.bin", big, target="dc01")],
        key=lambda record: record.path,
    )
    members["manifest.toml"] = manifest_bytes(records, kind=fixture.kind)
    good = write_raw_archive(tmp_path / "big.tar.gz", lambda tar: add_members(tar, members))
    data = good.read_bytes()
    # from three quarters of the way in, the first change that zlib itself rejects
    for offset in range(len(data) * 3 // 4, len(data) - 16):
        mutated = bytearray(data)
        mutated[offset] ^= 0xFF
        try:
            gzip.decompress(bytes(mutated))
        except zlib.error:
            path = tmp_path / "flipped.tar.gz"
            path.write_bytes(bytes(mutated))
            return path
        except Exception:
            continue
    pytest.fail("no offset gave a zlib error")


def test_a_corrupt_deflate_stream_is_a_report_error(tmp_path):
    archive = _flipped_inside_the_deflate_stream(tmp_path)
    with pytest.raises(ReportError):
        build_model(archive)
    with pytest.raises(ReportError):
        build_report(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_corrupt_deflate_stream_is_one_fail_line(tmp_path, capsys):
    archive = _flipped_inside_the_deflate_stream(tmp_path)
    assert cli.main(["build", str(archive)]) == 1
    err = capsys.readouterr().err
    assert err.startswith("fail  ") and err.count("\n") == 1 and "Traceback" not in err


def test_a_time_out_of_range_is_a_report_error(tmp_path):
    # year 1 at +05:00 has no UTC instant; pwn-broker never writes it, a hand-made archive can
    box_toml = (
        "schema = 1\n"
        f'id = "{BOX_ID}"\n'
        'name = "forest"\nplatform = "htb"\nos = "windows"\ndifficulty = "easy"\nstatus = "active"\n'
        f"started = {_toml_value(NOW)}\n"
        '\n[flags.user]\nvalue = "U"\nat = 0001-01-01T00:00:00+05:00\n'
    ).encode("utf-8")
    members = {"box.toml": box_toml}
    members["manifest.toml"] = manifest_bytes([file_record("box.toml", box_toml)])
    archive = write_raw_archive(tmp_path / "old.tar.gz", lambda tar: add_members(tar, members))
    with pytest.raises(ReportError):
        build_model(archive)


def test_an_unexpected_error_is_one_fail_line(tmp_path, capsys, monkeypatch):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "build_report", broken)
    assert cli.main(["build", str(fixture.path)]) == 1
    assert capsys.readouterr().err == "fail  unexpected error: RuntimeError: boom\n"



def _with_listed(tmp_path, extra: dict[str, bytes], *, targets: dict[str, str] | None = None, name="extra"):
    """The full fixture plus extra listed files; `targets` gives each extra file's target field."""
    fixture = make_archive(tmp_path / f"{name}-base.tar.gz", full=True)
    members = {path: data for path, data in fixture.members.items() if path != "manifest.toml"}
    members.update(extra)
    records = list(fixture.records) + [
        file_record(path, data, target=(targets or {}).get(path, ""), first_seen=NOW) for path, data in extra.items()
    ]
    members["manifest.toml"] = manifest_bytes(sorted(records, key=lambda r: r.path), kind=fixture.kind)
    return write_raw_archive(tmp_path / f"{name}.tar.gz", lambda tar: add_members(tar, members))


def test_a_folder_under_targets_with_no_target_toml_is_listed_as_other(tmp_path):
    path = "targets/old/loot/hashes.txt"
    archive = _with_listed(tmp_path, {path: b"OLD-TARGET-CANARY"}, targets={path: "old"})
    model = build_report(archive, tmp_path / "out")
    assert path in model["other"] and path not in {item["path"] for item in model["evidence"]}


def test_listed_names_with_a_backslash_or_a_control_character_are_other_and_never_read(tmp_path, monkeypatch):
    import tarfile

    odd = {
        "targets/dc01/loot/dir\\file.txt": b"BACKSLASH-CANARY",
        "targets/dc01/scans/bad\x1bname.txt": b"ESC-CANARY",
    }
    archive = _with_listed(tmp_path, odd, targets={path: "dc01" for path in odd})
    opened = []
    real = tarfile.TarFile.extractfile

    def observed(self, member):
        opened.append(member.name if isinstance(member, tarfile.TarInfo) else str(member))
        return real(self, member)

    monkeypatch.setattr(tarfile.TarFile, "extractfile", observed)
    model = build_report(archive, tmp_path / "out")
    assert set(odd) <= set(model["other"])
    assert not any(name.endswith(tuple(odd)) for name in opened)
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    # Markdown escapes the backslash; the control character is shown as ?
    assert "- targets/dc01/loot/dir\\\\file.txt\n" in text
    assert "- targets/dc01/scans/bad?name.txt\n" in text
    assert "\x1b" not in text
    for data in (path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file()):
        assert b"BACKSLASH-CANARY" not in data and b"ESC-CANARY" not in data


@pytest.mark.parametrize(
    "path",
    ["../escape.txt", "targets/dc01/scans/..\\..\\escape.txt", "/abs.txt", "C:/drive.txt"],
    ids=["parent", "backslash-parent", "absolute", "drive"],
)
def test_a_path_that_leaves_the_box_fails_and_is_named(tmp_path, path):
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    members = {p: d for p, d in base.members.items() if p != "manifest.toml"}
    members["manifest.toml"] = manifest_bytes([*base.records, file_record(path, b"x")], kind=base.kind)
    bad = write_raw_archive(tmp_path / "bad.tar.gz", lambda tar: add_members(tar, members))
    with pytest.raises(ReportError) as raised:
        build_model(bad)
    assert repr(path) in str(raised.value)


def test_a_held_back_error_names_the_location_not_the_file(tmp_path):
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    members = {p: d for p, d in base.members.items() if p != "manifest.toml"}
    records = [
        file_record("lists/passwords.txt", b"a different size") if record.path == "lists/passwords.txt" else record
        for record in base.records
    ]
    members["manifest.toml"] = manifest_bytes(records, kind=base.kind)
    bad = write_raw_archive(tmp_path / "bad.tar.gz", lambda tar: add_members(tar, members))
    with pytest.raises(ReportError) as raised:
        build_model(bad)
    assert "lists/" in str(raised.value) and "passwords.txt" not in str(raised.value)


def test_control_and_format_characters_never_reach_report_md(tmp_path):
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    selection = tmp_path / "pick.toml"
    # a TOML escape in the file, so the caption holds a real ESC and a right-to-left override
    selection.write_text(
        "schema = 1\n[[rule]]\npath = 'targets/dc01/scans/nmap.txt'\n"
        'caption = "seen \\u001b[31mred\\u202e here"\n',
        encoding="utf-8",
    )
    build_report(base.path, tmp_path / "out", selection)
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "\x1b" not in text and "\u202e" not in text
    assert "- Caption: seen ?\\[31mred? here\n" in text



@pytest.mark.parametrize(
    "path, part",
    [
        ("evidence/targets/aux/scans/nmap.txt", "aux"),
        ("evidence/targets/dc01/scans/CON.txt", "CON.txt"),
        ("evidence/targets/dc01/scans/com1", "com1"),
        ("evidence/targets/dc01/scans/report.", "report."),
        ("evidence/targets/dc01/scans/trailing ", "trailing "),
        ("evidence/targets/dc01/scans/a:b.txt", "a:b.txt"),
        ("evidence/targets/dc01/scans/what?.txt", "what?.txt"),
    ],
)
def test_names_windows_refuses_are_named(path, part):
    from pwn_report import output

    problem = output._unwritable([path], windows=True, folds_case=False)
    assert problem is not None and repr(part) in problem and path.removeprefix("evidence/") in problem
    assert output._unwritable([path], windows=False, folds_case=False) is None


def test_files_that_differ_only_in_case_are_named_together():
    from pwn_report import output

    paths = ["evidence/targets/dc01/scans/Nmap.txt", "evidence/targets/dc01/scans/nmap.txt"]
    problem = output._unwritable(paths, windows=False, folds_case=True)
    assert problem is not None
    assert "targets/dc01/scans/Nmap.txt" in problem and "targets/dc01/scans/nmap.txt" in problem
    assert "differ only in case" in problem
    assert output._unwritable(paths, windows=False, folds_case=False) is None


def test_folders_that_differ_only_in_case_are_named_together():
    from pwn_report import output

    paths = ["evidence/targets/DC01/scans/a.txt", "evidence/targets/dc01/scans/b.txt"]
    problem = output._unwritable(paths, windows=False, folds_case=True)
    assert problem is not None and "targets/DC01" in problem and "targets/dc01" in problem


def test_names_that_differ_only_in_unicode_form_are_named_together():
    from pwn_report import output

    composed, decomposed = "evidence/scans/café.txt", "evidence/scans/café.txt"
    assert output._unwritable([composed, decomposed], windows=False, folds_case=True) is not None


@pytest.mark.skipif(os.name != "nt" and sys.platform != "darwin", reason="only a case-folding file system clashes")
def test_a_case_clash_fails_before_anything_is_written(tmp_path):
    clash = {"targets/dc01/scans/Ports.txt": b"UPPER", "targets/dc01/scans/ports.txt": b"LOWER"}
    archive = _with_listed(tmp_path, clash, targets={path: "dc01" for path in clash}, name="clash")
    with pytest.raises(ReportError, match="differ only in case"):
        build_report(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()
    assert not list(tmp_path.glob(".out.tmp-*"))



def test_a_staging_copy_that_cannot_be_removed_is_named(tmp_path, monkeypatch):
    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def failing(*args, **kwargs):
        raise ReportError("checked and wrong")

    monkeypatch.setattr(output, "_validate_staging", failing)
    monkeypatch.setattr(output.shutil, "rmtree", lambda *args, **kwargs: None)
    with pytest.raises(ReportError) as raised:
        build_report(fixture.path, tmp_path / "out")
    left = list(tmp_path.glob(".out.tmp-*"))
    assert len(left) == 1
    message = str(raised.value)
    assert message.startswith("checked and wrong; ")
    assert f"a partial copy was left at {left[0]}" in message and "delete it" in message


def test_the_ok_line_survives_an_encoding_that_cannot_hold_the_path(tmp_path, monkeypatch):
    import io

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    out_dir = tmp_path / "café"
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii", newline="\n")
    monkeypatch.setattr(sys, "stdout", stream)
    assert cli.main(["build", str(fixture.path), "-o", str(out_dir)]) == 0
    stream.flush()
    line = raw.getvalue().decode("ascii")
    assert line.startswith("ok    report ") and line.endswith("caf\\xe9\n")
    assert (out_dir / "report.md").is_file()


def test_each_evidence_heading_is_its_path(tmp_path):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    model = build_report(fixture.path, tmp_path / "out")
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    scan = next(item for item in model["evidence"] if item["path"] == "targets/dc01/scans/nmap.txt")
    block = text[text.index("#### targets/dc01/scans/nmap.txt\n"):]
    assert block.split("\n")[2] == f"- ID: {scan['id'].replace('_', chr(92) + '_')}"
    assert "#### ev" not in text and "- Path: " not in text



def _entry(text: str, path: str) -> list[str]:
    """The lines of one evidence entry in report.md, from its heading to the next blank line."""
    escaped = path.replace("_", "\\_")
    start = text.index(f"#### {escaped}\n")
    return text[start:].split("\n\n", 2)[1].split("\n")


def test_each_entry_says_in_words_what_happened_to_its_file(tmp_path):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    selection = tmp_path / "pick.toml"
    selection.write_text(
        "schema = 1\n"
        "[[rule]]\npath = 'targets/dc01/loot/SAM.bak'\ninclude = true\n"
        "[[rule]]\npath = 'targets/dc01/exploits/poc.py'\ninclude = false\n",
        encoding="utf-8",
    )
    build_report(fixture.path, tmp_path / "out", selection)
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "- Decision: " not in text
    expect = {
        "targets/dc01/scans/nmap.txt": "- File: [copied](evidence/targets/dc01/scans/nmap.txt)",
        "targets/dc01/loot/SAM.bak": "- File: [copied](evidence/targets/dc01/loot/SAM.bak), as the selection asks",
        "targets/dc01/exploits/poc.py": "- File: not copied; the selection leaves it out",
        "targets/dc01/recordings/session.cast": "- File: not copied; recordings are indexed only unless a selection includes them",
        "targets/dc01/files/notes.txt": "- File: not copied; files/ is indexed only unless a selection includes it",
        "targets/dc01/upload/winpeas.exe": "- File: not copied; upload/ is indexed only unless a selection includes it",
    }
    for path, line in expect.items():
        assert line in _entry(text, path), (path, _entry(text, path))


def test_loot_left_out_by_default_says_so(tmp_path):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    build_report(fixture.path, tmp_path / "out")
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "- File: not copied; loot is indexed only unless a selection includes it" in _entry(
        text, "targets/dc01/loot/SAM.bak"
    )


def test_the_timeline_names_files_by_path_alone(tmp_path):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    build_report(fixture.path, tmp_path / "out")
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    timeline = text[text.index("## Timeline\n"):text.index("## Evidence index\n")]
    assert "File first seen: targets/dc01/scans/nmap.txt\n" in timeline
    assert "ev\\_" not in timeline



@pytest.mark.parametrize("odd", ["dir/name\nwith a break.txt", "dir/esc\x1b[31m.txt", "dir/rtl\u202e.txt"])
def test_the_fail_line_is_one_line_with_no_control_or_format_character(tmp_path, capsys, odd):
    # a listed file missing from the archive fails naming its path as listed; a crafted name must
    # not break the line in two or reach the terminal as an escape, since pwn-broker prints it
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    members = {p: d for p, d in base.members.items() if p != "manifest.toml"}
    members["manifest.toml"] = manifest_bytes([*base.records, file_record(odd, b"x")], kind=base.kind)
    bad = write_raw_archive(tmp_path / "bad.tar.gz", lambda tar: add_members(tar, members))
    assert cli.main(["build", str(bad)]) == 1
    err = capsys.readouterr().err
    assert err.startswith("fail  ") and err.count("\n") == 1 and err.endswith("\n")
    assert "\x1b" not in err and "\u202e" not in err and "?" in err



def test_an_interrupt_whose_staging_copy_cannot_be_removed_names_it(tmp_path, capsys, monkeypatch):
    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(output, "_validate_staging", interrupted)
    monkeypatch.setattr(output.shutil, "rmtree", lambda *args, **kwargs: None)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    left = list(tmp_path.glob(".out.tmp-*"))
    assert len(left) == 1
    err = capsys.readouterr().err
    assert err == f"fail  interrupted; a partial copy was left at {left[0]}: delete it, it holds copied evidence\n"



@pytest.mark.parametrize("value", ["a\x7fb", "\x00\x1f", "a b", 'q"b\\s', "café"])
def test_report_toml_strings_are_valid_toml(value):
    import tomllib

    from pwn_report import output

    assert tomllib.loads("k = " + output._toml_string(value))["k"] == value


@pytest.mark.parametrize("odd", ["a\x85b.txt", "a\x9bb.txt", "a b.txt", "a b.txt"])
def test_names_with_a_c1_control_or_a_line_separator_are_other(tmp_path, odd):
    path = f"targets/dc01/scans/{odd}"
    archive = _with_listed(tmp_path, {path: b"ODD-NAME-CANARY"}, targets={path: "dc01"})
    model = build_report(archive, tmp_path / "out")
    assert path in model["other"] and path not in {item["path"] for item in model["evidence"]}
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "- targets/dc01/scans/a?b.txt\n" in text
    for data in (f.read_bytes() for f in (tmp_path / "out").rglob("*") if f.is_file()):
        assert b"ODD-NAME-CANARY" not in data
    assert not any(odd in f.name for f in (tmp_path / "out").rglob("*"))


@pytest.mark.parametrize("odd", ["dir/sep x.txt", "dir/par x.txt", "dir/nel\x85x.txt"])
def test_a_line_separator_never_splits_the_fail_line(tmp_path, capsys, odd):
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    members = {p: d for p, d in base.members.items() if p != "manifest.toml"}
    members["manifest.toml"] = manifest_bytes([*base.records, file_record(odd, b"x")], kind=base.kind)
    bad = write_raw_archive(tmp_path / "bad.tar.gz", lambda tar: add_members(tar, members))
    assert cli.main(["build", str(bad)]) == 1
    err = capsys.readouterr().err
    assert len(err.splitlines()) == 1 and "?" in err


def test_box_toml_must_be_listed(tmp_path):
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    members = {p: d for p, d in base.members.items() if p != "manifest.toml"}
    records = [record for record in base.records if record.path != "box.toml"]
    members["manifest.toml"] = manifest_bytes(records, kind=base.kind)
    bad = write_raw_archive(tmp_path / "bad.tar.gz", lambda tar: add_members(tar, members))
    with pytest.raises(ReportError, match="box.toml is not listed in manifest.toml"):
        build_model(bad)


def test_a_tilde_cannot_strike_text_through(tmp_path):
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    selection = tmp_path / "pick.toml"
    selection.write_text("schema = 1\n[[rule]]\npath = 'targets/dc01/scans/nmap.txt'\ncaption = '~~gone~~'\n", encoding="utf-8")
    build_report(base.path, tmp_path / "out", selection)
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "- Caption: \\~\\~gone\\~\\~\n" in text


def test_a_file_and_a_folder_of_one_name_are_named_together():
    from pwn_report import output

    problem = output._unwritable(
        ["evidence/targets/dc01/scans/collide", "evidence/targets/dc01/scans/collide/sub.txt"],
        windows=False, folds_case=False,
    )  # fmt: skip
    assert problem is not None
    assert "targets/dc01/scans/collide" in problem and "targets/dc01/scans/collide/sub.txt" in problem


@pytest.mark.parametrize("value", ["a\x7fb", "a\x85b", "a b"])
def test_the_validator_refuses_what_the_reader_refuses(value):
    from pwn_report import report, validate

    assert not report.is_portable(value)
    with pytest.raises(ReportError):
        validate._path(value, "path")



@pytest.mark.parametrize("name", ["CON", "aux.report", "report.", "report ", "a:b"])
def test_a_report_folder_name_windows_refuses_is_refused_by_name(name):
    from pwn_report import output

    problem = output._unwritable_output(name, windows=True)
    assert problem is not None and repr(name) in problem and "-o" in problem
    assert output._unwritable_output(name, windows=False) is None
    assert output._unwritable_output("2026-11-14_htb_forest.finished.report", windows=True) is None


@pytest.mark.skipif(os.name != "nt", reason="Windows refuses these names")
@pytest.mark.parametrize("name", ["CON", "NUL", "report."])
def test_on_windows_such_a_folder_is_never_made(tmp_path, name):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    with pytest.raises(ReportError, match="one Windows refuses or changes; give another with -o"):
        build_report(fixture.path, tmp_path / name)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.tar.gz"]



@pytest.mark.parametrize("held", ["lists/SECRET-INNER-NAME", "targets/dc01/creds/SECRET-INNER-NAME", "tooldata/x/SECRET-INNER-NAME"])
@pytest.mark.parametrize("shape", ["link", "duplicate"])
def test_a_member_error_inside_a_held_back_place_names_the_place(tmp_path, held, shape):
    import tarfile

    base = make_archive(tmp_path / "b.tar.gz", full=True)

    def write(tar):
        add_members(tar, {p: d for p, d in base.members.items()})
        if shape == "link":
            info = tarfile.TarInfo(f"{BOX_ID}/{held}")
            info.type = tarfile.SYMTYPE
            info.linkname = "x"
            tar.addfile(info)
        else:
            for _ in range(2):
                info = tarfile.TarInfo(f"{BOX_ID}/{held}")
                info.size = 1
                import io

                tar.addfile(info, io.BytesIO(b"x"))

    bad = write_raw_archive(tmp_path / "bad.tar.gz", write)
    with pytest.raises(ReportError) as raised:
        build_model(bad)
    message = str(raised.value)
    assert "SECRET-INNER-NAME" not in message
    group = held.split("/SECRET")[0]
    group = group if group.startswith("targets/") else group.split("/")[0]
    assert group in message, message


def test_one_byte_is_one_byte(tmp_path):
    path = "targets/dc01/scans/one.txt"
    archive = _with_listed(tmp_path, {path: b"x"}, targets={path: "dc01"})
    build_report(archive, tmp_path / "out")
    text = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    entry = text[text.index("#### targets/dc01/scans/one.txt"):]
    assert "- Size: 1 byte\n" in entry.split("\n\n#### ")[0]
    assert "bytes" in text  # every other file is larger than one byte


@pytest.mark.skipif(os.name == "nt", reason="Windows ends a process on SIGTERM with no handler run")
@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP"])
def test_a_signal_to_stop_cleans_up_like_ctrl_c(tmp_path, capsys, monkeypatch, name):
    import signal
    import time

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    number = getattr(signal, name)
    before = signal.getsignal(number)

    def stopped(*args, **kwargs):
        os.kill(os.getpid(), number)
        time.sleep(5)

    monkeypatch.setattr(output, "_validate_staging", stopped)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    assert capsys.readouterr().err == "fail  interrupted; no report was written\n"
    assert not (tmp_path / "out").exists() and not list(tmp_path.glob(".out.tmp-*"))
    assert signal.getsignal(number) == before


@pytest.mark.skipif(os.name == "nt", reason="Windows gives a folder no mode bits")
def test_the_report_folder_is_its_owners_alone(tmp_path):
    # the staging folder is made 0700 and renamed into place, so the evidence is never open to others
    import stat

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    build_report(fixture.path, tmp_path / "out")
    assert stat.S_IMODE((tmp_path / "out").stat().st_mode) == 0o700


@pytest.mark.parametrize(
    "spelled",
    [
        "{box}/lists//SECRET-INNER-NAME",
        "{box}/lists/./SECRET-INNER-NAME",
        "./{box}/lists/SECRET-INNER-NAME",
        "{box}/scans/../lists/SECRET-INNER-NAME",
        "{box}/targets/dc01//creds/SECRET-INNER-NAME",
        "{box}\\tooldata\\SECRET-INNER-NAME",
        "{box}/lists/SECRET-INNER-NAME/..",
        "{box}/lists/SECRET-INNER-NAME/../../../x",
        "{box}/targets/dc01/creds/SECRET-INNER-NAME/..",
        "C:/{box}/lists/SECRET-INNER-NAME",
        "C:\\{box}\\lists\\SECRET-INNER-NAME",
        "{box}/targets/a:b/creds/SECRET-INNER-NAME",
        "{box}/LISTS/SECRET-INNER-NAME",
        "{box}/creds.toml/SECRET-INNER-NAME",
        "lists/SECRET-INNER-NAME",
        "C:lists/SECRET-INNER-NAME",
        "C:tooldata\\SECRET-INNER-NAME",
        "{box}/lists:SECRET-INNER-NAME/x",
        "{box}/creds.toml:SECRET-INNER-NAME",
    ],
)
def test_an_odd_spelling_of_a_held_back_place_is_still_named_by_the_place(tmp_path, spelled):
    # a member name is never used as a path, so these are only names; but an error about one names
    # the place it spells, never the file inside it
    import tarfile

    base = make_archive(tmp_path / "b.tar.gz", full=True)
    name = spelled.format(box=BOX_ID)

    def write(tar):
        add_members(tar, dict(base.members))
        info = tarfile.TarInfo(name)
        info.type = tarfile.SYMTYPE
        info.linkname = "x"
        tar.addfile(info)

    bad = write_raw_archive(tmp_path / "bad.tar.gz", write)
    with pytest.raises(ReportError) as raised:
        build_model(bad)
    message = str(raised.value)
    assert "SECRET-INNER-NAME" not in message, message
    assert any(place in message.casefold() for place in ("lists/", "tooldata/", "creds/", "creds.toml/")), message


def _sentinel(signum, frame) -> None:
    """A handler a test sets itself, to see that it is the one put back."""


def _stop_signals() -> list:
    import signal

    return [getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)]


@pytest.fixture
def own_handlers():
    import signal

    saved = {number: signal.getsignal(number) for number in _stop_signals()}
    for number in saved:
        signal.signal(number, _sentinel)
    yield
    for number, handler in saved.items():
        signal.signal(number, handler)


def _junk_archive(tmp_path):
    path = tmp_path / "junk.tar.gz"
    path.write_bytes(b"not an archive")
    return path


@pytest.mark.parametrize("good", [True, False], ids=["built", "failed"])
def test_the_handlers_are_put_back_as_they_were(tmp_path, own_handlers, good):
    import signal

    archive = make_archive(tmp_path / "a.tar.gz", full=True).path if good else _junk_archive(tmp_path)
    assert cli.main(["build", str(archive), "-o", str(tmp_path / "out")]) == (0 if good else 1)
    assert [signal.getsignal(number) for number in _stop_signals()] == [_sentinel] * len(_stop_signals())


@pytest.mark.parametrize("good", [True, False], ids=["built", "failed"])
def test_the_line_is_printed_with_the_handlers_put_back(tmp_path, own_handlers, monkeypatch, good):
    # a stop that lands while the line is printed meets the caller's own handler, not one that
    # raises out of main with a traceback
    import signal

    seen = []
    real = cli._say

    def say(text, stream):
        seen.append([signal.getsignal(number) for number in _stop_signals()] == [_sentinel] * len(_stop_signals()))
        real(text, stream)

    monkeypatch.setattr(cli, "_say", say)
    archive = make_archive(tmp_path / "a.tar.gz", full=True).path if good else _junk_archive(tmp_path)
    cli.main(["build", str(archive), "-o", str(tmp_path / "out")])
    assert seen == [True]


@pytest.mark.skipif(os.name == "nt", reason="Windows ends a process on SIGTERM with no handler run")
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_a_second_stop_cannot_cut_the_cleanup_short(tmp_path, capsys, monkeypatch, name):
    import shutil
    import signal
    import time

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    number = getattr(signal, name)
    real_rmtree = shutil.rmtree

    def stopped(*args, **kwargs):
        os.kill(os.getpid(), number)
        time.sleep(5)

    def rmtree(*args, **kwargs):
        os.kill(os.getpid(), number)  # pressed again, or the timeout's second SIGTERM
        return real_rmtree(*args, **kwargs)

    monkeypatch.setattr(output, "_validate_staging", stopped)
    monkeypatch.setattr(output.shutil, "rmtree", rmtree)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    assert capsys.readouterr().err == "fail  interrupted; no report was written\n"
    assert not (tmp_path / "out").exists() and not list(tmp_path.glob(".out.tmp-*"))


@pytest.mark.skipif(os.name == "nt", reason="Windows has no SIGHUP and ends a process on SIGTERM")
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_a_signal_the_caller_ignores_stays_ignored(tmp_path, capsys, monkeypatch, name):
    # nohup ignores SIGHUP, and a shell ignores SIGINT for a job it starts in the background
    import signal

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    number = getattr(signal, name)
    real = output._validate_staging

    def checked(*args, **kwargs):
        os.kill(os.getpid(), number)
        return real(*args, **kwargs)

    monkeypatch.setattr(output, "_validate_staging", checked)
    before = signal.signal(number, signal.SIG_IGN)
    try:
        assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 0
        assert signal.getsignal(number) == signal.SIG_IGN
    finally:
        signal.signal(number, before)
    assert capsys.readouterr().out == f"ok    report {tmp_path / 'out'}\n"


def test_a_stop_just_after_the_rename_still_reports_the_report(tmp_path, capsys, monkeypatch):
    import pathlib

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real = pathlib.Path.rename

    def renamed(self, target):
        real(self, target)
        raise KeyboardInterrupt  # the stop lands once the report is in place

    monkeypatch.setattr(pathlib.Path, "rename", renamed)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"ok    report {tmp_path / 'out'}\n" and captured.err == ""
    assert (tmp_path / "out" / "report.md").is_file()


@pytest.mark.parametrize(
    "row",
    [
        "lists//SECRET-INNER-NAME",
        "lists/./SECRET-INNER-NAME",
        "lists/../lists/SECRET-INNER-NAME",
        "targets/dc01/creds//SECRET-INNER-NAME",
        "tooldata/../tooldata/SECRET-INNER-NAME",
        "lists/SECRET-INNER-NAME/..",
        "/lists/SECRET-INNER-NAME",
        "C:lists/SECRET-INNER-NAME",
        # these pass as paths, and are refused as missing from the archive
        "lists\\SECRET-INNER-NAME",
        "LISTS/SECRET-INNER-NAME",
        "creds.toml/SECRET-INNER-NAME",
        "targets/dc01/creds\\SECRET-INNER-NAME",
        "lists:SECRET-INNER-NAME/x",
        "C:lists:SECRET-INNER-NAME/x",
        "creds.toml:SECRET-INNER-NAME",
    ],
)
def test_a_refused_manifest_row_in_a_held_back_place_is_named_by_the_place(tmp_path, row):
    base = make_archive(tmp_path / "b.tar.gz", full=True)
    members = {path: data for path, data in base.members.items() if path != "manifest.toml"}
    members["manifest.toml"] = manifest_bytes([*base.records, file_record(row, b"x")], kind=base.kind)
    bad = write_raw_archive(tmp_path / "bad.tar.gz", lambda tar: add_members(tar, members))
    with pytest.raises(ReportError) as raised:
        build_model(bad)
    message = str(raised.value)
    assert "SECRET-INNER-NAME" not in message, message
    assert any(place in message.casefold() for place in ("lists/", "tooldata/", "creds/", "creds.toml/")), message


def test_a_selection_file_name_with_a_line_separator_is_refused(tmp_path):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    selection = tmp_path / "pick ed.toml"
    selection.write_bytes(b"schema = 1\n")
    with pytest.raises(ReportError, match="selection filename is not portable"):
        build_model(fixture.path, selection)


def test_a_stop_while_the_handlers_are_set_is_one_line(tmp_path, capsys, monkeypatch, own_handlers):
    import signal

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real = signal.signal
    calls = []

    def setting(number, handler):
        calls.append(number)
        if len(calls) == 2:
            raise KeyboardInterrupt  # the stop lands with the first handler set, the second not yet
        return real(number, handler)

    monkeypatch.setattr(cli.signal, "signal", setting)
    try:
        status = cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")])
    except KeyboardInterrupt:
        pytest.fail("a stop while the handlers were set escaped main")
    assert status == 130
    assert capsys.readouterr().err == "fail  interrupted; no report was written\n"
    assert not (tmp_path / "out").exists() and not list(tmp_path.glob(".out.tmp-*"))
    assert [signal.getsignal(number) for number in _stop_signals()] == [_sentinel] * len(_stop_signals())


def test_a_stop_while_a_failed_build_is_cleaned_up_still_cleans_up(tmp_path, capsys, monkeypatch):
    # the build fails, and the first stop (pwn-broker's timeout, say) lands while its staging copy
    # is being removed: the removal still runs to its end
    import shutil
    import signal

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real_rmtree = shutil.rmtree

    def failed(*args, **kwargs):
        raise ReportError("staged asset evidence/x has the wrong checksum")

    def rmtree(*args, **kwargs):
        signal.raise_signal(signal.SIGINT)
        return real_rmtree(*args, **kwargs)

    monkeypatch.setattr(output, "_validate_staging", failed)
    monkeypatch.setattr(output.shutil, "rmtree", rmtree)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    assert capsys.readouterr().err == "fail  interrupted; no report was written\n"
    assert not (tmp_path / "out").exists() and not list(tmp_path.glob(".out.tmp-*"))


def test_a_stop_once_the_build_is_done_still_reports_the_report(tmp_path, capsys, monkeypatch):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real = cli._put_back

    def put_back(previous):
        real(previous)
        raise KeyboardInterrupt  # the stop lands as the handlers are put back, the report in place

    monkeypatch.setattr(cli, "_put_back", put_back)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"ok    report {tmp_path / 'out'}\n" and captured.err == ""


def test_the_target_files_together_are_capped_as_the_manifest_is(tmp_path, monkeypatch):
    # each target.toml may be 1 MiB and each address in one is kept: without a cap on all of them
    # together, a small crafted archive of many targets took gigabytes
    from fixtures import _target_toml
    from pwn_report import report

    base = make_archive(tmp_path / "base.tar.gz", full=True)
    members = {path: data for path, data in base.members.items() if path != "manifest.toml"}
    second = _target_toml().replace(b'name = "dc01"', b'name = "web01"')
    members["targets/web01/target.toml"] = second
    records = [*base.records, file_record("targets/web01/target.toml", second, target="web01")]
    members["manifest.toml"] = manifest_bytes(sorted(records, key=lambda r: r.path), kind=base.kind)
    archive = write_raw_archive(tmp_path / "two.tar.gz", lambda tar: add_members(tar, members))
    total = len(base.members["targets/dc01/target.toml"]) + len(second)
    monkeypatch.setattr(report, "MAX_TARGETS_BYTES", total)
    assert [target["name"] for target in build_model(archive)["targets"]] == ["dc01", "web01"]
    monkeypatch.setattr(report, "MAX_TARGETS_BYTES", total - 1)
    with pytest.raises(ReportError, match="target.toml files together"):
        build_model(archive)


def test_a_stop_just_after_build_report_returns_still_reports_the_report(tmp_path, capsys, monkeypatch):
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real = cli.build_report

    def built(*args, **kwargs):
        model = real(*args, **kwargs)
        raise KeyboardInterrupt  # the stop lands as build_report returns, the report in place
        return model

    monkeypatch.setattr(cli, "build_report", built)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"ok    report {tmp_path / 'out'}\n" and captured.err == ""


def test_a_stop_while_the_handlers_are_put_back_keeps_the_line_and_puts_them_all_back(
    tmp_path, capsys, monkeypatch, own_handlers
):
    # the build is stopped and its staging copy cannot be removed; a second stop that lands as the
    # caller's handlers are put back (Ctrl-C's own handler, just restored) must not hide the copy
    import signal

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def stopped(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(output, "_validate_staging", stopped)
    monkeypatch.setattr(output.shutil, "rmtree", lambda *args, **kwargs: None)
    real = signal.signal
    fired = []

    def setting(number, handler):
        previous = real(number, handler)
        if handler is _sentinel and not fired:
            fired.append(number)
            raise KeyboardInterrupt
        return previous

    monkeypatch.setattr(cli.signal, "signal", setting)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    err = capsys.readouterr().err
    assert err.startswith("fail  interrupted; a partial copy was left at ") and err.count("\n") == 1, err
    assert fired and [signal.getsignal(n) for n in _stop_signals()] == [_sentinel] * len(_stop_signals())
    for left in tmp_path.glob(".out.tmp-*"):
        import shutil

        shutil.rmtree(left)


@pytest.mark.skipif(os.name == "nt", reason="Windows has no SIGHUP")
def test_a_real_stop_while_the_handlers_are_put_back_leaves_none_ignored(tmp_path, capsys, monkeypatch, own_handlers):
    import signal

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real = signal.signal
    restored = []

    def setting(number, handler):
        previous = real(number, handler)
        if handler is _sentinel:
            restored.append(number)
            if len(restored) == 2:
                signal.raise_signal(signal.SIGHUP)  # SIGHUP still stops; two are already back
        return previous

    monkeypatch.setattr(cli.signal, "signal", setting)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 0
    assert capsys.readouterr().out == f"ok    report {tmp_path / 'out'}\n"
    assert [signal.getsignal(n) for n in _stop_signals()] == [_sentinel] * len(_stop_signals())


def test_a_handler_python_cannot_put_back_is_left_alone(tmp_path, monkeypatch, own_handlers):
    # getsignal gives None for a handler set outside Python: it could not be put back, so it is kept
    import signal

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real_get = signal.getsignal
    real_set = signal.signal
    touched = []

    def getting(number):
        return None if number == signal.SIGTERM else real_get(number)

    def setting(number, handler):
        touched.append(number)
        return real_set(number, handler)

    monkeypatch.setattr(cli.signal, "getsignal", getting)
    monkeypatch.setattr(cli.signal, "signal", setting)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 0
    assert signal.SIGTERM not in touched and signal.SIGINT in touched


@pytest.mark.parametrize("removable", [True, False], ids=["removed", "left"])
def test_a_folder_another_program_makes_at_the_output_is_not_taken_for_the_report(
    tmp_path, capsys, monkeypatch, removable
):
    # the build is stopped after something else made an empty folder where the report would go:
    # that folder is not the report, and a staging copy left behind is still named
    import shutil

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def stopped(*args, **kwargs):
        (tmp_path / "out").mkdir()
        raise KeyboardInterrupt

    monkeypatch.setattr(output, "_validate_staging", stopped)
    if not removable:
        monkeypatch.setattr(output.shutil, "rmtree", lambda *args, **kwargs: None)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    captured = capsys.readouterr()
    assert captured.out == ""
    if removable:
        assert captured.err == "fail  interrupted; no report was written\n"
    else:
        assert captured.err.startswith("fail  interrupted; a partial copy was left at "), captured.err
        monkeypatch.undo()
        for left in tmp_path.glob(".out.tmp-*"):
            shutil.rmtree(left)


def test_a_stop_while_a_failed_build_is_cleaned_up_names_a_copy_it_cannot_remove(tmp_path, capsys, monkeypatch):
    import shutil
    import signal

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def failed(*args, **kwargs):
        raise ReportError("staged asset evidence/x has the wrong checksum")

    def rmtree(*args, **kwargs):
        signal.raise_signal(signal.SIGINT)  # the first stop lands, and the folder cannot be removed

    monkeypatch.setattr(output, "_validate_staging", failed)
    monkeypatch.setattr(output.shutil, "rmtree", rmtree)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    err = capsys.readouterr().err
    assert err.startswith("fail  interrupted; a partial copy was left at ") and err.count("\n") == 1, err
    monkeypatch.undo()
    for left in tmp_path.glob(".out.tmp-*"):
        shutil.rmtree(left)


def test_a_report_another_run_puts_at_the_output_is_not_taken_for_this_one(tmp_path, capsys, monkeypatch):
    # another run wrote a whole report where this one was going: this build refuses to replace
    # it, and a stop during its cleanup must not report that other folder as written by it
    import shutil
    import signal

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real_rmtree = shutil.rmtree

    def other_run(*args, **kwargs):
        (tmp_path / "out").mkdir()
        (tmp_path / "out" / "SHA256SUMS").write_bytes(b"")
        (tmp_path / "out" / "report.toml").write_bytes(b"")

    def rmtree(*args, **kwargs):
        signal.raise_signal(signal.SIGINT)
        return real_rmtree(*args, **kwargs)

    monkeypatch.setattr(output, "_validate_staging", other_run)
    monkeypatch.setattr(output.shutil, "rmtree", rmtree)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "fail  interrupted; no report was written\n"
    assert not list(tmp_path.glob(".out.tmp-*"))


def test_a_stop_before_a_handler_is_put_back_still_puts_it_back(tmp_path, capsys, monkeypatch, own_handlers):
    # CPython mostly raises a pending stop before the call that sets the handler runs
    import signal

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real = signal.signal
    fired = []

    def setting(number, handler):
        if handler is _sentinel and not fired:
            fired.append(number)
            raise KeyboardInterrupt
        return real(number, handler)

    monkeypatch.setattr(cli.signal, "signal", setting)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 0
    assert capsys.readouterr().out == f"ok    report {tmp_path / 'out'}\n"
    assert fired and [signal.getsignal(n) for n in _stop_signals()] == [_sentinel] * len(_stop_signals())


def test_a_stop_while_whats_left_is_looked_at_still_names_the_copy(tmp_path, capsys, monkeypatch):
    # after a failure the staging folder cannot be removed, and the stop lands as the removal
    # looks at what is left: the copy is still named
    import os
    import shutil

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    real_lexists = os.path.lexists
    fired = []

    def failed(*args, **kwargs):
        raise ReportError("staged asset evidence/x has the wrong checksum")

    def lexists(path):
        if ".out.tmp-" in str(path) and not fired:
            fired.append(path)
            raise KeyboardInterrupt
        return real_lexists(path)

    monkeypatch.setattr(output, "_validate_staging", failed)
    monkeypatch.setattr(output.shutil, "rmtree", lambda *args, **kwargs: None)
    monkeypatch.setattr(output.os.path, "lexists", lexists)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    err = capsys.readouterr().err
    assert fired and err.startswith("fail  interrupted; a partial copy was left at "), err
    monkeypatch.undo()
    for left in tmp_path.glob(".out.tmp-*"):
        shutil.rmtree(left)


def test_a_folder_made_at_the_output_before_staging_is_not_taken_for_the_report(tmp_path, capsys, monkeypatch):
    # the stop lands while the model is built, before anything is staged, and something else has
    # made an empty folder at the output: it is not this build's report
    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def stopped(*args, **kwargs):
        (tmp_path / "out").mkdir()
        raise KeyboardInterrupt

    monkeypatch.setattr(output, "build_model", stopped)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "fail  interrupted; no report was written\n"


@pytest.mark.skipif(not hasattr(os, "kill") or os.name == "nt", reason="needs POSIX signals to send together")
def test_stops_that_land_together_print_one_line(tmp_path, capsys, monkeypatch):
    # SIGTERM and SIGHUP held back and let go at once: both are on their way when the first is
    # handled, and setting the other to be ignored from the handler made Python print an error
    import signal
    import time

    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    both = {signal.SIGTERM, signal.SIGHUP}

    def stopped(*args, **kwargs):
        signal.pthread_sigmask(signal.SIG_BLOCK, both)
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGHUP)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, both)
        time.sleep(5)

    monkeypatch.setattr(output, "_validate_staging", stopped)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    assert capsys.readouterr().err == "fail  interrupted; no report was written\n"
    assert not list(tmp_path.glob(".out.tmp-*"))


def test_a_stop_with_a_report_already_at_the_output_is_not_taken_for_this_one(tmp_path, capsys, monkeypatch):
    # a report from an earlier run is at the output; this build is stopped before it refuses it,
    # and that earlier report is not this build's
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "SHA256SUMS").write_bytes(b"")
    (tmp_path / "out" / "report.toml").write_bytes(b"")

    def stopped(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "build_report", stopped)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "fail  interrupted; no report was written\n"


def test_target_files_over_4_mib_together_are_refused(tmp_path):
    from fixtures import _target_toml

    base = make_archive(tmp_path / "base.tar.gz", full=True)
    members = {path: data for path, data in base.members.items() if path != "manifest.toml"}
    records = list(base.records)
    padding = b"# " + b"x" * 1_000_000 + b"\n"
    for number in range(5):
        name = f"t{number}"
        data = _target_toml().replace(b'name = "dc01"', f'name = "{name}"'.encode()) + padding
        members[f"targets/{name}/target.toml"] = data
        records.append(file_record(f"targets/{name}/target.toml", data, target=name))
    members["manifest.toml"] = manifest_bytes(sorted(records, key=lambda r: r.path), kind=base.kind)
    archive = write_raw_archive(tmp_path / "five.tar.gz", lambda tar: add_members(tar, members))
    with pytest.raises(ReportError, match="the target.toml files together exceed 4194304 bytes"):
        build_model(archive)


def test_a_report_another_run_finishes_while_the_model_is_built_is_not_taken_for_this_one(tmp_path, capsys, monkeypatch):
    # the stop lands while the model is built, before anything is staged, and since this build
    # started another run has put a whole report at the output: it is not this build's
    from pwn_report import output

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def stopped(*args, **kwargs):
        (tmp_path / "out").mkdir()
        (tmp_path / "out" / "SHA256SUMS").write_bytes(b"")
        (tmp_path / "out" / "report.toml").write_bytes(b"")
        raise KeyboardInterrupt

    monkeypatch.setattr(output, "build_model", stopped)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "fail  interrupted; no report was written\n"


def test_a_report_another_run_finishes_as_the_handlers_are_set_is_not_taken_for_this_one(tmp_path, capsys, monkeypatch):
    # the same before the build has begun: the stop lands while the handlers are being set
    fixture = make_archive(tmp_path / "a.tar.gz", full=True)

    def stopped(previous):
        (tmp_path / "out").mkdir()
        (tmp_path / "out" / "SHA256SUMS").write_bytes(b"")
        (tmp_path / "out" / "report.toml").write_bytes(b"")
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_stop_on_signals", stopped)
    assert cli.main(["build", str(fixture.path), "-o", str(tmp_path / "out")]) == 130
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "fail  interrupted; no report was written\n"


def test_build_report_says_when_its_report_is_in_place(tmp_path, monkeypatch):
    import pathlib

    fixture = make_archive(tmp_path / "a.tar.gz", full=True)
    placed = []
    build_report(fixture.path, tmp_path / "out", placed=placed)
    assert placed == [tmp_path / "out"]
    # refused, since the folder is there: nothing was put in place by this call
    again = []
    with pytest.raises(ReportError, match="already exists"):
        build_report(fixture.path, tmp_path / "out", placed=again)
    assert again == []
    # a stop that lands as the rename returns: in place, and said once
    real = pathlib.Path.rename
    stopped = []

    def renamed(self, target):
        real(self, target)
        raise KeyboardInterrupt

    monkeypatch.setattr(pathlib.Path, "rename", renamed)
    build_report(fixture.path, tmp_path / "late", placed=stopped)
    assert stopped == [tmp_path / "late"] and (tmp_path / "late" / "report.md").is_file()


def _model_of(targets: int, files: int) -> dict:
    """A valid model of this many targets, with this many files indexed under the first."""
    from fixtures import evidence_id, sha256
    from pwn_report.report import _event_key

    at = "2026-11-14T12:00:00+02:00"
    digest = sha256(b"")
    rows = [
        {
            "box_id": BOX_ID, "box": "forest", "name": name, "ips": [], "hostnames": [], "scope": "external",
            "added": at, "source": {"path": f"targets/{name}/target.toml", "sha256": digest},
        }
        for name in sorted(f"t{number}" for number in range(targets))
    ]  # fmt: skip
    evidence = [
        {
            "id": evidence_id(path, digest), "path": path, "target": "t0", "target_refs": ["t0"], "first_seen": at,
            "size": 0, "mtime": 0.0, "sha256": digest, "kind": "files",
            "output": {"copied": False, "reason": "default-exclude-files"}, "source": {"path": path, "sha256": digest},
        }
        for path in sorted(f"targets/t0/files/f{number}" for number in range(files))
    ]  # fmt: skip
    timeline = [
        {"at": at, "kind": "target_added", "target": row["name"], "source": row["source"]} for row in rows
    ] + [
        {"at": at, "kind": "file_first_seen", "evidence_id": item["id"], "source": item["source"]} for item in evidence
    ]
    timeline.sort(key=_event_key)
    return {
        "schema_version": 1, "profile": "private-technical", "status": "draft",
        "box": {
            "id": BOX_ID, "name": "forest", "platform": "htb", "os": "", "difficulty": "", "status": "active",
            "started": at, "source": {"path": "box.toml", "sha256": digest},
        },
        "source": {
            "archive": {"kind": "exported", "packed": at, "sha256": digest},
            "manifest": {"path": "manifest.toml", "sha256": digest},
        },
        "flags": [], "targets": rows, "timeline": timeline, "evidence": evidence, "findings": [], "held_back": [],
        "other": [],
    }  # fmt: skip


def test_checking_the_model_does_not_grow_with_targets_times_files():
    # each file's target references were checked against a set of every target, made again for
    # each file: 8,000 targets and 80,000 files, in an archive of 1.2 MB, took 13 seconds to check.
    # Measured in this process's own time, so another's does not count. With as many targets as
    # files, checking took nine times as long as with one target; it now takes under twice
    import time

    from pwn_report import validate_model

    def seconds(model: dict) -> float:
        start = time.process_time()
        validate_model(model)
        return time.process_time() - start

    files = 12_000
    one, many = _model_of(1, files), _model_of(files, files)
    assert seconds(many) < 4 * max(seconds(one), 0.05)
