import os
import tarfile

import betteronion.grb as grb
from betteronion.grb import convert, parse_gbdump, read_matrix

GBDUMP_OUTPUT = """file is 268 bytes
10.0.0.1 10.0.0.2 5
10.0.0.2 10.0.0.1 3
total packets: 8
"""


def test_parses_edges():
    edges, total = parse_gbdump(GBDUMP_OUTPUT)
    assert edges == {("10.0.0.1", "10.0.0.2"): 5, ("10.0.0.2", "10.0.0.1"): 3}


def test_totals_exclude_the_trailer():
    """gbdump's 'total packets: N' trailer has exactly three fields and would
    be counted as an edge by a naive split(), doubling every total."""
    edges, total = parse_gbdump(GBDUMP_OUTPUT)
    assert total == 8
    assert len(edges) == 2


def test_header_line_ignored():
    edges, _ = parse_gbdump(GBDUMP_OUTPUT)
    assert not any("file" in src for src, _ in edges)


def test_duplicate_edges_are_summed():
    edges, total = parse_gbdump("10.0.0.1 10.0.0.2 5\n10.0.0.1 10.0.0.2 2\n")
    assert edges == {("10.0.0.1", "10.0.0.2"): 7}
    assert total == 7


def test_empty_input():
    assert parse_gbdump("") == ({}, 0)


def _make_tar(tar_path, members):
    """members: {arcname: bytes}"""
    with tarfile.open(tar_path, "w") as tf:
        for name, data in members.items():
            path = os.path.join(os.path.dirname(tar_path), "_src_" + os.path.basename(name))
            with open(path, "wb") as f:
                f.write(data)
            tf.add(path, arcname=name)


def test_missing_gbdump_binary_is_named_as_such(tmp_path):
    """gbdump is not installed on this dev machine (only in the container
    image), so this exercises the real, unmocked FileNotFoundError path --
    the exact failure mode that hid the LAGraph build breakage last time."""
    tar_path = str(tmp_path / "matrix.tar")
    _make_tar(tar_path, {"a.grb": b"stub matrix bytes"})

    edges, total, reason = read_matrix(tar_path, str(tmp_path / "work"))

    assert edges is None
    assert total == 0
    assert reason is not None
    assert "gbdump" in reason
    assert "missing" in reason or "not executable" in reason


def test_gbdump_nonzero_exit_reports_stderr(tmp_path, monkeypatch):
    """A gbdump that runs but fails (e.g. the LAGraph build failure this
    project already hit) must surface its stderr, not just 'readback
    failed'."""
    tar_path = str(tmp_path / "matrix.tar")
    _make_tar(tar_path, {"a.grb": b"stub matrix bytes"})

    class FakeResult:
        returncode = 1
        stdout = ""
        stderr = "  LAGraph error: [-1001] out of memory  \n"

    def fake_run(cmd, capture_output=True, text=True):
        return FakeResult()

    monkeypatch.setattr(grb.subprocess, "run", fake_run)

    edges, total, reason = read_matrix(tar_path, str(tmp_path / "work"))

    assert edges is None
    assert total == 0
    assert reason is not None
    assert "LAGraph error: [-1001]" in reason
    assert "1" in reason  # exit code


def test_tar_with_no_matrix_file(tmp_path):
    tar_path = str(tmp_path / "matrix.tar")
    _make_tar(tar_path, {"readme.txt": b"not a matrix"})

    edges, total, reason = read_matrix(tar_path, str(tmp_path / "work"))

    assert edges is None
    assert total == 0
    assert reason is not None
    assert "matrix" in reason or "grb" in reason


def test_unreadable_tar(tmp_path):
    tar_path = str(tmp_path / "matrix.tar")
    with open(tar_path, "wb") as f:
        f.write(b"this is not a valid tar file at all")

    edges, total, reason = read_matrix(tar_path, str(tmp_path / "work"))

    assert edges is None
    assert total == 0
    assert reason is not None


def test_successful_readback_has_no_reason(tmp_path, monkeypatch):
    tar_path = str(tmp_path / "matrix.tar")
    _make_tar(tar_path, {"a.grb": b"stub matrix bytes"})

    class FakeResult:
        returncode = 0
        stdout = GBDUMP_OUTPUT
        stderr = ""

    monkeypatch.setattr(grb.subprocess, "run", lambda cmd, capture_output=True, text=True: FakeResult())

    edges, total, reason = read_matrix(tar_path, str(tmp_path / "work"))

    assert reason is None
    assert total == 8
    assert edges == {("10.0.0.1", "10.0.0.2"): 5, ("10.0.0.2", "10.0.0.1"): 3}


# --- convert(): same (result, reason) convention as read_matrix() ---------

LINES = ['{"src_ip":"10.0.0.1","dest_ip":"10.0.0.2",'
         '"flow":{"pkts_toserver":1,"pkts_toclient":1}}']


def test_missing_json2grb_binary_is_named_as_such(tmp_path, monkeypatch):
    """Force the FileNotFoundError path deterministically -- relying on
    json2grb being absent from PATH only works on a dev machine without the
    ILANDS toolchain installed, and fails confusingly for anyone who has it."""
    def fake_run(cmd, capture_output=True, text=True):
        raise FileNotFoundError("[Errno 2] No such file or directory: 'json2grb'")

    monkeypatch.setattr(grb.subprocess, "run", fake_run)

    dest, reason = convert(LINES, 2, str(tmp_path / "out"), str(tmp_path / "work"))

    assert dest is None
    assert "json2grb" in reason
    assert "missing" in reason or "not executable" in reason


def test_json2grb_nonzero_exit_reports_stderr(tmp_path, monkeypatch):
    """The GRAPHBLAS_COMPACT failure prints 'LAGraph error: [-1001]' on stderr
    and exits non-zero. Discarding stderr is what turned that into a
    data-dependent hunt; reporting it as 'ran but produced no matrix' also
    named the wrong failure."""
    class FakeResult:
        returncode = 2
        stdout = ""
        stderr = "  LAGraph error: [-1001] JIT compiler not available  \n"

    monkeypatch.setattr(grb.subprocess, "run",
                        lambda cmd, capture_output=True, text=True: FakeResult())

    dest, reason = convert(LINES, 2, str(tmp_path / "out"), str(tmp_path / "work"))

    assert dest is None
    assert "LAGraph error: [-1001]" in reason
    assert "2" in reason                       # exit code
    assert "produced no matrix" not in reason  # a non-zero exit is not that


def test_json2grb_exiting_zero_with_no_matrix_is_a_distinct_reason(tmp_path, monkeypatch):
    class FakeResult:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(grb.subprocess, "run",
                        lambda cmd, capture_output=True, text=True: FakeResult())

    dest, reason = convert(LINES, 2, str(tmp_path / "out"), str(tmp_path / "work"))

    assert dest is None
    assert "no matrix" in reason
    assert "exited 0" in reason


def test_successful_convert_has_no_reason(tmp_path, monkeypatch):
    stage = tmp_path / "work" / "stage"

    class FakeResult:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, capture_output=True, text=True):
        (stage / "out.tar").write_bytes(b"tar bytes")
        return FakeResult()

    monkeypatch.setattr(grb.subprocess, "run", fake_run)

    dest, reason = convert(LINES, 2, str(tmp_path / "out"), str(tmp_path / "work"))

    assert reason is None
    assert dest.endswith(".tar")
    assert os.path.basename(dest).startswith("betteronion-")
    assert os.path.exists(dest)


def test_unwritable_outdir_reports_a_move_failure_not_a_traceback(tmp_path, monkeypatch):
    """The uid-65532 volume-permission foot-gun: json2grb succeeds and writes
    a tar, but the final shutil.move into an unwritable outdir raises
    PermissionError. That must come back as a named reason, not escape as a
    bare traceback, and it must not be misreported as the missing-binary
    case since the binary ran fine."""
    outdir = tmp_path / "out"
    outdir.mkdir()
    os.chmod(str(outdir), 0o500)          # read+execute only: not writable
    stage = tmp_path / "work" / "stage"

    class FakeResult:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, capture_output=True, text=True):
        (stage / "out.tar").write_bytes(b"tar bytes")
        return FakeResult()

    monkeypatch.setattr(grb.subprocess, "run", fake_run)

    try:
        dest, reason = convert(LINES, 2, str(outdir), str(tmp_path / "work"))
    finally:
        os.chmod(str(outdir), 0o700)      # restore so tmp_path cleanup can remove it

    assert dest is None
    assert reason is not None
    assert "json2grb binary is missing" not in reason
    assert "move" in reason
