import os

from betteronion.state import OffsetStore


def _write(p, text):
    with open(p, "w") as f:
        f.write(text)
    return os.stat(p)


def test_new_file_starts_at_zero(tmp_path):
    st = _write(tmp_path / "a.log", "x\n")
    store = OffsetStore(str(tmp_path / "state.json"))
    assert store.offset_for(st) == 0


def test_offset_round_trips_through_disk(tmp_path):
    st = _write(tmp_path / "a.log", "x" * 50 + "\n")
    p = str(tmp_path / "state.json")
    store = OffsetStore(p)
    store.record(st, str(tmp_path / "a.log"), 42)
    store.save()

    reopened = OffsetStore(p)
    assert reopened.offset_for(st) == 42


def test_rename_keeps_offset_because_state_is_keyed_by_inode(tmp_path):
    """A rotated file renamed to a name that still matches the glob must not be
    re-read from zero, which is what path-keyed state would do."""
    old = tmp_path / "conn.log"
    st = _write(old, "x" * 100 + "\n")
    store = OffsetStore(str(tmp_path / "state.json"))
    store.record(st, str(old), 99)

    new = tmp_path / "conn-1.log"
    os.rename(old, new)
    assert store.offset_for(os.stat(new)) == 99


def test_truncated_file_restarts_at_zero(tmp_path):
    p = tmp_path / "a.log"
    st = _write(p, "aaaaaaaaaa\n")
    store = OffsetStore(str(tmp_path / "state.json"))
    store.record(st, str(p), 11)

    st_small = _write(p, "b\n")          # same inode, now shorter
    assert store.offset_for(st_small) == 0


def test_corrupt_state_file_is_not_fatal(tmp_path):
    p = tmp_path / "state.json"
    p.write_text("{not json")
    store = OffsetStore(str(p))
    st = _write(tmp_path / "a.log", "x\n")
    assert store.offset_for(st) == 0


def test_bare_filename_state_path_needs_no_directory(tmp_path, monkeypatch):
    """os.makedirs(os.path.dirname('offsets.json')) is os.makedirs('') -> raise."""
    monkeypatch.chdir(tmp_path)
    store = OffsetStore("offsets.json")
    st = _write(tmp_path / "a.log", "x\n")
    store.record(st, "a.log", 2)
    store.save()
    assert OffsetStore("offsets.json").offset_for(st) == 2
