import json

from betteronion.config import DEFAULTS, load


def test_missing_file_is_not_fatal(tmp_path):
    assert load(str(tmp_path / "nope.json")) == {}


def test_malformed_file_is_not_fatal(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{not json")
    assert load(str(p)) == {}


def test_only_hot_reloadable_keys_are_returned(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"window_packets": 500, "zeek_glob": "/evil/*"}))
    cfg = load(str(p))
    assert cfg["window_packets"] == 500
    assert "zeek_glob" not in cfg      # paths are restart-only


def test_defaults_include_window_packets():
    assert DEFAULTS["window_packets"] == 131072      # json2grb's own 1 << 17
