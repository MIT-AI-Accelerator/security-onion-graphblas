from datetime import datetime, timezone

from betteronion.window import Window

T0 = datetime(2026, 8, 27, 10, 0, 0, tzinfo=timezone.utc)
NEXT_DAY = datetime(2026, 8, 28, 0, 0, 1, tzinfo=timezone.utc)


def test_does_not_flush_below_the_packet_budget(tmp_path):
    w = Window(str(tmp_path / "w.json"), max_packets=100)
    w.reset(T0)
    w.add("line", 99)
    assert w.should_flush(T0) is False


def test_flushes_at_the_packet_budget(tmp_path):
    w = Window(str(tmp_path / "w.json"), max_packets=100)
    w.reset(T0)
    w.add("line", 100)
    assert w.should_flush(T0) is True


def test_flushes_on_utc_day_rollover_even_when_nearly_empty(tmp_path):
    """A quiet sensor would otherwise never reach the budget and never emit."""
    w = Window(str(tmp_path / "w.json"), max_packets=1_000_000)
    w.reset(T0)
    w.add("line", 1)
    assert w.should_flush(T0) is False
    assert w.should_flush(NEXT_DAY) is True


def test_empty_window_does_not_flush_on_rollover(tmp_path):
    w = Window(str(tmp_path / "w.json"), max_packets=100)
    w.reset(T0)
    assert w.should_flush(NEXT_DAY) is False


def test_survives_restart(tmp_path):
    p = str(tmp_path / "w.json")
    w = Window(p, max_packets=100)
    w.reset(T0)
    w.add("a", 10)
    w.save()

    reopened = Window(p, max_packets=100)
    assert reopened.packets == 10
    assert reopened.lines == ["a"]
    assert reopened.day == "2026-08-27"


def test_reset_clears_lines_and_sets_the_new_day(tmp_path):
    w = Window(str(tmp_path / "w.json"), max_packets=100)
    w.reset(T0)
    w.add("a", 10)
    w.reset(NEXT_DAY)
    assert w.lines == [] and w.packets == 0 and w.day == "2026-08-28"


def test_bare_filename_window_path_needs_no_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    w = Window("w.json", max_packets=100)
    w.reset(T0)
    w.add("a", 5)
    w.save()
    assert Window("w.json", max_packets=100).packets == 5


def test_is_full_is_the_ceiling_collection_stops_at(tmp_path):
    w = Window(str(tmp_path / "w.json"), max_packets=100)
    w.reset(T0)
    w.add("a", 99)
    assert w.is_full() is False
    w.add("b", 1)
    assert w.is_full() is True


def test_a_zero_budget_disables_the_ceiling(tmp_path):
    """The deliberate escape hatch: no ceiling, one matrix per poll."""
    w = Window(str(tmp_path / "w.json"), max_packets=0)
    w.reset(T0)
    w.add("a", 1)
    assert w.is_full() is False
    assert w.should_flush(T0) is True
