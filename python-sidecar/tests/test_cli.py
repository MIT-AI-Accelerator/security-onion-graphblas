"""Poll-loop behaviour: the packet budget is a ceiling, and failures never
throw traffic away."""
import json
import os

import pytest

import betteronion.cli as cli
from betteronion.cli import collect, run_once
from betteronion.state import OffsetStore
from betteronion.window import Window


def write_zeek(path, records):
    """records: [(dst_last_octet, orig_pkts, resp_pkts)] -> one JSON line each."""
    with open(path, "a") as f:
        for dst, a, b in records:
            f.write(json.dumps({"id.orig_h": "10.0.0.1",
                                "id.resp_h": "10.0.9.%d" % dst,
                                "orig_pkts": a, "resp_pkts": b}) + "\n")


def cfg_for(tmp_path, **over):
    c = {
        "eve_glob": "",
        "zeek_glob": str(tmp_path / "logs" / "*.log"),
        "outdir": str(tmp_path / "out"),
        "findings": str(tmp_path / "out" / "findings" / "f.ndjson"),
        "statedir": str(tmp_path / "state"),
        "config": "",
        "window_packets": 100,
        "poll_seconds": 30,
        "baseline_windows": 0,
        "top_n": 10,
    }
    c.update(over)
    return c


def source_log(tmp_path, n_records, pkts_each=10):
    d = tmp_path / "logs"
    d.mkdir(exist_ok=True)
    p = d / "conn.log"
    write_zeek(str(p), [(i % 250, pkts_each, 0) for i in range(n_records)])
    return str(p)


def fresh(tmp_path, budget=100):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    store = OffsetStore(str(state / "offsets.json"))
    window = Window(str(state / "window.json"), max_packets=budget)
    from datetime import datetime, timezone
    window.reset(datetime(2026, 8, 27, 10, 0, 0, tzinfo=timezone.utc))
    return store, window


# --- C3: window_packets is a budget, not a floor -------------------------

def test_collect_stops_at_the_packet_budget(tmp_path):
    """1000 records x 10 packets = 10000 packets available against a budget of
    100. The old reader took all 10000 into one window."""
    log = source_log(tmp_path, 1000, pkts_each=10)
    store, window = fresh(tmp_path, budget=100)

    skipped, backlog = collect([log], store, window)

    assert window.packets == 100          # exactly the budget, not 10000
    assert len(window.lines) == 10
    assert backlog is True
    assert skipped == 0


def test_offset_stops_where_reading_stopped_not_at_end_of_file(tmp_path):
    log = source_log(tmp_path, 1000, pkts_each=10)
    store, window = fresh(tmp_path, budget=100)
    collect([log], store, window)

    st = os.stat(log)
    consumed = store.offset_for(st)
    with open(log, "rb") as f:
        expected = sum(len(line) for line in f.readlines()[:10])
    assert consumed == expected
    assert consumed < st.st_size          # emphatically not the file size


def test_next_poll_resumes_exactly_where_the_last_one_stopped(tmp_path):
    log = source_log(tmp_path, 1000, pkts_each=10)
    store, window = fresh(tmp_path, budget=100)
    collect([log], store, window)
    first = list(window.lines)
    store.save()

    store2 = OffsetStore(str(tmp_path / "state" / "offsets.json"))
    _, window2 = fresh(tmp_path, budget=100)
    collect([log], store2, window2)

    assert window2.packets == 100
    assert window2.lines[0] != first[0]
    # record 11 is the first of the second window: dst octet 10
    assert json.loads(window2.lines[0])["dest_ip"] == "10.0.9.10"


def test_the_leftover_is_neither_lost_nor_double_counted(tmp_path):
    """Drain the whole file one bounded window at a time and compare against
    reading it in one go."""
    log = source_log(tmp_path, 137, pkts_each=10)      # 1370 packets, budget 100
    (tmp_path / "state").mkdir(exist_ok=True)
    store = OffsetStore(str(tmp_path / "state" / "offsets.json"))

    drained, windows = [], 0
    for _ in range(100):
        _, window = fresh(tmp_path, budget=100)
        window.lines, window.packets = [], 0
        _, backlog = collect([log], store, window)
        if not window.lines:
            break
        assert window.packets <= 100 + 10             # never runs away
        windows += 1
        drained.extend(window.lines)

    assert windows == 14                              # 13 full + a 7-record tail
    # the whole file came through, in order, exactly once
    with open(log) as f:
        expected = [json.dumps({"src_ip": r["id.orig_h"], "dest_ip": r["id.resp_h"],
                                "flow": {"pkts_toserver": r["orig_pkts"],
                                         "pkts_toclient": r["resp_pkts"]}})
                    for r in (json.loads(l) for l in f)]
    assert drained == expected
    assert sum(json.loads(s)["flow"]["pkts_toserver"] for s in drained) == 1370


def test_a_line_is_never_split_across_two_windows(tmp_path):
    log = source_log(tmp_path, 50, pkts_each=10)
    store, window = fresh(tmp_path, budget=95)     # budget lands mid-record
    collect([log], store, window)
    # 10 records = 100 packets crosses 95; the tenth record is whole and counted
    assert window.packets == 100
    for line in window.lines:
        json.loads(line)                            # every line parses
    store.save()

    store2 = OffsetStore(str(tmp_path / "state" / "offsets.json"))
    _, window2 = fresh(tmp_path, budget=95)
    collect([log], store2, window2)
    for line in window2.lines:
        json.loads(line)                            # and so does the resume


# --- M1: the recorded offset is exactly the bytes consumed ---------------

def test_offset_is_exact_for_a_non_utf8_byte(tmp_path):
    """A stray non-UTF-8 byte must not inflate the recorded offset. The old
    text-mode reader decoded it to U+FFFD (replacement character) and then
    re-encoded that to 3 bytes when advancing the offset, running the offset
    ahead of the real byte count."""
    d = tmp_path / "logs"
    d.mkdir()
    p = d / "conn.log"
    good = json.dumps({"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.9.1",
                       "orig_pkts": 1, "resp_pkts": 1}).encode("utf-8")
    # a lone invalid UTF-8 continuation byte, standing in for a corrupt line
    bad_line = b"\xff not valid utf-8\n"
    raw = good + b"\n" + bad_line
    with open(p, "wb") as f:
        f.write(raw)

    store, window = fresh(tmp_path, budget=100000)
    collect([str(p)], store, window)

    consumed = store.offset_for(os.stat(str(p)))
    assert consumed == len(raw)             # exactly the bytes on disk

    # and the file being finished (not growing) does not look truncated: a
    # second poll must not re-read from zero and double count.
    store.save()
    store2 = OffsetStore(str(tmp_path / "state" / "offsets.json"))
    _, window2 = fresh(tmp_path, budget=100000)
    skipped2, _ = collect([str(p)], store2, window2)
    assert window2.packets == 0
    assert skipped2 == 0


def test_offset_is_exact_for_crlf_terminated_lines(tmp_path):
    """CRLF line endings must not shrink the recorded offset. Universal
    newline translation in the old text-mode reader ate the \\r before the
    offset was computed from the re-encoded string, running the offset behind
    by one byte per line and causing a resume to re-read an ever-growing
    tail."""
    d = tmp_path / "logs"
    d.mkdir()
    p = d / "conn.log"
    records = [json.dumps({"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.9.%d" % i,
                           "orig_pkts": 1, "resp_pkts": 1}).encode("utf-8")
               for i in range(5)]
    raw = b"".join(r + b"\r\n" for r in records)
    with open(p, "wb") as f:
        f.write(raw)

    store, window = fresh(tmp_path, budget=100000)
    collect([str(p)], store, window)

    consumed = store.offset_for(os.stat(str(p)))
    assert consumed == len(raw)             # exactly the bytes on disk, CRs included
    assert window.packets == 10             # all 5 records parsed despite the \r
    for line in window.lines:
        json.loads(line)                    # no stray \r leaked into a canonical line


def test_a_second_file_is_left_untouched_when_the_budget_is_already_met(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    a, b = str(d / "a.log"), str(d / "b.log")
    write_zeek(a, [(1, 200, 0)])
    write_zeek(b, [(2, 5, 0)])
    store, window = fresh(tmp_path, budget=100)

    collect([str(d / "*.log")], store, window)

    assert window.packets == 200                    # a.log alone filled it
    assert store.offset_for(os.stat(b)) == 0        # b.log not read at all
    assert len(window.lines) == 1


def test_run_once_produces_a_bounded_window_from_a_huge_backlog(tmp_path, monkeypatch):
    """The restart hazard end to end: a backlog far bigger than the budget must
    still convert one budget-sized window."""
    source_log(tmp_path, 2000, pkts_each=10)        # 20000 packets waiting
    cfg = cfg_for(tmp_path, window_packets=100)
    seen = {}

    def fake_convert(lines, packets, outdir, workdir):
        seen["lines"], seen["packets"] = list(lines), packets
        return os.path.join(outdir, "m.tar"), None

    monkeypatch.setattr(cli, "convert", fake_convert)
    monkeypatch.setattr(cli, "read_matrix",
                        lambda dest, wd: ({("10.0.0.1", "10.0.9.1"): 100}, 100, None))

    status = {}
    assert run_once(cfg, status) == 0
    assert seen["packets"] == 100
    assert len(seen["lines"]) == 10
    assert status["backlog"] is True


# --- C1: a broken gbdump must not destroy the window ---------------------

def test_readback_failure_retains_the_window_and_does_not_advance_offsets(
        tmp_path, monkeypatch):
    log = source_log(tmp_path, 12, pkts_each=10)    # 120 packets, budget 100
    cfg = cfg_for(tmp_path, window_packets=100)

    monkeypatch.setattr(cli, "convert",
                        lambda lines, packets, outdir, workdir:
                        (os.path.join(outdir, "m.tar"), None))
    monkeypatch.setattr(cli, "read_matrix", lambda dest, wd:
                        (None, 0, "gbdump binary is missing or not executable"))

    assert run_once(cfg, {}) == 1

    # The window and the offsets commit together or not at all, so "retained"
    # means neither moved: the committed offset is still zero and the same
    # bytes are still pending. The old code reset the window AND saved the
    # advanced offsets, which deleted the traffic in both places at once.
    store = OffsetStore(str(tmp_path / "state" / "offsets.json"))
    assert store.offset_for(os.stat(log)) == 0
    assert not os.path.exists(cfg["findings"])

    # prove it by letting the next poll succeed: the same 100 packets convert
    seen = {}
    monkeypatch.setattr(cli, "read_matrix", lambda dest, wd:
                        ({("10.0.0.1", "10.0.9.1"): 100}, 100, None))
    monkeypatch.setattr(cli, "convert",
                        lambda lines, packets, outdir, workdir:
                        (seen.update(packets=packets, lines=list(lines))
                         or (os.path.join(outdir, "m.tar"), None)))
    assert run_once(cfg, {}) == 0
    assert seen["packets"] == 100
    assert len(seen["lines"]) == 10


def test_readback_failure_logs_the_reason(tmp_path, monkeypatch, capsys):
    source_log(tmp_path, 12, pkts_each=10)
    cfg = cfg_for(tmp_path, window_packets=100)
    monkeypatch.setattr(cli, "convert",
                        lambda lines, packets, outdir, workdir:
                        (os.path.join(outdir, "m.tar"), None))
    monkeypatch.setattr(cli, "read_matrix", lambda dest, wd:
                        (None, 0, "gbdump exited 1: LAGraph error: [-1001]"))

    run_once(cfg, {})

    out = capsys.readouterr().out
    assert "LAGraph error: [-1001]" in out
    assert "window retained" in out


def test_repeated_readback_failures_do_not_grow_the_window_without_bound(
        tmp_path, monkeypatch):
    """C1 retains the window; C3 stops collection at the budget. Together they
    must not turn a broken gbdump into unbounded memory growth."""
    log = source_log(tmp_path, 2000, pkts_each=10)
    cfg = cfg_for(tmp_path, window_packets=100)
    offered = []
    monkeypatch.setattr(cli, "convert",
                        lambda lines, packets, outdir, workdir:
                        (offered.append(packets)
                         or (os.path.join(outdir, "m.tar"), None)))
    monkeypatch.setattr(cli, "read_matrix", lambda dest, wd: (None, 0, "broken"))

    for _ in range(5):
        run_once(cfg, {})

    assert offered == [100] * 5            # never accumulates past the budget
    store = OffsetStore(str(tmp_path / "state" / "offsets.json"))
    assert store.offset_for(os.stat(log)) == 0


def test_conversion_failure_still_retains_the_window(tmp_path, monkeypatch):
    log = source_log(tmp_path, 12, pkts_each=10)
    cfg = cfg_for(tmp_path, window_packets=100)
    monkeypatch.setattr(cli, "convert", lambda lines, packets, outdir, workdir:
                        (None, "json2grb exited 1: LAGraph error: [-1001]"))

    assert run_once(cfg, {}) == 1

    store = OffsetStore(str(tmp_path / "state" / "offsets.json"))
    assert store.offset_for(os.stat(log)) == 0
    assert not os.path.exists(cfg["findings"])


# --- the successful path still works -------------------------------------

def test_successful_flush_resets_the_window_and_commits_offsets(tmp_path, monkeypatch):
    log = source_log(tmp_path, 10, pkts_each=10)
    cfg = cfg_for(tmp_path, window_packets=100)
    monkeypatch.setattr(cli, "convert", lambda lines, packets, outdir, workdir:
                        (os.path.join(outdir, "m.tar"), None))
    monkeypatch.setattr(cli, "read_matrix", lambda dest, wd:
                        ({("10.0.0.1", "10.0.9.1"): 100}, 100, None))

    assert run_once(cfg, {}) == 0

    w = Window(str(tmp_path / "state" / "window.json"), max_packets=100)
    assert w.packets == 0 and w.lines == []
    store = OffsetStore(str(tmp_path / "state" / "offsets.json"))
    assert store.offset_for(os.stat(log)) == os.stat(log).st_size
    assert os.path.exists(cfg["findings"])


# --- I10: --flush-now, the validation affordance -------------------------

def test_below_budget_does_not_convert_without_flush_now(tmp_path, monkeypatch):
    source_log(tmp_path, 2, pkts_each=10)           # 20 packets, budget 100
    cfg = cfg_for(tmp_path, window_packets=100)
    called = []
    monkeypatch.setattr(cli, "convert", lambda *a: called.append(a) or (None, "x"))

    assert run_once(cfg, {}) == 0
    assert called == []


def test_flush_now_converts_a_window_below_the_budget(tmp_path, monkeypatch):
    source_log(tmp_path, 2, pkts_each=10)
    cfg = cfg_for(tmp_path, window_packets=100, flush_now=True)
    monkeypatch.setattr(cli, "convert", lambda lines, packets, outdir, workdir:
                        (os.path.join(outdir, "m.tar"), None))
    monkeypatch.setattr(cli, "read_matrix", lambda dest, wd:
                        ({("10.0.0.1", "10.0.9.1"): 20}, 20, None))

    assert run_once(cfg, {}) == 0
    assert os.path.exists(cfg["findings"])


def test_flush_now_on_an_empty_window_converts_nothing(tmp_path, monkeypatch):
    (tmp_path / "logs").mkdir()
    cfg = cfg_for(tmp_path, window_packets=100, flush_now=True)
    called = []
    monkeypatch.setattr(cli, "convert", lambda *a: called.append(a) or (None, "x"))

    assert run_once(cfg, {}) == 0
    assert called == []


def test_flush_now_is_a_real_cli_flag(tmp_path, monkeypatch):
    """`--interval` was documented long after it stopped existing; make the
    validation flag's spelling a test, not a docs claim."""
    seen = {}
    monkeypatch.setattr(cli, "run_once", lambda cfg, *a: seen.update(cfg) or 0)
    cli.main(["--once", "--flush-now", "--statedir", str(tmp_path)])
    assert seen["flush_now"] is True


def test_poll_seconds_is_the_flag_name_the_docs_must_use(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_once", lambda cfg, *a: 0)
    assert cli.main(["--once", "--poll-seconds", "300"]) == 0
    with pytest.raises(SystemExit):
        cli.main(["--once", "--interval", "300"])


# --- main()'s backlog drain ----------------------------------------------

def test_main_polls_again_immediately_while_a_backlog_remains(monkeypatch):
    calls = []

    def fake_run_once(cfg, status=None):
        calls.append("poll")
        if status is not None:
            status["backlog"] = len(calls) < 3
        return 0

    def fake_sleep(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_once", fake_run_once)
    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    with pytest.raises(KeyboardInterrupt):
        cli.main([])
    assert len(calls) == 3          # two drained without sleeping, then slept


def test_main_backs_off_when_the_poll_failed_even_with_a_backlog(monkeypatch):
    """A permanently broken json2grb must not be retried flat out."""
    calls = []

    def fake_run_once(cfg, status=None):
        calls.append("poll")
        if status is not None:
            status["backlog"] = True
        return 1

    monkeypatch.setattr(cli, "run_once", fake_run_once)
    monkeypatch.setattr(cli.time, "sleep",
                        lambda _: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        cli.main([])
    assert len(calls) == 1
