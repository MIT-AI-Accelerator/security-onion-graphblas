"""Poll sources, accumulate a packet window, convert, read back, and log stats."""
import argparse
import glob
import json
import os
import sys
import time
from datetime import datetime, timezone

from . import config as cfgmod
from .baseline import Baseline
from .findings import append, build_documents
from .grb import convert, read_matrix
from .sources import normalize, to_canonical_line
from .state import OffsetStore
from .stats import compute
from .window import Window


def log(msg):
    print("[betteronion] %s" % msg, flush=True)


def collect(globs, store, window):
    """Read new lines into the window, stopping at the window's packet budget.

    Returns (skipped, budget_reached).

    The budget is a CEILING. Reading every available byte first and consulting
    should_flush() afterwards made the real window
    max(window_packets, one poll interval of traffic) -- 16.8x the budget on a
    measured run, and on a busy sensor simply the poll interval, i.e. the
    time-based batching the packet budget exists to replace.

    Stopping mid-file is only safe because the recorded offset is the byte
    position AFTER the last line actually consumed, never the file size: the
    offset advances as each line is read and the budget is checked after the
    add, so the line that tipped the window over is counted exactly once and
    the next poll resumes on the following line. Files not reached before the
    budget ran out keep their previous offsets and are picked up next poll.
    """
    skipped = 0
    paths = []
    for g in globs:
        if g:
            paths.extend(glob.glob(g, recursive=True))
    for path in sorted(set(paths)):
        if window.is_full():
            return skipped, True       # untouched files keep their offsets
        if not os.path.isfile(path):
            continue
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue
        offset = store.offset_for(st)
        if st.st_size == offset:
            store.record(st, path, offset)
            continue
        # Binary mode: the offset must be the exact count of bytes read, and
        # decoding a text-mode line back to bytes to advance the offset is
        # only exact for LF-terminated UTF-8. A non-UTF-8 byte decodes to
        # U+FFFD, which re-encodes to 3 bytes and runs the offset AHEAD of the
        # file -- fine while the file keeps growing, but if it stops, the next
        # poll sees st_size < offset, treats that as truncation, and re-reads
        # (and double-counts) the whole file. Universal-newline translation of
        # CRLF eats one byte per line and runs the offset BEHIND, so a resume
        # re-reads an ever-growing tail. Reading bytes and measuring len()
        # directly on what was actually read sidesteps both.
        with open(path, "rb") as f:
            f.seek(offset)
            for raw in f:
                if not raw.endswith(b"\n"):
                    break              # partial trailing line; re-read next poll
                offset += len(raw)
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    skipped += 1
                    continue
                norm = normalize(rec)
                if norm is None:
                    skipped += 1
                    continue
                src, dst, a, b = norm
                window.add(to_canonical_line(src, dst, a, b), a + b)
                if window.is_full():
                    # `offset` already includes this line, so it is neither
                    # re-read nor split when the next poll resumes here.
                    store.record(st, path, offset)
                    return skipped, True
        store.record(st, path, offset)
    return skipped, window.is_full()


def run_once(cfg, status=None):
    """One poll. Returns a process exit code.

    `status` is an optional dict the caller can read afterwards; it gets
    "backlog": True when collection stopped at the packet budget with source
    data still unread, which is how main() knows to poll again immediately
    instead of sleeping through a backlog.
    """
    now = datetime.now(timezone.utc)
    store = OffsetStore(os.path.join(cfg["statedir"], "offsets.json"))
    window = Window(os.path.join(cfg["statedir"], "window.json"),
                    max_packets=cfg["window_packets"])
    if window.day is None:
        window.reset(now)

    skipped, backlog = collect([cfg["eve_glob"], cfg["zeek_glob"]], store, window)
    if status is not None:
        status["backlog"] = backlog

    # --flush-now converts whatever accumulated, budget or no budget. It exists
    # so validating the pipeline on a quiet or lab sensor does not depend on
    # the box happening to produce 131072 packets during one poll.
    forced = bool(cfg.get("flush_now")) and bool(window.lines)
    if not (forced or window.should_flush(now)):
        window.save()
        store.save()
        log("window %d/%d packets (skipped %d)"
            % (window.packets, cfg["window_packets"], skipped))
        return 0

    dest, reason = convert(window.lines, window.packets, cfg["outdir"], cfg["statedir"])
    if dest is None:
        log("ERROR: conversion failed (%s); window retained and offsets not advanced"
            % reason)
        return 1

    edges, packets, reason = read_matrix(dest, cfg["statedir"])
    if edges is None:
        # Same posture as the conversion failure above, and for the same
        # reason: a readback failure is usually a broken gbdump -- a container
        # BUILD problem, which read_matrix() names explicitly -- and resetting
        # the window plus committing the advanced offsets on that would delete
        # every packet in the window and every packet still queued behind it,
        # then settle into healthy-looking "window 0/N packets" lines while the
        # sensor's traffic went to /dev/null. The tar is deliberately left in
        # place: it may be a perfectly good matrix that only gbdump cannot
        # read, and it is a deliverable in its own right.
        log("ERROR: matrix readback failed for %s (%s); "
            "window retained and offsets not advanced" % (dest, reason))
        return 1

    bl = None
    if cfg["baseline_windows"] > 0:
        bl = Baseline(os.path.join(cfg["statedir"], "baseline.json"),
                      windows=cfg["baseline_windows"])
    ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    stats = compute(edges)
    n = append(cfg["findings"], build_documents(stats, ts, cfg["top_n"], bl))
    if bl:
        for ip, m in stats["hosts"].items():
            bl.observe(ip, m)
        bl.prune()
        bl.save()

    window.reset(now)
    window.save()
    store.save()
    log("%s: %d edges / %d packets -> %d documents"
        % (os.path.basename(dest), len(edges), packets, n))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for key, val in cfgmod.DEFAULTS.items():
        p.add_argument("--" + key.replace("_", "-"), default=val,
                       type=type(val) if isinstance(val, int) else str)
    p.add_argument("--once", action="store_true", help="single poll, then exit")
    p.add_argument("--flush-now", action="store_true",
                   help="convert whatever the window holds at the end of this "
                        "poll even if it is below --window-packets; intended "
                        "for validating the pipeline with --once on a quiet "
                        "sensor, not for steady-state running")
    args = vars(p.parse_args(argv))
    cfg = {k.replace("-", "_"): v for k, v in args.items()}

    if cfg.pop("once"):
        cfg.update(cfgmod.load(cfg["config"]))
        return run_once(cfg)

    log("polling every %ds, window %d packets -> %s"
        % (cfg["poll_seconds"], cfg["window_packets"], cfg["outdir"]))
    while True:
        cfg.update(cfgmod.load(cfg["config"]))
        status = {}
        try:
            rc = run_once(cfg, status)
        except Exception as e:                       # keep the sidecar alive
            log("error: %s" % e)
            rc = 1
        # Collection now stops at the budget, so a backlog (a restart after an
        # outage, a busy burst) needs more than one poll to drain. Poll again
        # straight away rather than leaving it to fall further behind, one
        # window per poll_seconds. This cannot spin: "backlog" is only set when
        # a full budget was actually consumed and its offsets committed, and rc
        # must be 0, so a broken json2grb/gbdump still backs off to the normal
        # poll interval instead of retrying flat out.
        if rc == 0 and status.get("backlog"):
            continue
        time.sleep(cfg["poll_seconds"])


if __name__ == "__main__":
    sys.exit(main())
