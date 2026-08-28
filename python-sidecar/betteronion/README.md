# betteronion

A stdlib-only Python package that drives CAIDA ILANDS-sensor's `json2grb`/`gbdump` from
Security Onion (Zeek `conn.log` or Suricata EVE flow records), builds GraphBLAS traffic
matrices, and logs degree statistics for downstream ingestion. Written to be self-contained
enough to drop into `ILANDS-sensor` beside its existing `python-v1`/`python-v2` directories.

## Stdlib-only constraint

Nothing outside the standard library is imported anywhere in this package. There is no
`requirements.txt` and no virtualenv is needed to run it. The only non-stdlib dependencies are
external binaries (`json2grb`, `gbdump`) invoked via `subprocess`, and the interpreter provides
everything else. This keeps the package runnable in a distroless container image that carries
no package manager, and keeps it trivial to vendor into another project without dependency
resolution.

## Module responsibilities

| Module | Responsibility |
|---|---|
| `sources.py` | Adapts a vendor flow record (Suricata EVE `flow` event or Zeek `conn.log` JSON) into the canonical `(src, dst, to_server, to_client)` shape `json2grb` expects. |
| `window.py` | Packet-budget windowing: accumulates canonical lines until a packet total is reached or a UTC day boundary passes, matching Zeek's own day-folder convention. The budget is a **ceiling** — `is_full()` is what stops the reader, so a backlog cannot land in one window. |
| `state.py` | Persistent read offsets for source files, keyed by inode (not path) so rotation doesn't cause re-reads or skips. |
| `grb.py` | Invokes `json2grb` to build a matrix from a window and `gbdump` to read one back; owns the two upstream behaviours documented below. |
| `stats.py` | Pure computation of per-host degree statistics (fan-out, fan-in, packet volume) over a matrix's edge list. No I/O. |
| `baseline.py` | Rolling per-host median/MAD baselines, persisted across windows, so a raw metric can be scored against a host's own recent history. |
| `findings.py` | Builds the ECS-shaped NDJSON documents (`summary`/`talker`/`fanout`, discriminated by `betteronion.finding_type`) and appends them to the findings log. |
| `config.py` | Defaults and the on-disk hot-reload config; only keys safe to change mid-flight are re-read every poll. |
| `cli.py` | Wires the above into the poll loop: collect new lines up to the window's budget, flush the window, convert, read back, compute, log, repeat. |

Every module is unit tested without a live `json2grb`/`gbdump` binary, with the binaries
monkeypatched out at the `subprocess` boundary. The real-binary path is exercised separately, by
building the image and running `python-sidecar/tests/verify-image.sh` against it — which now
includes a functional round-trip of a **bidirectional** fixture through the real `json2grb` and
`gbdump`. Bidirectionality is the point: one-way traffic is pre-sorted by row and never reaches
GraphBLAS's JIT-compiled kernels, so a `GRAPHBLAS_COMPACT` build (which cannot JIT inside the
compiler-less runtime) would pass a one-way fixture and fail on any real network.

`grb.convert()` and `grb.read_matrix()` share one convention: both return
`(result, reason)`/`(edges, packets, reason)` where `reason` is `None` on success and otherwise
names the actual cause, **including the failed binary's stderr**. That stderr carries
`LAGraph error: [-1001]`, the entire signature of a wrong GraphBLAS build.

Both failure paths in `cli.py` retain the window and leave the read offsets uncommitted. Window
and offsets commit together or not at all, so a failed poll re-reads the same bytes and rebuilds
the same window rather than dropping a sensor's traffic on the floor.

## Two upstream behaviours this code compensates for

1. **`json2grb -w` is a packet BUDGET, not a record count.** It accumulates records until it
   has `-w` packets, emits a matrix, and silently DISCARDS whatever remainder didn't fill the
   budget. `grb.convert()` sizes `-w` to the window's exact packet total (with `-O`) so a
   window's traffic always lands in one matrix instead of losing its tail end.

2. **`gbdump`'s trailer line has exactly three whitespace-separated fields**, the same shape as
   a real edge (`src dst weight`). A naive line-splitter parsing `gbdump` output would accept
   `total packets: N` as an edge and inflate every total by one bogus row. `grb.parse_gbdump()`
   requires the first two fields of a candidate edge to parse as valid IPv4 addresses, which the
   trailer's fields never do, so it is rejected without special-casing the trailer text itself.

## Running the tests

From the repository root:

```bash
python3 -m pytest python-sidecar -v
```

`python-sidecar/pytest.ini` points `testpaths` at `python-sidecar/tests`. The suite needs no
external services or the real `json2grb`/`gbdump` binaries: tests that exercise `grb.py`
monkeypatch `subprocess.run` at the module boundary rather than shelling out, so the full suite
runs anywhere Python 3 and `pytest` are installed, containers included.
