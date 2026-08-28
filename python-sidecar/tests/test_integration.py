"""End-to-end without the C binaries: window -> stats -> findings."""
import json

from betteronion.findings import build_documents
from betteronion.sources import normalize, to_canonical_line
from betteronion.stats import compute
from betteronion.window import Window
from datetime import datetime, timezone

T0 = datetime(2026, 8, 27, 10, 0, 0, tzinfo=timezone.utc)


def test_zeek_records_flow_through_to_documents(tmp_path):
    w = Window(str(tmp_path / "w.json"), max_packets=10)
    w.reset(T0)
    for i in range(4):
        rec = {"id.orig_h": "10.0.0.99", "id.resp_h": "10.0.9.%d" % i,
               "orig_pkts": 2, "resp_pkts": 1}
        src, dst, a, b = normalize(rec)
        w.add(to_canonical_line(src, dst, a, b), a + b)

    assert w.should_flush(T0) is True

    # the matrix readback would produce this edge set
    edges = {("10.0.0.99", "10.0.9.%d" % i): 2 for i in range(4)}
    edges.update({("10.0.9.%d" % i, "10.0.0.99"): 1 for i in range(4)})

    docs = build_documents(compute(edges), "2026-08-27T10:00:00Z")

    def of_type(kind):
        return [d for d in docs if d["betteronion"]["finding_type"] == kind]

    summary = of_type("summary")[0]
    assert summary["betteronion"]["edges"] == 8
    assert summary["betteronion"]["packets"] == 12
    # the scanner reaches four peers, so it heads the fanout list
    scanner = of_type("fanout")[0]
    assert scanner["source"]["ip"] == "10.0.0.99"
    assert scanner["betteronion"]["fan_out"] == 4
