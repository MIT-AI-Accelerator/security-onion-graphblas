import json

from betteronion.findings import SCHEMA_VERSION, append, build_documents

STATS = {
    "summary": {"edges": 4, "packets": 7, "hosts": 4},
    "hosts": {
        # a scanner: three distinct peers, six packets out
        "10.0.0.99": {"packets_out": 6, "packets_in": 1, "fan_out": 3, "fan_in": 1},
        # an ordinary host: one peer each way
        "10.0.9.1": {"packets_out": 1, "packets_in": 2, "fan_out": 1, "fan_in": 1},
    },
}
TS = "2026-08-27T10:00:00Z"


def of_type(docs, kind):
    return [d for d in docs if d["betteronion"]["finding_type"] == kind]


def test_every_document_carries_schema_version_module_and_finding_type():
    for d in build_documents(STATS, TS):
        assert d["betteronion"]["schema_version"] == SCHEMA_VERSION
        assert d["event"]["module"] == "betteronion"
        assert d["betteronion"]["finding_type"] in {"summary", "talker", "fanout"}
        assert d["@timestamp"] == TS


def test_summary_document_present_exactly_once():
    summaries = of_type(build_documents(STATS, TS), "summary")
    assert len(summaries) == 1
    assert summaries[0]["betteronion"]["edges"] == 4


def test_talker_documents_split_by_role_and_use_the_matching_ecs_ip():
    talkers = of_type(build_documents(STATS, TS), "talker")
    src = [d for d in talkers if d["betteronion"]["role"] == "source"]
    dst = [d for d in talkers if d["betteronion"]["role"] == "destination"]
    # every host appears once in each direction
    assert len(src) == len(dst) == 2
    # a source talker is keyed on source.ip and must not claim destination.ip
    top_src = [d for d in src if d["source"]["ip"] == "10.0.0.99"][0]
    assert "destination" not in top_src
    assert top_src["betteronion"]["packets_out"] == 6
    assert top_src["network"]["packets"] == 6
    # a destination talker is keyed on destination.ip
    top_dst = [d for d in dst if d["destination"]["ip"] == "10.0.9.1"][0]
    assert "source" not in top_dst
    assert top_dst["betteronion"]["packets_in"] == 2


def test_fanout_document_emitted_for_the_scanner_and_suppressed_for_the_single_peer_host():
    fanouts = of_type(build_documents(STATS, TS), "fanout")
    # 10.0.0.99 has 3 peers; 10.0.9.1 has 1 and is below FANOUT_MIN_PEERS
    assert [d["source"]["ip"] for d in fanouts] == ["10.0.0.99"]
    assert fanouts[0]["betteronion"]["fan_out"] == 3


def test_low_volume_scanner_still_gets_a_fanout_document():
    """The reason the split exists: volume ranking alone would lose this host."""
    stats = {
        "summary": {"edges": 501, "packets": 1500, "hosts": 502},
        "hosts": {
            # one packet to each of 500 peers -- trivial volume, huge fan-out
            "10.0.0.5": {"packets_out": 500, "packets_in": 0,
                         "fan_out": 500, "fan_in": 0},
        },
    }
    # a backup server that dwarfs it on volume but talks to one peer
    for i in range(12):
        stats["hosts"]["10.0.1.%d" % i] = {
            "packets_out": 100000, "packets_in": 100000, "fan_out": 1, "fan_in": 1}
    docs = build_documents(stats, TS, top_n=10)
    # the scanner is outranked on volume and is absent from the talker list ...
    assert "10.0.0.5" not in [d.get("source", {}).get("ip")
                              for d in of_type(docs, "talker")]
    # ... but the fanout list ranks on its own axis and still finds it
    assert of_type(docs, "fanout")[0]["source"]["ip"] == "10.0.0.5"


def test_top_n_limits_each_list_independently():
    docs = build_documents(STATS, TS, top_n=1)
    talkers = of_type(docs, "talker")
    assert len(talkers) == 2          # one source + one destination
    assert len(of_type(docs, "fanout")) == 1


def test_append_writes_one_line_per_document(tmp_path):
    p = str(tmp_path / "f.ndjson")
    docs = build_documents(STATS, TS)
    n = append(p, docs)
    lines = open(p).read().splitlines()
    assert n == len(docs) == len(lines)
    for line in lines:
        json.loads(line)          # each line is independently parseable


def test_append_is_additive(tmp_path):
    p = str(tmp_path / "f.ndjson")
    append(p, build_documents(STATS, TS))
    append(p, build_documents(STATS, TS))
    assert len(open(p).read().splitlines()) == 2 * len(build_documents(STATS, TS))


def test_empty_findings_path_disables_findings_instead_of_raising(tmp_path):
    """`--findings ''` is the documented way to turn findings off. It used to
    raise FileNotFoundError out of os.makedirs(''), which the daemon's poll
    loop swallowed and retried forever -- never flushing the window, and
    writing one duplicate tar per poll."""
    assert append("", build_documents(STATS, TS)) == 0
    assert list(tmp_path.iterdir()) == []


def test_bare_filename_findings_path_needs_no_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    n = append("f.ndjson", build_documents(STATS, TS))
    assert n > 0
    assert len(open("f.ndjson").read().splitlines()) == n
