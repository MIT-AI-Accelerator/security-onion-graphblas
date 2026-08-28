from betteronion.stats import compute

# one scanner touching three hosts, plus one reply
EDGES = {
    ("10.0.0.99", "10.0.9.1"): 2,
    ("10.0.0.99", "10.0.9.2"): 2,
    ("10.0.0.99", "10.0.9.3"): 2,
    ("10.0.9.1", "10.0.0.99"): 1,
}


def test_summary_counts():
    s = compute(EDGES)["summary"]
    assert s["edges"] == 4
    assert s["packets"] == 7
    assert s["hosts"] == 4          # .99 plus three peers


def test_fan_out_counts_distinct_destinations_not_packets():
    hosts = compute(EDGES)["hosts"]
    assert hosts["10.0.0.99"]["fan_out"] == 3
    assert hosts["10.0.0.99"]["packets_out"] == 6


def test_fan_in_counts_distinct_sources():
    hosts = compute(EDGES)["hosts"]
    assert hosts["10.0.0.99"]["fan_in"] == 1
    assert hosts["10.0.9.1"]["fan_in"] == 1


def test_host_with_no_outbound_has_zero_fan_out():
    hosts = compute(EDGES)["hosts"]
    assert hosts["10.0.9.2"]["fan_out"] == 0
    assert hosts["10.0.9.2"]["packets_in"] == 2


def test_empty_edges():
    r = compute({})
    assert r["summary"] == {"edges": 0, "packets": 0, "hosts": 0}
    assert r["hosts"] == {}
