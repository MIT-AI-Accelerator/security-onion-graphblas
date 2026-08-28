from betteronion.baseline import Baseline


def test_no_deviation_until_min_windows(tmp_path):
    bl = Baseline(str(tmp_path / "b.json"), windows=24, min_windows=3)
    bl.observe("10.0.0.1", {"fan_out": 3})
    assert "fan_out_deviation" not in bl.score("10.0.0.1", "fan_out", 50)


def test_spike_scores_high_against_a_steady_history(tmp_path):
    bl = Baseline(str(tmp_path / "b.json"), windows=24, min_windows=3)
    for _ in range(10):
        bl.observe("10.0.0.1", {"fan_out": 3})
    out = bl.score("10.0.0.1", "fan_out", 60)
    assert out["fan_out_median"] == 3
    assert out["fan_out_ratio"] == 20.0      # MAD is 0, so a ratio is reported


def test_quiet_host_that_suddenly_scans_is_visible_to_the_deviation_query(tmp_path):
    """The regression this field unification exists for.

    A workstation talking to exactly one peer every window has a MAD of 0, so
    it used to take the ratio branch and emit no `_deviation` at all -- meaning
    the documented hunt query `betteronion.fan_out_deviation >= 5` never matched the
    single most suspicious host in the data.
    """
    bl = Baseline(str(tmp_path / "b.json"), windows=24, min_windows=3)
    for _ in range(24):
        bl.observe("10.0.0.50", {"fan_out": 1})
    out = bl.score("10.0.0.50", "fan_out", 500)

    assert out["fan_out_mad"] == 0.0                 # constant history
    assert out["fan_out_deviation"] >= 5             # and still caught
    assert out["fan_out_deviation"] == 499.0         # (500 - 1) / max(median, 1)


def test_deviation_is_emitted_on_both_branches(tmp_path):
    """One query must catch a steady host and a spiky one alike."""
    bl = Baseline(str(tmp_path / "b.json"), windows=24, min_windows=3)
    for _ in range(24):
        bl.observe("10.0.0.50", {"fan_out": 1})              # MAD == 0
    for v in [3, 4, 3, 5, 4, 3, 60, 4, 3, 5, 4, 3]:
        bl.observe("10.0.0.99", {"fan_out": v})              # MAD > 0

    for host in ("10.0.0.50", "10.0.0.99"):
        assert "fan_out_deviation" in bl.score(host, "fan_out", 500)


def test_mad_branch_scores_are_unchanged_by_the_unification(tmp_path):
    """Hosts with real spread keep their existing robust z-score exactly, so
    documents already in Elasticsearch stay comparable with new ones."""
    bl = Baseline(str(tmp_path / "b.json"), windows=24, min_windows=3)
    for v in [3, 4, 3, 5, 4, 3, 60, 4, 3, 5, 4, 3]:
        bl.observe("10.0.0.99", {"fan_out": v})
    out = bl.score("10.0.0.99", "fan_out", 500)

    med, mad = out["fan_out_median"], out["fan_out_mad"]
    assert mad > 0
    assert out["fan_out_deviation"] == round((500 - med) / (mad * 1.4826), 2)


def test_constant_high_volume_metric_is_scaled_by_its_own_median(tmp_path):
    """A fixed fallback scale would misfire on volume metrics.

    A host holding a steady 5000 packets_out that ticks to 5100 has moved 2%.
    Dividing by a fixed scale of 1 would score that 100 and alert; scaling by
    the host's own median scores it 0.02.
    """
    bl = Baseline(str(tmp_path / "b.json"), windows=24, min_windows=3)
    for _ in range(24):
        bl.observe("10.0.0.7", {"packets_out": 5000})

    assert bl.score("10.0.0.7", "packets_out", 5100)["packets_out_deviation"] == 0.02
    # ...while a genuine order-of-magnitude jump still scores high
    assert bl.score("10.0.0.7", "packets_out", 50000)["packets_out_deviation"] == 9.0


def test_zero_median_does_not_divide_by_zero(tmp_path):
    """A host that has only ever received traffic has a fan_out median of 0."""
    bl = Baseline(str(tmp_path / "b.json"), windows=24, min_windows=3)
    for _ in range(24):
        bl.observe("10.0.0.8", {"fan_out": 0})
    out = bl.score("10.0.0.8", "fan_out", 300)

    assert out["fan_out_ratio"] is None              # undefined against a 0 median
    assert out["fan_out_deviation"] == 300.0         # but the deviation still lands


def test_new_host_detection(tmp_path):
    bl = Baseline(str(tmp_path / "b.json"), windows=24)
    assert bl.is_new("10.0.0.1") is True
    bl.observe("10.0.0.1", {"fan_out": 1})
    assert bl.is_new("10.0.0.1") is False


def test_bare_filename_baseline_path_needs_no_directory(tmp_path, monkeypatch):
    """os.makedirs(os.path.dirname('b.json')) is os.makedirs('') -> raise.
    This is the fourth instance of a guard swept into state.py, window.py and
    findings.py; baseline.py's save() was missed."""
    monkeypatch.chdir(tmp_path)
    bl = Baseline("b.json", windows=24)
    bl.observe("10.0.0.1", {"fan_out": 1})
    bl.save()
    reloaded = Baseline("b.json", windows=24)
    assert reloaded.is_new("10.0.0.1") is False
