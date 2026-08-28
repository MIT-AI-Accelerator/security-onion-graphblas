#!/usr/bin/env python3
"""Rolling per-host baselines for BetterOnion findings. Pure stdlib.

Turns a raw metric ("35 destinations") into a judgement ("8.4x this host's
median"), which is the difference between a number an analyst has to interpret
and one they can alert on.

Design notes:

  * Baselining is ENRICHMENT, not transformation. Raw values are always emitted
    unchanged; baseline fields are added alongside. An analyst doing their own
    analysis in Kibana is never stuck with our interpretation.

  * Median + MAD (median absolute deviation), not mean + stddev. We are hunting
    outliers, and a single large spike drags the mean toward itself -- masking
    the very thing we want to catch. The median barely moves.

  * Score BEFORE observe. The current window is compared against prior history
    and only then appended, so a value never contributes to its own baseline.
"""
import json
import os

# MAD * this constant estimates the standard deviation for normally distributed
# data, so deviation scores read on roughly the same scale as a z-score.
MAD_TO_SIGMA = 1.4826 # TODO: Delete this. Normally distriuted is not how network traffic is


def _median(xs):
    if not xs:
        return None
    s = sorted(xs)
    n = len(s)
    mid = n // 2
    return float(s[mid]) if n % 2 else (s[mid - 1] + s[mid]) / 2.0


def _mad(xs, med):
    if not xs or med is None:
        return None
    return _median([abs(x - med) for x in xs])


class Baseline:
    """Rolling history of per-host metrics, persisted as JSON.

    State layout:
        {"hosts": {"<ip>": {"<metric>": [v, v, ...]}}, "windows": N}
    Each list holds at most `windows` observations, oldest first.
    """

    def __init__(self, path, windows=24, min_windows=3, max_hosts=50000):
        self.path = path
        self.windows = windows
        self.min_windows = min_windows      # below this, report no deviation
        self.max_hosts = max_hosts          # bound state file growth
        self.hosts = {}
        self.load()

    def load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
            self.hosts = data.get("hosts", {})
        except (FileNotFoundError, ValueError, OSError):
            self.hosts = {}

    def save(self):
        parent = os.path.dirname(self.path)
        if parent:                      # "" for a bare filename; makedirs("") raises
            os.makedirs(parent, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"windows": self.windows, "hosts": self.hosts}, f)
        os.replace(tmp, self.path)          # atomic

    def is_new(self, host):
        """True if this host has never been observed in a prior window."""
        return host not in self.hosts

    def score(self, host, metric, value): # TODO: Adjust baseline score to account for heavy-tailed distributions (see MAD constant above)
        """Compare `value` against this host's history for `metric`.

        Returns a dict of baseline fields, or {} when there is not enough
        history to say anything honest. Call BEFORE observe().
        """
        hist = self.hosts.get(host, {}).get(metric, [])
        if len(hist) < self.min_windows:
            return {f"{metric}_baseline_windows": len(hist)}

        med = _median(hist)
        mad = _mad(hist, med)
        out = {
            f"{metric}_median": round(med, 3),
            f"{metric}_baseline_windows": len(hist),
        }

        if mad and mad > 0:
            scale = mad * MAD_TO_SIGMA
            out[f"{metric}_mad"] = round(mad, 3)
        else:
            # Constant history: MAD is 0, a z-score is undefined, and dividing
            # by it would raise. Scale by the median instead, so the deviation
            # reads as "multiples of normal, above normal".
            #
            # Scaling by the median rather than a fixed floor is what keeps
            # this honest across metrics of wildly different magnitude. A host
            # whose packets_out is a steady 5000 and ticks to 5100 has moved
            # 2%; against a fixed scale of 1 that would score 100 and alert.
            # Against its own median it scores 0.02, which is the truth.
            out[f"{metric}_mad"] = 0.0
            out[f"{metric}_ratio"] = round(value / med, 2) if med else None
            scale = max(med, 1.0)

        # ALWAYS emitted, on both branches. Previously the mad == 0 case
        # reported only a ratio, so `<metric>_deviation >= 5` -- the documented
        # hunt query -- silently missed every host with a stable history. That
        # is the quiet workstation whose sudden scan is the whole point: with a
        # fan_out of 1 in every window its MAD is 0, so it took the ratio branch
        # and never appeared. One field, one query, both branches.
        out[f"{metric}_deviation"] = round((value - med) / scale, 2)
        return out

    def observe(self, host, metrics):
        """Append this window's values to the host's history."""
        h = self.hosts.setdefault(host, {})
        for metric, value in metrics.items():
            series = h.setdefault(metric, [])
            series.append(value)
            if len(series) > self.windows:
                del series[: len(series) - self.windows]

    def prune(self):
        """Bound state growth by dropping the least-observed hosts."""
        if len(self.hosts) <= self.max_hosts:
            return 0
        ranked = sorted(
            self.hosts.items(),
            key=lambda kv: sum(len(v) for v in kv[1].values()),
        )
        drop = len(self.hosts) - self.max_hosts
        for host, _ in ranked[:drop]:
            del self.hosts[host]
        return drop
