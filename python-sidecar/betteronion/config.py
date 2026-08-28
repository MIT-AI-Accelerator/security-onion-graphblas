"""Defaults and the on-disk config.

Re-read every poll so an operator can retune a running sidecar without
restarting it. Only keys that are safe to change mid-flight are honoured:
changing a glob or a path would invalidate the saved read offsets, so those are
restart-only by design.
"""
import json

__all__ = ["DEFAULTS", "HOT_KEYS", "load"]

DEFAULTS = {
    # Sources. Suricata EVE exists when SO's mdengine is SURICATA; Zeek
    # conn.log when it is ZEEK, which is the Security Onion default.
    "eve_glob": "/nsm/suricata/eve*.json",
    "zeek_glob": "/nsm/zeek/logs/**/conn*.log",

    "outdir": "/nsm/graphblas",
    "findings": "/nsm/graphblas/findings/betteronion-findings.ndjson",
    "statedir": "/nsm/graphblas/.state",
    "config": "/nsm/graphblas/config.json",

    # Windowing. json2grb's own default subwindow is 1 << 17 packets; matching
    # it keeps matrices comparable with the rest of the ILANDS toolchain.
    "window_packets": 131072, # TODO: Should we change this from 1<<17 (131072) to a clean 100,000 packets?

    "poll_seconds": 30,
    "baseline_windows": 24,
    "top_n": 10,
}

HOT_KEYS = ("window_packets", "poll_seconds", "baseline_windows", "top_n", "findings")


def load(path):
    """Return the hot-reloadable subset of the on-disk config, or {}."""
    if not path:
        return {}
    try:
        with open(path) as f:
            cfg = json.load(f)
    except (FileNotFoundError, ValueError, OSError):
        return {}
    return {k: v for k, v in cfg.items() if k in HOT_KEYS}
