"""Adapters turning a vendor flow record into the canonical form json2grb parses.

Two shapes matter in practice. Security Onion's metadata engine defaults to
ZEEK, in which case Suricata runs alerts-only and emits no 'flow' events at
all, so conn.log is the only source with data. On a grid configured the other
way, Suricata EVE is. Supporting both means the sidecar needs no SO config
change either way.
"""
import json

__all__ = ["normalize", "to_canonical_line"]


def normalize(rec):
    """Reduce a flow record to (src, dst, to_server, to_client).

    Returns None for anything json2grb cannot use: non-flow events, IPv6
    (json2grb parses addresses with inet_aton), or records carrying no packets.
    """
    if rec.get("event_type") == "flow" and isinstance(rec.get("flow"), dict):
        f = rec["flow"]                                    # Suricata EVE
        src, dst = rec.get("src_ip"), rec.get("dest_ip")
        to_srv, to_cli = f.get("pkts_toserver", 0), f.get("pkts_toclient", 0)
    elif "id.orig_h" in rec:                               # Zeek conn.log, flat
        src, dst = rec.get("id.orig_h"), rec.get("id.resp_h")
        to_srv, to_cli = rec.get("orig_pkts", 0), rec.get("resp_pkts", 0)
    elif isinstance(rec.get("id"), dict):                  # Zeek, nested id
        i = rec["id"]
        src, dst = i.get("orig_h"), i.get("resp_h")
        to_srv, to_cli = rec.get("orig_pkts", 0), rec.get("resp_pkts", 0)
    else:
        return None

    if not src or not dst or ":" in str(src) or ":" in str(dst):
        return None
    try:
        to_srv, to_cli = int(to_srv or 0), int(to_cli or 0)
    except (TypeError, ValueError):
        return None
    if to_srv + to_cli <= 0:
        return None
    return src, dst, to_srv, to_cli


def to_canonical_line(src, dst, to_srv, to_cli):
    """Emit the exact JSON shape json2grb parses, whatever the source was."""
    return json.dumps({"src_ip": src, "dest_ip": dst,
                       "flow": {"pkts_toserver": to_srv, "pkts_toclient": to_cli}})
