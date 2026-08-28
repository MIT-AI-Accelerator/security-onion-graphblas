"""Degree statistics over a traffic matrix's edge list.

Fan-out (distinct destinations) is the scanning signal; fan-in (distinct
sources) is the DDoS / C2-aggregation signal. Both are deliberately separate
from packet volume: a host contacting 500 peers once each is structurally
interesting even though its byte count is trivial, and that is exactly the
pattern a signature engine cannot express.
"""
__all__ = ["compute"]


def compute(edges):
    """Return {'summary': {...}, 'hosts': {ip: {...}}} for one matrix."""
    out_pkts, in_pkts = {}, {}
    fan_out, fan_in = {}, {}

    for (src, dst), weight in edges.items():
        out_pkts[src] = out_pkts.get(src, 0) + weight
        in_pkts[dst] = in_pkts.get(dst, 0) + weight
        fan_out.setdefault(src, set()).add(dst)
        fan_in.setdefault(dst, set()).add(src)

    hosts = {}
    for ip in set(out_pkts) | set(in_pkts):
        hosts[ip] = {
            "packets_out": out_pkts.get(ip, 0),
            "packets_in": in_pkts.get(ip, 0),
            "fan_out": len(fan_out.get(ip, ())),
            "fan_in": len(fan_in.get(ip, ())),
        }

    return {
        "summary": {
            # DIRECTED MATRIX EDGES, not flows: one bidirectional conn.log
            # record becomes two edges (a->b and b->a), so this reads roughly
            # double a flow count and was named `flows` until it was corrected.
            "edges": len(edges),
            "packets": sum(edges.values()),
            "hosts": len(hosts),
        },
        "hosts": hosts,
    }
