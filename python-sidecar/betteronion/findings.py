"""The statistics log: the contract Elasticsearch ingests.

Stability matters more than cleverness here. These field names become an index
mapping the moment the first document lands, and mapping conflicts are painful
to undo -- so every document carries a schema_version, and baseline context is
ADDED ALONGSIDE raw metrics rather than replacing them. An analyst who wants
the unmodified numbers must always be able to get them.

Three document types, discriminated by betteronion.finding_type:

    summary   one per window: edges, packets, hosts
    talker    top-N by volume in each direction (betteronion.role says which)
    fanout    top-N by distinct peers -- the scanning signal

finding_type, NOT event.dataset, is the discriminator. Fleet rewrites
event.dataset to the integration's own dataset during ingestion, so every
document arrives in Elasticsearch as betteronion.findings no matter what was
written here. event.dataset is still set because it is correct for any
non-Fleet shipping path, but nothing should query on it.

talker and fanout are separate lists on purpose. A single ranked list would
have to rank on something, and ranking on volume loses the host most worth
finding: a scanner sending one packet to 500 peers has trivial volume and
enormous fan-out. Two lists, two axes, neither able to crowd out the other.

Format: newline-delimited JSON, one document per line, appended. That is what
the Elastic Custom Logs (Filestream) integration reads with the ndjson parser.
Documents are never pretty-printed: a partially written multi-line document
would be unparseable to a tailer that reads it mid-write.
"""
import json
import os

__all__ = ["SCHEMA_VERSION", "FANOUT_MIN_PEERS", "build_documents", "append"]

SCHEMA_VERSION = 1

# Below this, "fan-out" is just a conversation. Emitting one-peer hosts would
# fill the log with every host on the grid and bury the actual scanners.
FANOUT_MIN_PEERS = 2


def _base(ts, finding_type):
    return {
        "@timestamp": ts,
        # event.dataset is written for non-Fleet consumers; Fleet overwrites it.
        # betteronion.finding_type is the field to query.
        "event": {"kind": "metric", "category": ["network"],
                  "module": "betteronion", "dataset": "betteronion." + finding_type},
        "betteronion": {"schema_version": SCHEMA_VERSION,
                   "finding_type": finding_type},
    }


def _score(cy, bl, ip, metrics):
    """Add baseline context alongside the raw metrics already in `cy`."""
    if bl is None:
        return
    cy["new_host"] = bl.is_new(ip)
    for name in metrics:
        cy.update(bl.score(ip, name, cy[name]))


def _top(hosts, key, n):
    return sorted(hosts.items(), key=lambda kv: -kv[1][key])[:n]


def build_documents(stats, ts, top_n=10, bl=None):
    """Build the documents for one window. `bl` is an optional Baseline."""
    hosts = stats["hosts"]
    docs = []

    summary = _base(ts, "summary")
    summary["betteronion"].update(stats["summary"])
    docs.append(summary)

    for ip, m in _top(hosts, "packets_out", top_n):
        doc = _base(ts, "talker")
        doc["source"] = {"ip": ip}
        doc["network"] = {"packets": m["packets_out"]}
        doc["betteronion"].update({"role": "source",
                              "packets_out": m["packets_out"],
                              "fan_out": m["fan_out"]})
        _score(doc["betteronion"], bl, ip, ("packets_out", "fan_out"))
        docs.append(doc)

    for ip, m in _top(hosts, "packets_in", top_n):
        doc = _base(ts, "talker")
        doc["destination"] = {"ip": ip}
        doc["network"] = {"packets": m["packets_in"]}
        doc["betteronion"].update({"role": "destination",
                              "packets_in": m["packets_in"],
                              "fan_in": m["fan_in"]})
        _score(doc["betteronion"], bl, ip, ("packets_in", "fan_in"))
        docs.append(doc)

    for ip, m in _top(hosts, "fan_out", top_n):
        if m["fan_out"] < FANOUT_MIN_PEERS:
            break                       # sorted descending: the rest are smaller
        doc = _base(ts, "fanout")
        doc["source"] = {"ip": ip}
        doc["betteronion"].update({"fan_out": m["fan_out"],
                              "packets_out": m["packets_out"]})
        _score(doc["betteronion"], bl, ip, ("fan_out",))
        docs.append(doc)

    return docs


def append(path, docs):
    """Append documents as NDJSON. Returns the number written.

    An empty path means findings are DISABLED -- that is the documented way to
    turn them off (`--findings ''`), so it must be a quiet no-op rather than
    the FileNotFoundError that os.makedirs("") raises. The daemon's poll loop
    treats an exception as recoverable and retries forever, so the raise turned
    a documented setting into a window that never flushed and one duplicate tar
    per poll, for as long as the sidecar ran.
    """
    if not path or not docs:
        return 0
    parent = os.path.dirname(path)
    if parent:                          # "" for a bare filename; makedirs("") raises
        os.makedirs(parent, exist_ok=True)
    with open(path, "a") as f:
        for d in docs:
            f.write(json.dumps(d) + "\n")
        f.flush()
    return len(docs)
