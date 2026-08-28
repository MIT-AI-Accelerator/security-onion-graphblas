# Surfacing BetterOnion findings in the Security Onion GUI

How to get GraphBLAS analysis results into SOC's Hunt and Dashboards using Security Onion's
**one documented third-party data path**: the Elastic **Custom Logs** integration.

A full PCAP grows with every packet sent over the wire. A Zeek conn.log grows with every flow. A traffic matrix grows only when a new pair of source and destination hosts talk over IP. A gigabyte of traffic between the same 500 machines is the same 5 KB matrix as a megabyte of traffic between them.

Matrices can be summed together to store network communication over the long term. Right now, it is set to 1 << 17 packets per window, but that number can be adjusted. Conn.log carries the ports, timing, bytes, and protocol, whereas a GraphBLAS matrix alone may not--so it is more of a structural summary.

## Why this design

The sidecar never talks to Elasticsearch. It appends ECS-shaped NDJSON to a file, and
**Elastic Agent — already installed, already trusted, already the documented mechanism —**
ships it. That keeps the sidecar running with `--network none` and **no credentials**, which is
its strongest security property and the thing that makes it defensible on a sensor.

```
Zeek conn.log ──[ro]──► sidecar ──┬──► /nsm/graphblas/*.tar            (matrices, analyzed off-box)
   no creds, no network           │
                                  └──► findings/betteronion-findings.ndjson
                                              │
                                     Elastic Agent (host, root)
                                              │
                                        Elasticsearch ──► SOC Hunt / Dashboards
```

**Verified on SO 3.2.0:** Elastic Agent runs on the *host* as root (`/usr/bin/elastic-agent`),
not in a container, so it can read `/nsm/graphblas/findings/` with no bind-mount gymnastics.
(`so-elastic-fleet` is the Fleet *server* — a different component.)

**Airgap-safe.** Nothing here reaches the internet. Elastic Agent ships to the local
Elasticsearch on the same grid.

## What the sidecar emits

Findings are written to `/nsm/graphblas/findings/betteronion-findings.ndjson` (override with
`--findings`; set `--findings ''` to disable). One batch produces a summary plus top-N docs.

Tuning lives in `/nsm/graphblas/config.json` (see [`config.example.json`](../config.example.json)),
which is re-read on every pass — so `poll_seconds`, `baseline_windows`, `top_n` and `findings` can
be changed on a running sidecar without restarting it.

| `betteronion.finding_type` | `event.dataset` (sidecar-side) | Meaning | Key fields |
|---|---|---|---|
| `summary` | `betteronion.summary` | Per-batch totals | `betteronion.edges`, `betteronion.packets`, `betteronion.hosts` |
| `talker` | `betteronion.talker` | Top talkers, both directions | `source.ip`/`destination.ip`, `network.packets`, `betteronion.fan_out`/`fan_in` |
| `fanout` | `betteronion.fanout` | Hosts contacting many peers — **the scanning signal** | `source.ip`, `betteronion.fan_out` |

Query on `betteronion.finding_type` (see "Why `betteronion.finding_type`, not `event.dataset`" below);
`event.dataset` is included in the table only because it is what the sidecar itself writes.

> **`betteronion.edges` counts directed matrix edges, not flows.** A bidirectional conn.log record
> produces two of them (`a→b` and `b→a`), so the number reads roughly double a flow count — one
> 200,000-record run reported 399,998. Read it as edges, not conversations.

### Baseline fields (enrichment, not replacement)

When `baseline_windows > 0`, host documents carry rolling-baseline context **alongside** the raw
value. The raw metric is never altered or withheld, so an analyst doing their own analysis in
Kibana is never stuck with our interpretation — they can ignore these fields entirely.

| Field | Meaning |
|---|---|
| `betteronion.<metric>` | **the raw value, always present** (`fan_out`, `packets_out`, …) |
| `betteronion.<metric>_median` | median over the last N windows for this host |
| `betteronion.<metric>_mad` | median absolute deviation |
| `betteronion.<metric>_deviation` | **always present** — how far above normal, on one of two scales (below) |
| `betteronion.<metric>_ratio` | plain `value / median`, added when the history is constant |
| `betteronion.<metric>_baseline_windows` | how many windows informed it — low values mean low confidence |
| `betteronion.new_host` | host never seen in a prior window |

Median and MAD are used rather than mean and standard deviation because we are hunting outliers:
a single large spike drags the mean toward itself and masks the very event we want to catch,
while the median barely moves.

### The two deviation scales, and why there are two

`_deviation` is computed one of two ways, and `betteronion.<metric>_mad` tells you which:

| When | Scale | `_deviation` reads as |
|---|---|---|
| `_mad > 0` | `MAD × 1.4826` | a robust z-score |
| `_mad == 0` | the host's own median | multiples of normal, above normal |

The second case is not an edge case — it is the common one. A workstation that talks to
exactly one peer in every window has a MAD of zero, and that is precisely the host whose
sudden fan-out of 500 you most want to see. Scaling by its own median rather than a fixed
floor is what keeps the number honest across metrics of different magnitude: a host holding
a steady 5000 `packets_out` that ticks to 5100 has moved 2%, and scores `0.02` rather than
the `100` a fixed scale would have produced.

> **Changed behaviour.** Documents written before this change emitted `_deviation` *only*
> when MAD was non-zero, so `betteronion.fan_out_deviation >= 5` silently skipped every host with
> a stable history. It is now always present. Scores on the `_mad > 0` branch are unchanged,
> so older documents remain directly comparable with newer ones.

Measured example — a host whose fan-out is normally 2–4 suddenly contacts 60 peers:

```
fan_out=60  median=3.5  mad=0.5  deviation=76.22
```

A host behaving normally scores near zero on either scale, so alerting on
`betteronion.fan_out_deviation > 5` is high-signal. Treat that number as a **rank, not a
probability**: network traffic is heavy-tailed, not Gaussian, so a "76 sigma" reading means
"far out on this host's own distribution", not the vanishing likelihood the same figure
would imply for normally distributed data. Pick thresholds empirically from your own grid.
Useful Hunt queries:

```
event.module:betteronion and betteronion.finding_type:fanout and betteronion.fan_out_deviation >= 5   # structural outliers
event.module:betteronion and betteronion.new_host:true                                          # unfamiliar host
event.module:betteronion and betteronion.finding_type:talker and betteronion.role:source              # raw view, baseline ignored
```

(See "Why `betteronion.finding_type`, not `event.dataset`" below — these query on `event.module` and
`betteronion.finding_type`, not `event.dataset`, because `event.dataset` does not survive Fleet ingest.)

Example documents, in the shape Elasticsearch receives them:

```json
{"@timestamp":"2026-08-18T18:10:11Z","event":{"kind":"metric","category":["network"],"module":"betteronion","dataset":"betteronion.summary"},"betteronion":{"edges":3,"packets":3,"hosts":4}}
{"@timestamp":"2026-08-18T18:10:11Z","event":{"kind":"metric","category":["network"],"module":"betteronion","dataset":"betteronion.talker"},"source":{"ip":"172.31.16.44"},"network":{"packets":1},"betteronion":{"role":"source","packets_out":1,"fan_out":1}}
```

Fields use ECS names (`@timestamp`, `source.ip`, `destination.ip`, `network.packets`,
`event.*`) so they line up with SO's own data and are pivotable in Hunt. BetterOnion-specific
metrics live under a `betteronion.*` namespace to avoid colliding with ECS.

## Setting up the integration

1. In SOC, go to **Administration → Elastic Fleet** (Kibana's Fleet UI).
2. **Integrations → Custom Logs**, then **Add Custom Logs**.
3. Configure:

   | Setting | Value |
   |---|---|
   | Log file path | `/nsm/graphblas/findings/betteronion-findings.ndjson` |
   | Dataset name | `betteronion.findings` |
   | Parsers / custom config | `ndjson` (see below) |

4. Under the integration's advanced/custom configuration, parse the JSON rather than storing
   each line as an opaque `message`:

   ```yaml
   parsers:
     - ndjson:
         target: ""
         overwrite_keys: true
         add_error_key: true
   ```

   `target: ""` promotes the JSON keys to top level, so `source.ip` really is `source.ip`.

5. Add the integration to the **agent policy for the node running the sidecar** (the standalone
   or sensor policy), and save. The agent picks it up within a minute or two.

## Verify

On the box, confirm findings are being written:

```bash
sudo tail -2 /nsm/graphblas/findings/betteronion-findings.ndjson
```

Then in SOC → **Hunt**, query:

```
event.module:betteronion
```

You should see the summary and talker documents. Useful follow-ups:

```
event.module:betteronion and betteronion.finding_type:summary
event.module:betteronion and betteronion.finding_type:fanout and betteronion.fan_out >= 20              # scan-like behavior
event.module:betteronion and betteronion.finding_type:fanout and betteronion.fan_out_deviation >= 5     # structural outliers
event.module:betteronion and betteronion.finding_type:talker and betteronion.role:source                # top sources by packets
event.module:betteronion and betteronion.new_host:true
```

### Why `betteronion.finding_type`, not `event.dataset`

The sidecar writes both `event.dataset` (e.g. `betteronion.fanout`) and `betteronion.finding_type` (e.g.
`fanout`) to every document. `event.dataset` is correct and queryable if this log is ever
shipped by anything other than Fleet. But under the Custom Logs integration configured above,
**Fleet overwrites `event.dataset` with the integration's own dataset name** (`betteronion.findings`)
during ingestion — every document lands in Elasticsearch under that one dataset regardless of
what the sidecar wrote. A query keyed on `event.dataset:betteronion.fanout` therefore matches
nothing. `betteronion.finding_type` is a plain top-level field under the sidecar's own `betteronion.*`
namespace, so Fleet has no reason to touch it, and it is the field every query above uses.

## Add a link in the SOC menu

SOC cannot embed third-party panels, but it can link out — this is the documented GUI
customization point:

**Administration → Configuration → SOC → server → client → tools** — add an entry pointing at
the BetterOnion UI on your analysis VM (JupyterLab `:8888` or the Dash UI `:8050`).

For pivoting from a specific IP, **Administration → Configuration → SOC → actions** supports
custom HTTP GET/POST actions, so an analyst can right-click an IP in Hunt and jump to the
corresponding graph view.

## Retention

The findings file grows without bound. Rotate it:

```bash
sudo tee /etc/logrotate.d/betteronion-findings >/dev/null <<'EOF'
/nsm/graphblas/findings/*.ndjson {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
EOF
```

`copytruncate` matters — it keeps the inode stable so Elastic Agent doesn't lose its read position.

## Honest limitations

- **Findings are summaries, not the full graph.** The matrices in `/nsm/graphblas/*.tar` hold the
  complete src×dst structure; what ships to Elasticsearch is top-N degree statistics. Deep graph
  analysis still happens in the BetterOnion UI off-box. That split is deliberate — pushing every edge
  into Elasticsearch would duplicate what the matrices already store, far less efficiently.
- **No baseline yet.** `betteronion.fanout` reports raw fan-out; deciding *what is anomalous* needs a
  rolling baseline across windows. Today an analyst reads the number and judges.
- **Custom Logs is Elastic's integration, not SO's.** Per SO's docs, third-party integrations are
  "not specifically tested by the Security Onion team" and support is best-effort.
