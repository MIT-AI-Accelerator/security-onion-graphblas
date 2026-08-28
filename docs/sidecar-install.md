# Installing the BetterOnion Sidecar

## What it does

The BetterOnion sidecar runs on a Security Onion sensor and continuously tails Zeek `conn.log`
(or Suricata EVE flow records), converting each packet-budget batch into a GraphBLAS traffic
matrix with CAIDA ILANDS-sensor's `json2grb`. It reads the matrix back with `gbdump`, computes
per-host degree statistics (fan-out, fan-in, packet volume, rolling baselines), and appends the
result to an NDJSON findings log that Elastic Agent ships to Elasticsearch. It is read-only with
respect to Security Onion's own data and never talks to Elasticsearch itself, writing only within
its own output and state directories, so removing the container (see Rollback below) is a full
rollback with nothing else on the sensor to undo.

## Scope of this document

This covers **building the image and getting it running on the sensor**. It assumes you
already have a working Security Onion 3.x grid with Zeek writing `conn.log` under `/nsm/zeek`,
and it assumes whoever configures Elastic Fleet can follow the Elasticsearch section below.
Standing up Security Onion itself is out of scope.

## What you need

**Source.** The build needs more than `sidecar.Dockerfile` on its own — line 112 copies the
Python package into the image, and the security gate is a script in the tree:

| Path | Why the build needs it |
|---|---|
| `sidecar.Dockerfile` | the build definition |
| `python-sidecar/betteronion/` | the sidecar itself — ten `.py` files, copied into the image |
| `verify-image.sh` | the posture and CVE gate you run before shipping |
| `python-sidecar/tests/` | the test suite, plus `python-sidecar/pytest.ini` — not needed to build, but it is how you check a change |
| `config.example.json` | the config you copy onto the sensor |

The simplest way to convey all of it is the repository:

```bash
git clone https://github.com/MIT-AI-Accelerator/security-onion-graphblas.git
cd security-onion-graphblas
```

**A build machine**, which must be **x86_64 Linux with Docker and internet access** — the build
pulls Wolfi base images and clones SuiteSparse:GraphBLAS and CAIDA ILANDS-sensor from GitHub.
Allow ~10 GB of free disk and, on a 4-core box, roughly 30–60 minutes. The sensor itself needs
none of this.

> **Build on x86_64.** Security Onion runs on amd64. Building on an Apple Silicon Mac produces
> an arm64 image that will not run on the sensor, and cross-building with `--platform
> linux/amd64` puts the whole GraphBLAS compile under QEMU emulation — expect several hours.
> A disposable EC2 or equivalent x86 instance is the faster path.

## Check the code first

The build takes the better part of an hour. The test suite takes a fraction of a second, needs
no Docker, and catches the mistakes that would otherwise surface only after the build:

```bash
python3 -m pytest python-sidecar -v
```

Expect **88 passed**. Run this before every build, and after any change to the package.

## Build

```bash
docker build -f sidecar.Dockerfile -t betteronion-sidecar:latest .
```

On an ARM machine, add `--platform linux/amd64` and tag it `betteronion-sidecar:amd64` so you
cannot confuse the two later.

This compiles SuiteSparse:GraphBLAS from source without `GRAPHBLAS_COMPACT` (deliberate —
see the comment in `sidecar.Dockerfile`), which is why it is slow. It produces the hardened,
distroless `runtime` image; the `debug` target (`--target debug`, a shell-carrying twin) is
for local troubleshooting only and must never be published.

## Verify the image before you ship it

```bash
bash verify-image.sh betteronion-sidecar:latest
```

This is the gate, and it exits non-zero if anything fails. It asserts the image runs as uid
65532, carries no shell, exposes no ports, ships all four ILANDS binaries, round-trips
**bidirectional** traffic through the real `json2grb` and `gbdump`, and scans clean at 0
CRITICAL / 0 HIGH under Trivy (pulled as a container, so this step needs internet too).

Expected tail:

```
  PASS  bidirectional matrix round-trips through json2grb+gbdump
  PASS  0 CRITICAL / 0 HIGH
```

Do not ship an image that fails any check. The bidirectional round-trip in particular is not
ceremony: a `GRAPHBLAS_COMPACT` build passes every other check and every one-way test, then
fails on real two-way traffic with `LAGraph error: [-1001]` because the distroless runtime has
no compiler for the JIT'd kernel.

## Transfer to an airgapped host

Security Onion sensors are airgapped. Build on a connected machine and carry the image over:

```bash
# On the build machine
docker save betteronion-sidecar:latest | gzip > betteronion-sidecar-latest.tgz
sha256sum betteronion-sidecar-latest.tgz > betteronion-sidecar-latest.tgz.sha256

scp betteronion-sidecar-latest.tgz betteronion-sidecar-latest.tgz.sha256 onion@<sensor>:/tmp/

# On the sensor
sha256sum -c betteronion-sidecar-latest.tgz.sha256
docker load < betteronion-sidecar-latest.tgz
```

Do not proceed past the `sha256sum -c` check if it fails.

## Prepare the sensor

```bash
sudo mkdir -p /nsm/graphblas
sudo chown 65532:65532 /nsm/graphblas
```

Do this before the first run. `/nsm/graphblas` is the only writable mount, and the container's
root filesystem is read-only, so without it there is nowhere to persist matrices or state.

Mount `/nsm/graphblas` **explicitly**, as the command below does — not just its parent `/nsm`.
The Dockerfile declares `VOLUME ["/nsm/graphblas"]`, so if it is not bind-mounted Docker
creates a root-owned anonymous volume that uid 65532 cannot write to, and the sidecar dies
with a `PermissionError` the first time it tries to move a matrix into place.

## Run

```bash
docker run -d \
  --name betteronion-sidecar \
  --restart unless-stopped \
  --read-only \
  --network none \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --user 65532:65532 \
  -v /nsm/suricata:/nsm/suricata:ro \
  -v /nsm/zeek:/nsm/zeek:ro \
  -v /nsm/graphblas:/nsm/graphblas:rw \
  betteronion-sidecar:latest
```

The sidecar needs no network at all — it only reads Security Onion's flow logs and writes its
own output — so `--network none` costs nothing. Every other mount is read-only, so the sidecar
cannot alter Security Onion's data even if it wanted to.

Security Onion's own Salt orchestrator can manage the container instead of a bare `docker run`
(a state file at `/opt/so/saltstack/local/salt/betteronion/init.sls`, enabled from `top.sls`).
No such state file ships in this repository — the `docker run` above is the supported path here.

## Config

Copy [`config.example.json`](../config.example.json) to `/nsm/graphblas/config.json`. It is
re-read on every poll, so edits to the hot-reloadable keys take effect on the next cycle with
no container restart.

| Key | Default | Hot-reloadable |
|---|---|---|
| `window_packets` | `131072` (`1 << 17`, matching `json2grb`'s own default) | yes |
| `poll_seconds` | `30` | yes |
| `baseline_windows` | `24` | yes |
| `top_n` | `10` | yes |
| `findings` | `/nsm/graphblas/findings/betteronion-findings.ndjson` | yes |
| `eve_glob` | `/nsm/suricata/eve*.json` | no (restart-only) |
| `zeek_glob` | `/nsm/zeek/logs/**/conn*.log` | no (restart-only) |
| `outdir` | `/nsm/graphblas` | no (restart-only) |
| `statedir` | `/nsm/graphblas/.state` | no (restart-only) |

Globs and paths are restart-only: changing them mid-flight would invalidate the saved read
offsets keyed against the files they currently match.

Every key is also a command-line flag (`window_packets` → `--window-packets`), appended after
the image name and overriding the file. The config file's own location is flag-only, since it
cannot configure itself: pass `--config /some/other/path.json` to move it. Two flags exist only
on the command line — `--once` runs a single poll and exits, and `--flush-now` converts whatever
the window holds without waiting for the packet budget. Together they are how you prove the
pipeline works on a quiet sensor, where a window would otherwise take a long time to fill:

```bash
docker run --rm \
  --read-only --network none --cap-drop ALL --security-opt no-new-privileges \
  --user 65532:65532 \
  -v /nsm/zeek:/nsm/zeek:ro \
  -v /nsm/suricata:/nsm/suricata:ro \
  -v /nsm/graphblas:/nsm/graphblas:rw \
  betteronion-sidecar:latest --once --flush-now
```

Expect a single line naming the matrix it wrote and how many documents it produced:

```
[betteronion] betteronion-20260828-162420-1.tar: 80 edges / 200 packets -> 22 documents
```

## Elasticsearch

The sidecar never talks to Elasticsearch directly. It appends ECS-shaped NDJSON to
`/nsm/graphblas/findings/betteronion-findings.ndjson`, and Elastic Agent's **Custom Logs
(Filestream)** integration ships it from there.

1. In SOC: **Administration → Elastic Fleet → Integrations → Custom Logs**.
2. Log file path: `/nsm/graphblas/findings/betteronion-findings.ndjson`
3. Parsers / custom config:

   ```yaml
   parsers:
     - ndjson:
         target: ""
         overwrite_keys: true
         add_error_key: true
   ```

   `target: ""` promotes the JSON keys to top level, so `source.ip` is really `source.ip`.

4. Add the integration to the **agent policy the sensor actually uses** — not just any policy.
   Check which policy is assigned to the node (e.g. `so-grid-nodes_general` on a standard grid)
   and attach it there, or the agent on that box will never pick up the config.

See [`docs/so-custom-logs-integration.md`](so-custom-logs-integration.md) for full setup detail
and the Hunt queries to run once data is flowing.

## Verify it is working

```bash
docker logs betteronion-sidecar
ls /nsm/graphblas
```

`docker logs` should show poll/window lines and, once a window flushes, a line naming the
matrix and how many documents it produced. `/nsm/graphblas` should contain `.tar` matrices and
a `findings/` directory growing an NDJSON file.

In SOC → Hunt, once Elastic Agent has picked up the integration:

```
event.module:betteronion
```

should return summary, talker, and fanout documents.

## Rollback

```bash
docker rm -f betteronion-sidecar
rm -rf /nsm/graphblas
docker rmi betteronion-sidecar:latest
```
