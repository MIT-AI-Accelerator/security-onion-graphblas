#!/usr/bin/env bash
# Asserts the shipped image's security posture. Run after every image build.
set -euo pipefail
IMG="${1:-betteronion-sidecar:latest}"
fail=0
check () { if [ "$2" = "$3" ]; then echo "  PASS  $1"; else echo "  FAIL  $1 (got '$2', want '$3')"; fail=1; fi }

# This also proves docker itself works against $IMG (daemon reachable, tag
# resolves, socket permissions fine) -- the "no shell" check below leans on
# that having succeeded to tell "no /bin/sh" apart from "docker is broken".
if uid_out="$(docker run --rm --entrypoint python3 "$IMG" -c 'import os;print(os.getuid())' 2>&1)"; then
  uid_status=0
else
  uid_status=$?
fi
check "runs as uid 65532" "$uid_out" "65532"

# A naive "$(docker run --entrypoint /bin/sh ... || echo none)" can't tell
# "the image has no /bin/sh" apart from "docker failed for some unrelated
# reason" (bad tag, daemon hiccup, socket permissions) -- both collapse to
# "none" and read as PASS. Only treat it as proof of "no shell" when docker
# ran the container and the failure is specifically an exec-not-found for
# /bin/sh itself; any other outcome (shell ran, or docker failed some other
# way) is reported verbatim so it can never masquerade as "none".
if [ "$uid_status" -ne 0 ]; then
  shell_result="docker-broken(uid check failed): $uid_out"
elif sh_out="$(docker run --rm --entrypoint /bin/sh "$IMG" -c 'echo yes' 2>&1)"; then
  shell_result="$sh_out"
else
  sh_status=$?
  if printf '%s' "$sh_out" | grep -qiE 'no such file or directory|executable file not found'; then
    shell_result="none"
  else
    shell_result="docker-error(status=$sh_status): $sh_out"
  fi
fi
check "no shell" "$shell_result" "none"

check "no exposed ports" \
      "$(docker image inspect "$IMG" --format '{{.Config.ExposedPorts}}')" "map[]"
for b in json2grb gbdump uint2ip iplist2grb; do
  check "ships $b" \
        "$(docker run --rm --entrypoint python3 "$IMG" -c "import os;print(os.path.exists('/usr/local/bin/$b'))")" "True"
done
# Functional check: push a fixture through the REAL json2grb and gbdump inside
# the image and assert the edges and packet total come back correct.
#
# "ships $b" above only proves the files exist. The single most dangerous
# constraint in this project is invisible to that check: SuiteSparse:GraphBLAS
# must be built WITHOUT GRAPHBLAS_COMPACT. A COMPACT build omits the factory
# kernels and JIT-compiles them on first use, which needs a C compiler AT
# RUNTIME -- and this runtime is distroless, so the JIT cannot run and
# GrB_Matrix_build fails with "LAGraph error: [-1001]".
#
# THE FIXTURE MUST BE BIDIRECTIONAL. One-way traffic arrives pre-sorted by row
# and never reaches the JIT-compiled sort/dup-merge kernel, so a COMPACT build
# converts it happily; only traffic in both directions (i.e. any real network)
# trips it. A one-way fixture here would be a check that always passes.
# Duplicate pairs and out-of-order rows are in the fixture for the same reason.
echo "  (functional: real json2grb + gbdump)"
FIXTURE_PY=$(cat <<'PY'
import json, os, subprocess, tarfile, tempfile

RECS = [("10.0.0.3", "10.0.0.1", 4, 7),      # rows deliberately out of order,
        ("10.0.0.1", "10.0.0.2", 3, 2),      # every record bidirectional, and
        ("10.0.0.2", "10.0.0.3", 5, 1),      # 10.0.0.1->10.0.0.2 appears twice
        ("10.0.0.1", "10.0.0.2", 2, 6)]      # so the dup-merge kernel is used
WANT = {("10.0.0.1", "10.0.0.2"): 5, ("10.0.0.2", "10.0.0.1"): 8,
        ("10.0.0.2", "10.0.0.3"): 5, ("10.0.0.3", "10.0.0.2"): 1,
        ("10.0.0.3", "10.0.0.1"): 4, ("10.0.0.1", "10.0.0.3"): 7}
TOTAL = 30


def fail(msg):
    print("FAIL: " + " | ".join(msg.splitlines()))
    raise SystemExit(0)


work = tempfile.mkdtemp()
tmpd, outd = os.path.join(work, "t"), os.path.join(work, "o")
os.makedirs(tmpd)
os.makedirs(outd)
batch = os.path.join(work, "batch.json")
with open(batch, "w") as f:
    for s, d, a, b in RECS:
        f.write(json.dumps({"src_ip": s, "dest_ip": d,
                            "flow": {"pkts_toserver": a,
                                     "pkts_toclient": b}}) + "\n")

p = subprocess.run(["json2grb", "-O", "-w", str(TOTAL), "-t", tmpd,
                    "-o", outd, "-i", batch], capture_output=True, text=True)
if p.returncode != 0:
    fail("json2grb exited %d: %s" % (p.returncode, p.stderr.strip()[-400:]))
tars = [os.path.join(d, f) for d in (outd, tmpd)
        for f in os.listdir(d) if f.endswith(".tar")]
if not tars:
    fail("json2grb exited 0 but wrote no matrix: %s" % p.stderr.strip()[-400:])

edges, total = {}, 0
with tarfile.open(sorted(tars)[0]) as tf:
    members = [m for m in tf.getmembers() if m.name.endswith(".grb")]
    if not members:
        fail("tar contains no .grb member")
    for m in members:
        grb = os.path.join(work, os.path.basename(m.name))
        with open(grb, "wb") as fh:
            fh.write(tf.extractfile(m).read())
        q = subprocess.run(["gbdump", grb], capture_output=True, text=True)
        if q.returncode != 0:
            fail("gbdump exited %d: %s" % (q.returncode, q.stderr.strip()[-400:]))
        for line in q.stdout.splitlines():
            parts = line.split()
            if len(parts) != 3 or parts[0].count(".") != 3 or parts[1].count(".") != 3:
                continue                      # header / 'total packets: N'
            try:
                w = int(parts[2])
            except ValueError:
                continue
            edges[(parts[0], parts[1])] = edges.get((parts[0], parts[1]), 0) + w
            total += w

if edges != WANT:
    fail("edges came back wrong: %r" % (sorted(edges.items()),))
if total != TOTAL:
    fail("packet total %d, want %d" % (total, TOTAL))
print("OK")
PY
)
fn_out="$(printf '%s\n' "$FIXTURE_PY" \
          | docker run --rm -i --entrypoint python3 "$IMG" - 2>&1)" || \
  fn_out="docker-error: $fn_out"
check "bidirectional matrix round-trips through json2grb+gbdump" \
      "$(printf '%s' "$fn_out" | tr '\n' ' ' | sed 's/ *$//')" "OK"

echo "  (CVE gate)"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest \
  image --scanners vuln --severity CRITICAL,HIGH --exit-code 1 --quiet "$IMG" \
  && echo "  PASS  0 CRITICAL / 0 HIGH" || { echo "  FAIL  CVEs present"; fail=1; }
exit $fail
