"""Invoke json2grb to build a matrix, and gbdump to read one back.

Two behaviours here were learned the hard way and must not regress:

  * json2grb's -w is a PACKET BUDGET, not a record count. It accumulates until
    it has -w packets, emits a matrix, and DISCARDS the unfilled remainder.
    Sizing -w to the window's exact packet total with -O yields one matrix
    containing every packet.

  * Output tar names have one-second resolution and overwrite each other when
    several flush in the same second, so each is renamed uniquely on move.
"""
import ipaddress
import os
import shutil
import subprocess
import tarfile
import time

__all__ = ["convert", "read_matrix", "parse_gbdump"]


def convert(lines, packets, outdir, workdir):
    """Build one matrix from the window's canonical lines.

    Returns (tar_path, reason), matching read_matrix()'s convention: reason is
    None on success, and on failure it is a short diagnostic naming the actual
    cause. json2grb's stderr is part of that diagnostic and must not be
    discarded -- a GraphBLAS built with GRAPHBLAS_COMPACT cannot JIT-compile
    its kernels inside this compiler-less runtime and fails with
    "LAGraph error: [-1001]" on stderr, only for bidirectional traffic. That
    string is the entire difference between a five-minute diagnosis and a
    data-dependent hunt, and it is exactly what a bare `return None` threw
    away. A non-zero exit is also NOT the same failure as "ran but wrote no
    matrix", so the two get distinct reasons.

    The file operations around the subprocess call (making outdir, writing
    batch.json, moving the finished tar into place) can also raise OSError --
    a read-only /nsm/graphblas mount is the uid-65532 volume-permission
    foot-gun operators actually hit -- and must become a reported reason the
    same as a subprocess failure, never a bare traceback that would otherwise
    escape uncaught here and surface as a misleading "missing binary" in the
    log if it were folded into the subprocess.run try/except instead.
    """
    try:
        os.makedirs(outdir, exist_ok=True)
        tmpdir = os.path.join(workdir, "tmp")
        stage = os.path.join(workdir, "stage")
        for d in (tmpdir, stage):
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d, exist_ok=True)

        batch = os.path.join(workdir, "batch.json")
        with open(batch, "w") as f:
            f.write("\n".join(lines) + "\n")
    except OSError as exc:
        return None, "could not prepare conversion workspace: %s" % exc

    cmd = ["json2grb", "-O", "-w", str(packets),
           "-t", tmpdir, "-o", stage, "-i", batch]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as exc:
        return None, "json2grb binary is missing or not executable: %s" % exc
    if proc.returncode != 0:
        stderr = proc.stderr.strip()
        reason = "json2grb exited %d" % proc.returncode
        if stderr:
            reason += ": " + stderr
        return None, reason

    try:
        tars = sorted([os.path.join(stage, f) for f in os.listdir(stage) if f.endswith(".tar")] +
                      [os.path.join(tmpdir, f) for f in os.listdir(tmpdir) if f.endswith(".tar")])
        if not tars:
            return None, "json2grb exited 0 but produced no matrix"

        dest = os.path.join(outdir,
                            "betteronion-%s-%d.tar" % (time.strftime("%Y%m%d-%H%M%S"), os.getpid()))
        shutil.move(tars[0], dest)
    except OSError as exc:
        return None, "could not move converted matrix into place: %s" % exc
    return dest, None


def parse_gbdump(text):
    """Parse gbdump output into ({(src, dst): packets}, total_packets).

    gbdump prints a 'file is N bytes' header (four fields, ignored) and a
    'total packets: N' trailer which has EXACTLY THREE FIELDS and would be
    accepted as an edge by a naive parser, inflating every total. Requiring the
    first two fields to be valid addresses rejects it.
    """
    edges, total = {}, 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        src, dst, weight = parts
        try:
            ipaddress.IPv4Address(src)
            ipaddress.IPv4Address(dst)
            weight = int(weight)
        except (ipaddress.AddressValueError, ValueError):
            continue
        edges[(src, dst)] = edges.get((src, dst), 0) + weight
        total += weight
    return edges, total


def read_matrix(tar_path, workdir):
    """Read back the persisted matrix with gbdump.

    Statistics are derived from this rather than from the pre-conversion flow
    records, so a finding provably describes the artifact on disk. If json2grb
    dropped a window or wrote a corrupt matrix, the statistics reflect that
    instead of silently disagreeing with it.

    Returns (edges, packets, reason). reason is None on success; on failure it
    is a short diagnostic naming the actual cause, so a missing/broken gbdump
    binary (a container-build problem) is never confused in the logs with a
    corrupt tar or an unreadable matrix (a data problem). The two look
    identical to a bare except (OSError, tarfile.TarError) because
    FileNotFoundError/PermissionError are OSError subclasses -- this is what
    turned the last GraphBLAS-built-wrong incident into a long, data-dependent
    hunt instead of an immediate "gbdump: No such file or directory".
    """
    grb_dir = os.path.join(workdir, "readback")
    shutil.rmtree(grb_dir, ignore_errors=True)
    os.makedirs(grb_dir, exist_ok=True)

    edges, total = {}, 0
    try:
        with tarfile.open(tar_path) as tf:
            members = [m for m in tf.getmembers() if m.name.endswith(".grb")]
            if not members:
                return None, 0, "tar contains no matrix (.grb) file"
            for m in members:
                out = os.path.join(grb_dir, os.path.basename(m.name))
                with open(out, "wb") as fh:
                    fh.write(tf.extractfile(m).read())
                try:
                    proc = subprocess.run(["gbdump", out], capture_output=True, text=True)
                except OSError as exc:
                    return None, 0, "gbdump binary is missing or not executable: %s" % exc
                if proc.returncode != 0:
                    stderr = proc.stderr.strip()
                    reason = "gbdump exited %d" % proc.returncode
                    if stderr:
                        reason += ": " + stderr
                    return None, 0, reason
                e, t = parse_gbdump(proc.stdout)
                for k, v in e.items():
                    edges[k] = edges.get(k, 0) + v
                total += t
    except (tarfile.TarError, OSError) as exc:
        return None, 0, "could not read tar %s: %s" % (tar_path, exc)
    finally:
        shutil.rmtree(grb_dir, ignore_errors=True)
    return edges, total, None
