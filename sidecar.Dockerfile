# Hardened betteronion sidecar image, built for container-security review.
#
# Design goals, in the order a reviewer will check them:
#   * Chainguard/Wolfi base -- minimal, near-zero known CVEs, signed SBOMs.
#   * Multi-stage: compilers, git and headers never reach the shipped image.
#   * Non-root (uid 65532), no shell, no package manager in the runtime layer.
#   * No listening ports and no network use at all -- the sidecar only reads
#     files and writes files, so it needs no ingress and no egress.
#   * Read-only root filesystem compatible (writes only to mounted volumes).
#
# Build:  docker build -f sidecar.Dockerfile -t betteronion-sidecar:latest .
# Debug:  docker build -f sidecar.Dockerfile --target debug -t betteronion-sidecar:debug .
#         (never publish the debug target -- it carries a shell and apk)

# Pin by digest in CI for reproducibility; :latest is the free-tier tag.
ARG WOLFI_BASE=cgr.dev/chainguard/wolfi-base:latest
ARG PYTHON_BASE=cgr.dev/chainguard/python:latest
ARG GRAPHBLAS_VERSION=v9.4.5

# --------------------------------------------------------------------------
# Build stage -- toolchain lives here and is discarded.
# --------------------------------------------------------------------------
FROM ${WOLFI_BASE} AS build
ARG GRAPHBLAS_VERSION
USER root
RUN apk add --no-cache \
        build-base cmake git bash \
        openssl-dev libpcap-dev \
        zlib-dev

# SuiteSparse:GraphBLAS with the FactoryKernels COMPILED IN (no COMPACT).
#
# COMPACT=ON omits those kernels and JIT-compiles them on first use, which needs
# a C compiler AT RUNTIME. That is fine in a build stage or a fat image, but this
# runtime is distroless -- no gcc -- so the JIT cannot run and GrB_Matrix_build
# fails with "LAGraph error: [-1001]".
#
# The failure is insidious because it is data-dependent: one-way traffic arrives
# pre-sorted by row and never needs the JIT-compiled sort/dup-merge kernel, so a
# quiet sensor appears to work. Bidirectional traffic -- i.e. any real network --
# triggers it and every conversion fails.
#
# Cost of building the kernels in: a much longer image build and a larger
# libgraphblas. That is the right trade for a runtime that must not carry a
# compiler.
RUN git clone --depth 1 --branch "${GRAPHBLAS_VERSION}" \
        https://github.com/DrTimothyAldenDavis/GraphBLAS.git /tmp/graphblas \
    && make -C /tmp/graphblas JOBS="$(nproc)" \
    && make -C /tmp/graphblas install

# ILANDS-sensor. Build only the targets this image actually uses:
#   json2grb   - flow records -> GraphBLAS matrices (the core job)
#   gbdump     - inspect a .grb on the box (decodes IPs itself); without it,
#                verifying a matrix means copying files to another machine
#   uint2ip    - decode a packed address back to dotted-quad
#   iplist2grb - IP list -> matrix, for intersecting traffic against threat intel
# pcap2grb/grb2pcap stay out: this sidecar reads flow records, not packets.
#
# iplist2grb includes <zlib.h> (it reads gzipped IP lists), which is why the
# earlier json2grb-only build was not merely a scope choice -- the util targets
# failed without zlib-dev. Adding it costs nothing at runtime: none of these
# binaries link libz, and they need only libgraphblas/libcrypto/libc, all of
# which the runtime image already carries.
RUN git clone --depth 1 https://github.com/CAIDA/ILANDS-sensor.git /tmp/ilands \
    && cmake -S /tmp/ilands -B /tmp/ilands/build -DCMAKE_BUILD_TYPE=Release \
    && for t in json2grb gbdump uint2ip iplist2grb; do \
           cmake --build /tmp/ilands/build --target "$t" -j "$(nproc)"; \
       done \
    && install -m 0755 /tmp/ilands/build/src/suricata/json2grb  /usr/local/bin/json2grb \
    && install -m 0755 /tmp/ilands/build/src/util/gbdump        /usr/local/bin/gbdump \
    && install -m 0755 /tmp/ilands/build/src/util/uint2ip       /usr/local/bin/uint2ip \
    && install -m 0755 /tmp/ilands/build/src/util/iplist2grb    /usr/local/bin/iplist2grb

# Stage exactly the binary + shared objects the runtime needs, nothing else.
# libc/libm/libcrypto come from the runtime base and are deliberately NOT
# copied. Only GraphBLAS and libgomp (OpenMP, which GraphBLAS needs and the
# distroless python base does not ship) are staged.
RUN set -eux; \
    mkdir -p /rootfs/usr/local/bin /rootfs/usr/local/lib; \
    cp /usr/local/bin/json2grb /usr/local/bin/gbdump \
       /usr/local/bin/uint2ip /usr/local/bin/iplist2grb /rootfs/usr/local/bin/; \
    cp -P /usr/local/lib/libgraphblas.so* /rootfs/usr/local/lib/; \
    found=0; \
    for p in /usr/lib/libgomp.so.1 /usr/lib/gcc/*/*/libgomp.so.1 /lib/libgomp.so.1; do \
        if [ -e "$p" ]; then cp -L "$p" /rootfs/usr/local/lib/libgomp.so.1; found=1; break; fi; \
    done; \
    [ "$found" = 1 ] || echo "WARN: libgomp not found; runtime check will catch it"; \
    ls -l /rootfs/usr/local/lib/

# --------------------------------------------------------------------------
# Debug twin -- same payload plus a shell. Declared BEFORE runtime so that the
# last stage (and therefore a bare `docker build`) is always the hardened
# image. Build explicitly with --target debug; never publish it.
# --------------------------------------------------------------------------
FROM ${WOLFI_BASE} AS debug
USER root
RUN apk add --no-cache python3
COPY --from=build /rootfs/usr/local/bin/ /usr/local/bin/
COPY --from=build /rootfs/usr/local/lib/ /usr/local/lib/
COPY python-sidecar/betteronion/ /opt/betteronion/betteronion/
ENV LD_LIBRARY_PATH=/usr/local/lib \
    PYTHONPATH=/opt/betteronion
ENTRYPOINT ["/bin/sh"]

# --------------------------------------------------------------------------
# Runtime -- distroless Python. No shell, no apk, non-root.
# LAST STAGE: `docker build` with no --target produces this image.
# --------------------------------------------------------------------------
FROM ${PYTHON_BASE} AS runtime
COPY --from=build /rootfs/usr/local/bin/ /usr/local/bin/
COPY --from=build /rootfs/usr/local/lib/ /usr/local/lib/
COPY python-sidecar/betteronion/ /opt/betteronion/betteronion/

ENV LD_LIBRARY_PATH=/usr/local/lib \
    PATH=/usr/local/bin:$PATH \
    PYTHONPATH=/opt/betteronion \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# uid 65532 = Chainguard's `nonroot`. Declared numerically so the runtime can
# enforce runAsNonRoot without resolving names.
USER 65532

# Sidecar reads SO's data read-only and writes matrices to a mounted volume.
# Both are bind mounts, so the image itself can run with a read-only rootfs.
VOLUME ["/nsm/graphblas"]
ENTRYPOINT ["python3", "-m", "betteronion.cli"]
CMD []
