# Parity-suite image for the kind run.
#
# Compiles the replay suite (go test -c) and ships the binary with the
# golden files, fixtures and accepted divergences it reads from testdata/ by
# relative path. The suite module replaces authz-agent/test/suitecheck with
# ../../suitecheck, so the build keeps the repository layout under /src. Build
# with the repository root as the context:
#   docker build -t local/authz-parity-suite:ci -f test/parity/suite/Dockerfile .

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src/test/parity/suite
COPY test/suitecheck/ /src/test/suitecheck/
COPY test/parity/suite/go.mod test/parity/suite/go.sum ./
RUN go mod download
COPY test/parity/suite/ ./
# The suite binary has to fail a run that selects no test, with the hint of
# test/suitecheck; one built without the integration tag or without the
# suite's TestMain would pass it. The binary for the image targets
# TARGETOS/TARGETARCH, and this stage, on the build platform, may not be able
# to execute it; a second binary, built with the same flags for the build
# platform, runs the check.
RUN flags='-tags=integration' \
    && CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go test -c "$flags" -o /out/parity.test . \
    && CGO_ENABLED=0 go test -c "$flags" -o /tmp/check.test . \
    && if /tmp/check.test -test.run '^$' >/tmp/check.log 2>&1; then \
         cat /tmp/check.log >&2; \
         echo 'parity.test passed a run that selected no test: build it with -tags=integration, and keep the TestMain that calls suitecheck.Main beside TestParitySuite' >&2; \
         exit 1; \
       elif ! grep -q '^TestParitySuite checked nothing: ' /tmp/check.log; then \
         cat /tmp/check.log >&2; \
         echo 'parity.test exited non-zero on a run that selected no test but did not print the line "TestParitySuite checked nothing:": see its output above; where the suite function was renamed, rename it in this check too' >&2; \
         exit 1; \
       fi \
    && rm /tmp/check.test /tmp/check.log

FROM ghcr.io/netcracker/qubership-core-base:alpine-2.6.2@sha256:e8f95ea40d06ac086ab2e378d610ffd1e8df1c79bbd475af299800551de7a766

# Everything the image ships stays root-owned: the inputs world-readable, the
# binary world-executable, so the runtime uid can run it but not change it.
COPY test/parity/suite/testdata/ /app/test/parity/suite/testdata/
COPY --chmod=555 --from=builder /out/parity.test /app/test/parity/suite/parity.test

WORKDIR /app/test/parity/suite
USER 10001:10001

CMD ["./parity.test"]
