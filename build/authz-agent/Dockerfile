#
# authz-agent image: the authorization agent as one service. It embeds the
# Rego policies and the OPA library, and serves the check API.
#
# Build context is the repository root:
#   docker build -t authz-agent -f build/authz-agent/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder
ARG TARGETOS
ARG TARGETARCH
# The Go build tags; empty in a release. The parity stand builds with
# paritytest, which adds POST /internal/v1/pull to the internal port.
ARG GO_BUILD_TAGS=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY components/ components/
COPY internal/ internal/
COPY policies/ policies/
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -tags "${GO_BUILD_TAGS}" -o /out/authz-agent ./components/authz-agent

# The platform base image: CA bundle, uid 10001 in the root group.
FROM ghcr.io/netcracker/qubership-core-base:alpine-2.6.2@sha256:e8f95ea40d06ac086ab2e378d610ffd1e8df1c79bbd475af299800551de7a766 AS base

FROM base
COPY --chmod=555 --from=builder /out/authz-agent /usr/local/bin/authz-agent
# The agent trusts the CA bundle of this image and the PEM certificates in the
# files directly in /tmp/cert (ADR-0106 R6). The bundle is a copy that root owns,
# outside the image's VOLUMEs: uid 10001 can write the base image's bundle in
# /etc/ssl/certs, and a runtime that keeps the volume at /etc/ssl/certs when it
# re-creates the container from a newer image keeps the older bundle there. The
# copy goes into a directory that exists already: a directory that COPY --chmod
# creates gets the mode of the file, and at 444 no process can enter it.
COPY --chown=0:0 --chmod=444 --from=base /etc/ssl/certs/ca-certificates.crt /etc/ssl/authz-agent-ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/authz-agent-ca-certificates.crt \
    SSL_CERT_DIR=/tmp/cert
USER 10001:10001
# The binary is the entrypoint, and the base image's entrypoint does not run.
# Its copy of /tmp/cert into the system trust store is not needed, because Go
# reads /tmp/cert itself, and its 10-second hold on SIGTERM is replaced by the
# chart's preStop pause.
ENTRYPOINT ["/usr/local/bin/authz-agent"]
