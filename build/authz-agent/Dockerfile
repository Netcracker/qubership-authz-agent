#
# authz-agent image: the authorization agent as one service. It embeds the
# Rego policies and the OPA library, and serves the check API.
#
# Build context is the repository root:
#   docker build -t authz-agent -f build/authz-agent/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder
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
FROM ghcr.io/netcracker/qubership-core-base:alpine-2.6.2@sha256:e8f95ea40d06ac086ab2e378d610ffd1e8df1c79bbd475af299800551de7a766
COPY --chmod=555 --from=builder /out/authz-agent /usr/local/bin/authz-agent
USER 10001:10001
# The binary is the command of the base image's entrypoint (ADR-0106 R8). The
# entrypoint adds the PEM certificates in .crt, .cer, and .pem files under
# /tmp/cert to the system trust store, runs the scripts in /app/init.d, and
# forwards signals to the agent. It holds SIGTERM back for SIGTERM_EXIT_DELAY
# seconds, 10 by default.
CMD ["authz-agent"]
