#
# authz-policy-admin: access-control v3 config API stand-in.
#
# Used by the automated test stacks and by its own Helm chart,
# helm-templates/authz-policy-admin (authz-agent-ADR-0073). The build context is
# the repository root, like the other images.

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
COPY components/ components/
COPY internal/ internal/
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -o /out/authz-policy-admin ./components/authz-policy-admin

FROM ghcr.io/netcracker/qubership-core-base:alpine-2.6.3@sha256:ec33616e334d1880c270985e5912217ee69619bf7444051c746b8b0e3f450b6c

COPY --chmod=555 --from=builder /out/authz-policy-admin /usr/local/bin/authz-policy-admin

# No data directory here: the chart mounts a PersistentVolumeClaim at
# AUTHZ_POLICY_ADMIN_DATA_DIR, and the Compose stacks keep policies in memory.
USER 10001:10001

EXPOSE 18090 8181

CMD ["authz-policy-admin"]
