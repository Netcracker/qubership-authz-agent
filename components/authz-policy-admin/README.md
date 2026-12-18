# authz-policy-admin

`authz-policy-admin` is the supported policy source for `qubership-authz-agent`.
It implements a subset of the access-control v3 configuration API so that
teams without a platform access-control installation can load policies into the
agent through the same pull path that production uses.

It has a Helm chart of its own, `helm-templates/authz-policy-admin`: a
Deployment with its Service and PersistentVolumeClaim.  Install it beside the
agent's chart and point the agent's `AUTHZ_PAP_CLIENT_SOURCE_URL` at its
Service, `http://authz-policy-admin:18090` with the chart's defaults. The chart
takes its sizing from one of its resource profiles, `resource-profiles/dev.yaml`
for a dev install, passed with `-f`.

## HTTP API

### Simplified-policy API (northbound, for seeding policies)

These paths mirror the access-control v1 simplified-policy surface, so callers
that already load policies into access-control work unchanged.

```text
GET  /access/v1/simplifiedPolicies/domainPolicies/{domainName}
PUT  /access/v1/simplifiedPolicies/domainPolicies/{domainName}

GET  /access/v1/simplifiedPolicies/domainPIPs/{domainName}
PUT  /access/v1/simplifiedPolicies/domainPIPs/{domainName}
```

PUT body for policies: a JSON array of simplified-policy objects.
PUT body for PIPs:     a JSON array of simplified-PIP objects.

The API is **unauthenticated**.  Deploy `authz-policy-admin` only in
development and test namespaces, never in a namespace that is reachable by
untrusted callers.

### v3 config export (southbound, read by the agent's pull loop)

These paths are the pull endpoint that the agent's pull loop polls at the interval set
by `AUTHZ_PAP_CLIENT_PULL_INTERVAL`.

```text
GET  /access/v3/config/policySets
GET  /access/v3/config/pips
```

Both require an `Authorization` header (the bearer token that the agent holds;
the value is not validated, only presence-checked).  They return the union of
all domains.

### Store status

```text
GET  /authz-policy-admin/hash
```

Returns a JSON object with:

```json
{
  "hash":         "<sha256 of policies>",
  "policiesHash": "<sha256 of policies>",
  "pipsHash":     "<sha256 of PIPs>",
  "revision":     <integer, incremented on each upload>,
  "domains":      ["<domain1>", "<domain2>"]
}
```

`hash` and `policiesHash` are the same value; `hash` is kept for callers
written against an earlier version of the stub.

### Internal port

The routes above are on the public port, `AUTHZ_POLICY_ADMIN_PORT`. The
internal port, `8181`, serves the probes and the metrics:

```text
GET  /health       200 {"status":"healthy"} while the process serves
GET  /ready        200 {"status":"ready"} once it can take requests
GET  /prometheus   metrics in the Prometheus text format
```

The Helm chart probes `/health` for startup and liveness and `/ready` for
readiness, and the Docker Compose health check of the SVT stack reads `/ready`.
On both ports, a method and a path under `/access/` or `/template/` that no
route lists answer 404 or 405.

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `LOG_LEVEL` | `info` | Level of the platform logger: `debug`, `info`, `warn`, `error`, or `fatal`, in any case. A non-empty `LOGGING_LEVEL_ROOT` takes precedence over it |
| `AUTHZ_POLICY_ADMIN_PORT` | `18090` | TCP port of the public routes, from 1 to 65535 other than 8181, the internal port |
| `AUTHZ_POLICY_ADMIN_DATA_DIR` | `` (empty) | Directory for persistence. Empty means in-memory only (data lost on restart). The Helm chart always sets this to the PVC mount path. |

An empty variable takes its default. The service checks these variables before
it listens, and stops with exit status 1 on:

- a value that its row does not accept;
- a set variable whose name, in upper case, begins with `AUTHZ_POLICY_ADMIN_`
  and that is not a row of this table as written, such as
  `AUTHZ_POLICY_ADMIN_DATADIR` or `authz_policy_admin_data_dir`. A name that
  contains `_SERVICE_` or `_PORT_`, or ends in `_PORT`, is left alone: it is
  how Kubernetes passes the address of a Service.

Kubernetes passes the address of the Service `authz-policy-admin` as
`AUTHZ_POLICY_ADMIN_PORT=tcp://<address>:<port>` to a Pod that does not set
`enableServiceLinks: false`, and the service then stops with
`AUTHZ_POLICY_ADMIN_PORT holds an address where a port number from 1 to 65535 is expected`.
The Helm chart sets `enableServiceLinks: false`.

Whatever the level, `fatal` included, the service writes one line to stderr, in
the format of a log record at the level `error`, that says why it exits with
status 1. The message names each variable it refused, and not the value of an
unknown one.

## Volumes and persistence

When `AUTHZ_POLICY_ADMIN_DATA_DIR` is set, policies and PIPs are persisted to
disk so that a restart reloads the last uploaded state.  Data is stored as
JSON files under that directory, one file per domain per collection.

In the Helm chart:

- The PVC is named `authz-policy-admin-data` (the service name plus `-data`).
- The default mount path is `AUTHZ_POLICY_ADMIN_DATA_DIR: /var/lib/authz-policy-admin`.
- The storage class and size are controlled by
  `AUTHZ_POLICY_ADMIN_STORAGE_CLASS` and `AUTHZ_POLICY_ADMIN_STORAGE_SIZE`.

## Image

Built from `build/authz-policy-admin/Dockerfile`.  Published as
`ghcr.io/netcracker/qubership-authz-policy-admin`: `qubership-` plus the
service name, as the platform names its images, and no `authz-agent-` prefix
because it is a service of its own rather than a container of the agent Pod.

## Relationship to the platform's access-control service

When a platform access-control service is available (for example, in a
production Netcracker environment), set `AUTHZ_PAP_CLIENT_SOURCE_URL` to point
the agent at it directly.  `authz-policy-admin` is then not needed.

`authz-policy-admin` implements only the subset of the API that the agent uses:
the simplified-policy upload paths and the v3 export paths.  It does not
implement POST / PATCH / DELETE on the PIP path (those return 405), nor any
management or tenant-management surface.
