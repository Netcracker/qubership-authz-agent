# authz-policy-admin

`authz-policy-admin` is the supported policy source for `qubership-authz-agent`.
It implements a subset of the access-control v3 configuration API so that
teams without a platform access-control installation can load policies into the
agent through the same pull path that production uses.

It has a Helm chart of its own, `helm-templates/authz-policy-admin`: a
Deployment with its Service, and the objects that ask the DBaaS Operator for its
database (see [Database](#database)).  Install it beside the agent's chart
and point the agent's `AUTHZ_PAP_CLIENT_SOURCE_URL` at its Service,
`http://authz-policy-admin:18090` with the chart's defaults. The chart takes
its sizing from one of its resource profiles, `resource-profiles/dev.yaml` for
a dev install, passed with `-f`.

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
| `MICROSERVICE_NAME` | none | The `microserviceName` of the classifier of the database; see [Database](#database). The Helm chart sets it to `SERVICE_NAME` |
| `MICROSERVICE_NAMESPACE` | none | The `namespace` of the classifier of the database. The Helm chart sets it to the namespace of the Pod |

An empty variable takes its default; `MICROSERVICE_NAME` and
`MICROSERVICE_NAMESPACE` have none. The service checks these variables before
it listens, and stops with exit status 1 on:

- a value that its row does not accept;
- `MICROSERVICE_NAME` or `MICROSERVICE_NAMESPACE` unset or empty, with
  `MICROSERVICE_NAME is not set; the DBaaS client puts it in the classifier of the database it looks for`;
- a set variable whose name, in upper case, begins with `AUTHZ_POLICY_ADMIN_`
  and that is not a row of this table as written, such as
  `AUTHZ_POLICY_ADMIN_DATA_DIR` or `authz_policy_admin_data_dir`. A name that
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

## Database

`authz-policy-admin` keeps the policies and PIPs it stores in a PostgreSQL
database (authz-agent-ADR-0109), so a restart keeps the last uploaded state and
every replica serves the same content. It reaches the database through the
DBaaS client, which reads the connection properties from a Secret mounted under
`/etc/secrets/dbaas-secrets`: the Secret whose `metadata.json` names the type
`postgresql` and the classifier `microserviceName` `MICROSERVICE_NAME`,
`namespace` `MICROSERVICE_NAMESPACE`, `scope` `service`. The service holds no
M2M token and does not ask DBaaS for a database over the network. Until it finds
such a Secret and reaches the database, it does not report ready, and logs
`the database of the classifier … is unreachable after <n> attempts`.

The Helm chart mounts the Secret in one of two ways:

- By default it creates an `InternalDatabase` and a `DatabaseSecretClaim`, and
  the DBaaS Operator creates the database and writes the Secret
  `<SERVICE_NAME>-postgresql-service-default-credentials`. The chart reads the
  namespace of the DBaaS Operator from the host of `API_DBAAS_ADDRESS`, the
  address of the DBaaS aggregator, `http://<aggregator>.<namespace>:<port>`.
  The install needs the DBaaS Operator on the cluster, and fails on the unknown
  kinds without it.
- `AUTHZ_POLICY_ADMIN_DATABASE_SECRET` names an existing Secret to mount
  instead, with the keys `metadata.json` and `connectionProperties.json` of a
  Secret the DBaaS Operator writes. The chart then creates no DBaaS object and
  does not read `API_DBAAS_ADDRESS`. The kind harnesses install the chart this
  way, with the PostgreSQL of the `authz-test-stand` chart.

With neither value set, the install fails with
`API_DBAAS_ADDRESS is empty and AUTHZ_POLICY_ADMIN_DATABASE_SECRET is not set, so authz-policy-admin gets no database.`
An address whose host has no second label fails with
`API_DBAAS_ADDRESS "<value>" names no namespace. Set it to http://<aggregator>.<namespace>:<port>.`

`REPLICAS` sets the number of Pods: 1 without a resource profile, 2 in the
`dev-ha` and `prod` profiles, and 0 stops the service.

### Upgrading from release v0.1.0

The chart of release v0.1.0 kept the policies on the PersistentVolumeClaim
`<SERVICE_NAME>-data`, their only copy. With `AUTHZ_POLICY_ADMIN_STORAGE_RETAIN`
true, its default, it marks the claim to be kept, so `helm upgrade` leaves the
claim in place. The database does not take the policies over:

1. Before `helm upgrade`, list the domains with `GET /authz-policy-admin/hash`,
   and save each domain with `GET` on its
   `/access/v1/simplifiedPolicies/domainPolicies/{domainName}` and
   `/access/v1/simplifiedPolicies/domainPIPs/{domainName}`.
2. After it, `PUT` each saved body back to the same path.
3. Delete the claim:

   ```bash
   kubectl delete pvc authz-policy-admin-data
   ```

## Limits

Startup and database timing limits are defined as named constants in code:

| Limit | Value | Constant | Scope and behavior |
| --- | --- | --- | --- |
| Migration lock wait | `120s` | `lockWait` (`database.go`) | Maximum time a replica waits to acquire the PostgreSQL migration advisory lock before exiting with status 1 (ADR-0109 R10) |
| Migration lock poll interval | `1s` | `lockPoll` (`database.go`) | Pause between attempts to acquire the PostgreSQL migration advisory lock |
| Database connection check timeout | `10s` | `connectTimeout` (`database.go`) | Maximum duration of one startup database connection check or one migration advisory-lock attempt |
| Database retry initial delay | `1s` | `retryFirst` (`database.go`) | Initial pause before retrying after the database is unreachable at startup; doubles on each retry up to `retryMax` |
| Database retry maximum delay | `30s` | `retryMax` (`database.go`) | Maximum pause between consecutive startup database retries |
| Database unreachable warning interval | `30s` | `warnEvery` (`database.go`) | Minimum interval between warning log records while the database is unreachable at startup |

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
