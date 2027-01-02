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

A PUT that access-control would refuse is answered with 400 and
`{"error": "<reason>"}`, naming the item and the field, and stores nothing.
The stub checks a subset of access-control's rules:

- a PIP name is `subject.` followed by dot-separated attributes of letters,
  digits, and underscores, none starting with a digit;
- a PIP field holds the JSON shape access-control binds it to: `headers`,
  `defaultValue`, and the other text, number, and boolean fields take no
  array or object, so `headers` is one text of comma-separated header names,
  and `customMapping` and `productMapping` take an object;
- a PIP has the fields its `pipType` reads: a `url` (or a `beanName` for
  `GENERAL`), a `resourceType` for `FILTERED`, a `claim` for `TOKEN`, a
  `jsonPath` for `type` `JSON`; a `GENERAL` PIP calls with `GET` or `POST`, and
  no PIP reads or forwards the `Authorization` or `Tenant` header;
- a PIP has no `query`, `body`, `timeoutSeconds`, or `response`, in any letter case, unless the value is `null`.
  access-control does not have these fields, and the agent rejects the policies of the whole tenant when a PIP
  has one. Write the query parameters into the `url`, send a body
  with `requestAttributes`, set the timeout with `AUTHZ_PIP_TIMEOUT` on the agent, and read a part of the answer with
  `"type": "JSON"` and a `jsonPath`;
- a `${subject.<name>}` reference in a PIP names what access-control resolves.
  A `url` references only `${subject.id}`, and only where no PIP of the tenant
  or of the upload is named `subject.id`. A request attribute or a mapping key
  references a built-in subject attribute or a `TOKEN` or `HEADER` PIP;
- a policy has `component`, `resourceType`, `operation`, and non-empty
  `roles`, an `id` that is a UUID, and `predicates` with a `mongodbPredicate`
  that is a text, a number, or a boolean;
- a role is a text, a number, or a boolean, stored as its text, so the role
  `1.0` stays `1.0`; a `resourceType`, an `operation`, or a role that the
  agent cannot read back from the target the export writes it into, such as
  one with a single quote, is refused;
- a policy of `resourceType` exactly `ALL`, upper case with no spaces, is a
  global policy, with `component` and `operation` `ALL` and no condition or
  predicate; `all`, `All`, `*`, and ` ALL ` each name one resource type, the
  last one `ALL`;
- no key of an item differs from a field name only in case, such as
  `Condition` for `condition`. No recorded answer of access-control shows
  what it does with such a key; the stub refuses it rather than store the
  item without the field;
- a policy `condition` is absent, `null`, a boolean, or a text that is not
  empty once the characters up to U+0020 around it are cut and that the
  agent's condition parser accepts, and each operator in it takes the
  operands access-control pairs with it, so `subject.x MATCH 5` and
  `subject.roles == 'R'` are refused. A condition the agent leaves out at
  load, such as one with the MATCH pattern `a)`, which Go's `regexp` does not
  compile, is refused too, except one that reads `subject.permissionScope`
  without a key: access-control stores it, so the admin accepts it. With
  `AUTHZ_POLICY_ADMIN_REQUIRE_DECLARED_PIPS` set, the condition also reads only
  PIPs the tenant has declared.

A PIP name declared twice in one upload, or in another domain of the same
tenant, is answered with 409. An upload these checks accept may still be one
access-control refuses.

Each tenant keeps its own collections. The tenant of a request is the
`tenant_id` query parameter, else the `Tenant` header, else the default
tenant, whose ID is `AUTHZ_POLICY_ADMIN_DEFAULT_TENANT_ID`, so a PUT replaces
only what the same tenant uploaded for that domain. A tenant the request names
is that tenant ID, as the agent reads it: with the default tenant ID `T1`,
`tenant_id=T1` names the default tenant, and `tenant_id=default` names the
tenant `default`. A tenant ID,
and a domain name, is 1 to 64 ASCII letters, digits, dots, underscores, and dashes, other than `.` and `..`; any other
is refused with 400.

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
all tenants and domains, and each policy set and PIP carries the tenant that
uploaded it in `tenantId`.  An empty store exports `"policySets": []` and
`"pips": []`.

The policy sets have the shape access-control exports simplified policies in:
a set per domain, component, and `resourceType`, a policy per `operation` in
it, and an `ALLOW` rule per uploaded policy, whose target is
`subject.roles CONTAINS ANY 'R1','R2'`.

A rule of a simplified policy carries the two filter predicates access-control reads:
`rsqlPredicate`, and the `mongodbPredicate` of `predicates` (a `predicates` text is that
predicate).  A top-level `sqlPredicate`, `mongodbPredicate`, `predicate`, or
`querydslPredicate` is accepted and left out of the export, as access-control leaves it out.

### Health / status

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

A domain of a tenant other than the default one is listed as `<tenant>/<domain>`.
`hash` and `policiesHash` are the same value; `hash` is kept for callers
written against an earlier version of the stub.  This endpoint is also used
by the Helm chart probes and the Docker Compose health checks.

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `LOGGING_LEVEL_ROOT` | `info` | Level of the platform logger; the chart sets it from its `LOG_LEVEL` value. Whatever the level, `fatal` included, the service logs one line at the level `error` that says why it exits with status 1 |
| `AUTHZ_POLICY_ADMIN_PORT` | `18090` | TCP port to listen on |
| `AUTHZ_POLICY_ADMIN_DEFAULT_TENANT_ID` | `default` | ID of the tenant of an upload that names none, and its `tenantId` in the v3 export. Set it to the ID the agent logs at start as `AUTHZ_DEFAULT_TENANT "default" resolved to "<ID>" via tenant-manager`; `default` fits an agent without tenant-manager. When they differ, the agent denies every check request that names no tenant. An ID other than 1 to 64 ASCII letters, digits, dots, underscores, and dashes, or equal to `.` or `..`, stops the start |
| `AUTHZ_POLICY_ADMIN_REQUIRE_DECLARED_PIPS` | `false` | `true` refuses a policy whose condition reads a PIP the tenant has not declared in any domain, as access-control does. The runtime suite (`test/integration/testify`) uploads policies before their PIPs and leaves it off. The parity stand turns it on in `test/k8s/parity/policy-admin-values.yaml`, and its suite uploads the PIPs first. `yes`, `no`, `on`, `off`, `1`, and `0` are accepted too; every spelling is matched without regard to case, and any other value stops the start |
| `AUTHZ_POLICY_ADMIN_DATA_DIR` | `` (empty) | Directory for persistence. Empty means in-memory only (data lost on restart). The Helm chart always sets this to the PVC mount path. |

An unset or empty variable takes its default. White space around the value
of `AUTHZ_POLICY_ADMIN_DEFAULT_TENANT_ID` or
`AUTHZ_POLICY_ADMIN_REQUIRE_DECLARED_PIPS` is ignored, so a value of only
white space stops the start.

## Volumes and persistence

When `AUTHZ_POLICY_ADMIN_DATA_DIR` is set, policies and PIPs are persisted to
disk so that a restart reloads the last uploaded state.  Data is stored as
JSON files under that directory, one file per tenant, domain, and collection:
`policies-<tenant>@<domain>.json`, and the same with the `pips-` prefix. The
default tenant's files are named for the ID that
`AUTHZ_POLICY_ADMIN_DEFAULT_TENANT_ID` gives it. A change of that setting moves no file: policies and PIPs uploaded
without a tenant before the change stay under the previous ID, so upload them again after the restart.

Files written by v0.1.0 of the stub, named `policies-<domain>.json` and
`pips-<domain>.json`, are not read: upload their collections again. The start
leaves such a file in place and logs a warning that names it.

A stored `pips-` file that holds a PIP the upload would refuse for `query`, `body`, `timeoutSeconds`, or `response`,
which an earlier build of the stub stored, is skipped at start with an error that names the field. Upload that
collection again without it.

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
