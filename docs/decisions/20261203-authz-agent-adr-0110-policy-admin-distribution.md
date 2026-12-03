# Distribute the configuration of all tenants with one hash per collection, and hold a poll that has nothing new

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov) decide O1 and O2.

#### Related ADRs

- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the distribution routes (R3), `GET /api-version` (R4), and the write routes that change a tenant configuration (R2,
  R8).
- [authz-agent-ADR-0109: Keep tenant configurations in a PostgreSQL database from DBaaS, one JSONB document per top-level policy set](20261203-authz-agent-adr-0109-policy-admin-storage.md):
  the database that all replicas share, and the transaction of a write (R7).

## Context

Policy decision points read the configuration of every tenant from the distribution routes of ADR-0108 R3. The Java
client libraries of policy decision points keep the policy sets, the PIP declarations, and the obligations of all
tenants in memory and pick the tenant of a request themselves. They read the newest API version that
`GET /api-version` lists for `/access`, and fetch each collection again every 15 minutes by default, or sooner when a
poll says that it changed. They keep the obligations in a map by tenant, role, and resource type.

A client that polls sends the hash it last received for each collection and a timeout of 120 seconds by default. On
`200` it fetches the collections that the response marks as changed; on `204` it polls again at once; on any other
answer, a connection error, or a read timeout it waits 10 seconds and polls again. The Spring-based clients have a fixed
read timeout of 125 seconds. A client treats a response without a hash as a failed fetch, and never compares hashes; it
only sends them back in a poll. Polling is off by default in the clients. authz-agent reads the policy sets and PIP
declarations every 30 seconds without polling.

authz-policy-admin runs several replicas on one database (ADR-0109), and each of them answers distribution routes and
polls.

## Decision

We will serve one snapshot of all tenants per collection, give each collection one hash that changes exactly when its
stored distributed content changes, answer every request from the state the database has committed, and hold a poll
that has nothing new until a change or a time limit, as R1 to R12 state.

### Terms

- **tenant configuration**: as ADR-0108 defines it.
- **top-level policy set**: as ADR-0109 defines it.
- **collection**: one of the policy sets, the PIP declarations, and the obligations, each across all tenants.
- **collection route**: a route of ADR-0108 R3 other than `GET /access/v3/config/polling`.
- **distributed content**: what R1 and R3 select for a collection with no `resource_types` filter, with every
  expression as it is stored.
- **poll**: a request to `GET /access/v3/config/polling`.
- **current hash**: the hash of a collection in the committed state that a replica reads under R8 for the comparison at
  hand.

### Rules

#### Content

- **R1** (`policy-admin`). A collection route returns the elements of every tenant. A route that returns policy sets
  returns the top-level policy sets with the status `ACTIVE`, each with every policy set, policy, and rule it contains,
  whatever the status of a contained policy set.
- **R2** (`policy-admin`). A route that returns policy sets or obligations, given a `resource_types` parameter that is
  neither empty nor `*`, returns only the elements that apply to one of the listed resource types or to any resource
  type, and leaves out the elements that apply only to other resource types.
- **R3** (`policy-admin`). A route that returns obligations returns one entry per tenant, role, and resource type,
  merged from the obligations of every domain of that tenant, so that no obligation of one domain replaces one of
  another. The entry for a resource type also contains the obligations of that tenant and role that apply to any
  resource type.
- **R4** (`policy-admin`). `GET /access/v3/config/policySets` and `GET /access/v1/config/export/all/active` return
  every condition on an M2M subject in its role form: `subject.isM2M` as `subject.roles CONTAINS 'ROLE_M2M'`, and a
  condition on a service account as a condition on the role `ROLE_<service account>`. `GET /access/v4/config/policySets`
  returns every expression as it is stored.
- **R5** (`policy-admin`). `GET /api-version` lists the major versions 1, 2, 3, and 4 for `/access`, and no other.
- **R6** (`policy-admin`). The OpenAPI document of authz-policy-admin in this repository states the request and
  response formats of the routes of ADR-0108 R3, and contract tests check the responses of authz-policy-admin against
  it.

#### Change signal

- **R7** (`policy-admin`). Every `200` response of a collection route under `/access/v3/` or `/access/v4/` carries the
  hash of its collection, and a poll compares with the same hash. The hash is a non-empty string computed from the
  distributed content in a canonical form: two equal distributed contents give one hash, also on replicas of two
  adjacent releases, and any change to the distributed content changes it. The order of the top-level elements of a
  collection, the version of a route, and a `resource_types` filter do not change the hash, and the hash in a response
  is the hash of the state that the response was built from.
- **R8** (`policy-admin`). Except as R12 states, a replica answers a request to a collection route from a committed
  state that it reads after the request arrives and that includes every write that committed before that read. It
  compares the hashes of a poll when it receives the poll, and again when it answers a held poll, each time with a
  committed state that it reads at that point and that includes every write that committed before that read.

#### Polling

- **R9** (`policy-admin`). Except as R12 states, a poll in which the hash of any collection is missing or differs from
  the current hash of that collection gets `200` at once, with a body that marks each collection whose hash is missing
  or differs.
- **R10** (`policy-admin`). Except as R11 and R12 state, a replica holds a poll in which every hash equals the current
  hash, and answers it no later than when its `timeout` parameter or `<poll hold limit>` ends, whichever is first; for a
  poll with a missing or non-positive `timeout`, that time ends when `<poll hold limit>` ends. The replica answers `200`
  as R9 states where a hash differs at the time it answers, and `204` only when that time ends.
- **R11** (`policy-admin`). A replica that already holds `<held poll limit>` polls answers a further poll that R10
  would hold with `503` at once.
- **R12** (`policy-admin`). A replica that stops answers every poll it holds with `204` before it exits, whether or not
  it can read the database. A replica that cannot read the committed state of R8 answers with `503` every request to a
  collection route, and every poll except a held poll of a replica that stops.

### Implementation notes

Adds no requirement. Each write that changes a collection raises a revision of that collection in the transaction of
the write. A replica reads the revisions when a request arrives and again before it answers a held poll, which is one
small query each time, and rebuilds its copy of a collection and the hash only when the revision has moved; it builds a
response from one copy, so the hash and the payload match. The hash can be SHA-256 over canonical JSON of the
distributed content. The first version answers a held poll when its time ends; waking held polls on a change, for
example over PostgreSQL `LISTEN`/`NOTIFY`, can come later without a change to the protocol.

### Justification

Clients hold every tenant and pick one per request, and an administrator marks a top-level set `ACTIVE` to put it in
force (R1). Clients read obligations by tenant, role, and resource type, so the server merges the domains (R3); clients
that predate the M2M expressions read only the role form (R4). A hash of the distributed content makes a client fetch
only when what it receives has changed, and answers from the committed state keep replicas from disagreeing (R7, R8).
Clients poll again at once on `204` and wait 10 seconds after any other answer, which shapes R10 and R11.

### Alternatives considered

- **A1. Compute the hash with database triggers over the rows of each table.** Rejected by R7: it hashes rows rather
  than the distributed content, so a change to a policy set that is not distributed would make every client fetch
  again.
- **A2. Let each replica refresh its copy on a timer.** Rejected by R8: replicas would disagree for up to one period,
  and a client could fetch a collection older than the hash that another replica reported.
- **A3. Answer `204` at once when every hash matches.** Rejected by R10: clients poll again at once on `204`.
- **A4. Hold every poll with no limit.** Rejected by R11: the number of held connections would grow with the number of
  clients.
- **A5. State the response formats as JSON Schema in this record.** Rejected by R6: a format change would then take a
  new record, where the OpenAPI document changes with the code.

## Consequences

Positive:

- A write is visible on every replica as soon as it commits, and a repeated import does not make clients fetch again.
- Early answers to held polls can come later without a change for the clients.

Negative:

- Every distribution request and poll reads the database, so distribution and polling stop while the database does
  not answer; clients keep the configuration they have (R8, R12).
- Until held polls are woken on a change, a client learns of a change up to `<poll hold limit>` late (R10).
- A client over the limit of a replica waits 10 seconds before it polls again (R11).
- A change to the stored form that does not change the role form makes v3 clients fetch an unchanged payload (R7).
- The status of a contained policy set does not keep it out of the distribution (R1).
- The canonical form of the hash cannot change between adjacent releases without a step that keeps both forms (R7).
- authz-policy-admin keeps the role form of M2M conditions for as long as clients read v3 (R4).

Follow-ups:

- The OpenAPI document of authz-policy-admin, with its contract tests (R6).
- Scaling the replicas by the number of held polls, in the chart record.
- Waking held polls on a change.

## Open points

- **O1.** The value of `<poll hold limit>` in R10. It must stay below every read timeout between a client and a replica:
  the 125-second read timeout of the Spring-based clients, and the timeout of any gateway or ingress on the path, so
  that a client gets `204` rather than a timeout. The maintainers decide it; it affects R10.
- **O2.** The value of `<held poll limit>` in R11, per replica. The maintainers decide it with the number of polling
  clients of a large installation and the replica count; it affects R11.
