# Distribute the configuration of all tenants, and hold a poll that has nothing new

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.

#### Related ADRs

- [authz-agent-ADR-0083: Compare operands as the Java values legacy reads, and a number by value](20261024-authz-agent-adr-0083-operands-as-java-values.md):
  case-insensitive string equality used by the `resource_types` filter (R2) and concrete resource type matching in
  obligations (R3).
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the expression grammar shared by the `resource_types` filter (R2) and the v3 rewrite (R4 and R13).
- [authz-agent-ADR-0092: Accept any verified token in Authorization and limit a caller that is not M2M to its tenant](20261029-authz-agent-adr-0092-tokens-in-authorization.md):
  verified M2M identity for role-form equivalence (ADR-0092 R6, ADR-0092 R7, ADR-0092 R10, and ADR-0092 R21).
- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md):
  handling of missing and rejected snapshots (ADR-0093 R16 to ADR-0093 R21).
- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the distribution routes (R3), `GET /api-version` (R4), the OpenAPI document and contract tests (R10), and the write
  routes that change a tenant configuration (R2, R8).
- [authz-agent-ADR-0109: Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set](20261203-authz-agent-adr-0109-policy-admin-storage.md):
  the database that all replicas share, and the transaction of a write (R7).
- [authz-agent-ADR-0114: Keep the contract of access-control 6.1.6 in authz-policy-admin, and depart from it only by a numbered ADR rule](20261216-authz-agent-adr-0114-policy-admin-compatibility.md):
  observable-contract parity and departure naming (ADR-0114 R1 and ADR-0114 R2).

## Context

Policy decision points read the configuration of every tenant from the distribution routes of ADR-0108 R3. The Java
client libraries keep all tenants in memory, pick the tenant of a request themselves, keep the obligations in a map by
tenant, role, and resource type, and read the newest API version that `GET /api-version` lists for `/access`. Clients
that evaluate `subject.isM2M` and `subject.serviceAccount` directly read `/access/v4/config/policySets`, while older
in-process clients that evaluate only the role form read `/access/v3/config/policySets` or
`/access/v1/config/export/all/active`.

A client that polls sends the hash it last received for each collection and a timeout of 120 seconds by default. On
`200` it fetches the collections that the response marks as changed; on `204` it polls again at once; on any other
answer, a connection error, or a read timeout it waits 10 seconds and polls again. The Spring-based clients have a fixed
read timeout of 125 seconds. A client treats a response without a hash as a failed fetch.

Several replicas of authz-policy-admin share one database (ADR-0109), and each of them answers distribution routes and
polls.

## Decision

We will serve one snapshot of all tenants per collection with one hash and cross-collection snapshot metadata, answer
every request from the state the database has committed, and hold a poll that has nothing new until a change or a
bounded hold duration, as R1 to R5 and R7 to R16 state.

### Terms

- **tenant configuration**: as ADR-0108 defines it.
- **top-level policy set**: as ADR-0109 defines it.
- **collection**: one of the policy sets, the PIP declarations, and the obligations, each across all tenants.
- **collection route**: a route of ADR-0108 R3 other than `GET /access/v3/config/polling`.
- **distributed content**: what R1 and R3 select for a collection with no `resource_types` filter, with every
  expression as it is stored, plus each tenant's merged wildcard (`all`) obligations before expansion into concrete
  resource types. It excludes hashes, snapshot metadata, change metadata, JSON formatting, object member order, set
  order of permissions and fields, and the order of independent top-level elements.
- **role form**: the policy-expression form served on `/access/v3/config/policySets` and
  `/access/v1/config/export/all/active` under R4 and R13. The **direct form** is the stored expression form served on
  `/access/v4/config/policySets`.
- **poll**: a request to `GET /access/v3/config/polling`.
- **current hash**: the hash of a collection in the committed state that a replica reads under R8 for the comparison at
  hand.

### Rules

#### Content

- **R1** (`policy-admin`). A collection route returns the elements of every tenant. A route that returns policy sets
  returns the top-level policy sets with the status `ACTIVE`, each with every policy set, policy, and rule it contains,
  whatever the status of a contained policy set. On a route that returns PIP declarations, `MAPPING` declarations of a
  tenant are projected as follows:
  - When a tenant has a single `MAPPING` declaration whose name is `subject.permissions`, the route serves that
    declaration with `pipType` `MAPPING`, `type` `UUID`, its stored `cacheable` flag (defaulting to `true` when absent
    or `null`), its stored `domain` when set, and whichever of `productMapping` and `customMapping` is a valid nested
    `(attribute, value)` mapping object of permission-string arrays (preserving an empty `{}` map when present and
    omitting an absent, `null`, or invalid field). That lone `subject.permissions` declaration is served even when both
    `productMapping` and `customMapping` are absent, `null`, or omitted (for example, after an empty permission
    assignment creates a bare `subject.permissions` declaration).
  - When a tenant has more than one `MAPPING` declaration, or a single `MAPPING` declaration with another name
    (`subject.permissions.*`), the route merges the tenant's `MAPPING` declarations into one `subject.permissions`
    declaration with `pipType` `MAPPING`, `type` `UUID`, `cacheable` `true`, and no `domain` (a tenant with more than
    one `MAPPING` declaration stays in this merged branch even when ignored declarations leave one valid
    `subject.permissions` declaration). Any declaration whose non-null `productMapping` or `customMapping` is not a
    valid nested `(attribute, value)` mapping object of permission-string arrays is ignored whole. If no valid `MAPPING`
    declaration remains, the merged declaration is omitted. Otherwise, the route merges `productMapping` and
    `customMapping` separately across the remaining valid declarations, combining nested `(attribute, value)` entries by
    taking the deduplicated union of their permission lists in a deterministic order independent of declaration order so
    no declaration replaces another's mappings. The route serves the merged declaration with `productMapping` (as `{}`
    when no remaining valid declaration has non-empty `productMapping` entries) and with `customMapping` when at least
    one remaining valid declaration has a non-null `customMapping` (preserving an empty `{}` map rather than omitting
    it).
- **R2** (`policy-admin`). On `GET /access/v3/config/policySets`, `GET /access/v4/config/policySets`,
  `GET /access/v1/config/export/all/active`, and `GET /access/v3/config/obligations`, the `resource_types` query
  parameter is parsed across all occurrences as comma-separated values trimmed of surrounding white space, ignoring
  empty values. When no non-empty value is present or any value is `*`, filtering is disabled and all elements of R1
  and R3 are returned. Otherwise, resource type names are matched case-insensitively under ADR-0083 string equality.
  For policy sets, filtering operates conservatively on top-level policy sets, keeping all nested policy sets, policies,
  and rules of each included set unchanged. A top-level policy set is omitted when its `target` parses under ADR-0090
  and every disjunct restricts `resourceType` through exact case-insensitive membership constraints (`=`, `==`,
  `EQUALS`, `!=`, `NOT EQUALS`, `IN`, or `NOT IN` against quoted strings) exclusively to values outside the requested
  set (predicates outside exact case-insensitive membership, such as `MATCH`, are treated as unconstrained while exact
  constraints in the same conjunction still apply). Every other top-level policy set is included, including sets with
  an empty or `true` `target`, sets whose `target` does not constrain `resourceType`, and sets whose `target` does not
  parse under ADR-0090. For obligations, filtering applies together with wildcard expansion as R3 states. R16 bounds
  the `resource_types` parameter count and the filtered response size.
- **R3** (`policy-admin`). A route that returns obligations returns one entry per tenant, role, and resource type,
  merged from the obligations of every domain of that tenant, so that no obligation of one domain replaces one of
  another. Concrete resource types are matched case-insensitively under ADR-0083 string equality across all domains and
  roles of that tenant (including within a single domain), and each concrete resource type's canonical spelling for that
  tenant is its lexicographically smallest stored spelling in UTF-8 byte order. Operation `ALL` expands to both `READ`
  and `WRITE`. For each tenant, role, resource type, and operation (`READ` or `WRITE`), `FULL_ACCESS` from any
  contributing obligation yields full access for that operation; otherwise, the field lists of contributing obligations
  are combined by set union per field-policy type in a deterministic order. Wildcard obligations (resource type `all`,
  matched case-insensitively and normalized to `all` in output) apply to any resource type:
  - With an active `resource_types` filter (R2), requested names are deduplicated case-insensitively keeping the first
    requested spelling; wildcard obligations are expanded and merged into each requested resource type alongside any
    concrete obligations for that type (using the concrete type's canonical spelling when matched, the requested
    spelling when unlisted, and `all` when `all` is requested), and unrequested concrete types are omitted.
  - Without an active `resource_types` filter, wildcard obligations are merged into every concrete resource type
    present in that tenant's obligations across all domains and roles (independent of policy sets). Each role's merged
    wildcard entry is also retained under resource type `all` as a fallback for unlisted concrete resource types; a
    concrete entry already includes its wildcard contribution and takes precedence over `all`, so filtered and
    unfiltered reads agree on field access for every resource type. This departs from access-control 6.1.6, which omits
    `all` whenever any concrete resource type exists; this departure widens access for unlisted resource types on
    unfiltered reads (ADR-0114 R2).
- **R4** (`policy-admin`). `GET /access/v4/config/policySets` returns the `target` of each policy set, policy, and rule
  and the `condition` of each rule, at every depth, as it is stored, leaving out any `target` or `condition` that the
  stored element does not have. `GET /access/v3/config/policySets` and `GET /access/v1/config/export/all/active` parse
  each stored `target` and `condition` at every depth with the expression grammar of ADR-0090, rewrite projectable M2M
  predicates in place into the role form of R13, and leave out any `target` or `condition` that the stored element does
  not have. Text inside quoted string literals, JSONPath square brackets, and compound operators such as
  `GREATER THAN OR EQUAL TO` and `LESS THAN OR EQUAL TO` is never split or rewritten. If a stored expression does not
  parse under ADR-0090 and references neither `subject.isM2M` nor `subject.serviceAccount` (such as a historical
  expression preserved by migration), both routes return it unchanged. If a stored expression references `subject.isM2M`
  or `subject.serviceAccount` in a form that has no role projection under R13 (including an unparseable expression
  containing either attribute), the affected v3 and v1 exports fail with `503` and an operator diagnostic naming the
  tenant and element; the route never omits the rule or returns a partial collection. Failing such exports with `503`
  departs from access-control 6.1.6, which serves those predicates in a `200` response; this departure can widen access
  for v3 or v1 evaluators retaining an older snapshot when a later write adds a `DENY` rule or narrows permissions,
  while cold-start evaluators fail closed (ADR-0114 R2).
- **R13** (`policy-admin`). Within the ADR-0090 grammar (which has no parentheses and no standalone `NOT`), the role
  form of R4 rewrites each projectable M2M predicate in place as one atomic predicate so operator precedence and
  conjunction or disjunction structure never change:
  - Standalone `subject.isM2M`, and any equality, inequality, or membership predicate (`=`, `==`, `EQUALS`, `!=`,
    `NOT EQUALS`, `IN`, or `NOT IN`, with either operand order for equality and inequality) comparing `subject.isM2M`
    only against boolean literals (`true`, `false`) parsed as boolean literals under ADR-0090, is rewritten by its
    truth value over `subject.isM2M`: holding only for `true` becomes `subject.roles CONTAINS 'ROLE_M2M'`; holding only
    for `false` becomes `subject.roles NOT CONTAINS 'ROLE_M2M'`; holding for both becomes `true`; holding for neither
    becomes `false`.
  - `subject.serviceAccount` compared equal (`=`, `==`, or `EQUALS`, with either operand order) to a non-empty quoted
    string `'<s>'` becomes `subject.roles CONTAINS 'ROLE_<s>'`; compared not equal (`!=` or `NOT EQUALS`, with either
    operand order) to `'<s>'` becomes `subject.roles NOT CONTAINS 'ROLE_<s>'`.
  - `subject.serviceAccount IN` a list literal of one or more non-empty quoted strings becomes
    `subject.roles CONTAINS 'ROLE_<s>'` (one value) or `subject.roles CONTAINS ANY 'ROLE_<s1>','ROLE_<s2>',...` (two
    or more values). `subject.serviceAccount NOT IN` over the same list becomes `subject.roles NOT CONTAINS 'ROLE_<s>'`
    (one value) or `subject.roles NOT CONTAINS ANY 'ROLE_<s1>','ROLE_<s2>',...` (two or more values).
  - Within a disjunction, `subject.roles CONTAINS` or `CONTAINS ANY` terms (or list elements) already covered by a
    rewritten M2M predicate in the same disjunction may be omitted only when evaluation semantics stay identical.

  Any predicate involving `subject.isM2M` or `subject.serviceAccount` outside these forms (including an empty string
  literal alone or inside an `IN` or `NOT IN` list, `MATCH`, null tests, or dynamic operands) has no role form and must
  never drop list elements silently. A literal role test in the input keeps its ordinary meaning and implies no direct
  M2M attribute on write. Rewriting negated M2M predicates and M2M predicates inside conjunctions in place through the
  ADR-0090 grammar departs from access-control 6.1.6, which leaves those forms unrewritten; this departure can widen
  access where an `ALLOW` rule uses a negated M2M predicate on a v3 or v1 evaluator (ADR-0114 R2).
- **R14** (`client`). `authz-agent` fetches `/access/v4/config/policySets` with `/access/v3/config/pips` from
  authz-policy-admin (other policy sources keep ADR-0090). Role-form exports (`/access/v3/config/policySets` and
  `/access/v1/config/export/all/active`) preserve direct-form decisions only while every consumer reading them maps
  verified subjects so `ROLE_M2M` agrees with ADR-0092 R10 (including Kubernetes tokens of ADR-0092 R7 and `level`-only
  M2M tokens of ADR-0092 R21) and `ROLE_<name>` agrees with `subject.serviceAccount` without colliding with ordinary
  roles. Installations that cannot satisfy this precondition must upgrade consumers to v4.
- **R16** (`policy-admin`). The `resource_types` query parameter is bounded in count by ADR-0108 R10, and any filtered
  collection response whose projected compact UTF-8 JSON body (including wildcard expansion under R3) exceeds 24 MiB
  (25165824 bytes) aborts without unbounded buffering and returns `400` with `LIMIT_EXCEEDED`. This departs from
  access-control 6.1.6, which imposes neither a count bound nor a 24 MiB ceiling on filtered collection responses; this
  departure can widen access for filtered evaluators retaining an older snapshot when a later write adds a `DENY` rule
  or narrows obligations, while cold-start evaluators fail closed (ADR-0114 R2).
- **R5** (`policy-admin`). `GET /api-version` lists the major versions 1, 2, 3, and 4 for `/access`, and no other.

#### Change signal

- **R7** (`policy-admin`). Every `200` response of a collection route under `/access/v3/` or `/access/v4/` carries the
  hash of its collection, and a poll compares with the same hash. The hash is a non-empty string computed from the
  distributed content. Replicas of one release and of two adjacent releases give one hash for equal distributed content,
  and the order of the top-level elements of a collection, the version of a route, and a `resource_types` filter do not
  change it.
- **R8** (`policy-admin`). Except as R12 states, a replica answers a request to a collection route from a committed
  state that it reads after the request arrives and that includes every write that committed before that read. It
  compares the hashes of a poll when it receives the poll, and again when it answers a held poll, each time with a
  committed state that it reads at that point and that includes every write that committed before that read.
- **R15** (`policy-admin`, `client`). Every `200` response of a v3 or v4 collection route carries a backward-compatible
  HTTP response header (defined in ADR-0108 R10) naming the committed global snapshot revision and the last-changed
  revision of each collection in that snapshot, read within the same ADR-0109 R7 snapshot as the response body.
  `authz-agent` and upgraded consumers install a candidate combination of collections (fetched and retained alike) only
  when every collection in that combination has its own last-changed revision equal to the last-changed revision
  reported for that collection by the newest fetched response (the one with the largest global snapshot revision). On
  mismatch they retry with bounded backoff and retain the last accepted snapshot on failure (ADR-0093 R16 to
  ADR-0093 R21). A complete consistent snapshot that omits a previously present tenant retires that tenant's
  configuration. Un-upgraded in-process Java clients that ignore the header remain supported with the documented
  transient tearing window.

#### Polling

- **R9** (`policy-admin`). Except as R10 (invalid or repeated `timeout`) and R12 state, a poll in which the hash of any
  collection is missing or differs from the current hash of that collection gets `200` at once, with a body that marks
  each collection whose hash is missing or differs. A full holding queue under R11 does not change this answer.
- **R10** (`policy-admin`). A poll with more than one `timeout` parameter, or with a non-empty `timeout` that is not a
  signed base-10 integer in seconds, gets `400` at once, before reading the database or comparing hashes. Otherwise,
  except as R11 and R12 state, a poll in which every hash equals the current hash has a hold duration measured from
  receipt of the poll: the shorter of its `timeout` parameter (in seconds, capping values above 64-bit integer range at
  the maximum) and a server-side maximum hold duration when `timeout` is positive, or that maximum hold duration when
  `timeout` is missing, empty, or non-positive. The replica holds the poll for up to that hold duration. When that hold
  duration ends without an earlier answer, the replica starts the answer-time committed-state comparison of R8 under a
  bounded final-check timeout so that the maximum hold duration plus that timeout stays strictly below the read timeout
  of Spring-based clients and any gateway or ingress timeout on the path. The replica answers `200` as R9 states where
  a hash differs during the hold or at that comparison, answers `204` only once that hold duration has ended and that
  comparison matches (or when the replica stops under R12), and, unless the replica stops under R12, answers `503`
  under R12 when that comparison fails or exceeds its timeout. Returning `400` on invalid or repeated `timeout`,
  treating empty or non-positive `timeout` as the server maximum, and bounding hold duration depart from
  access-control 6.1.6, which returns `500` on non-integer, empty, or non-positive values, reads only the first repeated
  value, and applies no server maximum; this departure does not widen access (ADR-0114 R2).
- **R11** (`policy-admin`). Each replica enforces an upper bound on the number of polls it holds concurrently; once
  that bound is reached, the replica answers any further poll that R10 would hold with `503` at once. Every completion
  or observed client disconnect releases its slot at once.
- **R12** (`policy-admin`). During graceful shutdown, a replica completes every still-connected poll it holds with
  `204` before it exits, without a database dependency, taking precedence over R8, R9, R10, and R11; delivery after a
  client disconnect or process crash is outside the contract. A replica that cannot read the committed state of R8
  answers with `503` every request to a collection route, and every poll except a poll that gets `400` under R10 and a
  held poll during graceful shutdown.

### Implementation notes

Adds no requirement. Each write raises a revision of the collections it changes, in its transaction, and a replica
rebuilds its copy of a collection and the hash only when the revision has moved. The operational bounds of R10 and R11
are kept in code and documented under `## Limits` in `components/authz-policy-admin/README.md`. Waking held polls on a
change, for example over PostgreSQL `LISTEN`/`NOTIFY`, can come later without a change to the protocol.

### Justification

Clients hold every tenant and pick one per request, read each tenant's `MAPPING` PIP declarations merged into one
`subject.permissions` entry (R1), and read obligations merged per tenant, role, and resource type (R3). Conservative
filtering by `resource_types` ensures an in-process client never misses an applicable policy set such as a `DENY` rule
with `target: "true"` or `IN`, which would widen access compared to an unfiltered fetch (R2). Defining the obligation
merge and wildcard expansion rules keeps independent implementations in agreement on field visibility across domains
(R3). Retaining `all` alongside concrete resource types in unfiltered obligation responses keeps filtered and
unfiltered reads consistent for unlisted resource types, because in-process evaluators fall back to `all` when a
concrete resource type is absent (R3). Older v3 clients read only the role form and cannot evaluate positive or negated
predicates on `subject.isM2M` or `subject.serviceAccount`, while atomic in-place rewriting through the ADR-0090 grammar
preserves operator precedence and keeps quoted literals, JSONPath brackets, and compound operators intact; refusing to
drop empty strings silently or serve non-projectable M2M predicates in v3 prevents silent decision changes (R4, R13,
R14). Bounding `resource_types` count and aborting filtered responses past 24 MiB prevents unbounded memory expansion
from wildcard obligations (R16). A hash of the distributed content makes a client fetch only when what it receives has
changed, answers from the committed state keep replicas in agreement, and a per-collection revision vector in a response
header lets `authz-agent` and upgraded consumers combine collections from one committed view without redundant
refetches or breaking un-upgraded clients (R7, R8, R15). Clients poll again at once on `204` and wait 10 seconds after
any other answer, so holding polls and bounding the hold duration plus the final-check timeout below client and gateway
read timeouts, together with capping concurrent held polls per replica and releasing slots on disconnect, prevent tight
polling loops, read timeouts, and unbounded connection growth (R9, R10, R11, and R12).

### Alternatives considered

- **A1. Compute the hash with database triggers over the rows of each table.** Rejected by R7: it hashes rows rather
  than the distributed content, so a change to a policy set that is not distributed would make every client fetch
  again.
- **A2. Let each replica refresh its copy on a timer.** Rejected by R8: replicas would disagree for up to one period,
  and a client could fetch a collection older than the hash that another replica reported.
- **A3. Answer `204` at once when every hash matches.** Rejected by R10: clients poll again at once on `204`.
- **A4. Hold every poll with no limit.** Rejected by R11: the number of held connections would grow with the number of
  clients.
- **A5. State the response formats as JSON Schema in this record.** Rejected by ADR-0108 R10: a format change would
  then take a new record, where the OpenAPI document changes with the code.
- **A6. Rewrite v3 expressions by scanning raw text for ` OR ` and ` AND ` without parsing the expression grammar.**
  Rejected by R4 and R13: raw text splitting corrupts expressions containing ` OR ` inside quoted literals or compound
  operators (`GREATER THAN OR EQUAL TO`, `LESS THAN OR EQUAL TO`), which can break parsing or alter authorization
  decisions on v3 clients.
- **A7. Filter `resource_types` only by exact string match on `resourceType == '<rt>'`.** Rejected by R2: omitting
  policy sets whose `target` is `true`, `IN`, or `OR` can drop applicable `DENY` rules and widen access compared to an
  unfiltered fetch.

## Consequences

Positive:

- A write is visible on every replica as soon as it commits, and a repeated import does not make clients fetch again.
- Valid expressions containing ` OR ` inside quoted literals, JSONPath brackets, or compound operators remain intact
  and parseable on both v3 and v4 routes (R4, R13).

Negative:

- Every distribution request and poll reads the database, so distribution and polling stop while the database does not
  answer; clients keep the configuration they have (R8, R12).
- Un-upgraded in-process Java clients that ignore the snapshot header of R15 may still observe different committed
  states across separate `policySets`, `pips`, and `obligations` requests when a write commits between them (R15).
- Conservative `resource_types` filtering may return policy sets whose `target` uses an unsupported predicate (such as
  `MATCH`), does not parse, or is `true`, alongside sets restricted to the requested types (R2).
- Until held polls are woken on a change, while the database answers, a client learns of a change up to the server's
  maximum poll hold duration plus the bounded final-check timeout late (R8, R10).
- The answer-time comparison runs when the hold ends, so a held poll answers after its hold duration by up to the
  bounded final-check timeout (R8, R10).
- A client over the concurrent held-poll bound of a replica waits 10 seconds before it polls again (R11).
- A change to the stored form that does not change the role form makes v3 clients fetch an unchanged payload (R7).
- The way the hash is computed cannot change between adjacent releases without a step that keeps both ways (R7).
- authz-policy-admin keeps the role form of M2M predicates for as long as clients read v3 (R4, R13).
- Retaining `all` alongside concrete resource types in unfiltered obligation responses changes the unfiltered payload
  compared to access-control 6.1.6 and requires an allowed-differences entry during migration verification (R3).
- A stored expression containing `subject.isM2M` or `subject.serviceAccount` outside the rewritten forms of R13 (such
  as one preserved by migration) causes v3 and v1 policy exports to fail with `503` until repaired, while v4 keeps
  serving it (R4, R13).

Follow-ups:

- The OpenAPI document of authz-policy-admin, with its contract tests (ADR-0108 R10).
- Switch `authz-agent` to pull policy sets from `/access/v4/config/policySets` and enforce the snapshot header of R15
  so it evaluates stored M2M expressions directly from consistent snapshots (R4, R14, and R15).
- Scaling the replicas by the number of held polls, in the chart record.
- Waking held polls on a change.
