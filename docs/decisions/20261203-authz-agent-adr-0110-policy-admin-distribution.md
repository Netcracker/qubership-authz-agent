# Distribute the configuration of all tenants, and hold a poll that has nothing new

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
  the distribution routes (R3), `GET /api-version` (R4), the OpenAPI document and contract tests (R10), and the write
  routes that change a tenant configuration (R2, R8).
- [authz-agent-ADR-0109: Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set](20261203-authz-agent-adr-0109-policy-admin-storage.md):
  the database that all replicas share, and the transaction of a write (R7).

## Context

Policy decision points read the configuration of every tenant from the distribution routes of ADR-0108 R3. The Java
client libraries keep all tenants in memory, pick the tenant of a request themselves, keep the obligations in a map by
tenant, role, and resource type, and read the newest API version that `GET /api-version` lists for `/access`.

A client that polls sends the hash it last received for each collection and a timeout of 120 seconds by default. On
`200` it fetches the collections that the response marks as changed; on `204` it polls again at once; on any other
answer, a connection error, or a read timeout it waits 10 seconds and polls again. The Spring-based clients have a fixed
read timeout of 125 seconds. A client treats a response without a hash as a failed fetch.

Several replicas of authz-policy-admin share one database (ADR-0109), and each of them answers distribution routes and
polls.

## Decision

We will serve one snapshot of all tenants per collection with one hash, answer every request from the state the database
has committed, and hold a poll that has nothing new until a change or a time limit, as R1 to R5 and R7 to R13 state.

### Terms

- **tenant configuration**: as ADR-0108 defines it.
- **top-level policy set**: as ADR-0109 defines it.
- **collection**: one of the policy sets, the PIP declarations, and the obligations, each across all tenants.
- **collection route**: a route of ADR-0108 R3 other than `GET /access/v3/config/polling`.
- **distributed content**: what R1 and R3 select for a collection with no `resource_types` filter, with every
  expression as it is stored.
- **poll**: a request to `GET /access/v3/config/polling`.
- **blank**: a character whose code point is U+0020 or lower.
- **whitespace character**: a space, a tab, a line feed, a vertical tab, a form feed, or a carriage return.
- **quoted value**: a `'`, any characters other than `'`, and a `'`; its content is the characters between the two `'`.
- **list of quoted values**: one or more quoted values separated by commas.
- **current hash**: the hash of a collection in the committed state that a replica reads under R8 for the comparison at
  hand.

### Rules

#### Content

- **R1** (`policy-admin`). A collection route returns the elements of every tenant. A route that returns policy sets
  returns the top-level policy sets with the status `ACTIVE`, each with every policy set, policy, and rule it contains,
  whatever the status of a contained policy set. A route that returns PIP declarations merges each tenant's `MAPPING`
  declarations into one `subject.permissions` declaration with `pipType` `MAPPING`, `type` `UUID`, `cacheable` `true`,
  and no `domain`. It merges `productMapping` and `customMapping` separately, combining nested `(attribute, value)`
  entries across all `MAPPING` declarations of the tenant by taking the deduplicated union of their permission lists in
  a deterministic order independent of declaration order, so no declaration replaces another's mappings. It includes
  `productMapping` when at least one `MAPPING` declaration of the tenant has a non-empty `productMapping`, includes
  `customMapping` when at least one has a non-null `customMapping` (preserving an empty `{}` map rather than omitting
  it), and omits the merged declaration when neither field is included.
- **R2** (`policy-admin`). A route that returns policy sets or obligations, given a `resource_types` parameter that is
  neither empty nor `*`, returns only the elements that apply to one of the listed resource types or to any resource
  type, and leaves out the elements that apply only to other resource types.
- **R3** (`policy-admin`). A route that returns obligations returns one entry per tenant, role, and resource type,
  merged from the obligations of every domain of that tenant, so that no obligation of one domain replaces one of
  another. The entry for a resource type also contains the obligations of that tenant and role that apply to any
  resource type.
- **R4** (`policy-admin`). `GET /access/v3/config/policySets` and `GET /access/v1/config/export/all/active` return the
  `target` of each policy set, policy, and rule and the `condition` of each rule, at every depth, as these steps make it
  from the stored expression and as R13 then changes it, and leave out a `target` or a `condition` that the stored
  element does not have:
  1. The expression is scanned from its start for ` OR `. It is split at each match where the text before the match
     holds as many `(` as `)`. A match begins after the end of the previous one, and counts also inside a quoted value
     and inside `GREATER THAN OR EQUAL TO` and `LESS THAN OR EQUAL TO`. Blanks at both ends of each term are removed,
     and an empty term is left out.
  2. A service account is named by a term `subject.serviceAccount EQUALS '<s>'` with a non-empty `<s>`, and by a term
     `subject.serviceAccount IN <list>`, which names each value of the list.
  3. A term `subject.roles CONTAINS 'ROLE_M2M'` is left out where a term of the expression is `subject.isM2M`, and a
     term `subject.roles CONTAINS 'ROLE_<s>'` is left out where step 2 names the service account `<s>`. The same roles
     are removed from the values of a term `subject.roles CONTAINS ANY <list>`. A term from which no value is removed
     stays as it is; otherwise, where one value remains, the term becomes `subject.roles CONTAINS '<role>'`, where two
     or more remain, it becomes `subject.roles CONTAINS ANY` with the remaining values in their order, and where none
     remains, it is left out. Values are counted with their repeats.
  4. A term `subject.isM2M` becomes `subject.roles CONTAINS 'ROLE_M2M'`, a term of step 2 with `EQUALS` becomes
     `subject.roles CONTAINS 'ROLE_<s>'`, and a term of step 2 with `IN` becomes `subject.roles CONTAINS ANY` with
     `'ROLE_<s>'` for each value `<s>`.
  5. The terms are joined with ` OR ` in their order, and a term equal to an earlier term is left out.

  Steps 2, 3, and 4 compare a term, without the blanks at its ends, with the forms they name character for character,
  where `<s>` and `<role>` stand for the content of a quoted value and `<list>` for a list of quoted values. The words
  of a form stand one space apart, as written, except that in step 2 one or more whitespace characters stand between
  `subject.serviceAccount`, the operator, and the value or the list. Around each comma of a list stand any number of
  whitespace characters, or none. A list that steps 3 and 4 write is the quoted values joined by `,` with no spaces.

  Step 4 rewrites only a whole term, so `subject.isM2M` or `subject.serviceAccount EQUALS '<s>'` in a term that joins it
  to another condition by ` AND ` stays as it is, and so do a comparison written with `==` or `=`, a comparison with the
  value on the left, and a pattern match on `subject.serviceAccount`, except as R13 states.
  `GET /access/v4/config/policySets` returns every expression as it is stored.
- **R13** (`policy-admin`). The two routes of R4 rewrite a negated condition on a service account in the text that the
  steps of R4 make. The text is scanned from its start and split into conditions at each ` OR ` and ` AND ` that stands
  outside a quoted value and outside square brackets; a match begins after the end of the previous one. A `'` outside
  square brackets opens a quoted value where it begins the text or follows a space, a `,`, or a `(`, and the next `'`
  closes it. Outside a quoted value, each `[` raises the bracket depth by one and each `]` lowers it, never below zero.

  A condition that, without the blanks at its ends, is `subject.serviceAccount NOT EQUALS '<s>'`,
  `subject.serviceAccount != '<s>'`, `'<s>' NOT EQUALS subject.serviceAccount`, or `'<s>' != subject.serviceAccount`
  becomes `subject.roles NOT CONTAINS 'ROLE_<s>'`, and a condition `subject.serviceAccount NOT IN <list>` becomes
  `subject.roles NOT CONTAINS ANY` with `'ROLE_<s>'` for each value `<s>`, the values joined by `,` with no spaces. Here
  `<s>` stands for the content of a quoted value and `<list>` for a list of quoted values, the words of a form stand one
  space apart, and around each comma of a list stand any number of spaces, or none. The replacement keeps the blanks at
  the ends of the condition, the rest of the text stays as it is, and a term that the replacement makes equal to another
  term stays.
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

#### Polling

- **R9** (`policy-admin`). Except as R10 (invalid `timeout`) and R12 state, a poll in which the hash of any collection
  is missing or differs from the current hash of that collection gets `200` at once, with a body that marks each
  collection whose hash is missing or differs.
- **R10** (`policy-admin`). A poll whose `timeout` parameter is present, non-empty, and not a base-10 integer gets
  `400` at once, before reading the database or comparing hashes. Otherwise, except as R11 and R12 state, a replica
  holds a poll in which every hash equals the current hash, and answers it no later than when its `timeout` parameter
  (in seconds) or `<poll hold limit>` ends, whichever is first; for a poll with a missing, empty, or non-positive
  `timeout`, that time ends when `<poll hold limit>` ends. The replica answers `200` as R9 states where a hash differs
  at the time it answers, and `204` only when that time ends.
- **R11** (`policy-admin`). A replica that already holds `<held poll limit>` polls answers a further poll that R10
  would hold with `503` at once.
- **R12** (`policy-admin`). A replica that stops answers every poll it holds with `204` before it exits, whether or not
  it can read the database. A replica that cannot read the committed state of R8 answers with `503` every request to a
  collection route, and every poll except a poll that gets `400` under R10 and a held poll of a replica that stops.

### Implementation notes

Adds no requirement. Each write raises a revision of the collections it changes, in its transaction, and a replica
rebuilds its copy of a collection and the hash only when the revision has moved. Waking held polls on a change, for
example over PostgreSQL `LISTEN`/`NOTIFY`, can come later without a change to the protocol.

### Justification

Clients hold every tenant and pick one per request, read each tenant's `MAPPING` PIP declarations merged into one
`subject.permissions` entry (R1), and read obligations by tenant, role, and resource type (R3); clients that predate
the M2M expressions read only the role form (R4). R4 gives every expression the text that v3
clients already receive for it, so that a client and its tests see no change. A client that reads only the role form
cannot evaluate a negated condition on a service account, so R13 rewrites it into the role form. A hash of the
distributed content makes a client fetch only when what it receives has changed, and answers from the committed state
keep replicas in agreement (R7, R8). Clients poll again at once on `204` and wait 10 seconds after any other answer
(R10, R11).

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
- **A6. Return every condition on an M2M subject in its role form wherever it stands, such as `subject.isM2M` joined to
  another condition by ` AND ` and a comparison written with `==`.** Rejected by R4: v3 clients would get another text
  for expressions they already receive, and a pattern match or a null test on `subject.serviceAccount` would still have
  no counterpart among the conditions on `subject.roles`.

## Consequences

Positive:

- A write is visible on every replica as soon as it commits, and a repeated import does not make clients fetch again.

Negative:

- Every distribution request and poll reads the database, so distribution and polling stop while the database does not
  answer; clients keep the configuration they have (R8, R12).
- Each collection route serves a single committed snapshot of its own collection (R8; ADR-0109 R7), while separate
  requests to `policySets`, `pips`, and `obligations` may observe different committed states when a write commits
  between them.
- Until held polls are woken on a change, a client learns of a change up to `<poll hold limit>` late (R10).
- A client over the limit of a replica waits 10 seconds before it polls again (R11).
- A change to the stored form that does not change the role form makes v3 clients fetch an unchanged payload (R7).
- The way the hash is computed cannot change between adjacent releases without a step that keeps both ways (R7).
- authz-policy-admin keeps the role form of M2M conditions for as long as clients read v3 (R4).
- A v3 client that reads only the role form cannot evaluate a condition on an M2M subject that R4 and R13 do not
  rewrite; it gets that condition as the steps of R4 leave it (R4, R13).
- A v3 response holds the terms of an expression without the blanks at their ends, and R4 leaves out a repeated term,
  also in an expression with no condition on an M2M subject; a term that R13 makes equal to another stays. Where ` OR `
  stands inside a quoted value or inside `GREATER THAN OR EQUAL TO` or `LESS THAN OR EQUAL TO`, step 1 of R4 splits
  there too, so the blanks and a repeated piece are lost at that point (R4).
- R13 reads quoted values and square brackets by the characters around them, not by the grammar of an operand. After an
  operand with an unbalanced `[`, with a `'` after a `(` or a `,`, or with a `]` inside a quoted part within square
  brackets, a negated condition can stay as R4 leaves it, and text inside such an operand or in a quoted value after it
  can be rewritten as a negated condition, which can leave an expression that no longer parses (R13).

Follow-ups:

- The OpenAPI document of authz-policy-admin, with its contract tests (ADR-0108 R10).
- Scaling the replicas by the number of held polls, in the chart record.
- Waking held polls on a change.

## Open points

- **O1.** The value of `<poll hold limit>` in R10, below every read timeout between a client and a replica: the 125
  seconds of the Spring-based clients and the timeout of any gateway or ingress on the path. The maintainers decide it;
  it affects R10.
- **O2.** The value of `<held poll limit>` in R11, per replica. The maintainers decide it with the number of polling
  clients of a large installation and the replica count; it affects R11.
