# Check every write with the agent's reader, and refuse a write whole with a list of errors

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.
- The Netcracker/qubership-authz-agent maintainers (`kichasov`) set the limit values of R9 to R13, R16, and R18.

#### Related ADRs

- [authz-agent-ADR-0082: Evaluate jsonPath with our own Go package instead of a third-party library](20261023-authz-agent-adr-0082-own-jsonpath-evaluator.md):
  the JSONPath subset checked on `GENERAL` `type: JSON` PIP declarations (R15, R20).
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the shared reader that checks policy sets and PIP declarations (R1, R8, R20).
- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the administration routes (R2) and the OpenAPI document (R10).
- [authz-agent-ADR-0109: Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set](20261203-authz-agent-adr-0109-policy-admin-storage.md):
  a write commits whole (R7) and after the previous write to its tenant (R8); 128-bit UUID top-level policy set ids
  (R4); the `jsonb` values whose stored size R12 and R16 limit (R4, R5).
- [authz-agent-ADR-0110: Distribute the configuration of all tenants, and hold a poll that has nothing new](20261203-authz-agent-adr-0110-policy-admin-distribution.md):
  the collection routes whose responses this record's R13 limits, and the grammar-aware v3 expression rewrite
  (ADR-0110 R4, R13).
- [authz-agent-ADR-0111: Verify every token on the routes of authz-policy-admin, and let tenant administrators and policy managers write](20261203-authz-agent-adr-0111-policy-admin-access.md):
  the callers that may write and tenant binding of stored elements (R4).
- [authz-agent-ADR-0114: Keep the contract of access-control 6.1.6 in authz-policy-admin, and depart from it only by a numbered ADR rule](20261216-authz-agent-adr-0114-policy-admin-compatibility.md):
  observable-contract parity and departure naming (ADR-0114 R1 and ADR-0114 R2).

## Context

ADR-0090 decides that the agent reads the policy sets and PIP declarations of a tenant through one strict reader. An
element that the reader cannot read, or an unsupported form (ADR-0090), makes the agent reject the new snapshot of that
tenant: the tenant keeps its previous configuration and gets no later change until the element is fixed, and the agent
denies the requests of a tenant with no snapshot yet. The author of the policy learns of it only from the agent's logs
and metrics. The agent does not read obligations.

The administration routes of ADR-0108 R2 write policy sets, PIP declarations, obligations, and permissions; some build
the stored policy set from the fields of the request.

## Decision

We will check the policy sets and PIP declarations a write adds or changes with the ADR-0090 reader of
authz-policy-admin's own release, which the agent of that release uses, check every request body and path parameter
against its request format and write-time PIP rules, and answer a refused write with a list of its errors, as R1 to R4
and R6 to R21 state.

### Terms

- **write**: a request that ADR-0111 allows, to a route of ADR-0108 R2 other than a `GET` or `HEAD` route.
- **stored form**: an element as authz-policy-admin stores it, after it builds the element from the fields of the
  request where the route does so.
- **measurement form**: compact UTF-8 JSON with no insignificant whitespace, escaping `"` and `\` and the standard
  control characters `\b`, `\f`, `\n`, `\r`, and `\t` with two-character escapes, other control characters (`U+0000` to
  `U+001F`) with six-character `\u00xx` escapes, and leaving all other Unicode scalar values unescaped (no HTML
  escaping). Numbers are measured as exact plain decimals with no leading plus, unnecessary leading zeros, or trailing
  fractional zeros, no decimal point for integers, and `0` for zero. Object member order does not affect length.
- **stored size**: of one or more tenant configurations, the sum of the byte lengths in measurement form of each `jsonb`
  value holding their top-level policy sets, PIP declarations, and obligations (ADR-0109 R4 and ADR-0109 R5), so a
  value read back from the database and a value a write would store measure identically when unchanged.
- **blank string**: a string that is empty or holds only Unicode white-space characters.
- **built-in subject attribute**: one of `subject.id`, `subject.name`, `subject.type`, `subject.serviceAccount`,
  `subject.roles`, `subject.scopes`, `subject.permissions`, or `subject.isM2M` (`subject.permissionScope` and
  `subject.permissionScope.*` are not in this set). Applies to policy expressions (targets, conditions, and predicates).
- **built-in PIP subject attribute**: one of `subject.id`, `subject.name`, `subject.type`, `subject.serviceAccount`,
  `subject.roles`, `subject.scopes`, or `subject.isM2M` (`subject.permissions`, `subject.permissionScope`, and
  `subject.permissionScope.*` are not in this set). Applies to `requestAttributes` on `GENERAL` and `FILTERED` PIP
  declarations and to `productMapping` and `customMapping` keys on `MAPPING` PIP declarations.
- **written element**: a top-level policy set that a write adds or changes, or a PIP declaration that a write adds or
  replaces. A write changes a top-level policy set when it replaces the set, changes its own fields or its status, or
  adds, changes, or removes an element the set contains. A policy set or a PIP declaration that the write removes is not
  a written element.
- **reader**: the reader of ADR-0090.
- **request format**: the format of the body and path parameters of a route in the OpenAPI document of
  authz-policy-admin (ADR-0108 R10).
- **collection response**: the body of a collection route of ADR-0110 with no `resource_types` filter.

### Rules

#### Content

- **R1** (`policy-admin`). A write is refused when the reader fails or isolates a written element in its stored form,
  finds in it an unsupported form, or marks a policy set in it as failing every evaluation, except as R17 states. A
  written top-level policy set is read whatever its status. Where a write route normalizes role-form M2M predicates
  into stored form, it parses expressions with the ADR-0090 grammar rather than splitting raw text, and every
  expression accepted under this rule remains syntactically valid under ADR-0090 both as stored and after the v3
  rewrite of ADR-0110 R4 and R13. Top-level policy sets and PIP declarations that the write leaves unchanged are not
  checked.
- **R19** (`policy-admin`). Size checks under R9 run first. Raw-body checks (R18) and request-format checks (R7) run
  before the reader parses written elements. Except as R17 states, a written element that passes R18 and R7 and that
  the reader cannot parse gets one `ELEMENT_UNREADABLE` error under R1 with the reader's message, and R1, R2, R8, R10,
  and R20's single-declaration checks skip secondary errors for that element; R8's shared single-declaration PIP
  structural checks and R20's single-declaration checks run only on written elements that the reader parses without
  isolation. R20's cross-element PIP reference check runs over the resulting tenant on any write that adds, changes, or
  removes a PIP declaration. Remaining elements and limits still report all independent errors in one refusal under R15.
- **R2** (`policy-admin`). A write is refused when a policy in a written element reads a PIP that is not available
  under that name in the tenant's resulting distribution under ADR-0110 R1, except as R17 states. A `MAPPING`
  declaration's name consumed by merging into `subject.permissions` under ADR-0110 R1 does not satisfy a reference to
  that consumed name. Refusing writes that reference undeclared PIPs departs from access-control 6.1.6 where it accepts
  an undeclared PIP reference; this departure can widen access when a refused write would have added a `DENY` rule or
  narrowed an existing policy (ADR-0114 R2).
- **R3** (`policy-admin`, `client`, `policy`). A write that removes or replaces a PIP declaration is not refused solely
  because a stored policy set reads that PIP. When an active policy evaluates a missing, isolated, or unavailable PIP,
  the snapshot still loads, and the evaluator (`authz-agent` on the ADR-0090 reader and upgraded in-process evaluators)
  denies any decision whose applicable evaluation path depends on that missing source (including negated predicates and
  applicable `DENY` rules) without omitting the rule or reusing a value from a previous declaration. R20 governs
  dependencies between PIP declarations.
- **R4** (`policy-admin`). A write is refused when its body holds two policy sets, two policies, or two rules with one
  id, or two PIP declarations with one name; when, in the tenant configuration it would leave, a PIP name that the write
  declares is declared in two domains; or when, in that configuration, two policy sets, two policies, or two rules have
  one id and at least one of the two is a written element or is contained in one. Request-local duplicate PIP names in
  one request body are refused with `400 DUPLICATE_ELEMENT` on every PIP write route (`PUT` and `POST`
  `/access/v1/simplifiedPolicies/domainPIPs/{domain}`, `PUT /access/v1/simplifiedPolicies/allDomains`,
  `POST /access/v1/pip/import`, and `PUT /access/v1/pip/replaceAll`). Cross-domain stored PIP name collisions are
  refused with `400 DUPLICATE_ELEMENT` on `PUT /access/v1/simplifiedPolicies/domainPIPs/{domain}`, with
  `400 DUPLICATE_ELEMENT` on `POST /access/v1/simplifiedPolicies/domainPIPs/{domain}` when the destination domain
  currently has no declarations (an already-populated destination domain returns an empty `409` before checking names),
  and with `409 DUPLICATE_ELEMENT` on `PUT /access/v1/simplifiedPolicies/allDomains` when colliding with an untouched
  domain or domainless PIP; `POST /access/v1/pip/import` replaces an existing declaration by name across domains, and
  `PUT /access/v1/pip/replaceAll` replaces the tenant's entire PIP collection. Returning `400 DUPLICATE_ELEMENT` for
  request-local duplicates and for `domainPIPs` cross-domain collisions departs from access-control 6.1.6, which returns
  `409` on duplicate PIP names; this departure does not widen access (ADR-0114 R2). Ids are compared at every depth of
  the configuration, and a policy set, a policy, and a rule may share an id with one another. Top-level policy set ids
  are stored as 128-bit UUIDs of any version (ADR-0109 R4); input UUID validation, trimming, and server-side generation
  belong to the OpenAPI document (ADR-0108 R10). R17 limits this rule.
- **R6** (`policy-admin`). A member of the body of a write that its request format does not know is dropped after R18's
  raw-body checks, is not stored, and does not refuse the write. Keys within free-form JSON maps are data rather than
  unknown schema members, and this rule grants no permission to discard stored data on a partial update.
- **R7** (`policy-admin`). A write whose body or path parameters do not match its request format (ADR-0108 R10),
  including `{domain}` syntax, UUID input rules, and PIP request-body format (including refusing an explicit blank
  `pipType`), is refused. On simplified-policy write routes, `component`, `resourceType`, and `operation` are matched
  against exact-case `ALL` (with no surrounding white space). The simplified-to-stored builder applies the same
  exact-case match so no other spelling (such as `all`, ` ALL `, or `*`) compiles to an unconditional global `target`.
  On those routes, `resourceType` equal to `ALL` is allowed only when `component` is explicitly `ALL`. When `component`
  is `ALL`, `resourceType` and `operation` must both be `ALL` and `condition`, `rsqlPredicate`, and `predicates` must
  be absent or `null` (refusing empty strings), while `operation` equal to `ALL` remains allowed for any concrete
  `resourceType`. Enforcing strict JSON member types without scalar coercion (such as refusing numbers or booleans in
  string fields and strings in boolean, integer, or object fields), refusing control characters in `{domain}`,
  `tenant_id`, PIP `name`, and `role`, and refusing empty or whitespace-only values in required string fields
  (`component`, `resourceType`, `operation`, `roles[*]`, `serviceAccounts[*]`, `role`, `permission`, `pipNames[*]`,
  obligation `fields[*]`, and policy-set `target` on `PATCH /access/v1/policySets/{id}`) depart from access-control
  6.1.6, which coerces scalars and accepts those strings; these departures can widen access when a refused write would
  have added a `DENY` rule or narrowed an existing policy, while refusing control characters on read path parameters
  does not widen access (ADR-0114 R2). Answering `400`, `405`, or `415` on malformed JSON, wrong element shapes,
  missing required fields, unsupported HTTP methods, or non-JSON `Content-Type` departs from access-control 6.1.6 where
  it answers `500` without changing state; this departure does not widen access (ADR-0114 R2).
- **R18** (`policy-admin`). A write is refused when its body holds invalid UTF-8, an object with two members that decode
  to one key (including escapes such as `\uXXXX`), `U+0000`, or an unpaired surrogate anywhere in the body, including
  names and unknown members. A write is also refused when any stored value remaining after R6 holds a number outside
  the range of the PostgreSQL type `numeric` or whose exact plain decimal representation without an exponent exceeds 64
  characters (counting sign, decimal point, and fractional scale preserved by storage, checked without rounding or loss
  of precision). Refusing invalid UTF-8, duplicate decoded object keys, `U+0000`, unpaired surrogates, and stored
  numbers outside `numeric` range or exceeding 64 decimal characters departs from access-control 6.1.6, which accepts
  duplicate keys by keeping the last value and imposes no 64-character decimal limit; this departure can widen access
  when a refused write would have added a `DENY` rule or narrowed an existing policy (ADR-0114 R2).
- **R8** (`policy-admin`, `client`). authz-policy-admin checks a write with the reader of its own release, the one the
  agent of that release uses, and keeps no copy of its rules. Single-declaration PIP schema and structural validation
  belongs to `internal/policyir` (exposing strict write-time validation separately from tolerant legacy-export loading
  so existing exports keep loading in the agent), rather than a separate copy in authz-policy-admin or `internal/pips`.
  Except as R17 states, a write is refused when `internal/policyir`'s strict write-time PIP validator reports a
  single-declaration schema or structural violation on a written PIP declaration, or when a written policy expression
  references `subject.isM2M` or `subject.serviceAccount` in a form that has no equivalent role form under ADR-0110 R13
  (`FORM_NOT_EXECUTABLE`). Refusing written PIP declarations that fail `internal/policyir`'s single-declaration
  structural checks (such as blank `claim` on `TOKEN`, blank `header` on `HEADER`, blank `resourceType` on `FILTERED`
  with a non-blank `url`, missing `url` and `beanName` on `GENERAL` or `FILTERED`, or blank `jsonPath` on `GENERAL`
  `type: JSON`) and refusing non-projectable M2M expressions depart from access-control 6.1.6, which accepts those
  writes; these departures can widen access when a refused write would have added a `DENY` rule or narrowed an existing
  policy (ADR-0114 R2).
- **R20** (`policy-admin`, `client`, `policy`). Request-body defaults and normalization for PIP writes belong to the
  OpenAPI document (ADR-0108 R10), and shared single-declaration PIP schema and structural checks belong to
  `internal/policyir` without duplication (R8). Except as R17 states, authz-policy-admin enforces the first four
  single-declaration rules below on each written PIP declaration in its stored form, enforces the fifth cross-element
  PIP reference rule over the resulting tenant on any write that adds, changes, or removes a PIP declaration, while
  `authz-agent` keeps tolerant legacy-export loading (R8, ADR-0090) and follows the `beanName` boundary contract of
  this rule:
  - Prohibited headers: `header` on `HEADER` declarations and every entry of `headers` on `GENERAL` and `FILTERED`
    declarations with a non-blank `url` may not be `authorization` or `tenant` (case-insensitive, after trimming
    surrounding Unicode white space); otherwise `FORMAT_INVALID`.
  - JSONPath compilation: on `GENERAL` declarations with `type` `JSON`, `jsonPath` must compile in the JSONPath subset
    of ADR-0082; otherwise `FORM_NOT_EXECUTABLE`.
  - URL syntax: any non-blank `url` on a written PIP declaration (`GENERAL`, `FILTERED`, or `PERMISSION_SCOPE`) must be
    a valid `http` or `https` URL with a non-empty hostname (not a port-only authority) and no userinfo (no username or
    password), with allowed `${...}` placeholders (such as `${subject.id}`) permitted only outside the scheme and
    authority (in path or query); otherwise `FORMAT_INVALID`.
  - `beanName` boundary contract: `GENERAL` and `FILTERED` declarations carrying a non-blank `beanName` without a
    non-blank `url` are accepted for in-process evaluators when they pass R1, R7, R8, and the other checks of this
    record. Across the component boundary, `authz-agent` loads the tenant snapshot without rejecting or isolating the
    tenant and treats a `beanName`-only PIP as an unavailable source at evaluation time rather than skipping rules that
    read it. When a `GENERAL` or `FILTERED` declaration carries both a non-blank `url` and a non-blank `beanName`, the
    prohibited-header and URL syntax checks of this rule apply and `authz-agent` evaluates it using `url`.
  - Cross-element PIP references: every `subject.*` reference other than a built-in PIP subject attribute in
    `requestAttributes` on `GENERAL` or `FILTERED` declarations or in `productMapping` or `customMapping` keys on
    `MAPPING` declarations in the resulting tenant must resolve to a `HEADER` or `TOKEN` declaration in the resulting
    tenant (otherwise `PIP_NOT_DECLARED` when missing or `FORMAT_INVALID` when of another `pipType`; syntax and format
    errors take precedence over `PIP_NOT_DECLARED`). Because `subject.permissions` is not a built-in PIP subject
    attribute and `subject.permissions*` names are reserved for `MAPPING` declarations, referencing `subject.permissions`
    from those fields fails with `PIP_NOT_DECLARED` when undeclared or `FORMAT_INVALID` when declared as `MAPPING`. This
    rule also refuses a write that removes or re-types a `HEADER` or `TOKEN` declaration still referenced by another
    remaining PIP, unless that reference was already broken before the write and the write touches neither the
    referencing PIP nor the referenced name. Removing an already-invalid referenced declaration whose prior `pipType`
    was neither `HEADER` nor `TOKEN` does not refuse an untouched referencing declaration whose reference was already
    broken before the write (including in mixed writes that also add or update unrelated declarations), whereas adding,
    updating, or re-typing a referenced declaration in the resulting state checks every referencing declaration.
    Refusing prohibited `authorization` and `tenant` headers, invalid `jsonPath` syntax, invalid `url` syntax
    (including white space or non-printable characters), and removal or re-typing of a referenced `HEADER` or `TOKEN`
    declaration departs from access-control 6.1.6, which accepts those writes; these departures can widen access when a
    refused write would have added a `DENY` rule or narrowed an existing policy (ADR-0114 R2).
- **R17** (`policy-admin`). A write whose every change removes a whole element of the tenant configuration or sets only
  a top-level policy set's status to a value other than `ACTIVE` is not refused by R1, R2, R4, R8, R10, R12, R16, or
  single-declaration checks of R20 on the removed or newly inactive content. This exemption never covers newly effective
  content, a nested policy set's status change, duplicates in the request (R4), breaking a PIP-to-PIP dependency under
  R20, or growth past a limit of R11 or R13 (including a removal that expands a collection response past 24 MiB under
  R13). Enforcing validation and limits on nested status changes and removals that grow past R13 departs from
  access-control 6.1.6, which accepts those writes; this departure can widen access when a refused write would have
  added a `DENY` rule or narrowed an existing policy (ADR-0114 R2).

#### Limits

- **R9** (`policy-admin`). A write whose body is larger than 10 MiB (10485760 bytes) gets 413 with the body of R15 and
  changes nothing.
- **R10** (`policy-admin`). A write is refused when a written element holds a policy set nested deeper than 8 levels
  (counting a top-level policy set as level 1), or a stored `target` or `condition` longer than 65536 Unicode scalar
  values, except as R17 states.
- **R11** (`policy-admin`). A write is refused when the tenant configuration it would leave holds more than 50000 policy
  sets, policies, rules, and PIP declarations counted together, and more than before the write.
- **R12** (`policy-admin`). A write is refused when the stored size of the tenant configuration it would leave is larger
  than 16 MiB (16777216 bytes) and larger than before the write, except as R17 states.
- **R13** (`policy-admin`). A write is refused when, after it, any unfiltered collection response affected by the write
  would be larger than 24 MiB (25165824 bytes) and larger than before the write, including its envelope, rewritten
  expressions, merged mappings, expanded wildcards, and the maximum variable metadata length reserved by ADR-0108 R10,
  measured as compact UTF-8 JSON bytes before compression. R17 does not exempt a write that increases an affected
  collection response past this bound. ADR-0110 R16 governs filtered collection responses. Refusing writes that grow an
  unfiltered collection response past 24 MiB departs from access-control 6.1.6, which imposes no 24 MiB response limit;
  this departure can widen access when a refused write would have added a `DENY` rule or narrowed an existing policy
  (ADR-0114 R2).
- **R16** (`policy-admin`). A write is refused when, after it, the stored size of the tenant configurations of all
  tenants is larger than 64 MiB (67108864 bytes) and larger than before the write, or those configurations hold more
  than 150000 policy sets, policies, rules, and PIP declarations counted together and more than before the write. Each
  of the two limits refuses on its own. R17 limits this rule.
- **R21** (`policy-admin`). Apply R11, R12, R13, and R16 to the committed result across concurrent writes. If a
  concurrent commit changes the result of a check, the later write is judged against that committed state so concurrent
  writes cannot commit a state that exceeds any of those limits by growing past it. Refusing a concurrent write that
  would exceed those limits departs from access-control 6.1.6, which enforces no such limits; this departure can widen
  access when a refused write would have added a `DENY` rule or narrowed an existing policy (ADR-0114 R2).

#### Refusal

- **R14** (`policy-admin`). A write that a rule of this record refuses changes nothing and gets 400, except as R4
  (`409 DUPLICATE_ELEMENT` on `PUT /access/v1/simplifiedPolicies/allDomains` cross-domain collisions, and empty `409` on
  `POST /access/v1/simplifiedPolicies/domainPIPs/{domain}` when the destination domain already has declarations), R7
  (`415` on non-JSON `Content-Type`; unsupported HTTP methods `405` remain governed by ADR-0108 R5), and R9 (`413`)
  state. The checks of this record read the tenant configuration that the previous write to the tenant committed
  (ADR-0109 R8).
- **R15** (`policy-admin`). The body of a refusal under R1, R2, R4, R7, R8, R9 to R13, R16, R18, R20, or R21 is JSON
  with a `message` and a list of every error that the checks of this record report, with at least one for each written
  element and each limit that a check refuses. Each error names its code, a text, and, where it concerns an element,
  that element by its id or name. In the precedence order of R19 (R9 first, then R18 and R7 before reader
  parse/isolation, then R1, R8, and R20), the codes partition refusal causes without overlap: `FORM_NOT_EXECUTABLE`
  (R1, an unsupported form or a policy set marked as failing every evaluation; R8, an M2M expression with no role form
  under ADR-0110 R13; R20, a `GENERAL` `type: JSON` `jsonPath` that fails ADR-0082 compilation), `ELEMENT_UNREADABLE`
  (R1 and R19, an element that passed R18 and R7 and that the reader cannot parse or isolates), `PIP_NOT_DECLARED` (R2;
  R20, an undeclared PIP referenced in `requestAttributes` or `MAPPING`, including one removed by the write),
  `DUPLICATE_ELEMENT` (R4), `FORMAT_INVALID` (R7, R18, single-declaration PIP structural failures under R8 on parsed
  elements other than `jsonPath` compilation, and the prohibited-header, URL, and PIP-type failures of R20, including
  re-typing a referenced PIP), and `LIMIT_EXCEEDED` (R9 to R13, R16, and R21).

### Implementation notes

Adds no requirement. The reader reads each written element on its own, so one failing element does not hide another. The
reader builds the tree of an element, and authz-policy-admin walks a built tree for isolated elements, unsupported
forms, policy sets that fail every evaluation, the PIPs it reads, and its depth. authz-policy-admin computes the length
of a number under R18 from its digits and its exponent, before it writes the number out. authz-policy-admin
canonicalizes both the value a write stores and the value read back from PostgreSQL `jsonb` before measuring `stored
size`, so `jsonb` key reordering and `\u` escapes produce no size drift between write and readback.

### Justification

A write the agent cannot load would hold back every later change of its tenant, so the author hears of it in the answer
instead, and keeping shared single-declaration PIP validation in `internal/policyir` prevents authz-policy-admin and
the agent from drifting on PIP schemas (R1, R8). An element that the reader cannot parse has no parsed structure to
inspect, so one error with the reader's message is sufficient (R19). Removing a PIP still referenced by a stored policy
set is safe across the component boundary because the agent (ADR-0090) loads the snapshot without rejecting the tenant
and treats an undeclared PIP as unavailable at evaluation time (R3). Requiring `http` or `https` URLs without embedded
credentials closes obvious URL injection vectors on write, while accepting `beanName`-only declarations keeps existing
in-process evaluators working without breaking `authz-agent` snapshots or widening access by skipping rules (R20).
Requiring explicit `component: "ALL"`, `resourceType: "ALL"`, and `operation: "ALL"` with no predicates prevents
accidental unconditional global grants on simplified-policy writes (R7). The limits of R9 to R13, R16, and R18 are
sized for 3 tenants and 10000 policies in all with headroom below gateway and agent response budgets. `jsonb` cannot
hold a string with `\u0000` or with a `\u` escape of a surrogate that is not part of a pair, or a number outside
`numeric` (R18). Of two members with one name, it keeps only the last, which drops a member without an error (R18). The
database returns a number written out in full, so a number of a few bytes with a large exponent would take up to 131072
digits in every read, in authz-policy-admin and in the agent (R18). A write that only removes elements or takes
top-level policy sets out of `ACTIVE` lets an author take a broken policy set out of use without repairing it first,
including one stored before these checks and one in a tenant over a size limit (R17). A count or size limit refuses
only a write that grows past it, so a tenant over a limit can still shrink (R11 to R13, R16). A request with an M2M
token names its tenant (ADR-0111 R3), so limits per tenant do not bound the database: inactive policy sets under ever
new tenants would pass R11 to R13 (R16). A refusal names a policy set, a policy, or a rule by its id (R15), and the
routes under `/access/v1/policySets/{id}` name a policy set by its id, so an id names one element of its kind in a
tenant (R4). Deployments often replace PIP declarations before the policies that read them (R3). Tools that send fields
of another version keep working (R6).

### Alternatives considered

- **A1. Check only the format of a write.** Rejected by R1.
- **A2. Check the whole tenant configuration on every write.** Rejected by R1: an element stored before this check would
  block every write to its tenant.
- **A3. Refuse the removal of a PIP that a stored policy set reads.** Rejected by R3.
- **A4. Refuse a write with an unknown member.** Rejected by R6.
- **A5. Keep a copy of the agent's policy or PIP reading rules in authz-policy-admin.** Rejected by R8: separate copies
  drift on fields, types, headers, and placeholder syntax.
- **A6. Refuse `beanName`-only PIP declarations on write.** Rejected by R20: in-process evaluators that remain in use
  (ADR-0108) rely on them.

## Consequences

Negative:

- A construct that in-process evaluators execute and the agent does not support yet is refused on a write (R1).
- A change to a top-level policy set that R1, R2, R4, or R10 refuses because of an element the write leaves as it is,
  such as a policy that reads a PIP removed under R3, is refused until the write also repairs that set, unless R17
  covers the write.
- A policy set that reads a removed PIP stays stored (R3).
- Fail-closed evaluation of deleted PIPs on negated predicates under R3 relies on `authz-agent` running the ADR-0090
  reader; un-upgraded legacy in-process evaluators retain their existing runtime behavior when a referenced PIP is
  removed (R3).
- A typo in a member name is dropped without an error (R6).
- A body with two members of one name is refused, even in a field whose value is free JSON (R18).
- A number whose decimal expansion exceeds 64 characters, such as `1e100000`, is refused even though its body text is
  short (R18).
- A `GENERAL` or `FILTERED` PIP declaration that names only `beanName` is accepted for in-process evaluators even
  though `authz-agent` cannot invoke Java beans and treats references to it as an unavailable source at evaluation time
  (R20).
- Concurrent writes that grow collection responses or installation totals may serialize or conflict to enforce the
  installation-wide limits (R13, R16, and R21).
- Once the installation is full, a write that grows a tenant is refused even when that tenant is far below its own
  limits (R16).
- An agent older than authz-policy-admin may reject an element that authz-policy-admin accepted (R8).

Follow-ups:

- The record on the import of existing tenant configurations (ADR-0108 R8).
- The upgrade page orders the agent no later than authz-policy-admin (R8).
- The OpenAPI document states the request formats, `{domain}` and UUID input rules, and the body of a refusal
  (ADR-0108 R10; R4, R6, R7, R15, R20).
- Amend ADR-0090 (including its Rule 4 boundary) to reflect `internal/policyir` owning single-declaration PIP
  validation with separate strict write-time and tolerant legacy-export entry points, map `internal/policyir` in
  `docs/decisions/README.md`, unify `internal/pips` into `internal/policyir`, and verify `FILTERED` declarations with
  `beanName` without `url` (R8, R20).
