# Keep the observable contract of the source service in authz-policy-admin, and record departures in ADR rules

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.
- The owner of the policy decision code (`vlsi`) proposed these compatibility principles.

#### Related ADRs

- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the reader boundary shared by authz-policy-admin and `authz-agent`, its rule 5 on boundary differences, and the
  documented source-service customization defects.
- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the administration, distribution, and version routes (R2 to R4), unlisted-route and transport pre-routing refusals
  (R5), read-only request invariance (R8), and the OpenAPI document (R10).
- [authz-agent-ADR-0109: Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set](20261203-authz-agent-adr-0109-policy-admin-storage.md):
  PostgreSQL `jsonb` storage normalization and 128-bit UUID ids (R4, R5) and tenant scoping of storage queries (R6).
- [authz-agent-ADR-0110: Distribute the configuration of all tenants, and hold a poll that has nothing new](20261203-authz-agent-adr-0110-policy-admin-distribution.md):
  collection distribution routes, conservative `resource_types` filtering (R2), grammar-aware v3 rewriting (R4, R13),
  order-independent collection hashes (R7), and bounded held-poll concurrency (R11).
- [authz-agent-ADR-0111: Verify every token on the routes of authz-policy-admin, and let tenant administrators and policy managers write](20261203-authz-agent-adr-0111-policy-admin-access.md):
  token verification (R1), caller authorization (R8), refusal format (R9), and binding written elements to the tenant
  of the request (R4).
- [authz-agent-ADR-0112: Check every write with the agent's reader, and refuse a write whole with a list of errors](20261203-authz-agent-adr-0112-policy-admin-validation.md):
  write-time validation rules that intentionally restrict inputs the source service accepted, and UUID input handling
  (R4, R7).
- [authz-agent-ADR-0113: Copy each tenant configuration into authz-policy-admin as it is, with a report and a way back](20261203-authz-agent-adr-0113-policy-admin-migration.md):
  migration verification (`verify`, R10) and the allowed differences file.

## Context

authz-policy-admin replaces the policy administration and distribution API of the existing service (the source service
of ADR-0113). Existing deployment tools, tenant administrators, in-process evaluators, and `authz-agent` rely on the
routes of ADR-0108 R2, R3, and R4. A planned authz-policy-admin parity test suite (distinct from the existing
`authz-agent` policy-decision parity suite under `test/parity/suite/`) will capture live response sequences of the
source service on those routes as goldens and replay them statefully against authz-policy-admin to verify
compatibility.

Several records in ADR-0108 to ADR-0113 already introduce intentional departures from the source service, such as
refusing writes the agent cannot execute (ADR-0112 R1), conservative `resource_types` filtering (ADR-0110 R2), and
grammar-aware v3 expression rewriting (ADR-0110 R4, R13). At the same time, observed source-service responses include
defects that must not be reproduced: on distribution reads with customized elements, the source service can mutate
stored policy-set membership across tenants or attribute customized policy sets, policies, rules, and PIP declarations
to the caller's tenant rather than their owner (ADR-0090).

Without one compatibility record for authz-policy-admin (analogous to the policy-decision compatibility principles),
implementers, parity tests, and migration verification lack a single rule for what counts as a departure, which
departures require an ADR rule, how parity goldens and known defects are handled, and what an entry in
`allowed-differences.yaml` must prove.

## Decision

We will preserve the observable contract of the source service in authz-policy-admin by default, require a numbered ADR
rule for every intentional departure with no automatic narrow-exception rule, enforce two unconditional export
integrity guarantees, keep recorded parity goldens immutable with separate tracking of accepted departures and defects,
and require every entry in `allowed-differences.yaml` to carry a numbered ADR rule and a checkable condition, as R1 to
R8 state.

### Terms

- **source service**: as ADR-0113 defines it.
- **tenant configuration**: as ADR-0108 defines it.
- **observable contract**: the externally observable behavior of authz-policy-admin on the routes of ADR-0108 R2, R3,
  and R4 across HTTP status, response semantics, stored tenant configuration after a write or refusal, subsequent reads
  and distribution responses, and resulting policy decision point evaluations where policy applicability changes. It
  excludes non-semantic representation, non-deterministic opaque values, and transport-level platform details:
  1. JSON whitespace and object key order;
  2. PostgreSQL `jsonb` numeric representation of equal numbers (ADR-0109 R4, R5);
  3. the order of independent top-level elements in distribution collections (ADR-0110 R7; ADR-0113 R10) and in
     administration read and export responses of ADR-0108 R2 (such as `GET /access/v1/config/export`,
     `GET /access/v1/pip/export`, and `GET /access/v1/simplifiedPolicies/allDomains`);
  4. change timestamps and author metadata;
  5. the opaque encoding of collection hashes, while hash presence, non-emptiness, and change-detection semantics
     (ADR-0110 R7) remain part of the observable contract;
  6. freshly server-generated opaque UUID values, while 128-bit UUID format and cross-step and parent-child referential
     equality (ADR-0109 R4; ADR-0112 R4) remain part of the observable contract;
  7. transport-level pre-routing HTTP server refusals (such as `400` malformed HTTP framing, `413`, `415`, `431`, or
     `501` from the HTTP server) and unlisted-route pre-routing refusals under ADR-0108 R5. Token-verification
     (`401`, `503`) and authorization (`403`) refusals on registered routes of ADR-0108 R2 and R3 remain part of the
     observable contract, with intentional departures governed by ADR-0111.
- **departure**: any externally observable behavior of authz-policy-admin on a route of ADR-0108 R2, R3, or R4 that
  differs from the source service's observable contract.
- **parity golden**: a recorded response sequence from the source service stored in the parity test suite as evidence
  of what the source service returns.
- **allowed differences**: as ADR-0113 defines it (`components/authz-policy-admin/migrate/allowed-differences.yaml`).
- **valid numbered ADR rule**: a rule citation of the form `ADR-NNNN Rk` (such as `ADR-0114 R4`) that resolves to an
  existing numbered rule in a `Proposed` or `Accepted` record in `docs/decisions/` that has not been superseded or
  replaced.

### Rules

#### Default compatibility and intentional departures

- **R1** (`policy-admin`). authz-policy-admin preserves the observable contract of the source service on every route of
  ADR-0108 R2, R3, and R4 by default, except where a numbered rule of an ADR explicitly authorizes a departure.
- **R2** (`policy-admin`). Every intentional departure from the source service's observable contract requires a
  numbered rule in an ADR. A Context, Justification, Consequence, or a record without numbered rules does not authorize
  a departure. authz-policy-admin has no automatic narrowing exception without a numbered ADR rule: refusing or altering
  a write without a numbered ADR rule violates R1 even when the change appears stricter, because rejecting a write can
  leave an older permissive rule active or prevent a `DENY` rule from taking effect.
- **R3** (`policy-admin`). A numbered ADR rule that authorizes a departure (together with the Justification and
  Consequences entries citing that rule) states five items:
  1. the input or stored state where the departure occurs;
  2. what the source service does;
  3. what authz-policy-admin does;
  4. the observable consequence for callers, operators, or authorization decisions;
  5. the departure kind: a fix for a defect of the source service, an extension of the contract to accept previously
     rejected input or provide new behavior, or a restriction of previously accepted input or behavior.

#### Export integrity guarantees

- **R4** (`policy-admin`). No read request (`GET` or `HEAD`) to any route of ADR-0108 R2, R3, or R4 modifies any stored
  tenant configuration, moves an element between policy sets or tenants, or leaves any tenant-configuration state change
  visible to later reads or writes (reinforcing ADR-0108 R8). Operational per-replica state such as held-poll
  concurrency slots (ADR-0110 R11) is outside this rule.
- **R5** (`policy-admin`). The tenant ownership of every policy set, policy, rule, PIP declaration, and obligation
  returned by any distribution or read route of ADR-0108 R2 or R3 depends only on the stored tenant configuration and
  never on the identity or tenant of the caller requesting the response (reinforcing ADR-0109 R6 and ADR-0111 R4).

#### Parity goldens and defect tracking

- **R6** (`policy-admin`). A parity golden stays unchanged as recorded from the source service when authz-policy-admin
  intentionally departs from it. Every accepted parity divergence is recorded outside the golden and names the parity
  case, the step, the expected behavior of authz-policy-admin, and the valid numbered ADR rule authorizing the
  departure under R2 and R3. Except while that case and step is covered by a valid known-defects entry under R7, for
  every case and step covered by an accepted divergence entry, the parity suite checks authz-policy-admin against that
  entry's recorded expected behavior and fails if authz-policy-admin does not match it (including when
  authz-policy-admin reverts to matching the source-service golden or produces a third behavior). An accepted
  divergence entry that names a nonexistent case or step, or that lacks a valid numbered ADR rule, fails the parity
  suite. When a compiled parity binary runs without `docs/decisions/` on disk, it verifies each cited rule against a
  build-time embedded index of valid numbered ADR rules (repository unit tests in CI alone satisfy this check only when
  the divergence registry is embedded unchanged in the binary). Comparison normalizations that remove only differences
  excluded from `observable contract` need no divergence entry; any other normalization that masks a difference
  requires one.
- **R7** (`policy-admin`). A parity mismatch caused by a defect in authz-policy-admin is kept in a known-defects list
  separate from the accepted departures of R6, and each entry names its covered case and step (or cases and steps) and
  cites an open GitHub issue tracking the defect. A valid known-defects entry records a mismatch against the applicable
  expected behavior as an expected failure while the defect remains open rather than failing the parity suite. A defect
  entry that names a nonexistent case or step, or that lacks an issue reference, fails the parity suite. For each
  covered case and step, the applicable expected behavior is its R6 accepted expected behavior where an R6 entry covers
  that step, and its parity golden otherwise; when any covered case and step matches its applicable expected behavior
  (or when the entry's cited GitHub issue is already resolved when checked), the parity suite fails so the fix removes
  the stale defect entry.

#### Migration verification

- **R8** (`policy-admin`). Each entry in the allowed differences file used by `authz-policy-admin migrate --mode
  verify` (ADR-0113 R10) names the collection route, the JSON path, the valid numbered ADR rule authorizing the
  departure under R2, the reason, and a checkable condition under which the difference is allowed. `verify` validates
  every entry on load and exits with a non-zero status, even when no differences occur, if any entry lacks any of those
  five fields, names a route outside the collection routes of ADR-0110, holds a syntactically invalid JSON path, cites
  an invalid ADR rule, or holds an invalid or unrecognized checkable condition. When `verify` runs from a compiled
  binary without `docs/decisions/` on disk, it verifies each cited rule on load against a build-time embedded index of
  valid numbered ADR rules (repository unit tests in CI alone satisfy this check only when the allowed differences file
  is embedded unchanged in the binary). Beyond the pre-diff rewrite (`ADR-0110 R13`) and built-in ignored classes that
  ADR-0113 R10 already defines, `verify` fails with a non-zero status whenever no entry matching the observed
  difference's collection route and JSON path has a checkable condition that holds for that difference. Path-only
  ignores that do not check the authorized cause (for example, ignoring `tenantId` without verifying the stored owner
  under R5) violate this rule.

### Justification

Existing clients, deployment pipelines, and tenant administrators depend on the observable behavior of the source
service, so compatibility at the observable-contract level is the default (R1). Defining that default on the
observable contract rather than byte-for-byte JSON or raw server formatting avoids workarounds against PostgreSQL
`jsonb` normalization (ADR-0109 R4, R5), independent element ordering (ADR-0110 R7), opaque hashes and generated UUIDs,
and transport-level pre-routing HTTP server behavior (ADR-0108 R5) without changing meaning for callers, while keeping
authentication and authorization refusals on registered routes inside the contract (R1, ADR-0111).

Unlike a read-only policy decision endpoint where turning `ALLOW` into `DENY` always reduces access, an administration
API mutates policy state: rejecting a write that installs a `DENY` rule or revokes access leaves earlier permissive
policies in force, so authz-policy-admin cannot safely permit undocumented narrowing departures (R2). Recording all
five items of R3 ensures every intentional departure can be reviewed for migration risk, caller impact, and
authorization-decision effects before it ships (R3).

R4 is a fix for a defect of the source service (R3 kind: defect fix). On a distribution read
(`GET /access/v3/config/policySets`) over a multi-tenant configuration where a tenant holds a customized policy set
sharing an id with another tenant's policy set, the source service mutates stored state during the read, moving one
tenant's policies into the other tenant's policy set and leaving them moved even after customization removal
(ADR-0090). authz-policy-admin leaves all stored tenant configurations unchanged on every `GET` and `HEAD` request
(R4).

R5 is a fix for a defect of the source service (R3 kind: defect fix). On the v3 distribution export routes documented
in ADR-0090 (`GET /access/v3/config/policySets` and `GET /access/v3/config/pips`) over a configuration with customized
policy sets, policies, rules, or PIP declarations, the source service attributes customized elements to the caller's
tenant rather than the owning tenant. To keep tenant ownership consistent across the entire API, authz-policy-admin
enforces caller-independent tenant ownership unconditionally across all read and distribution routes of ADR-0108 R2 and
R3, returning every policy set, policy, rule, PIP declaration, and obligation with the tenant ownership stored in the
database (R5).

Keeping parity goldens immutable preserves evidence of source-service behavior, checking accepted-divergence steps
strictly against their recorded expected behavior catches regressions that revert back to buggy source-service
behavior, and separating ADR-backed departures from issue-tracked defects prevents implementation bugs from
masquerading as intentional decisions while failing stale defect entries as soon as any covered step is fixed (R6, R7).
Requiring all five fields on load and enforcing checkable conditions alongside ADR-0113 R10's built-in comparison rules
ensures migration `verify` cannot silently mask cross-tenant or semantic regressions behind broad path ignores (R8).

### Alternatives considered

- **A1. Require byte-for-byte identical HTTP bodies and pre-routing status codes with the source service.** Rejected by
  R1 and the definition of `observable contract`: reproducing raw whitespace, key order, `jsonb` numeric spellings,
  independent element ordering, opaque hashes or generated UUIDs, or non-standard transport pre-routing HTTP responses
  forces workarounds against PostgreSQL `jsonb` and standard HTTP servers without improving observable compatibility.
- **A2. Allow an automatic narrow-exception rule without an ADR, as in policy-decision compatibility.** Rejected by R2:
  refusing a write on an administration API can block a `DENY` policy or a revocation and therefore widen effective
  access rather than narrow it.
- **A3. Edit recorded parity goldens to match authz-policy-admin, accept divergences with free-text comments, or pass
  accepted-divergence steps that revert to the source golden.** Rejected by R6 and R7: editing goldens erases evidence
  of what the source service returned, free-text comments drift from ADR rules and blur bugs with intentional
  departures, and passing a golden match on an accepted-divergence step silently allows security or integrity fixes to
  regress.
- **A4. Allow path-only ignore entries in `allowed-differences.yaml` without checkable conditions.** Rejected by R8:
  ignoring a field such as `tenantId` unconditionally would hide real tenant-ownership regressions during migration
  verification.

## Consequences

Positive:

- Implementers, reviewers, the parity suite, and migration `verify` share one unambiguous contract for when
  authz-policy-admin may differ from the source service (R1 to R3, R6 to R8).
- Under R4, stored policy-set membership and subsequent reads and policy decision point evaluations stay invariant
  across all read requests, preventing read-triggered cross-tenant policy movement (R4).
- Under R5, callers and policy decision points observe stable, caller-independent tenant ownership (`tenantId`) on
  every exported policy set, policy, rule, PIP declaration, and obligation (R5).
- Standard PostgreSQL `jsonb` storage and standard HTTP server behavior require no artificial formatting workarounds
  (R1).

Negative:

- Every intentional departure from the source service, including rejecting malformed or stricter inputs, requires a
  numbered ADR rule documenting all five items of R3 (R2, R3).
- Under R4 and R5, parity captures and migration `verify` runs against a source service whose stored state or export
  exhibits read-triggered policy movement or caller-stamped `tenantId` produce expected differences that must be
  recorded under R6 and R8 rather than matched (R4, R5).
- Maintaining separate accepted-divergence and known-defect registries in the parity suite and checkable conditions in
  `allowed-differences.yaml` adds implementation and review work (R6 to R8).
- Existing departures across ADR-0108 to ADR-0113 whose records do not yet list all five items of R3 need their
  justifications or rules completed before parity entries cite them (R3).

Follow-ups:

- Create the authz-policy-admin parity test harness (source-service response capture and stateful replay over
  ADR-0108 R2, R3, and R4) together with registry checks enforcing R6 and R7 (checking accepted-divergence steps
  strictly against expected behavior except under R7, requiring valid numbered ADR rules on accepted divergences,
  requiring open GitHub issue references on known defects, and failing nonexistent targets or stale defect entries).
- Populate and test `components/authz-policy-admin/migrate/allowed-differences.yaml` with all five required fields,
  load-time validation, and checkable conditions under R8 and ADR-0113 R10.
- Audit intentional departures in ADR-0108 to ADR-0113 against R3 so each parity entry and allowed-differences entry
  cites a rule whose record documents all five items.
