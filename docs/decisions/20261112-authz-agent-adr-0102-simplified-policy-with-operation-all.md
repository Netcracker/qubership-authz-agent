# Evaluate the condition and the predicates of a simplified policy with operation ALL on every operation

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

vlsi

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) decided on 2026-10-21 to evaluate such a policy as legacy does, and
  approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md)
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md)
- [authz-agent-ADR-0099: Answer check/filter with exactly the rows that a check of each row would allow](20261107-authz-agent-adr-0099-filter-as-a-check-of-each-row.md)
- [authz-agent-ADR-0100: Reject a tenant's candidate snapshot whole when it holds a form the agent cannot evaluate](20261107-authz-agent-adr-0100-forms-the-agent-cannot-evaluate.md)
- [authz-agent-ADR-0103: Deny every request of a tenant without a published snapshot, and keep readiness on /ready](20261112-authz-agent-adr-0103-tenant-without-a-snapshot.md)

## Context

A simplified policy names a resource type, an operation, roles, and optionally a condition and filter predicates. The
operation `ALL` stands for every operation on the resource type.

Legacy evaluates the condition of such a policy on every operation, and returns its predicate in the filter of every
operation. The goldens of the parity suite in #42, under `test/parity/suite/testdata/golden/`, record it: with the
condition `resource.a == 'y'`, `READ` and `DELETE` answer `true` for a resource with `a` equal to `y` and `false` for
one with `a` equal to `n` (`check-resource-v1-outcome/isolated/oa1-operation-all-with-a-condition`), and a policy with
`"rsqlPredicate": "all==1"` gives that predicate in the filter of `READ` and of `LIST`
(`check-filter-v1-outcome/isolated/oa2-operation-all-with-a-predicate`).

The PAP of legacy stores a policy whose `component`, `resourceType`, and `operation` are all `ALL`, with no condition
and no predicates (`load-simplified-policies-v1/isolated/r29pap-global-policy-with-predicates-ok`), and refuses the same
policy with a predicate with 400 (`load-simplified-policies-v1/isolated/r29pap-global-policy-with-predicates-bad`). It
also refuses with 400 `resourceType: ALL` with a condition, with another `component`, and with another `operation`
(`with-a-condition`, `component-parity`, and `operation-read` under `load-simplified-policies-v1/resource-type-all/`).
It accepts `resourceType: " ALL "`, with spaces around the word, together with the `component` `PARITY` and the
`operation` `READ`, and applies the policy to the resource type named `ALL`
(`p50f-simplifiedpolicy-resourcetype-edge-space`). The export tells the two apart: the set of the first has the
`component` `ALL` and the target `true`, and the set of the second has the target `resourceType == 'ALL'`.

Legacy grants a policy whose `component`, `resourceType`, and `operation` are all `ALL`, with no condition and no
predicates, to a subject that holds its role. In the tenant suite of #42, tenant A holds such a policy for
`ROLE_MT_ADMIN`, and no other policy of either tenant names the resource type `PARITY_MT_ANY`. A user of tenant A with
that role gets `true` for `READ` on `PARITY_MT_ANY` (`check-resource-v1/tenant/t9b-tenant-a-admin-wildcard`), and a user
of tenant B with the same role, where tenant B holds no such policy, gets `false` (`t9a-tenant-b-admin-no-wildcard`).

The agent on `main` takes a policy with `operation: ALL` or `resourceType: ALL` into the wildcard access-role fast path
of the load-testing plan of 2026-03-30, which grants its roles every operation without reading its condition or its
predicates. Issue #89 reports the wrong allow: with `a` equal to `n`, legacy answers `false` and the agent answers
`true`. The issue also names a policy set uploaded in the regular form and marked `"type": "SIMPLIFIED"`, whose rule
target is `true` (golden `r29structure-type-simplified-top/read-a-n`). Such a set is not a set of simplified policies,
so ADR-0100 R17 decides its answer, and this record does not cover it.

## Decision

We will evaluate a simplified policy whose operation is `ALL` as a policy that names each operation of its resource
type, with its condition and its predicates, and grant nothing to its roles without them.

### Terms

- **Candidate snapshot**: as ADR-0100 defines it.
- **Global policy**: a simplified policy whose `component`, `resourceType`, and `operation` are all `ALL`, and that has
  no condition and no predicate in any dialect. In the export, its set has the `component` `ALL`, the targets of the set
  and of the policy are `true`, and the condition of its rule is `true`, `null`, or left out.

### Rules

- **R1** (`translate`). A simplified policy whose operation is `ALL` applies to every operation on its resource type.
  For each operation, its roles and its condition decide whether it allows, as they decide for a simplified policy
  that names that operation.
- **R2** (`translate`). In `check/filter`, the predicates of a simplified policy whose operation is `ALL` give its rows
  for every operation on its resource type, as ADR-0099 states for the predicate of any rule. The exception is a request
  for the operation `ALL` itself, which ADR-0099 R16 decides.
- **R3** (`translate`). A global policy applies to every operation on every resource type, and allows its roles there.
  ADR-0098 R11 and ADR-0098 R23 still deny a resource that it allows, and ADR-0099 R16 decides `check/filter` for the
  operation `ALL`.
- **R4** (`translate`). A candidate snapshot is rejected, with an error that names the policy, where a set of simplified
  policies, as ADR-0100 defines it, has the target `true` and holds a policy that is not a global policy. The exception
  is a set that is isolated, for example because of a blank field or a repeated `policySetId`: ADR-0100 R15 decides it.
  A set whose target is `resourceType == 'ALL'` names a resource type like any other, and does not reject the candidate.

### Justification

Projects wrote their policies with `operation: ALL` against legacy, and ADR-0097 R1 requires the legacy answer (R1, R2).
A global policy has no condition to drop, and legacy grants it (R3).

The PAP of legacy refuses `resourceType: ALL` outside the global form, so there is no legacy decision to reproduce, and
rejecting the candidate keeps the agent from inventing a meaning for the data. Legacy accepts `resourceType: " ALL "`
and evaluates it, so the agent does the same (R4).

### Alternatives considered

- **A1. Keep the wildcard access-role fast path, which grants the roles of a policy with `operation: ALL` or
  `resourceType: ALL` unconditionally.** Rejected by R1 and R2 for `operation: ALL`: the condition and the predicates
  are dropped, and the agent allows where legacy denies, as issue #89 shows. Rejected by R4 for `resourceType: ALL`
  outside the global form. The translator compiles a simplified policy into the general form, where the index of the
  evaluator selects the policies of a subject's roles, so the fast path no longer saves time. This reverses the fast
  path of the load-testing plan of 2026-03-30.
- **A2. Read a policy with `resourceType: ALL` and a condition as a condition on every resource type.** Rejected by R4:
  this meaning would be the agent's own.

## Consequences

Negative:

- A policy with `operation: ALL`, roles, and a condition or a predicate denies the resources and rows that its condition
  or its predicate excludes, which the wildcard fast path allows (R1, R2). The goldens
  `oa1-operation-all-with-a-condition/read-condition-false` and `delete-condition-false` record the denial.
- An installation whose stored policy data holds `resourceType: ALL` outside the global form, as R4 describes it, has
  its candidate snapshot rejected at the first pull after the upgrade. The tenant then has no snapshot, so ADR-0103 R1
  denies its requests, and the agent stays not ready under ADR-0093 R19 (R4). A candidate rejected after the agent
  became ready leaves the tenant in the state of ADR-0100 R7, with the grants the new data revokes.

Follow-ups:

- `docs/plans/20260330-load-testing-preparation-plan.md` cites ADR-0040, a record that is not in `docs/decisions/`, for
  the fast path that A1 rejects. The plan needs a line that this record replaces it.
- A parity case of the global policy on an operation other than `READ`, and on a resource type that a policy of
  another role names, would record R3 beyond the one golden that records it now.
