# Copy each tenant configuration into authz-policy-admin as it is, with a report and a way back

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.

#### Related ADRs

- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the routes (R2, R3), the customization layer, and the import that R8 leaves to this record.
- [authz-agent-ADR-0109: Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set](20261203-authz-agent-adr-0109-policy-admin-storage.md):
  the database and its encoding (R19), storage keys for top-level policy sets and PIP declarations and `jsonb` values
  (R4, R5), the schema migrations (R9 to R13), and R6, which exempts configuration migrations.
- [authz-agent-ADR-0110: Distribute the configuration of all tenants, and hold a poll that has nothing new](20261203-authz-agent-adr-0110-policy-admin-distribution.md):
  the collection routes, distributed views, role-form rewrite, and committed snapshots they serve (ADR-0110 R1 to
  ADR-0110 R4, ADR-0110 R8, ADR-0110 R13, and ADR-0110 R15).
- [authz-agent-ADR-0111: Verify every token on the routes of authz-policy-admin, and let tenant administrators and policy managers write](20261203-authz-agent-adr-0111-policy-admin-access.md):
  tenant-manager and its token (R5).
- [authz-agent-ADR-0112: Check every write with the agent's reader, and refuse a write whole with a list of errors](20261203-authz-agent-adr-0112-policy-admin-validation.md):
  the checks of a write, what a write or stored value may not hold (R18), their codes (R15), and the upgrade order of
  its follow-ups.
- [authz-agent-ADR-0114: Keep the contract of access-control 6.1.6 in authz-policy-admin, and depart from it only by a numbered ADR rule](20261216-authz-agent-adr-0114-policy-admin-compatibility.md):
  observable-contract comparison and intentional departures (ADR-0114 R1 and ADR-0114 R2).

## Context

In an installation that already runs a source service, the tenant configurations live there, including policy sets that
services loaded long ago, inactive sets, elements written through the permission routes, and manual edits. Redeploying
the services restores only what their charts hold. Some stored elements may fail the checks of ADR-0112 while in-process
evaluators still execute them. The source service keeps customization layers and applies them when it serves a
configuration.

## Decision

We will copy every tenant configuration from the source service into the database of authz-policy-admin with a
subcommand of its own binary, store representable elements as they are with a report of what the checks of ADR-0112
would refuse, verify ownership and effective distribution before switching traffic, and copy the configuration back for
a rollback, as R1 to R11, R13, and R14 state.

### Terms

- **tenant configuration**, **customization layer**, **in-process evaluator**: as ADR-0108 defines them.
- **top-level policy set**: as ADR-0109 defines it.
- **collection route**: as ADR-0110 defines it; on the source service, a route with the same method and path.
- **write**: as ADR-0112 defines it.
- **source service**: the service that serves the routes of ADR-0108 R2 and R3 in an installation before
  authz-policy-admin does.
- **migration**: a run of `authz-policy-admin migrate`; its mode is the value of `--mode`: `copy`, `dry-run`, `verify`,
  or `reverse`.
- **migrated tenant**: a tenant in the migration inventory: the union of tenants listed by tenant-manager (or the
  default tenant without a tenant-manager address, ADR-0111 R5), tenants present on either side of the transfer,
  tenants recorded in the previous successful migration inventory when present, and tenants supplied via `--tenants`.
  A failed read or enumeration error is never evidence that a tenant was deleted.
- **obligation domain**: a domain named by a policy set, PIP declaration, or obligation on either side of the transfer,
  or supplied via `--obligation-domains`.
- **owner evidence**: for a tenant with no active customization layers, no cross-tenant duplicate element ids, and
  individually enumerable PIP declarations and obligation domains, agreement between tenant-scoped administration
  exports and distribution exports on every element's `(id, tenantId, parent)`; otherwise, an operator-verified
  ownership manifest obtained from an isolated read-only snapshot of the source service.
- **allowed differences**: the file `components/authz-policy-admin/migrate/allowed-differences.yaml`, whose entries each
  name a collection route, a JSON path, the numbered ADR rule that authorizes the difference, a checkable condition
  under which the difference is allowed, and the reason the two services differ there.

### Rules

#### Runs

- **R1** (`policy-admin`, `policy-admin-chart`). The binary of authz-policy-admin has the subcommand `migrate`, which
  writes into the database of authz-policy-admin through its storage code, not through a route; the same image runs it
  without Kubernetes. The chart renders a Job that runs it with the arguments that a chart value lists, and renders no
  Job while that list is empty, as it is by default.
- **R2** (`policy-admin`). A migration without `--mode`, or with a value other than the four of the term, stops with an
  error before it reads anything.
- **R3** (`policy-admin`). A migration in the mode `copy` or `reverse` stops with an error that names the encoding,
  before it reads anything else, when the database of authz-policy-admin has an encoding other than `UTF8`. Otherwise it
  applies the schema migrations as ADR-0109 R9 to R13 state, after the checks of R5 and R6 and before it writes anything
  else.
- **R14** (`policy-admin`). Migration operates on one stable, complete inventory and source state across transfer and
  verification, confirmed by unchanged source collection hashes between pre-`copy` and the end of `verify`. Where
  reading the live source service could mutate source state (for example on customized installations), `dry-run`,
  `copy`, and `verify` read from an isolated read-only snapshot of the source service. A concurrent migration, a source
  hash change, an intervening administration write, or missing completeness evidence fails the run; traffic may switch
  only after `verify` exits `0` for that same state.

#### Copy

- **R4** (`policy-admin`). A `copy` reads, through routes of the source service, for each migrated tenant: every
  effective active top-level policy set with its customization layers applied; every other top-level policy set whose
  stored status is not `ACTIVE` (including sets deactivated by customization where readable); every individual PIP
  declaration with its effective value; and the obligations of every obligation domain, preserving ids and nesting. If
  the source returns a PIP declaration only merged with other declarations, `copy` requires independent evidence of the
  individual declarations or reports the tenant as incomplete without inventing declarations.
- **R5** (`policy-admin`). A `copy` may target a fresh database or retry an earlier migration. It stops with an error
  before writing anything when the database holds configuration written by an independent administration writer since
  the last successful `copy` or `reverse` (including a deletion, even if a later write restored the old values). `copy`
  also rechecks this independent-writer epoch inside each tenant replacement transaction so an administration write
  committed mid-copy aborts further replacement without overwriting that write.
- **R6** (`policy-admin`). A `copy`, a `dry-run`, or a `reverse` stops with an error before it writes anything when
  tenant-manager has an address and does not answer with a success status, or when a collection route of the source
  service does not. A success status carrying a malformed or incomplete collection payload counts as a failed fetch.
  Any fetch failure during `verify` fails verification.
- **R7** (`policy-admin`). Except as R13 states, a `copy` replaces the stored tenant configuration of each proven
  migrated tenant whole, in one transaction that takes effect after the previous write to the tenant as ADR-0109 R8
  states, using owner evidence for every element and its descendants and storing every element with the migrated tenant
  as its tenant. Conflicting or absent owner evidence leaves the affected tenants untouched and fails the run. A
  migrated tenant confirmed to be empty or deleted in the source service is replaced with empty state; a failed read
  never clears stored data.
- **R8** (`policy-admin`). A `copy` stores an element that the checks of ADR-0112 would refuse, and a tenant
  configuration over a limit of ADR-0112, as it is, except as R13 states.
- **R13** (`policy-admin`). A `copy` does not write a migrated tenant whose configuration in the source service cannot
  be represented whole in the storage of ADR-0109 R4 and R5: a tenant holding what ADR-0112 R18 refuses, a top-level
  policy set whose id is missing or is not a 128-bit UUID, two top-level policy sets whose ids are the same 128-bit
  UUID (ADR-0109 R4), a PIP declaration with no name, or two PIP declarations with the same name (ADR-0109 R5). A
  `copy` and a `dry-run` report that tenant under R9 as one the migration cannot write.

#### Report

- **R9** (`policy-admin`). A `copy`, a `dry-run`, and a `reverse` print a report with the number of policy sets, PIP
  declarations, obligation domains, and obligations read for each tenant, ownership discrepancies, missing layers, and
  each tenant's disposition. A `copy` and a `dry-run` also report every element that ADR-0112 R1, ADR-0112 R2,
  ADR-0112 R4, ADR-0112 R8, ADR-0112 R10, or ADR-0112 R20 would refuse, with the code of ADR-0112 R15, and every limit
  of ADR-0112 R11, ADR-0112 R12, ADR-0112 R13, and ADR-0112 R16 that the resulting configurations exceed or would
  exceed. A tenant that the migration cannot read, prove ownership for, or write is named in the report, the migration
  continues with independent tenants, and it exits with a non-zero status. A `dry-run` writes nothing, the schema
  included, and predicts the same disposition as `copy` for the same inputs.

#### Verify and roll back

- **R10** (`policy-admin`). A `verify` writes nothing. Before it reads from either service, it validates the allowed
  differences file and every entry in it, and stops with a non-zero status if the file cannot be read or parsed or any
  entry is invalid, so an invalid entry fails `verify` even when the two services have no differences. An entry is
  invalid when it omits or leaves blank any of the five fields of the allowed differences term, names a route that is
  not a collection route, does not cite a numbered ADR rule in the form `ADR-NNNN Rn`, or gives a JSON path or checkable
  condition that `verify` cannot parse or compile for comparison. `verify` checks only the syntax of the ADR rule
  citation; verifying that the cited rule exists and authorizes the difference belongs to review of the file, not to the
  binary at run time. `verify` compares the response of every collection route with no `resource_types` filter from the
  source service and from authz-policy-admin (including effective merged `MAPPING` PIP declarations) without applying
  any hidden pre-comparison expression rewrite (intentional expression differences under ADR-0110 R13 use allowed
  differences entries). It applies the non-semantic exclusions of ADR-0114 Terms (key order, equal-value number
  spelling, order of independent elements, hashes, and change times and authors). `verify` also compares the inventory
  and administrative state required for rollback (including inactive policy sets and individual PIP declarations),
  checks that source collection hashes stayed unchanged under R14, checks that every active tenant view loads through
  the agent's ADR-0090 reader and `internal/policyir`'s tolerant legacy-export loading path of ADR-0112 R8 (not strict
  write-time validation), and checks that no unfiltered collection response exceeds the absolute 24 MiB (25165824 bytes)
  ceiling of ADR-0112 R13 (even without growth). Any mismatch outside matching allowed-differences entries, any unproved
  ownership, or any failure of those safety checks exits with a non-zero status and prevents switching traffic; no entry
  in allowed differences waives those safety checks.
- **R11** (`policy-admin`). A `reverse` writes back the current state of every tenant in the migration inventory to the
  source service through its routes, including confirmed tenant deletions and empty obligation domains. Before removing
  customization layers or mutating the source service, `reverse` writes a local pre-reverse snapshot artifact of the
  source state (or requires an explicit operator backup manifest). For each tenant, it removes the tenant's
  customization layers in the source service, replaces the tenant's policy sets and PIP declarations with the stored
  state (or clears them when confirmed deleted), and writes the obligations of every obligation domain (empty for
  domains no longer held). A partial failure names the affected tenants and operations, exits non-zero, and allows safe
  retry or restoration. Live traffic may return to the source service only after `verify` passes under R10.

### Implementation notes

Adds no requirement. A migration reads the source service with a token that it accepts for every tenant, reads
tenant-manager with the settings of ADR-0111 R5, and the Job mounts the connection secret of ADR-0109.

### Justification

Only the source service holds what redeploying loses, so a copy reads it, with the edits of its layers wherever the
source service applies them, since authz-policy-admin stores no layer (R4). Writing into the database keeps the checks
of every route as they are while the copy stays whole (R1, R8). A whole-tenant replace makes a rerun give the same
result and carries deletions within a tenant (R7). The database cannot hold a string or a number that ADR-0112 R18
refuses, and of two members with one name it keeps only the last; likewise, its primary keys cannot store a top-level
policy set whose id is missing or not a 128-bit UUID, two top-level policy sets whose ids are the same 128-bit UUID, a
PIP declaration with no name, or two PIP declarations with the same name (ADR-0109 R4, R5). A tenant copied without
part of its configuration would get other decisions than in the source service (R13). A database of another encoding
than `UTF8` would refuse some tenants after others were written (R3, ADR-0109 R19). PostgreSQL `jsonb` returns a number
in `numeric` form, such as `100` for `1e2` (ADR-0109 R4, R5), and the source service may write it in another (R10).
Requiring each allowed-differences entry to cite a numbered ADR rule and a checkable condition prevents `verify` from
silently masking unintended regressions under a broad JSON-path ignore. Validating the file and compiling every entry's
path and condition before reading from either service catches broken entries even when the two services have no
differences, while limiting the binary's ADR check to citation syntax avoids embedding an ADR index in the binary
(R10). Rechecking the independent-writer epoch inside each tenant transaction prevents a concurrent administration write
from being overwritten mid-copy (R5). Checking owner evidence and isolating mutating source reads prevent customized
exports from assigning one tenant's rules to another, while comparing effective merged PIPs, inactive sets, and the
24 MiB ceiling prevents silent rollback or distribution failures after cutover (R4, R7, R10, and R14). Clearing
confirmed empty or deleted tenants keeps reruns and rollbacks from resurrecting revoked grants, and writing a
pre-reverse snapshot protects the source state before layers are removed (R7 and R11). A tenant-manager or a source
route that does not answer would silently skip tenants (R6). The layers that the source service keeps would apply a
second time on top of a copied-back configuration (R11).

### Alternatives considered

- **A1. Reload the configurations by redeploying the services.** Rejected by R4: it loses manual edits, inactive sets,
  and the configurations of services that were not redeployed.
- **A2. Read the database of the source service.** Rejected by R4: the migration would apply the customization layers
  itself and depend on the schema of the source service.
- **A3. Write through a route that replaces a whole tenant.** Rejected by R1: the route would need its own role and
  would open a write without the checks of ADR-0112.
- **A4. Refuse the elements that ADR-0112 refuses.** Rejected by R8: in-process evaluators that execute them would lose
  them.
- **A5. Merge the copy into the stored tenant configuration.** Rejected by R7: a rerun would keep elements that the
  source service has deleted.
- **A6. Write back without removing the layers.** Rejected by R11.

## Consequences

Negative:

- A set that a customization layer deactivates and that is not readable from the source service is not copied, and a
  rollback removes it from the source service (R4, R11).
- The obligations of a domain absent from policy sets, PIP declarations, and readable obligations on both sides of the
  transfer are lost unless the migration is given that domain in `--obligation-domains` (R4).
- An active tenant view that the agent's ADR-0090 reader and tolerant legacy-export loader cannot load fails `verify`
  and blocks cutover until repaired, even though `copy` stores representable legacy elements as they are (R8, R10).
- A rollback leaves the source service with no customization layers for the tenant (R11).
- A tenant whose configuration the source service refuses on a rollback keeps its earlier configuration there, without
  its layers, until retried or restored from the pre-reverse snapshot (R11).
- A tenant whose configuration in the source service holds what R13 excludes is not copied until it is changed there,
  and keeps what an earlier `copy` stored, which a `reverse` writes back (R7, R11, R13).
- Installations with active customization layers, cross-tenant duplicate element ids, or merged-only PIP views must
  provide an isolated read-only snapshot of the source service and an operator-verified ownership manifest before
  `copy` and `verify` can succeed (R4, R7, and R14).
- A database with tenant configurations written through routes takes a copy only after a `reverse` or after those
  configurations are deleted (R5).
- Writes to the source service stop from the copy until the routes move to authz-policy-admin, or a later write is lost;
  the same holds for a rollback.

Follow-ups:

- The runbook: upgrade the agent no later than authz-policy-admin, set `AUTHZ_POLICY_MANAGER_ROLES`, and run `dry-run`
  before the switch; then stop writes, run `copy` and `verify`, and move the routes; for a rollback, stop writes, run
  `reverse` and `verify`, and move the routes back.
- The allowed differences, citing the governing ADR rules and checkable conditions (R10).
