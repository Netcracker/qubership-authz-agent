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
  the collection routes and the committed state they serve (R8), and the rewrite of negated M2M predicates that
  `verify` applies to the source service (R13).
- [authz-agent-ADR-0111: Verify every token on the routes of authz-policy-admin, and let tenant administrators and policy managers write](20261203-authz-agent-adr-0111-policy-admin-access.md):
  tenant-manager and its token (R5).
- [authz-agent-ADR-0112: Check every write with the agent's reader, and refuse a write whole with a list of errors](20261203-authz-agent-adr-0112-policy-admin-validation.md):
  the checks of a write, what a write or stored value may not hold (R18), their codes (R15), and the upgrade order of
  its follow-ups.

## Context

In an installation that already runs a source service, the tenant configurations live there, including policy sets that
services loaded long ago, inactive sets, elements written through the permission routes, and manual edits. Redeploying
the services restores only what their charts hold. Some stored elements may fail the checks of ADR-0112 while in-process
evaluators still execute them. The source service keeps customization layers and applies them when it serves a
configuration.

## Decision

We will copy every tenant configuration from the source service into the database of authz-policy-admin with a
subcommand of its own binary, store it as it is with a report of what the checks of ADR-0112 would refuse, compare the
distribution routes of both services, and copy it back the same way for a rollback, as R1 to R11 and R13 state.

### Terms

- **tenant configuration**, **customization layer**, **in-process evaluator**: as ADR-0108 defines them.
- **top-level policy set**: as ADR-0109 defines it.
- **collection route**: as ADR-0110 defines it; on the source service, a route with the same method and path.
- **write**: as ADR-0112 defines it.
- **source service**: the service that serves the routes of ADR-0108 R2 and R3 in an installation before
  authz-policy-admin does.
- **migration**: a run of `authz-policy-admin migrate`; its mode is the value of `--mode`: `copy`, `dry-run`, `verify`,
  or `reverse`.
- **migrated tenant**: a tenant that tenant-manager lists, or whose elements a collection route of the source service
  returns; without a tenant-manager address, also the default tenant (ADR-0111 R5).
- **obligation domain**: a domain that a policy set or PIP declaration of the tenant names, or that the migration is
  given in `--obligation-domains`.
- **allowed differences**: the file `components/authz-policy-admin/migrate/allowed-differences.yaml`, whose entries each
  name a collection route, a JSON path, the numbered ADR rule that authorizes the difference, a checkable condition
  under which the difference is allowed, and the reason the two services differ there.

### Rules

#### Runs

- **R1** (`policy-admin`, `chart`). The binary of authz-policy-admin has the subcommand `migrate`, which writes into the
  database of authz-policy-admin through its storage code, not through a route; the same image runs it without
  Kubernetes. The chart renders a Job that runs it with the arguments that a chart value lists, and renders no Job while
  that list is empty, as it is by default.
- **R2** (`policy-admin`). A migration without `--mode`, or with a value other than the four of the term, stops with an
  error before it reads anything.
- **R3** (`policy-admin`). A migration in the mode `copy` or `reverse` stops with an error that names the encoding,
  before it reads anything else, when the database of authz-policy-admin has an encoding other than `UTF8`. Otherwise it
  applies the schema migrations as ADR-0109 R9 to R13 state, after the checks of R5 and R6 and before it writes anything
  else.

#### Copy

- **R4** (`policy-admin`). A `copy` reads, through routes of the source service, for each migrated tenant: every
  top-level policy set that the source service serves with its customization layers applied; every other top-level
  policy set whose stored status is not `ACTIVE`, as stored; every PIP declaration, one per declaration, with its
  customization layers applied, or, where the source service returns a declaration only merged with other declarations,
  without its layers; and the obligations of every obligation domain, as stored.
- **R5** (`policy-admin`). A `copy` stops with an error before it writes anything when the database holds a tenant
  configuration and either no `copy` has run on it or a write has committed after the last `copy` or `reverse`.
- **R6** (`policy-admin`). A `copy`, a `dry-run`, or a `reverse` stops with an error before it writes anything when
  tenant-manager has an address and does not answer with a success status, or when a collection route of the source
  service does not.
- **R7** (`policy-admin`). Except as R13 states, a `copy` replaces the stored tenant configuration of each migrated
  tenant whole, in one transaction that takes effect after the previous write to the tenant as ADR-0109 R8 states, and
  stores every element with the migrated tenant as its tenant. A migrated tenant for which the source service returns
  nothing, or for which a read fails, is not written.
- **R8** (`policy-admin`). A `copy` stores an element that the checks of ADR-0112 would refuse, and a tenant
  configuration over a limit of ADR-0112, as it is, except as R13 states.
- **R13** (`policy-admin`). A `copy` does not write a migrated tenant whose configuration in the source service cannot
  be represented whole in the storage of ADR-0109 R4 and R5: a tenant holding what ADR-0112 R18 refuses, a top-level
  policy set whose id is missing or is not a 128-bit UUID, two top-level policy sets whose ids are the same 128-bit
  UUID (ADR-0109 R4), a PIP declaration with no name, or two PIP declarations with the same name (ADR-0109 R5). A
  `copy` and a `dry-run` report that tenant under R9 as one the migration cannot write.

#### Report

- **R9** (`policy-admin`). A `copy`, a `dry-run`, and a `reverse` print a report with the number of policy sets, PIP
  declarations, obligation domains, and obligations they read for each tenant. A `copy` and a `dry-run` also report
  every element that ADR-0112 R1, R2, R4, R10, or R20 would refuse, with the code of ADR-0112 R15, every limit of
  ADR-0112 R11 to R13 and R16 that the tenant configurations of all tenants exceed after a `copy`, or would exceed after
  a `copy` run in place of a `dry-run`, every element whose tenant in the source service was another, and every PIP
  declaration copied without its layers. A tenant that the migration cannot read or write is named in the report, the
  migration goes on with the next tenant, and it exits with a non-zero status. A `dry-run` writes nothing, the schema
  included.

#### Verify and roll back

- **R10** (`policy-admin`). A `verify` writes nothing. Before it reads from either service, it validates the allowed
  differences file and every entry in it, and stops with a non-zero status if the file cannot be read or parsed or any
  entry is invalid, so an invalid entry fails `verify` even when the two services have no differences. An entry is
  invalid when it omits or leaves blank any of the five fields of the allowed differences term, names a route that is
  not a collection route, does not cite a numbered ADR rule in the form `ADR-NNNN Rn`, or gives a JSON path or checkable
  condition that `verify` cannot parse or compile for comparison. `verify` checks only the syntax of the ADR rule
  citation; verifying that the cited rule exists and authorizes the difference belongs to review of the file, not to the
  binary at run time. `verify` compares the response of every collection route with no `resource_types` filter from the
  source service and from authz-policy-admin, after it applies ADR-0110 R13 to each `target` and `condition` in the
  responses of the source service to `GET /access/v3/config/policySets` and `GET /access/v1/config/export/all/active`.
  It ignores the order of keys, the way a number of equal value is written, the order of the top-level elements of each
  collection, the hash, the times and authors of a change, and the PIP declarations that the source service returns only
  merged. It exits with a non-zero status on any other difference unless an entry in the allowed differences names that
  collection route and JSON path and its checkable condition holds for that difference.
- **R11** (`policy-admin`). A `reverse` writes back every tenant that authz-policy-admin stores, through routes of the
  source service. For each tenant, it first removes every customization layer of the tenant's policy sets and PIP
  declarations in the source service. It then replaces the tenant's policy sets and PIP declarations there with the
  stored ones. Last, it writes the obligations of every domain that authz-policy-admin holds for the tenant or that
  `--obligation-domains` names, empty for a domain that authz-policy-admin does not hold.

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
(R10). A copy after the switch would erase the writes made since (R5). A tenant-manager or a source route that does not
answer would silently skip tenants (R6). The distribution routes are what policy decision points read (R10). The layers
that the source service keeps would apply a second time on top of a copied-back configuration (R11).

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

- A set that a customization layer deactivates is not copied, and a rollback removes it from the source service (R4,
  R11).
- The obligations of a domain that no policy set or PIP declaration names are lost unless the migration is given that
  domain (R4).
- A rollback leaves the source service with no customization layers for the tenant (R11).
- A tenant whose configuration the source service refuses on a rollback keeps its earlier configuration there, without
  its layers (R11).
- A tenant that authz-policy-admin no longer stores keeps in the source service what it held before the switch (R11).
- A tenant that the source service no longer returns keeps what an earlier copy stored (R7).
- A tenant whose configuration in the source service holds what R13 excludes is not copied until it is changed there,
  and keeps what an earlier `copy` stored, which a `reverse` writes back (R7, R11, R13).
- An element that belonged to another tenant in the source service is stored, and evaluated, as an element of the
  migrated tenant (R7).
- A database with tenant configurations written through routes takes a copy only after a `reverse` or after those
  configurations are deleted (R5).
- Writes to the source service stop from the copy until the routes move to authz-policy-admin, or a later write is lost;
  the same holds for a rollback.

Follow-ups:

- The runbook: upgrade the agent no later than authz-policy-admin, set `AUTHZ_POLICY_MANAGER_ROLES`, and run `dry-run`
  before the switch; then stop writes, run `copy` and `verify`, and move the routes; for a rollback, stop writes, run
  `reverse` and `verify`, and move the routes back.
- The allowed differences, citing the governing ADR rules and checkable conditions (R10).
