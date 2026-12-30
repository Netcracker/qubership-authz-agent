# Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.

#### Related ADRs

- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the routes whose data this record stores (R2, R3), the OpenAPI document for input formats (R10), the term tenant
  configuration, and the rule that a request changes one tenant configuration at most (R9).
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the top-level policy sets and the PIP declarations of a tenant, which this record stores.
- ADR-0112 in [#441](https://github.com/Netcracker/qubership-authz-agent/pull/441):
  write-time limits and forbidden values referenced in Consequences (ADR-0112 R13, ADR-0112 R16, ADR-0112 R18, and
  ADR-0112 R21).

## Context

The development stub of authz-policy-admin keeps tenant configurations in JSON files on a PersistentVolumeClaim and runs
one replica. The service that replaces it runs several replicas, on Kubernetes and on an installation without
Kubernetes.

The platform's DBaaS provides PostgreSQL databases to services on Kubernetes. Its Go client,
`github.com/netcracker/qubership-core-lib-go-dbaas-postgres-client`, reads the connection from a secret mounted into the
container, and asks DBaaS only where no mounted secret matches the database. The platform's Go services change their
schema with `github.com/uptrace/bun/migrate`.

## Decision

We will keep the state of authz-policy-admin in one PostgreSQL database that the service reaches only through the
DBaaS Go client, store each top-level policy set as one JSON document, and apply versioned schema migrations at start
so an interrupted rollout recovers safely, as R1 to R15 and R19 state.

### Terms

- **tenant configuration**: as ADR-0108 defines it.
- **database of authz-policy-admin**: the PostgreSQL database configured for authz-policy-admin, provided by DBaaS in
  the namespace of the installation or by an operator-provided connection secret.
- **connection secret**: the files, mounted into the container, from which the DBaaS Go client reads the connection to
  a database.
- **top-level policy set**: a policy set of a tenant configuration that no other policy set of that configuration
  contains.
- **schema migration**: a versioned change to the database schema shipped with authz-policy-admin.
- **schema version**: the newest schema migration shipped with a release of authz-policy-admin.

### Rules

#### The database

- **R1** (`policy-admin`). authz-policy-admin keeps tenant configurations, and every other state that outlives one
  request, in the database of authz-policy-admin, and in no file, volume, or other store. A copy held in the memory of
  a replica is outside this rule.
- **R2** (`policy-admin`). authz-policy-admin gets the connection to the database of authz-policy-admin only through
  the DBaaS Go client. No setting, file, or flag of authz-policy-admin other than a connection secret carries a
  database address, a database user, or a database password. With a connection secret for that database mounted, a
  replica starts while neither DBaaS nor any token issuer answers.
- **R3** (`policy-admin-chart`). The chart mounts a connection secret for the database of authz-policy-admin, either one
  that DBaaS provides or, where a value of the chart names an existing Secret, that Secret; in the second case the chart
  creates no DBaaS object. No value of the chart holds a database address, a database user, or a database password, and
  the chart creates no PersistentVolumeClaim.
- **R19** (`policy-admin`). A replica whose database of authz-policy-admin has an encoding other than `UTF8` stops the
  start with an error that names the encoding.

#### Data model

- **R4** (`policy-admin`). The database stores each top-level policy set, with the policy sets, the policies, and the
  rules it contains, as one value of the PostgreSQL type `jsonb`, in one row whose key is the tenant and the id of the
  top-level policy set. The id of the top-level policy set is stored as a 128-bit UUID of any version. Input
  normalization and UUID generation on write requests belong to the OpenAPI document (ADR-0108 R10).
- **R5** (`policy-admin`). Each PIP declaration is one row whose key is the tenant and the PIP name, and the
  obligations of one domain of a tenant are one row whose key is the tenant and the domain. Each of these rows holds
  its PIP declaration or its obligations as one value of the PostgreSQL type `jsonb`.
- **R6** (`policy-admin`). Every table that holds an element of a tenant configuration has the tenant in its primary
  key. Key equality for tenant, PIP name, and domain is byte equality in UTF-8, and two spellings of one 128-bit UUID
  identify one top-level policy set. Every statement that reads or writes such a table selects its rows by tenant,
  except reads for a route of ADR-0108 R3 that returns every tenant, installation-wide limit checks, schema migrations,
  and configuration migrations that a later record decides.
- **R7** (`policy-admin`). All the changes of one write request commit together or not at all. The response to a read
  request is built from one committed snapshot of the database, so it shows either all the changes of a write request
  or none of them.
- **R8** (`policy-admin`). Two requests that change one tenant configuration take effect one after the other, the
  second on what the first committed, so neither loses a change of the other.

#### Schema

- **R9** (`policy-admin`). Only schema migrations change the application schema of the database. authz-policy-admin
  checks and applies pending schema migrations itself at start, before it serves a route of ADR-0108 R2 or ADR-0108 R3.
  Processes of the same release and of adjacent releases that apply schema migrations share one migration history table,
  one set of migration identities, and one order of application.
- **R10** (`policy-admin`). Every process that applies schema migrations holds one PostgreSQL lock while it does, so
  that one process applies them at a time. The lock is the same in every release, and PostgreSQL releases it when the
  session that holds it ends. One bound covers the wait for that lock together with the schema migrations, and a
  shorter bound covers each wait of a schema migration for a table lock. A process past a bound ends its statement and
  its session in PostgreSQL and stops, a replica by stopping the start, with an error that names the lock or the schema
  migration.
- **R11** (`policy-admin`). Each schema migration executes all its schema and data changes in one PostgreSQL
  transaction. Either the migration records itself as applied inside that same transaction, or every migration is
  idempotent under R12 and is recorded only after the transaction commits. No process observes a migration as applied
  without its changes or skips it after a failed transaction.
- **R12** (`policy-admin`). A restart after an interruption, including loss of a commit acknowledgement, completes
  pending migrations without repeating the effect of a committed migration. Where R11 records a migration after its
  transaction commits, that migration is idempotent: run again after its transaction committed, it changes nothing that
  its first run changed.
- **R13** (`policy-admin`). A process whose schema migration fails runs no down migration and stops, a replica by
  stopping the start, with an error that names the migration. For a replica, a lost database session during a schema
  migration (other than stopping past a bound of R10) is not such a failure: R14 applies.
- **R14** (`policy-admin`). A replica answers its liveness probe as alive whatever the database answers. Until a
  replica has confirmed at start that the database encoding is `UTF8` (R19) and that the database holds every schema
  migration up to its schema version (R9 and R10), the replica is not ready. While it has not confirmed both, a
  replica that cannot open a session with the database or that loses its session keeps running. After a bounded pause,
  it opens a session again and starts those startup checks over, and the bounds of R10 start again. After the replica
  has confirmed both, a database that does not answer does not make it not ready.
- **R15** (`policy-admin-chart`). Neither the liveness probe nor any startup probe of the chart checks readiness; only
  the readiness probe checks readiness, and liveness checks the answer that R14 keeps alive.

### Implementation notes

Adds no requirement. On Kubernetes the chart asks DBaaS for the database through its custom resources and mounts the
Secret that DBaaS writes; the kind clusters of CI name a Secret of their own. One statement, or a `REPEATABLE READ`
transaction around several statements, gives a response one snapshot (R7). Running `github.com/uptrace/bun/migrate`
under a session-level advisory lock on a fixed key kept across releases (rather than the DBaaS client's own migration
support, which takes no lock) with idempotent migrations is one option; recording success inside the same transaction as
the schema change also closes the gap between commit and recording (R10, R11, and R12). The combined lock-wait and
migration bound and the table-lock wait bound of R10, and the retry pause of R14, are kept in code and documented under
`## Limits` in `components/authz-policy-admin/README.md`. The chart moves from the `Recreate` strategy to a rolling
update.

### Justification

Replicas share one database instead of files that serve one Pod (R1). DBaaS creates the database and rotates its
password, and a connection secret written by hand serves an installation without DBaaS through the same code path (R2,
R3). Every route reads and writes whole top-level policy sets, so each set is one row, and accepting any 128-bit UUID
keeps pre-existing identifiers valid without tying storage to one UUID version (R4). The type `jsonb` keeps one form of
each value whatever whitespace and order of members a write sent (R4, R5). In a database of another
encoding, `jsonb` also refuses a `\u` escape of a character that the encoding lacks, which no check of a body can
foresee (R19). Migrations applied by the service work the same on both targets (R9); the bounded migration and
table-lock waits turn a stuck lock or migration into an error instead of queueing serving replicas behind a table lock
(R10). A down migration run automatically can drop data that the next release wrote (R13).

### Alternatives considered

- **A1. Keep tenant configurations in JSON files on a PersistentVolumeClaim, as the stub does.** Rejected by R1 and
  R3: the files serve one replica only.
- **A2. Read a database address, a user, and a password from settings of authz-policy-admin as a second mode.**
  Rejected by R2: it is a second code path that Kubernetes installations never run.
- **A3. Store policy sets, policies, rules, targets, and conditions in tables of their own.** Rejected by R4:
  rebuilding a set from many tables adds joins and schema migrations for no route.
- **A5. Let the DBaaS Go client apply the schema migrations.** Rejected by R10 and R13: the client applies them with no
  lock between replicas and runs down migrations after a failure.
- **A6. Lock the migrations with a row in a lock table.** Rejected by R10: a replica that dies while it holds the row
  leaves it behind, and every later start fails until someone deletes it.
- **A7. Apply the schema migrations in a Helm hook Job before the rollout.** Rejected by R9: an installation without
  Kubernetes would need a step of its own, and a replica would run on a schema it did not check.
- **A9. Store each top-level policy set, PIP declaration, and obligation domain as `json`, the text as the write sent
  it.** Rejected by R4 and R5: the stored text keeps the whitespace, the order of members, and the repeated members of
  each write.

## Consequences

Positive:

- The chart holds no database credential, and the password that DBaaS rotates reaches the service through the mounted
  secret.

Negative:

- An installation without Kubernetes provides its own PostgreSQL and writes the connection secret by hand, and a cluster
  without DBaaS creates the Secret (R2, R3).
- A change to one rule of a policy set rewrites the whole top-level policy set that contains it (R4).
- A top-level policy set whose id is not a 128-bit UUID cannot be stored (R4).
- A string or a number that ADR-0112 R18 refuses cannot be stored (R4, R5).
- A stored value comes back with its members in the order PostgreSQL keeps them, not in the order the write sent (R4,
  R5).
- PostgreSQL `jsonb` returns each number in `numeric` form without an exponent, such as `100` for `1e2`, so a number
  with a large exponent would expand to its digits up to the limit of ADR-0112 R18 (R4, R5).
- A replica on a database whose encoding is not `UTF8` stops the start (R19).
- Writes to one tenant configuration run one at a time (R8).
- A write to one tenant configuration can wait for or conflict with a write to another (ADR-0112 R13, ADR-0112 R16,
  and ADR-0112 R21).
- A schema migration cannot use a statement that PostgreSQL refuses inside a transaction, such as
  `CREATE INDEX CONCURRENTLY` (R11).
- The connection from the connection secret cannot pass through a connection pooler in transaction mode, because R10
  relies on a session-scoped PostgreSQL lock that stays held for the session and releases only when that session ends
  (R10).
- Cross-release schema compatibility and unknown-key preservation during rolling updates or rollbacks are not governed
  by this record and remain to be decided before a later release changes the schema or stored document shape (#500).

Follow-ups:

- The record on the change signal and the distribution decides what the database keeps to tell the replicas that a
  tenant configuration changed.
- The record on the validation of a write decides the limits on the size of a tenant configuration and of all tenant
  configurations together.
- A record or a page for the installation without Kubernetes shows the files of a connection secret.
- The record on configuration migration decides how to handle a tenant holding a top-level policy set whose id is not a
  128-bit UUID (R4).
- Cross-release schema evolution and unknown stored `jsonb` key handling across rolling updates and rollbacks (#500).
