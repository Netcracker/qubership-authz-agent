# Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov) decide O1.

#### Related ADRs

- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the routes whose data this record stores (R2, R3), the term tenant configuration, the rule that a request
  changes one tenant configuration at most (R9), and the bound on what a start may change in stored values (R8).
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the top-level policy sets and the PIP declarations of a tenant, which this record stores.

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
DBaaS Go client, store each top-level policy set as one JSON document, and change the schema with bun migrations
that the service applies at start, as R1 to R17 and R19 state.

### Terms

- **tenant configuration**: as ADR-0108 defines it.
- **database of authz-policy-admin**: the PostgreSQL database that DBaaS keeps for authz-policy-admin in the namespace
  of the installation.
- **connection secret**: the files, mounted into the container, from which the DBaaS Go client reads the connection to
  a database.
- **top-level policy set**: a policy set of a tenant configuration that no other policy set of that configuration
  contains.
- **schema migration**: a migration of `github.com/uptrace/bun/migrate` that the binary of authz-policy-admin embeds.
- **schema version**: the newest schema migration that a binary of authz-policy-admin embeds.

### Rules

#### The database

- **R1** (`policy-admin`). authz-policy-admin keeps tenant configurations, and every other state that outlives one
  request, in the database of authz-policy-admin, and in no file, volume, or other store. A copy held in the memory of
  a replica is outside this rule.
- **R2** (`policy-admin`). authz-policy-admin gets the connection to the database of authz-policy-admin only through
  the DBaaS Go client. No setting, file, or flag of authz-policy-admin other than a connection secret carries a
  database address, a database user, or a database password. With a connection secret for that database mounted, a
  replica starts while neither DBaaS nor any token issuer answers.
- **R3** (`chart`). The chart mounts a connection secret for the database of authz-policy-admin, either one that DBaaS
  provides or, where a value of the chart names an existing Secret, that Secret; in the second case the chart creates
  no DBaaS object. No value of the chart holds a database address, a database user, or a database password, and the
  chart creates no PersistentVolumeClaim.
- **R19** (`policy-admin`). A replica whose database of authz-policy-admin has an encoding other than `UTF8` stops the
  start with an error that names the encoding.

#### Data model

- **R4** (`policy-admin`). The database stores each top-level policy set, with the policy sets, the policies, and the
  rules it contains, as one value of the PostgreSQL type `jsonb`, in one row whose key is the tenant and the id of the
  top-level policy set.
- **R5** (`policy-admin`). Each PIP declaration is one row whose key is the tenant and the PIP name, and the
  obligations of one domain of a tenant are one row whose key is the tenant and the domain. Each of these rows holds
  its PIP declaration or its obligations as one value of the PostgreSQL type `jsonb`.
- **R6** (`policy-admin`). Every table that holds an element of a tenant configuration has the tenant in its primary
  key, and every statement that reads or writes such a table selects its rows by tenant. Reads for a route of ADR-0108
  R3 that returns every tenant, installation-wide limit checks, schema migrations, and configuration migrations that a
  later record decides need not select their rows by tenant.
- **R7** (`policy-admin`). All the changes of one request commit together or not at all, and a request that only
  reads sees either all the changes of another request or none.
- **R8** (`policy-admin`). Two requests that change one tenant configuration take effect one after the other, the
  second on what the first committed, so neither loses a change of the other.

#### Schema

- **R9** (`policy-admin`). Only schema migrations change the schema of the database, apart from the tables in which
  bun/migrate keeps its own records. authz-policy-admin applies the schema migrations itself at start, before it serves
  a route of ADR-0108 R2 or R3.
- **R10** (`policy-admin`). Replicas of the same release and of adjacent releases apply schema migrations one at a time
  under a shared session-scoped PostgreSQL lock that PostgreSQL releases automatically when the holding session ends,
  such as a session-level advisory lock on a fixed key kept across releases. A replica that does not obtain the lock
  within `<lock wait limit>` stops the start with an error that names the lock.
- **R11** (`policy-admin`). Each schema migration makes all its changes in one transaction, and is recorded as applied
  only after that transaction commits.
- **R12** (`policy-admin`). Every schema migration is idempotent: run again after its transaction committed, it changes
  nothing that its first run changed.
- **R13** (`policy-admin`). A replica whose schema migration fails runs no down migration and stops the start with an
  error that names the migration.
- **R14** (`policy-admin`). A replica answers its readiness probe as not ready until the database holds every schema
  migration up to its schema version, and answers its liveness probe as alive while it waits for the lock of R10 or
  applies schema migrations.
- **R15** (`chart`). Neither the liveness probe nor any startup probe of the chart checks readiness; only the readiness
  probe checks readiness, and liveness checks the answer that R14 keeps alive.
- **R16** (`policy-admin`). A replica of the previous release keeps working on the schema and on the stored values
  that the next release writes. A schema migration that would break a read or a write of the previous release, such as
  removing or renaming a column, ships at least one release after the first release that no longer makes that read or
  write.
- **R17** (`policy-admin`). When a replica updates a stored JSON value read from the database, it keeps every key
  already present in that stored value that its release does not know, with its value unchanged. Unknown members in an
  incoming write body are governed by the validation record, not this rule. A release relies on a key being in every
  stored value only after a schema migration has added the key to every stored value that lacks it, at a time when every
  running release writes that key on every write of that value; that migration stays within the bound of ADR-0108 R8.

### Implementation notes

Adds no requirement. On Kubernetes the chart asks DBaaS for the database through its custom resources and mounts the
Secret that DBaaS writes; the kind clusters of CI name a Secret of their own. The service runs the migrator of
bun/migrate under the lock of R10, not the client's own migration support, which takes no lock. The chart moves from the
`Recreate` strategy to a rolling update.

### Justification

Replicas share one database instead of files that serve one Pod (R1). DBaaS creates the database and rotates its
password, and a connection secret written by hand serves an installation without DBaaS through the same code path (R2,
R3). Every route reads and writes whole top-level policy sets, so each set is one row (R4, R5). The type `jsonb` keeps
one form of each value whatever whitespace and order of members a write sent (R4, R5). In a database of another
encoding, `jsonb` also refuses a `\u` escape of a character that the encoding lacks, which no check of a body can
foresee (R19). Migrations
applied by the service work the same on both targets (R9); the bounded wait turns a stuck lock into an error (R10). A
down migration run automatically can drop data that the next release wrote (R13). A rolling update and a rollback run
the previous release on the new schema (R16, R17).

### Alternatives considered

- **A1. Keep tenant configurations in JSON files on a PersistentVolumeClaim, as the stub does.** Rejected by R1 and
  R3: the files serve one replica only.
- **A2. Read a database address, a user, and a password from settings of authz-policy-admin as a second mode.**
  Rejected by R2: it is a second code path that Kubernetes installations never run.
- **A3. Store policy sets, policies, rules, targets, and conditions in tables of their own.** Rejected by R4:
  rebuilding a set from many tables adds joins and schema migrations for no route.
- **A4. Change the schema with `golang-migrate` or `goose`.** Rejected by R9: the platform's Go services use bun
  migrations with the DBaaS Go client.
- **A5. Let the DBaaS Go client apply the schema migrations.** Rejected by R10 and R13: the client applies them with no
  lock between replicas and runs down migrations after a failure.
- **A6. Lock the migrations with a row in a lock table.** Rejected by R10: a replica that dies while it holds the row
  leaves it behind, and every later start fails until someone deletes it.
- **A7. Apply the schema migrations in a Helm hook Job before the rollout.** Rejected by R9: an installation without
  Kubernetes would need a step of its own, and a replica would run on a schema it did not check.
- **A8. Let a schema migration break the previous release, and roll back by restoring the database.** Rejected by
  R16.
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
- A string or a number that ADR-0112 R18 refuses cannot be stored (R4, R5).
- A stored value comes back with its members in the order PostgreSQL keeps them, not in the order the write sent (R4,
  R5).
- PostgreSQL `jsonb` returns each number in `numeric` form without an exponent, such as `100` for `1e2`, so a number
  with a large exponent would expand to its digits up to the limit of ADR-0112 R18 (R4, R5).
- A replica on a database whose encoding is not `UTF8` stops the start (R19).
- Writes to one tenant configuration run one at a time (R8).
- A write to one tenant configuration can wait for or conflict with a write to another (ADR-0112 R13, ADR-0112 R16).
- A schema migration cannot use a statement that PostgreSQL refuses inside a transaction, such as
  `CREATE INDEX CONCURRENTLY` (R11).
- A schema change that removes or renames anything takes two releases, and so does a key that every stored value must
  hold: one that writes it on every write, and one that backfills it and relies on it (R16, R17).

Follow-ups:

- The record on the change signal and the distribution decides what the database keeps to tell the replicas that a
  tenant configuration changed.
- The record on the validation of a write decides the limits on the size of a tenant configuration and of all tenant
  configurations together.
- A record or a page for the installation without Kubernetes shows the files of a connection secret.

## Open points

- **O1.** The value of `<lock wait limit>` in R10: longer than the longest run of schema migrations that a release
  ships, and shorter than the rollout timeouts of the installation. The maintainers decide it; it affects R10.
