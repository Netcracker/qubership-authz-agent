# Keep tenant configurations in a PostgreSQL database from DBaaS, one JSONB document per top-level policy set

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

The development stub of authz-policy-admin keeps tenant configurations in JSON files on a PersistentVolumeClaim, and
its chart runs one replica. The service that replaces it serves the routes of ADR-0108 R2 and R3 from several
replicas, on Kubernetes and on an installation without Kubernetes.

The platform's DBaaS provides PostgreSQL databases to services on Kubernetes. Its Go client,
`github.com/netcracker/qubership-core-lib-go-dbaas-postgres-client`, reads the connection to a database from a secret
mounted into the container, and asks DBaaS only where no mounted secret matches the database. The platform's Go
services that use this client change their schema with `github.com/uptrace/bun/migrate`.

## Decision

We will keep the state of authz-policy-admin in one PostgreSQL database that the service reaches only through the
DBaaS Go client, store each top-level policy set as one JSONB document, and change the schema with bun migrations
that the service applies at start, as R1 to R17 state.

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

#### Data model

- **R4** (`policy-admin`). The database stores each top-level policy set, with the policy sets, the policies, and the
  rules it contains, as one JSONB value in one row whose key is the tenant and the id of the top-level policy set. A
  change to any element of a top-level policy set writes the whole value of its row.
- **R5** (`policy-admin`). Each PIP declaration is one row whose key is the tenant and the PIP name, and the
  obligations of one domain of a tenant are one row whose key is the tenant and the domain.
- **R6** (`policy-admin`). Every table that holds an element of a tenant configuration has the tenant in its primary
  key, and every statement that reads or writes such a table selects its rows by tenant. A read for a route of
  ADR-0108 R3 that returns every tenant, and a schema migration, need not select their rows by tenant.
- **R7** (`policy-admin`). All the changes of one request commit together or not at all, and a request that only
  reads sees either all the changes of another request or none.
- **R8** (`policy-admin`). Two requests that change one tenant configuration take effect one after the other, the
  second on what the first committed, so neither loses a change of the other.

#### Schema

- **R9** (`policy-admin`). Only schema migrations change the schema of the database, apart from the tables in which
  bun/migrate keeps its own records. authz-policy-admin applies the schema migrations itself at start, before it serves
  a route of ADR-0108 R2 or R3.
- **R10** (`policy-admin`). Replicas apply schema migrations one at a time, under a session-level PostgreSQL advisory
  lock. A replica that does not get the lock within `<lock wait limit>` stops the start with an error that names the
  lock.
- **R11** (`policy-admin`). Each schema migration makes all its changes in one transaction, and is recorded as applied
  only after that transaction commits.
- **R12** (`policy-admin`). Every schema migration is idempotent: run again after its transaction committed, it changes
  nothing that its first run changed.
- **R13** (`policy-admin`). A replica whose schema migration fails runs no down migration and stops the start with an
  error that names the migration.
- **R14** (`policy-admin`). A replica answers its readiness probe as not ready until the database holds every schema
  migration up to its schema version, and answers its liveness probe as alive while it waits for the lock of R10 or
  applies schema migrations.
- **R15** (`chart`). The startup probe and the liveness probe of the chart check the answer that R14 keeps alive, and
  only the readiness probe checks readiness.
- **R16** (`policy-admin`). A replica of the previous release keeps working on the schema and on the stored values
  that the next release writes. A schema migration that would break a read or a write of the previous release, such as
  removing or renaming a column, ships at least one release after the first release that no longer makes that read or
  write.
- **R17** (`policy-admin`). A release writes into a stored JSONB value only keys and values that the previous release
  reads and writes back unchanged. A release relies on a key being in every stored value only after a schema migration
  has added the key to every stored value that lacks it, at a time when every running release writes that key on every
  write of that value; that migration stays within the bound of ADR-0108 R8.

### Implementation notes

Adds no requirement. On Kubernetes the chart asks DBaaS for the database through its custom resources and mounts the
Secret that DBaaS writes. A cluster without DBaaS, such as the kind clusters of CI, names a Secret of its own, and an
installation without Kubernetes writes the same files by hand.

The service applies Go migrations with the migrator of bun/migrate, after it has taken the lock of R10 on a database
connection that it keeps out of the pool for the run, and does not hand its migrations to the client's own migration
support, which applies them without a lock. Each migration's transaction also takes a lock of its own and checks the
migration's record, so that two replicas do not run one migration at once if the session of R10 ends mid-run.

The chart moves from one replica with the `Recreate` strategy to a rolling update, and its probes follow R15.

### Justification

A database that all replicas share replaces files that serve one Pod (R1). DBaaS creates the database and rotates its
password, and the same connection secret, written by hand, serves an installation without Kubernetes or DBaaS through
one code path (R2, R3).

Every route reads and writes whole top-level policy sets, so a JSONB row per set makes each of them one row (R4, R5).
The tenant in every key keeps tenants apart (R6). A reader never sees half an import (R7), and of two whole-value writes
to one tenant neither is lost (R8).

Applying the migrations in the service works the same on both targets (R9). A session lock lets the migrator of
bun/migrate, which the platform's Go services use, run under one lock, and the bounded wait turns a stuck lock into an
error (R10). One transaction per migration leaves nothing half done (R11), and idempotence makes a rerun after a crash
between a commit and its record safe (R12). A down migration run automatically can drop data that the next release
wrote (R13). The probes keep a migrating replica alive and out of traffic (R14, R15). A rolling update and a rollback
run the previous release on the new schema, and the previous release rewrites whole JSONB values (R16, R17).

### Alternatives considered

- **A1. Keep tenant configurations in JSON files on a PersistentVolumeClaim, as the stub does.** Rejected by R1 and
  R3: the files serve one replica only.
- **A2. Read a database address, a user, and a password from settings of authz-policy-admin as a second mode.**
  Rejected by R2: a connection secret written by hand already serves an installation without DBaaS, and a second mode
  is a second code path that Kubernetes installations never run.
- **A3. Store policy sets, policies, rules, targets, and conditions in tables of their own.** Rejected by R4: every
  route reads or writes whole top-level policy sets, and rebuilding a set from many tables adds joins and schema
  migrations for no route.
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

## Consequences

Positive:

- The chart holds no database credential, and the password that DBaaS rotates reaches the service through the
  mounted secret.
- Replicas of authz-policy-admin share one state, so the chart can run more than one.

Negative:

- An installation without Kubernetes provides its own PostgreSQL and writes the connection secret by hand, and a
  cluster without DBaaS creates the Secret (R2, R3).
- A change to one rule of a policy set rewrites the whole top-level policy set that contains it (R4).
- Writes to one tenant configuration run one at a time (R8).
- A schema migration runs in one transaction, so it cannot use a statement that PostgreSQL refuses inside one, such as
  `CREATE INDEX CONCURRENTLY` (R11).
- Every schema migration is written to be idempotent (R12).
- A schema change that removes or renames anything takes two releases, and a key that every stored value must hold
  takes three: one that reads it, one that writes it on every write, and one that backfills it and relies on it (R16,
  R17).
- A replica that gets no lock within `<lock wait limit>` fails its start and is restarted (R10).

Follow-ups:

- The record on the change signal and the distribution formats decides what the database keeps to tell the replicas
  that a tenant configuration changed.
- The record on the validation of a write decides the limits on the size of a stored value.
- A record or a page for the installation without Kubernetes shows the files of a connection secret.

## Open points

- **O1.** The value of `<lock wait limit>` in R10. It must cover the longest run of schema migrations that a release
  ships, since a waiting replica waits for that run, and stay below the rollout timeouts of the installation. The
  maintainers decide it; it affects R10.
