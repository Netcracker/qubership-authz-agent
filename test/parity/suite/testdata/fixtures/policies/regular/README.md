# Regular Policy Fixtures

This directory holds the policy sets that go through the legacy full-policy import channel
(`PUT /access/v1/policySets/externalId/{externalId}`) instead of the simplified-policy channel.
[`test/parity/suite/seed.go`](../../../../seed.go) imports them during `ParitySuite.SetupSuite`.

Legacy reads only `rsqlPredicate` and `predicates.mongodbPredicate` from a simplified policy and ignores a top-level
`sqlPredicate`, `mongodbPredicate`, or `predicate`. A filter case that needs one of those must take it from a regular
policy set.

`parity-suite-full.json` holds one policy set per resource type: `PARITY_SUITE_FULL_FILTER`, `PARITY_SUITE_TOKEN_SQL`,
`PARITY_SUITE_HEADER_MONGO`, and `PARITY_SUITE_ARRAY_SQL`. Each of these resource types also has a simplified policy
under `policies/suite/` that grants `LIST` to `ROLE_PARITY_READER`. Legacy access-control 6.1.6 answered these cases
as follows:

- `full-use-filter` (rows 06 and 10): `USE_FILTER_CONDITION` with the querydsl, MongoDB, and SQL texts of the regular
  rule, and the two RSQL texts joined as `(A),(A)`.
- `token-scalar-into-sql`, `header-scalar-into-mongodb`, and `general-array-into-sql` (row 06): `ALLOW` with no filter
  text. The simplified policy, which has no predicate legacy reads, allows without a filter.

## The authz-agent stand

The authz-agent seeder skips this directory, because the test PAP stub (`components/authz-policy-admin`) serves only
the simplified-policy routes. Its export carries only `rsqlPredicate` and `predicates.mongodbPredicate`, as legacy
reads them. On that stand:

- the three `ALLOW` cases match the goldens, since legacy answers them from the simplified policy alone;
- `full-use-filter` receives only `rsqlPredicate`, so the agent answers `USE_FILTER_CONDITION` with the RSQL text
  `ownerId==<subject.id>` and no other text. Both rows record that answer as a stand gap in
  [`accepted_divergences.go`](../../../../accepted_divergences.go), tracked by
  [#408](https://github.com/Netcracker/qubership-authz-agent/issues/408). The entry goes once the stub imports regular
  policy sets and the seeder sends them.
