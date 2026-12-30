# Read the legacy configuration export through one strict reader

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Date

2026-10-25

#### Owner

vlsi

#### Participants and approvers

The Netcracker/qubership-authz-agent maintainers. Assumption: the approvers' GitHub accounts are added when this record
is reviewed.

#### Related ADRs

- [authz-agent-ADR-0080: Replace Envoy, the Lua filters, and the OPA container with one Go service that embeds OPA](20260907-authz-agent-adr-0080-single-go-service-with-embedded-opa.md):
  the agent is one Go process, and this record fixes where that process reads its configuration.
- [authz-agent-ADR-0082: Evaluate jsonPath with our own Go package instead of a third-party library](20261023-authz-agent-adr-0082-own-jsonpath-evaluator.md):
  the semantics of a jsonPath, which the reader keeps as written.
- [authz-agent-ADR-0083: Compare two scalars by one rule in every operator, and two lists or two objects exactly](20261024-authz-agent-adr-0083-operands-as-java-values.md):
  the semantics of a value, which the reader keeps as written.
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md):
  the departures that allow more, one of which ADR-0090 R3 names.
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md):
  the unknown value that the decision of a set isolated by ADR-0090 R2 is.
- [authz-agent-ADR-0100: Reject a tenant's candidate snapshot whole when it holds a form the agent cannot evaluate](20261107-authz-agent-adr-0100-forms-the-agent-cannot-evaluate.md):
  ADR-0100 R13, the node that blank text isolates, and a set that legacy never evaluates.

## Context

The agent takes its policies from the v3 configuration export of legacy access-control:
`GET /access/v3/config/policySets` and `GET /access/v3/config/pips`. The export reflects what the legacy PAP stored, and
the PAP enforces several properties before it stores anything:

- A PIP name is unique within a tenant, whatever the domain. The PAP rejects a second declaration of a name in another
  domain (`r29pap-header-name-in-another-domain-bad`).
- Every element of a policy set tree has a non-empty `tenantId`, which is probably always the tenant of the request that
  stored it, whatever its body names. A child set can only reference a parent of the same tenant, and a `policySetId`
  names one set of a tenant.
- A rule stores its querydsl template in the field `predicate`, not in a field `querydslPredicate`. A simplified policy
  carries only `rsqlPredicate` and `predicates.mongodbPredicate` in the simplified API; the rule legacy builds from it,
  which the export carries, has only `rsqlPredicate` and `mongodbPredicate` (`r29fields-predicates-every-key`). The PAP
  ignores unknown fields instead of rejecting them.
- PAP 6.1.6 stores a condition without the spaces around it (`p50f-simplifiedpolicy-condition-edge-space`) and refuses
  `True` (`a19-whole-true-upper`) and `tRuE` (`a19-whole-true-mixed`), so probably only `true`, `TRUE`, `false`, and
  `FALSE` are stored as constant conditions.

The export does not keep the first two properties when a tenant has customized a policy set or a PIP. The export
probably gives a customized element the tenant that reads it, not the tenant that owns the element. A reader can
therefore see two declarations of one PIP name in one tenant, two top-level sets of one tenant with one `policySetId`,
and a policy or a rule of another tenant inside a set. Serving `GET /access/v3/config/policySets` in that state probably
also moves the other tenant's policies into the reader's set with the same `policySetId`, and removing the customization
probably does not move them back. Nothing in the export tells the tenant's own element from the moved one.

The agent read the export in more than one place, and each reader solved these questions locally. The runtime reader
maps a rule's `querydslPredicate` and leaves `predicate` unmapped. In the production configuration corpus, about 525
rules carry a querydsl template in `predicate` and none carries `querydslPredicate`, so the filter returns no querydsl
condition for any of them. A rule like "the first declaration wins" for a repeated name of a PIP other than MAPPING has
no legacy behavior to match either: legacy probably exports PIP declarations in no stable order, so "first" has no
stable meaning there. For MAPPING PIPs with different names, legacy joins the permissions that each of them grants
(`two-domain-mapping`).

## Decision

We will read the export in one place, `internal/policyir`, and nothing else in the agent will parse it. The reader
follows five rules.

### Rules

- **R1** (`translate`). The export is the contract, field by field. The reader accepts the fields legacy stores and no
  others. Each field that a decision reads is either mapped into the tree or listed in the tree's unsupported forms:

  - a policy set: `tenantId`, `policySetId`, `name`, `type`, `domain`, `component`, `status`, `target`,
    `combiningAlgorithm`, `iterate` with `foreach` and `combiningAlgorithm`, `policies`, `policySets`, and
    `externalId`;
  - a policy: `tenantId`, `policyId`, `name`, `target`, `combiningAlgorithm`, and `rules`;
  - a rule: `tenantId`, `ruleId`, `name`, `ruleType`, `target`, `condition`, `effect`, `rsqlPredicate`,
    `sqlPredicate`, `mongodbPredicate`, `predicate`, and `customPredicate` with `predicate` and `params`;
  - a PIP declaration: `tenantId`, `name`, `pipType`, `type`, `domain`, `url`, `httpMethod`, `header`, `claim`,
    `beanName`, `jsonPath`, `resourceType`, `defaultValue`, `headers`, `requestAttributes`, `productMapping`,
    `customMapping`, `cacheable`, and `cachePeriod`.

  A field legacy stores that no decision reads is known, and the reader skips it: `description` and `deprecated`
  everywhere, `uiTarget` on a set, a policy, and a rule, `previousStatus` on a set, and `uiCondition` on a rule. The
  agent defines no input field of its own. A PIP declaration with `query`, `body`, `timeoutSeconds`, or `response`,
  which legacy does not store, is listed in the unsupported forms, so the agent rejects the candidate snapshot of the
  tenant. Changing either list takes a change to this record. The reader drops an unknown key, as the PAP does, and
  lists it in `Export.Dropped`, except in a top-level set that R2 isolates, whose other keys the reader does not read.
- **R2** (`translate`). Legacy invariants are checked once, when the export is read. A top-level set that ADR-0100 R14
  drops is left out before every check of this rule. A top-level set or a PIP declaration without a usable `tenantId`
  belongs to no tree and is reported in `Export.Orphans`. A nested element without `tenantId` takes the tenant of its
  top-level set. Where the export breaks the tenant properties above, the reader isolates the damaged element, and the
  tenant keeps the rest of its tree. A top-level set that holds an element of another tenant, or whose `policySetId` the
  tenant has more than once with top-level sets that differ in any field, becomes an isolated set, which holds nothing
  but the target that ADR-0100 R15 gives it, and whose decision is an unknown value of ADR-0098. A PIP name that the
  tenant declares more than once, with declarations that differ in any field, becomes an isolated declaration, which a
  condition reads as a failed PIP. Where all the declarations of a PIP name of any type, or all the top-level sets with
  one `policySetId`, are identical in every field, the reader keeps one of them and does not isolate it for the repeat.
  PIP declarations are compared as R4 reads them, so two that differ only in a `pipType` that is absent, empty, or
  `null` in one and `GENERAL` in the other are identical. Where a MAPPING PIP is isolated, `subject.permissions` is a
  failed value of ADR-0098, where legacy joins the grants of the declarations: this is a narrowing departure. Where one
  of the declarations of an isolated PIP name is a PERMISSION_SCOPE PIP, the read of the permission scope fails under
  ADR-0098 R23, whatever the order of the declarations in the export, and also where the tenant has a PERMISSION_SCOPE
  PIP under another name that it declares once. This is a narrowing departure too, except in the case of ADR-0098 R12
  item 2. An isolated name with no PERMISSION_SCOPE PIP among its declarations does not affect the permission scope.
  Each isolation, and each repeat of which the reader keeps one, is listed in `Export.Dropped`. An element the reader
  cannot read, such as a policy or a set with an unknown combining algorithm that is not blank, or a rule whose effect
  is present, is not blank, and is none of `ALLOW`, `DENY`, `NOT_APPLICABLE`, and `USE_FILTER_CONDITION`, fails the
  tenant's candidate snapshot (`Export.Failed`) and keeps the previous snapshot. So does a `type` of a set, a `status`
  of a nested set, or a `ruleType` of a rule that is present, is not blank, and is unknown to legacy: legacy then
  probably answers every request with an error. A field that is `null` counts as absent, as in ADR-0100 R13. A condition
  or a target that is not blank and does not parse, such as `resource.a ==`, is read into the tree as an unsupported
  form, which rejects the candidate and keeps the previous snapshot too. None of these faults rejects the candidate
  inside an isolated node or a set that legacy never evaluates: ADR-0100 R15 decides them there. An `iterate` whose
  `foreach` or combining algorithm legacy cannot evaluate is read, and makes its set one that legacy never evaluates, as
  ADR-0100 defines it. The Rego generator and the evaluator rely on these invariants and carry no fallback rule such as
  "the first declaration wins".
- **R3** (`translate`). Text is normalized once, in the reader. A whole condition or a whole target equal to `true` or
  `false`, ignoring ASCII case and the characters up to U+0020 around it, which Java's `String.trim` removes, becomes a
  constant node. One that is blank after that trim isolates its node under ADR-0100 R13; every other one is parsed into
  the tree. The Rego generator never reads the text of a condition or a target. Legacy probably answers 500 to each
  request that evaluates the condition `true` with a space before it, where the agent decides the request. This
  departure allows more under ADR-0097 R5, and so does the same reading of a target if legacy fails there. PAP 6.1.6
  stores the condition without the spaces around it, so only an older PAP can have stored such a condition.
- **R4** (`translate`). The reader carries no semantics. It keeps values, paths, and absent fields as written. What they
  mean belongs to ADR-0082 for jsonPath, ADR-0083 for values, and the Rego generator for everything else, such as an
  absent combining algorithm, an absent effect, or the effects `NOT_APPLICABLE` and `USE_FILTER_CONDITION`. One field is
  not kept as written: a `pipType` that is absent, empty, or `null` reads as `GENERAL`.
- **R5** (`translate`). Every difference from legacy at this boundary is documented. Where the reader is stricter or
  narrower than legacy, the doc comment of `FromRegular`, or of the tree node the difference produces, states what the
  reader does and what legacy does, and a test pins what the reader does.

### Justification

The PAP probably keeps the invariants of R2, and the export probably breaks them only where a tenant has a
customization. Isolating the damaged element confines that defect to the requests the element can affect. Without the
checks, each consumer of the tree needs its own answer for a duplicate name or a foreign tenant, and those answers drift
apart.
Identical copies leave nothing to choose: whichever is the tenant's own decides alike, so keeping one gives no access
that the tenant's own element does not give. The owner decided on 2026-12-28 that the reader does not isolate them.

We considered four alternatives:

- **A lenient reader with fallback rules in each consumer.** This is how the readers grew. It produced a field that
  legacy never writes and lost the field that production configurations use.
- **Reproducing legacy on a damaged export.** For a repeated name of a PIP other than MAPPING, legacy probably uses one
  of the declarations, and which one does not follow from the export, so its choice cannot be reproduced or tested. For
  a repeated MAPPING PIP, joining the grants would give a subject the permissions that another tenant grants. For a set
  that holds another tenant's policy, legacy probably evaluates that policy in the tenant that read the export.
- **Failing the tenant on a damaged export.** A customization in one tenant would then stop every request of another
  tenant.
- **Rejecting unknown fields.** Legacy ignores them, and an export from a newer legacy version could add a field that
  changes nothing for the agent. Dropping the field and listing it keeps the snapshot loadable and the drop visible.

## Consequences

- The runtime reader maps a rule's `predicate` to the querydsl dialect, and the filter returns the querydsl condition of
  the production rules that carry one. The reader of simplified policies, the policy admin stub, and the parity
  fixtures stop using `querydslPredicate`.
- `internal/policyir` drops the field `querydslPredicate` and the unsupported finding for it. It isolates a repeated PIP
  name and a damaged top-level set as R2 says, instead of dropping the second declaration or failing the tenant, and
  keeps one of identical copies. It keeps reporting a top-level set or a PIP declaration without a usable tenant in
  `Export.Orphans`; legacy never exports one, so only a hand-made input reaches that path. It lists every unknown key it
  drops in `Export.Dropped`, maps `externalId`, `cacheable`, and `cachePeriod` as written, and trims a constant
  condition as R3 says.
- New questions about legacy input go to R1 or R2 first.
- `internal/policyir` is the one reader of the export at runtime: the Rego generator reads its tree.
