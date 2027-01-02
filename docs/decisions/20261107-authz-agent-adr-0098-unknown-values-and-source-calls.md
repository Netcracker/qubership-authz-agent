# Treat a value the agent could not read as unknown, and read each value once per request

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

vlsi

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) set these principles on 2026-10-21 and approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0083: Compare two scalars by one rule in every operator, and two lists or two objects exactly](20261024-authz-agent-adr-0083-operands-as-java-values.md)
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md)
- [authz-agent-ADR-0092: Accept any verified token in Authorization and limit a caller that is not M2M to its tenant](20261029-authz-agent-adr-0092-tokens-in-authorization.md)
- [authz-agent-ADR-0096: Choose the token the agent sends by `M2M_AUTH_MODE`](20261105-authz-agent-adr-0096-token-the-agent-sends.md)
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0099: Answer check/filter with exactly the rows that a check of each row would allow](20261107-authz-agent-adr-0099-filter-as-a-check-of-each-row.md)
- [authz-agent-ADR-0100: Reject a tenant's candidate snapshot whole when it holds a form the agent cannot evaluate](20261107-authz-agent-adr-0100-forms-the-agent-cannot-evaluate.md)
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](20261123-authz-agent-adr-0104-trusted-provider-files.md)

## Context

A decision reads values from sources outside the agent: PIPs, the permission scope service, User Management, and the
entitlements service. Any of them can fail, and legacy reacts by source. When a PIP that the condition of an applicable
rule reads fails, legacy answers 200 and denies the resource. Under `PERMIT_UNLESS_DENY` and `DENY_OVERRIDES` it denies
even where another rule allows it: the parity case `failed-pip-beside-allow-permit-unless-deny`, request
`failed-allow-beside-allow`, records `"decision": false`. Under the other two algorithms the answer is not stable:
repeated recordings answered both ways. The exception is a comparison under `MATCH` or
`NOT MATCH` with a failed PIP on the left, where legacy ends only the rule (`r13-failing-pip-in-a-deny-rule-match`,
`r13-failing-pip-in-a-deny-rule-not-match`). When the User Management lookup fails, legacy answers 500 to the whole
request, so one failed call fails every item of a bulk request (`g72-ob-bulk-lookup-500`). It answers 500 as well when
the permission scope service fails or returns a body it cannot read. Where one operand of a condition fails, the legacy
answer can change when the operands are swapped (`v75f-false-and-failed-beside-allow-do`,
`v75f-failed-and-false-beside-allow-do`), which ADR-0097 calls a defect of meaning.

The policy language has negation without a `not`: `!=`, `NOT IN`, `NOT CONTAINS`, `NOT MATCH`, a DENY rule under
`PERMIT_UNLESS_DENY` or `DENY_OVERRIDES`, and `subject denied`.

Legacy keeps the answers of a PIP declared cacheable between requests.

Legacy reads a GENERAL PIP response with status 200 whose body is not JSON as it reads the body `null`, so
`subject.x IS NULL` holds when the PIP answers with plain text or an HTML page of a proxy (`q15-a-text-body-is-null`,
`g75-body-html`, `g75-body-text`, `g75-body-truncated`). It reads a response with any other 2xx status as a failure,
whatever its body: with a PIP that answers 204 and no body, the DENY rule `subject.x == 'x'` under
`PERMIT_UNLESS_DENY` denies the resource, which `null` would leave allowed (`o78s-204-empty-eq-deny`).

For a request with a `userId`, legacy first checks that the subject of the request may act for another user, by deciding
the operation `VIEW_AS_ANOTHER_USER` on the resource type `OnBehalfOfUserAuthorization` for that subject, and then
decides the request for the user that the `userId` names. In that check a TOKEN PIP does not give the claim of the
subject's own token: where the only rule that grants the operation is an ALLOW rule `subject.x == 'finance'` over a
claim that the token holds, the check denies (`r63ob-check-token`, `ob75-check-token`, requests `read-as-a-user`), while
the same subject that asks for the operation directly, without a `userId`, is allowed (`ob75-check-token`, request
`authorization-check`). Both goldens send the token with the claim in `Incoming-Token`, beside an M2M token in
`Authorization`.

Legacy takes the roles of a subject from the claim `realm_access.roles`. Where the token has no such claim, it reads
them as `null`, not as an empty list (`r36gaps-ra-no-roles`). `subject.roles IS EMPTY OR resource.a == 'y'` then denies
a resource with `a` equal to `y` (`r29gaps-user-without-roles`). A DENY rule with the condition `subject.roles IS EMPTY`
denies too, so legacy fails the whole decision (`ic72-sub-array`, whose token has a `sub` that is a list, and legacy
reads no roles from it). `subject.roles CONTAINS 'X'` is false there and the rest of the condition is evaluated
(`ic72-sub-array`). `IS NOT EMPTY` probably fails the whole decision there as `IS EMPTY` does, and `NOT CONTAINS`,
`NOT CONTAINS ANY`, and `IS NOT SUBSET` are probably true there. Legacy is inferred to read the claim `[]` as an
ordinary empty list, over which `IS EMPTY` and `NOT CONTAINS 'X'` are true. The roles of a user that a `userId` names
come from the field `realmRoles` of the answer of User Management (`r63ob-subject`, request `read-realm-roles`). An
answer without that field does not give an empty list either: an ALLOW rule with the condition
`subject.roles IS EMPTY` allows nothing (`ob75-subject`, request `read-empty-roles`).

Legacy reads the scopes of a token whose claim `scope` is empty as it reads missing roles. `subject.scopes IS EMPTY`
fails the whole decision (`ts69-bare-service`, requests `scopes-is-empty-a-n`, `scopes-is-empty-a-y`, and
`scopes-is-empty-deny`), and so does `CONTAINS ANY` with these scopes on the right
(`r78c-rcell-bare-scopes-contains-any-bare`). `subject.scopes CONTAINS 'openid'` is false there, and the rest of the
condition is evaluated (`ts69-bare-service`, requests `scopes-contain-openid-a-y` and `scopes-contain-openid-deny`).
That legacy reads a token without the claim in the same way is an inference.

In a tenant that declares no MAPPING PIP, legacy fails the whole decision at a comparison over `subject.permissions`:
`check/filter` answers `DENY` although another rule allows rows (`r78c-rcell-permissions-is-subset-bare`). Legacy
probably does the same in `check/resource` under `CONTAINS`, `NOT CONTAINS`, `IS EMPTY`, and `IS NOT EMPTY`.

## Decision

We will evaluate a value the agent could not read as unknown in three-valued logic, allow only what does not depend on
it, answer 200, and read each value from its source at most once per request and never from an earlier request.

### Terms

- **Source**: a PIP, the permission scope service, User Management, or the entitlements service.
- **Source failure**: an outgoing call to a source that ends in a transport error, in the expiry of its timeout, at an
  open circuit breaker, or without a current agent token to present, a response that R5, R6, R15, R17, R19, or R20 reads
  as a failure, or a call that the agent does not make because R16, R18, R20, R22, or R24 makes it a source failure.
- **Unknown value**: a value that is one of these:
  1. the value of a source whose call ended in a source failure, or of a PIP that the agent does not call for a
     subject of the type `SERVICE` (R28);
  2. a value of a PIP that the tenant's policy data does not declare, or `subject.permissions` where it declares no
     MAPPING PIP or where a key of a mapping table names a GENERAL or FILTERED PIP of the tenant;
  3. an attribute of the resource during `check/filter`;
  4. the result of `subject allowed` or `subject denied` over a decision that depends on an unknown value, that R11 or
     R23 denies, or that R32 leaves unevaluated. R33 says when the targets of that decision make it depend on one;
  5. the decision of a policy set that legacy never evaluates, as ADR-0100 defines it;
  6. a value of a PIP that ADR-0090 R2 isolates, or `subject.permissions` where it isolates a MAPPING PIP;
  7. the decision of a policy set that ADR-0090 R2 isolates, or of a policy or a policy set that ADR-0100 R10,
     ADR-0100 R13, or ADR-0100 R16 isolates;
  8. the result of one of these comparisons, at which legacy fails the whole decision for the resource, although every
     value was read normally:

     - `IS EMPTY` or `IS NOT EMPTY` over a null PIP, no roles, or no scopes;
     - a comparison in a row of the table, where the exception of the row does not hold. A negated operator fails where
       the operator itself does:

       | Operator | Failing operand | Exception: the other operand is |
       | --- | --- | --- |
       | `CONTAINS` | on the left, a null attribute | no value |
       | `IN` | on the right, a null attribute | no value |
       | `CONTAINS ANY` | on the left, a null attribute | a null attribute or an empty list |
       | `CONTAINS ANY` | on the right, a null PIP, no roles, or no scopes | none |

       A comparison that two rows describe fails where either row makes it fail. Under an exception the comparison is
       false and the negated one is true. The operands have these names:

       - a **null attribute** is an attribute of the resource, or `subject.serviceAccount`, that is `null`;
       - a **null PIP** is a GENERAL or FILTERED PIP whose value is `null`, such as one whose body is `null` or empty
         (R15), or one that declares no URL (R16);
       - **no roles** are the `subject.roles` of a subject without roles, and **no scopes** are the `subject.scopes` of
         a subject without scopes;
       - **no value** is a null attribute, a `subject.id` or a `subject.name` that is `null`, or a HEADER, GENERAL,
         FILTERED, or TOKEN PIP whose value is `null` or an empty list. A HEADER PIP without its header and a TOKEN PIP
         without its claim give an empty list where they declare no `defaultValue` (`es-absent-header-is-empty-alone`,
         `es-absent-claim-is-empty-alone`). A TOKEN PIP whose claim is `null` is read as one without its claim, as
         legacy probably does: it gives its `defaultValue`, or an empty list where it declares none. So where the PIP
         `subject.token` declares no `defaultValue`, `resource.x CONTAINS ANY subject.token` with an `x` of `null` and a
         claim `null` is false. An attribute of the resource that is an empty list is not one, so
         `resource.x IN resource.y` with an `x` of `[]` and a `y` of `null` fails.

       A list with a `null` element is an ordinary list that is not empty (ADR-0083 R19);
     - a comparison whose result ADR-0083 R11 or ADR-0098 R21 makes a failed value.

     The list is closed. A number or a boolean that a PIP returned does not by itself make the result such a value,
     because ADR-0083 R12 compares it as an attribute of the resource. The result of a comparison that one of these
     rules decides is not such a value either: ADR-0083 R14, ADR-0083 R15, ADR-0083 R16, ADR-0083 R17, ADR-0083 R18,
     ADR-0098 R18, ADR-0098 R27, or, in a target, ADR-0098 R21;
  9. a value over a limit of R20, or a list that ADR-0083 R13 refuses, which a source other than the permission scope
     service returned, the tenant's MAPPING tables grant as the subject's permissions, or the `defaultValue` of a HEADER
     or TOKEN PIP gives;
  10. the selection of a jsonPath over the resource or over the claims of a token that stops at the work limit of the
      agent (R26);
  11. during `check/filter`, the value of a PIP that R31 leaves uncalled.
- **Failed value**: an unknown value of item 1, 2, 6, 8, 9, or 10 in the definition of **Unknown value**. Items 4, 5, 7,
  and 11 are unknown values that are not failed values: R2 alone decides a resource or a row that depends on them.
- **Subject of the type `SERVICE`**: a subject that R30 gives this type.
- **Subject without roles**: a subject whose token has no claim `realm_access.roles`, or has `null` in it, or a user
  that a `userId` names and whose answer of User Management has no field `realmRoles`, or has `null` in it. A subject
  whose claim or field is `[]` is not one: its roles are an empty list.
- **Subject without scopes**: a subject whose token has no claim `scope`, or an empty one. A claim `scope` that is
  `null` is read as an absent one, as legacy probably does.
- **Key**: a source together with the request it sends: the URL, the method, the headers, and the body.
- **Requester**: for a request with a `userId`, the subject that the same request has without it. The requester's token
  is the token that gives this subject, whether it came in `Authorization` or in `Incoming-Token`.

### Rules

#### Evaluation

- **R1** (`translate`). A condition is evaluated in Kleene's three-valued logic. A comparison with an unknown value is
  unknown, `AND` is false when any operand is false, and `OR` is true when any operand is true. A comparison that
  ADR-0083 R14, ADR-0083 R15, ADR-0083 R16, ADR-0083 R17, ADR-0083 R18, ADR-0098 R18, ADR-0098 R27, or, in a target,
  ADR-0098 R21 makes false is false, also where an operand or its result would otherwise be an unknown value.
- **R2** (`translate`). A resource is allowed only if it is allowed for every value that each unknown value could take.
  Otherwise it is denied. ADR-0098 R3, ADR-0098 R11, ADR-0098 R23, ADR-0098 R33, and ADR-0099 R10 deny some resources
  that this rule alone would allow. Legacy reads a nested decision that failed on a source as an ordinary denial
  (`q20-allowed-over-a-failing-decision-in-a-deny-rule`, `q20-denied-over-a-failing-decision-in-an-allow-rule`), where
  the agent has an unknown result (item 4 of the unknown values): this is a narrowing departure.
- **R33** (`translate`). In a decision that `subject allowed` or `subject denied` names, each target that an unknown
  value leaves neither true nor false under R1 may hold or not hold on its own, whatever the other targets do, also
  where several targets read the same unknown value. The target of a node inside a set with `iterate` counts on its own
  in each pass. The result of the operator is an unknown value (item 4 of the unknown values) where the decision allows
  the resource for some combination of these targets and does not allow it for another, also where no value that the
  targets could read gives one of the two combinations. For example, take as the only rule for `WRITE` an ALLOW rule
  in a policy with the target `subject.g == 'y'`, in a set with the target `subject.g == 'x'`, both under
  `DENY_UNLESS_PERMIT`. No value of `subject.g` allows `WRITE`, but while the PIP of `subject.g` fails,
  `subject denied 'WRITE' on resource` is unknown, and an ALLOW rule for `READ` with that condition allows nothing. In
  `check/filter` an attribute of the resource is an unknown value too (item 3 of the unknown values), although no
  source failed. Take the targets `resource.status != 'draft'` of the policy and `resource.status == 'draft'` of the
  set instead, and that ALLOW rule as the only rule for `READ`, also under `DENY_UNLESS_PERMIT`. Then `check/resource`
  allows `READ` on every resource, and `check/filter` for `READ` answers `DENY`.
- **R32** (`translate`). The agent evaluates nested decisions up to level 5. The decision that a request asks for, and
  the check of R29, are at level 0, and each item of a bulk request starts at level 0. A decision that
  `subject allowed` or `subject denied` names is one level deeper than the decision whose evaluation reads the operator,
  whether it names another operation or the same one again. The agent evaluates a decision at level 5 as any other. It
  does not evaluate a decision at level 6, and the result of the operator that names it is an unknown value (item 4 of
  the unknown values). For example, take an ALLOW rule for the operation `READ` as the only rule under
  `DENY_UNLESS_PERMIT`. With the condition `subject allowed 'READ' on resource` it denies every resource, and with
  `subject allowed 'READ' on resource OR resource.a == 'y'` it allows a resource with `a` equal to `y`. Legacy reads a
  decision at level 6 as a denial under `subject allowed` (`access-operator-chain`), and probably under `subject denied`
  too, so this is a narrowing departure: with the condition `subject denied 'WRITE' on resource` in that rule, and an
  ALLOW rule for `WRITE` with the condition `subject allowed 'READ' on resource` beside it, legacy probably allows
  `READ`, and the agent denies it.
- **R21** (`translate`). A comparison that reads `subject.permissionScope.<key>` at a node that no set with `iterate`
  over the permission scope encloses has no scope to read. A set with `iterate` does not enclose its own target. In the
  condition of a rule, the result of such a comparison is a failed value (item 8 of the unknown values) unless
  ADR-0083 R14, ADR-0083 R16, ADR-0098 R18, or ADR-0098 R27 makes the comparison false, so R11 denies where the
  condition stays unknown, whatever the effect of the rule. Legacy denies too
  (`r13-scope-outside-iterate-in-a-deny-rule`, `r13-scope-condition-outside-iterate-beside-a-predicate`). In a target,
  such a comparison is false, and every other comparison of the target keeps its value: with a failed `subject.g`,
  `subject.permissionScope.region IS EMPTY OR subject.g == 'x'` is unknown, and in `check/filter`
  `subject.permissionScope.region IS EMPTY OR resource.a == 'y'` is unknown through `resource.a`.
- **R3** (`handler`). A source failure, an `iterate` over the permission scope for which the policy data declares no PIP
  or whose read fails under ADR-0090 R2, and a policy or a policy set of item 5 or 7 of the unknown values that a
  request reaches, never make a check route answer 500. The answer is 200, and each resource gets its decision under R2.
  A request with `obligations=true` for a subject without roles gets 200 too. Where obligations are on in the agent, as
  `access-control.obligations.enabled` set to `true` turns them on in legacy, the agent denies every resource of the
  request, whatever the policies give. Where they are off, as they are in an agent that does not support them,
  `obligations=true` changes nothing, and each resource gets the decision that it gets without the parameter. Legacy
  answers 500 with obligations on (`p61o-108-no-roles`, `p62o-108-no-roles`), so the denial allows nothing more under
  ADR-0097 R5. With obligations off, `obligations=true` changes no decision of `check/resource` for a subject with roles
  in legacy (`p60o-101-v2-feature-off`), and probably none for a subject without roles. The goldens
  `p61o-108-no-roles` and `p62o-108-no-roles` come from a stand with obligations on, so against them an agent with
  obligations off allows more (R12 item 9).
- **R11** (`translate`). A rule whose condition is unknown under R1 because of a failed value denies, whatever the
  effect of the rule and whatever the other rules and the combining algorithms give. It denies where neither its own
  target nor the target of a policy or a set above it is false. A rule in or below a node that ADR-0100 R15 reduces to
  its target is not evaluated and gives no such denial. The denial covers:
  1. in `check/resource`, the resource as a whole. A condition whose value R1 settles without the failed value, such as
     an `OR` with another true operand, gives no such denial.
  2. in `check/filter`, the answer as a whole, which is `DENY`, also where an attribute of the resource leaves the
     condition unknown too: `subject.x == 'v' OR resource.a == 'y'` with a failed `subject.x` gives `DENY`. A comparison
     of an attribute of the resource is unknown through a failed value in `check/filter` where its result is a failed
     value for some value of the attribute other than `null`, also where the comparison is false on a row without the
     attribute: `resource.a CONTAINS ANY subject.roles` for a subject without roles gives `DENY`. A comparison whose
     result is a failed value only where the attribute is `null`, such as `resource.tags CONTAINS 'public'` (item 8 of
     the unknown values), is unknown through the attribute alone and gives no such denial, so the filter can admit a row
     that `check/resource` denies, as the filter of legacy does.
- **R4** (`translate`). A resource, or an answer of `check/filter`, denied under ADR-0098 R2 because of an unknown
  value, under ADR-0098 R11, under ADR-0098 R23, or under ADR-0099 R10 because a target is an unknown target through a
  failed value, gets the denial reason `PIP resolution failed`, with the names of the sources that failed, of the PIPs
  of item 2 or 6 or the operand `subject.permissions` that these items make unknown, of the PIPs that R28 leaves
  uncalled, of the policies and policy sets of item 5 or 7 whose decision it depends on, of the operator and the operand
  of item 8, of the source or the operand `subject.permissions` that gave a value of item 9, of the operand of item 10,
  or of the operation whose decision R32 leaves unevaluated. A resource that R3 denies because the subject has no roles
  gets a denial reason that names the missing roles. A denial reason goes to the application log of the agent and never
  into the response.
- **R12** (`translate`). These departures can allow a resource that legacy denies, and they are departures that allow
  more under ADR-0097 R5:
  1. a condition whose value R1 settles without the failed value, such as `subject.x == 'v' OR resource.a == 'y'` with a
     failed `subject.x` and `a` equal to `y`, allows where legacy denies (R11). A rule, a policy, or a policy set whose
     target holds without the failed value can apply in the same way, where legacy does not apply it;
  2. a request that legacy answers with 400, 404, or 500 because the User Management lookup failed or its URL does not
     parse (R24), or with 500 because the permission scope service failed, because the request reaches an `iterate` over
     the permission scope and the policy data declares no PIP for it (`r28reach-scope-no-pip-permit-unless-deny`) or its
     read fails in legacy too under a PIP name that ADR-0090 R2 isolates, or because the request reaches a policy
     set that legacy never evaluates, gets 200, and each resource that does not depend on the failed source, the scope,
     or the set gets its decision (R3);
  3. a PIP value read afresh for each request can allow where legacy denies from a value it kept from an earlier
     request (R10);
  4. a request that legacy refuses with 400 because a loaded policy set reads a PIP that the domain does not declare,
     gets 200, and each resource whose conditions do not read that PIP gets its decision (R8);
  5. a target such as `subject.permissionScope.region IS EMPTY OR resource.a == 'y'`, outside an `iterate`, holds for a
     resource with `a` equal to `y`, so an ALLOW rule under it can allow, where legacy probably does not apply the node
     (R21);
  6. for a subject of the type `SERVICE` or `ANONYMOUS`, a condition over `subject.entitledResources` can hold through
     the operator `IS NULL`, or through another operand of an `OR`, such as
     `subject.entitledResources.of('doc').as('owner') CONTAINS resource.id OR subject.type == 'SERVICE'`, so an ALLOW
     rule with it can allow, where legacy probably ends the rule at the entitlements. A rule, a policy, or a policy set
     whose target holds in one of these ways can apply in the same way. Where the other operand of the comparison is a
     failed value, the false result allows more too if legacy fails the whole decision there (R18);
  7. for a subject of the type `ANONYMOUS`, a condition over a GENERAL or FILTERED PIP can hold through another operand
     of an `OR`, such as `subject.p == 'v' OR resource.a == 'y'` with `a` equal to `y`, so an ALLOW rule with it can
     allow, where legacy ends the rule at the PIP (`r29pipfield-remote-allow`, `r30open-remote-filtered-allow`, requests
     `anonymous-a-y`). A rule, a policy, or a policy set whose target holds without the comparison can apply in the same
     way, where legacy probably does not apply it (R27);
  8. a requester that passes the check of R29 only because of the value that R29 gives a TOKEN PIP, from a claim or from
     its `defaultValue`, gets the decision for the user, where legacy denies the request. An ALLOW rule
     `subject.x == 'finance'` over a TOKEN PIP lets the requester pass in this way (`r63ob-check-token`,
     `ob75-check-token`, requests `read-as-a-user`), and so can a DENY rule that would apply without the claim, such as
     `subject.x IS NULL`, where legacy probably denies the request;
  9. in an agent with obligations off, a request with `obligations=true` for a subject without roles gets the decision
     of the policies, where legacy with obligations on answers 500 (R3);
  10. in `check/filter`, the answer admits the rows that the policies allow whatever the value of a PIP that R31 leaves
      uncalled, such as the rows of an ALLOW rule that does not read it. Legacy probably denies the whole filter where
      the PIP fails on the `null` that it gets in place of the attribute of the resource, such as with a 404, or where
      legacy fails at a comparison over the answer of the PIP, such as `IS EMPTY` over `null`;
  11. a request that legacy answers with 400, or a `check/filter` that it answers with `DENY`, because the
      `requestAttributes` of a PIP hold `${subject.isM2M}`, gets the decision of the policies (R20);
  12. a GENERAL or FILTERED PIP whose `requestAttributes` take the `defaultValue` of a TOKEN PIP, where the `claim` of
      the TOKEN PIP gives an empty list, because the claim is `[]` or because a path such as `$..x` selects nothing, can
      answer otherwise than for the `[]` that legacy probably sends. An ALLOW rule over that answer can then apply, or a
      DENY rule not apply, where legacy denies (R20).

#### Telemetry

- **R13** (`handler`). A decision request in which a source failure denied some resource writes one `WARN` line,
  whatever the number of resources it denied. The line names the failed sources and the kind of failure, and carries
  the request ID. Lines with the same source and kind of failure are rate-limited, so an outage writes a bounded number
  of lines whatever the traffic.
- **R14** (`client`, `translate`). The agent counts the calls to sources by the tenant, the source, and the outcome,
  where the outcome is success or the kind of failure, one outcome per call. A call that the agent does not make because
  its URL, or a value put into it, does not meet R16 counts too, with a kind of failure of its own, and so does a call
  that R20 or R22 keeps the agent from making because of a value it would send. The exceptions are the calls that R18
  keeps the agent from making because `subject.id` is `null` or absent, or because no URL of the entitlements service is
  set. A second counter counts, by the tenant, the source, and the reason, the values that the agent read from a
  successful call, or that the tenant's MAPPING tables grant under the source `subject.permissions`, and then refused: a
  record over the limit of R19 item 2, a value over a limit of R20, or a list that ADR-0083 R13 refuses. The rate of
  failed calls of a source is computable from the first counter, and the share of its successful calls whose value was
  refused from the two together. Together they answer how often a source fails.

#### Reading a source

- **R5** (`client`). The agent reads each class of response of a source as legacy reads it, and a class that legacy
  reads as an error is a source failure. A class that legacy reads as a value is a source failure only where the
  contract of the source shows that the class means a failure: a golden of the source, a recorded answer of a released
  version of it, or an answer of the team that owns it. R15, R17, and R19 are the exceptions: each makes a response a
  source failure without such a contract. ADR-0098 R20 and ADR-0083 R13 depart from the first sentence too: a value in a
  response with status 200 that is over a limit of R20, or a list that ADR-0083 R13 refuses, is a failed value of item
  9, not a source failure, except in an answer of the permission scope service, which R20 makes a source failure.
- **R6** (`client`). A 404 from the permission scope service is a source failure. Legacy reads it as an empty scope.
- **R15** (`client`). A response of a PIP is a value only when its status is 200. A response with status 200 whose body
  has at least one byte and is not one JSON value in valid UTF-8, such as plain text, an HTML page, a truncated
  document, or `5 x`, is a source failure. Legacy reads plain text, an HTML page, and a truncated document as `null`.
  Where an object of the body repeats a key, the last value of the key counts. A response with status 200 and a body of
  zero bytes is the value `null`. A response with any other 2xx status, such as 204, is a source failure, whatever its
  body.
- **R16** (`client`, `snapshot`). The only placeholder that gets a value in the URL of a PIP call is `${subject.id}`, in
  the path or the query. Its value goes in as written, and has to be a non-empty string of the characters `A`–`Z`,
  `a`–`z`, `0`–`9`, `.`, `_`, `~`, and `-` that is not `.` or `..`. Where the URL holds any other placeholder, a
  placeholder outside its path and its query, a `${subject.id}` right after `%` or after `%` and one hexadecimal digit,
  or a value outside that set, the agent makes no call, the PIP has a source failure, and a log record, written once per
  PIP and kind of refusal, names the PIP and the placeholder, the first character it refuses, or that the value is
  empty, `.`, or `..`. The agent checks no value for a PIP that R27 or R28 leaves uncalled for the subject, and such a
  PIP has no source failure. Nor has a GENERAL or FILTERED PIP that declares no URL, such as one with only a `beanName`:
  the agent makes no call, and the value is `null` where neither R27 nor R28 decides it, as in legacy
  (`r33gaps-typed-bean-is-null`). A URL that, with the value put in, is not an absolute `http` or `https` URL with a
  host, or that `java.net.URI` does not parse, such as one that holds a space or `{`, is a source failure on every call.
  Each call that this rule keeps the agent from making counts under R14, and the log record is apart from the line of
  R13, which the agent writes as well where the source failure denied some resource. Where the URL itself is refused,
  the tenant still loads, and the internal `/health` names the PIP and the reason among the failures of the load.
- **R17** (`client`). Every outgoing request of the agent, such as a call to a source, the pull from the policy source,
  or the lookup in tenant-manager, follows a redirect only to the scheme, host, and port of the URL it was sent to, and
  follows a limited number of redirects. A redirect is an answer with the status 301, 302, 303, 307, or 308 and a
  `Location`. The agent follows no other 3xx answer, and the request fails (`o78-p75c-300-loc`). There are two
  exceptions. A request for the client credentials token of the agent, as ADR-0096 defines it, follows no redirect: the
  agent sends nothing to the `Location` of any 3xx answer, and the request fails. ADR-0104 R23 decides a request for the
  keys of a token issuer. A redirect to another scheme, host, or port, including from `http` to `https` on port 443, and
  a redirect past the limit are not followed: the agent sends nothing to its `Location`, and the request fails, which
  for a source is a source failure. A request whose method is not GET follows only a 303, which the agent sends again as
  a GET that carries the body and the `Content-Type` of the first request, and does not follow a 301, 302, 307, or 308,
  as in legacy (`p75s-301-loc`, `p75s-302-loc`, `p75s-303-loc`, `p75s-307-loc`, `p75s-308-loc`). Legacy follows a
  redirect of the entitlements service to another host or port (`p75e-302-loc`, `p75e-303-loc`, `p75e-307-loc`), and the
  agent does not: this is a narrowing departure.
- **R18** (`client`, `translate`). The call that reads the permission scope and the call to the entitlements service put
  the value of `subject.id` into their path, and that value has to meet R16 as the value of `${subject.id}` does. The
  entitlements service is called for a subject of the type `USER` only. For `SERVICE` and `ANONYMOUS` the agent makes no
  call, whatever `subject.id` holds and whether or not the service is configured. This is not a source failure: a
  comparison that reads `subject.entitledResources` is false under every operator other than `IS NULL`, the negated
  operators such as `!=` and `NOT CONTAINS` included, `IS NULL` is true, and the agent evaluates the rest of the
  condition or of the target. The comparison is false also where the other operand is a failed value or an attribute of
  the resource during `check/filter`. Legacy probably ends the rule at a comparison over the entitlements of such a
  subject under every operator, `IS NULL` included, and R12 item 6 states where the agent allows more. The type of the
  subject does not affect the permission scope. Where `subject.id` is `null` or absent, the agent makes neither the call
  that reads the permission scope nor, for a `USER`, the call to the entitlements service, and the source has a source
  failure. Legacy probably asks for a subject called `null`, and the entitlements service then answers with no
  entitlements, which legacy probably reads as an empty list. The check is new behavior under ADR-0097 R6. For the
  entitlements of a `USER` it is a narrowing departure: the agent denies where a condition over an empty list allows.
  For the permission scope R23 gives the denial, and R12 item 2 names the departure if legacy answers 500 on that path.
  Where no URL of the entitlements service is set, the agent makes no call for a `USER` either, and the service has a
  source failure. Legacy probably calls a default URL then, and where a condition reads that call and it fails, the
  whole decision probably fails.
- **R27** (`client`, `translate`). For a subject of the type `ANONYMOUS` the agent calls no GENERAL or FILTERED PIP, as
  in legacy. This is not a source failure: a comparison that reads a value of the PIP is false under every operator
  other than `IS NULL`, the negated operators such as `!=` and `NOT IN` included, `IS NULL` is true, and the agent
  evaluates the rest of the condition or of the target. The comparison is false also where the other operand is a failed
  value or an attribute of the resource during `check/filter`. A PIP that the tenant's policy data does not declare, or
  that ADR-0090 R2 isolates, still gives a failed value (items 2 and 6 of the unknown values). Legacy ends the rule
  at `==` over such a PIP (the `anonymous-*` requests of `r29pipfield-remote-deny` and `r30open-remote-filtered-deny`).
  That it ends the rule at `IS EMPTY` too is an inference: an ALLOW rule with `IS EMPTY` over such a PIP allows nothing
  (`r29pipfield-remote-is-empty`). R12 item 7 states where the answers differ. If legacy ends the rule at `IS NULL` too,
  the true result allows more under ADR-0097 R5, and so does the false result if legacy fails the whole decision at a
  failed value on the other side. If legacy makes a negated operator true where its left operand is `null` or an empty
  list, as in `resource.x != subject.p` with an `x` of `null`, a DENY rule with it applies in legacy and not in the
  agent, which allows more too.
- **R28** (`client`, `translate`). For a subject of the type `SERVICE` the agent calls no GENERAL or FILTERED PIP, as
  legacy does for the subjects that the goldens record, and the value of each such PIP that a condition, a target, or a
  placeholder reads is a failed value (item 1 of the unknown values). This is not a source failure, because the source
  is healthy: a denial through such a PIP alone writes no line of R13, a line that R13 writes for another source does
  not name the PIP, and R14 counts no call. In a condition, legacy denies there, whatever the effect of the rule and
  also beside a true operand of an `OR` (the `m2m-*` requests of `r29pipfield-remote-*` and
  `r30open-remote-filtered-*`), and R12 item 1 states where the agent allows more. The goldens record this for a service
  account with the role `ROLE_M2M` and for a user token whose claim `level` is `m2m`, in lower or upper case, or
  `external` (`r29pipfield-level-*`, `r30open-remote-level-*`). Legacy probably does the same for the other
  subjects of the type `SERVICE`: a user token with the role `ROLE_M2M` or the `level` `key-manager` (`ts72-role-m2m`,
  `ts72-level-key-manager`), and a Kubernetes service account token. It probably does not call the PIP for a target or a
  placeholder that reads it either. If legacy calls the PIP in one of these cases, the agent can deny where legacy
  allows by the value. The agent calls the PIP for a service account that has the type `USER` under R30. The answers of
  legacy to `check/filter` for such an account (`r78c-rcell-bare-name-eq-bare`, `r78c-rcell-bare-name-eq-or`) fit only a
  PIP whose value legacy read.
- **R31** (`client`, `translate`). During `check/filter` the agent does not call a GENERAL or FILTERED PIP where the
  whole value of one of the `requestAttributes` that the call would send, a string in a nested object included (R20), is
  a placeholder of the resource, such as `${resource}` or `${resource.id}`, and the value of the PIP is unknown (item 11
  of the unknown values). `${resourceType}` is not a placeholder of the resource, and the agent makes the call where a
  placeholder of the resource stands only inside a longer text or a list, which R20 decides. A call with the
  `httpMethod` `GET` sends no `requestAttributes`, as in legacy (`r29fields-pip-method-get`), so the agent makes it. The
  rule covers only a call that the agent would otherwise make: R16, R20, R27, and R28 still decide a PIP for which one
  of them rules the call out. This is not a source failure, so R13 writes no line for it and R14 counts no call. Legacy
  probably calls the PIP with `null` in place of the placeholder and decides by the answer. Where the call succeeds and
  legacy fails at no comparison over the answer, the answer is one of the values that the unknown value could take, so
  this is a narrowing departure. R12 item 10 names the cases in which the agent allows more.
- **R30** (`translate`). A subject has the type `SERVICE` when the token that gives the subject is an M2M token under
  ADR-0092 R6, ADR-0092 R7, or ADR-0092 R21, or an identity-provider token whose claim `level` has the value `external`,
  compared without regard to case. The exception is a request with `Authorization-Type: anonymous` in which the token
  that gives the subject is an M2M token, as ADR-0092 defines it: its subject has the type `ANONYMOUS`, whichever header
  carries the token. Legacy gives this type where the token is in `Authorization` (`op69-anon-m2m-type-anonymous-or`,
  `op69-anon-m2m-type-anonymous-deny`), and probably where it is in `Incoming-Token`. Where another token gives the
  subject, such as a user token (`op69-anon-user-type-anonymous-or`) or one whose claim `level` is `external`, the
  header changes nothing, and the subject is the one that the same request has without the header. A name with the
  prefix `service-account-` alone does not give the type `SERVICE`: such a subject has the type `USER` (`ts72-service`).
  The goldens record the type `SERVICE` for the role `ROLE_M2M` (`ts72-role-m2m`) and for a `level` of `external`
  (`ts72-level-external`), `key-manager` (`ts72-level-key-manager`), and `m2m` (`r68ts-level-m2m`) in lower case. For
  `M2M` in upper case they record only that legacy does not call a PIP (`r30open-remote-level-*`). For `external` and
  `key-manager` in another letter case and for a Kubernetes token, legacy probably gives `SERVICE` too.
- **R24** (`client`). The call to User Management puts the value of the `userId` parameter of the request into its path.
  For a non-empty value that does not meet R16 as the value of `${subject.id}` has to, the agent makes no call, and User
  Management has a source failure.
- **R29** (`handler`, `translate`). For a request with a `userId`, the check that the requester may act for that user,
  which is the decision of the operation `VIEW_AS_ANOTHER_USER` on the resource type `OnBehalfOfUserAuthorization` for
  the requester, reads a TOKEN PIP from the requester's token. The PIP has the value that it has when the requester asks
  for that operation without a `userId`, its `defaultValue` included. The decision for the user that the `userId` names
  does not read the requester's token, and does not apply the `defaultValue` of a TOKEN PIP either: as in legacy, the
  PIP has the value there that it has for a token without the claim where the PIP declares no `defaultValue`
  (`r63ob-subject`, request `read-claim-caller`, for `==`, and `g72-ob-token-default`, request `absent-as-a-user-a-n`,
  for `CONTAINS`). In the check, legacy denies where an ALLOW rule with `==` reads the claim (`r63ob-check-token`,
  `ob75-check-token`), and R12 item 8 names the departure.
- **R19** (`client`, `translate`). A response with status 200 of any source that exceeds a limit of the agent is a
  source failure. No setting changes the limits. The limits are:
  1. a body whose length after decompression is over the limit;
  2. a body that would take the memory of the answers one decision request keeps, and of the records the agent derives
     from them, past the limit. The agent estimates an answer from its body before decoding it, and counts a record when
     an item of the request first derives it. The call whose body takes the sum past the limit fails for that decision
     request, and the answers kept before it stay values, so a body that fits on its own can fail after earlier calls of
     the request. A record that would take the sum past the limit fails its source for each item of the request that
     reads it. Which source fails, and with it the answer, can depend on when each call of the request finishes reading
     its body and when each item of a bulk request derives its records. The records of the passes of the permission
     scope count once for the decision request, and where they do not fit, the permission scope fails for the decision
     request. This item is an exception to ADR-0097 R3;
  3. a body whose lists and objects are nested deeper than the limit;
  4. an answer of the permission scope service with more policies than the limit.
- **R20** (`client`, `translate`). A value that a condition or a target reads, which a source returned or the tenant's
  MAPPING tables grant as the subject's permissions, is a failed value of item 9 when it is over one of the limits of
  this rule. So is the `defaultValue` of a HEADER or TOKEN PIP, which comes from the policy data, on a request that
  takes it. The header or the claim that such a PIP reads is a value that the request carries, and R25 decides it. A
  value of a pass of the permission scope that is over one of them, or a list of a pass that ADR-0083 R13 refuses, is
  instead a source failure of the permission scope service for the decision request, so every iterate over the scope
  fails. No setting changes the limits. The limits cover:
  1. the number of elements, counting the elements of its lists and the members of its objects at every level of
     nesting;
  2. the length in bytes of one string, member key, or number;
  3. the length in bytes of all strings, member keys, and numbers together, at every level of nesting.

  A PIP whose `requestAttributes` read a value that the agent could not read has a source failure: the agent makes no
  call, and sends no `null` in place of the value. Such a value is one of item 1, 6, 9, or 10 of the unknown values,
  such as `subject.id` where the User Management lookup failed or a `defaultValue` over one of these limits. Where the
  User Management lookup fails, legacy answers the whole request with an error (`r63ob-failures`), so no decision reads
  the PIP. A value the agent does not have goes in as `null`. For a HEADER or TOKEN PIP without its header or claim, its
  `defaultValue` goes in where it declares one, and `null` where it declares none. Legacy does so for a TOKEN PIP
  (`r29pipfield-ra-token-default-list`, `r35gaps-request-attribute-empty-token`), and probably for a HEADER PIP. The
  exception is a TOKEN PIP in the decision for a user that a `userId` names, where R29 applies no `defaultValue`. In
  `requestAttributes`, a `defaultValue` of `""` counts as not declared, which allows more under ADR-0097 R5 if legacy
  sends `""`. Where the `claim` of a TOKEN PIP gives an empty list, because the claim is `[]` or because a path such as
  `$..x` selects nothing, `[]` goes in where the PIP declares no `defaultValue`. Legacy does so for such a path
  (`r36gaps-ra-descendant-claim-selects-nothing`), and probably for a claim that is `[]`. Where the PIP declares a
  `defaultValue`, the `defaultValue` goes in for the claim `[]` and for such a path. For the path, that is the value
  that a condition over the same TOKEN PIP reads. Legacy probably sends `[]` in both cases, so the called PIP can answer
  otherwise. R12 item 12 names the departure. A member whose whole value is `${subject.roles}` goes in as `null` where
  the claim `realm_access.roles` is absent or `null`, as in legacy (`r36gaps-ra-no-roles`), and as `[]` where the claim
  is `[]`. A member whose whole value is `${subject.isM2M}` goes in as the JSON boolean `true` or `false`. An object
  that a placeholder of the resource reads as the whole value goes in as `null` too, such as `${resource.obj}`, as in
  legacy (`ra-resource-object`), or `${resource}`, where legacy probably does the same. The exception is a placeholder
  of the resource during `check/filter`, which R31 decides. A PIP also has a source failure, without a call, where the
  whole value of one of its `requestAttributes` is a placeholder that starts with `${subject.` and names neither one of
  the attributes `subject.id`, `subject.name`, `subject.type`, `subject.roles`, `subject.scopes`,
  `subject.serviceAccount`, and `subject.isM2M` nor a HEADER or TOKEN PIP that the tenant declares, such as `{"a":
  "${subject.inner}"}` over a GENERAL PIP `subject.inner`. It does not matter whether the agent could read the value. A
  placeholder with the name of one of these attributes means the attribute also where the tenant declares a PIP of that
  name, so such a PIP does not prevent the call. The tenant still loads, and the internal `/health` names the PIP and
  the reason among the failures of the load. The PAP of legacy refuses the upload of such a PIP with 400, whether the
  placeholder names a remote PIP (`r29pipfield-ra-general`, `r30open-ra-filtered`), a MAPPING PIP
  (`r29pipfield-ra-mapping`), the permissions (`r36gaps-ra-empty-permissions`), the entitlements
  (`r37open-ra-entitled-resources`), the permission scope (`r37open-ra-permission-scope`), or a PIP that the tenant does
  not declare (`r35gaps-request-attribute-undeclared`). Legacy does not substitute `${subject.isM2M}`, and it accepts
  the upload of a PIP whose attribute has that whole value. Where a condition in a top-level set of the status ACTIVE
  reads the PIP, legacy answers 400 to every check of the tenant (`r37open-ra-is-m2m`,
  `r39open-m2m-simplified-other-operation`, `r40open-m2m-held-simplified-frontend`). A set of the status INACTIVE,
  DRAFT, or ARCHIVED does not cause the 400 (`r40open-m2m-held-inactive`, `r40open-m2m-held-draft`,
  `r40open-m2m-held-archived`). Where only a predicate reads the PIP, legacy answers `DENY` to `check/filter`
  (`r38open-m2m-filter`). R12 item 11 names the departure. A placeholder of the subject or of the resource inside a
  longer text, such as `id-${resource.id}`, is not such a value and reads none, in `check/filter` too: the agent sends
  the text as written. Legacy does so for the subject (`r37open-ra-id-in-text`, `r37open-ra-permissions-in-text`,
  `r36gaps-ra-undeclared-inside-a-text`), and for the resource it is an inference from these goldens. The agent reads a
  string at any depth of nested objects in `requestAttributes` as it reads a string at the top level, and that legacy
  does so is an inference. A list goes as written, with the placeholders in it (`r35gaps-request-attribute-list`,
  `r36gaps-ra-list-resource-placeholder`).

  Both causes of a source failure through `requestAttributes` cover only a call that sends them, which a call with the
  `httpMethod` `GET` does not, and not a PIP that R27 or R28 leaves uncalled for the subject.
- **R25** (`translate`, `handler`). A request to a check route, `check/filter` included, in v1 and in v2, is refused
  with 400 when it reads, as R22 defines it, a value that it carries in its body, a token, or a header, and that value
  is over one of the limits of R20. The roles of a token are such a value, and the roles that User Management returns
  are a value of a source, which R20 decides. One such value refuses the whole request, every other item of a bulk
  request included, and no item gets a decision. The message names the operand, the limit, and, where the value belongs
  to one item of a bulk request, the item. So the condition `resource.a == 'y' OR resource.b == 'z'` with an oversized
  `b` refuses the request also where `a` is `y`. The limit is new behavior under ADR-0097 R6.
- **R26** (`translate`). A jsonPath over the resource, or over the claims of a token, that stops at the work limit of
  the agent gives a failed value (item 10 of the unknown values) and does not refuse the request: only a resource whose
  decision depends on the value is denied, under R2 or R11, and every other item of a bulk request gets its decision.
  The limit is new behavior under ADR-0097 R6.
- **R7** (`client`). Every outgoing call to a source has one timeout, which covers the call from the connection attempt,
  through every redirect, to the last byte of the response. A call that it ends is a source failure.
- **R8** (`snapshot`). A policy set that reads a PIP the tenant's policy data does not declare is named in the `/health`
  of the internal listener. Only the conditions that read that PIP get an unknown value. The exception is the
  permission scope that a set with `iterate` reads, which R23 decides. ADR-0100 R6 states what the `/health` of the
  public listener returns.

#### What a request reads

- **R22** (`translate`). Targets decide which values of conditions and targets a request reads:
  1. It reads every value that the condition of a rule holds, whatever the other operands there give, where neither the
     target of the rule nor the target of a policy or a set above it is false.
  2. It reads every value that the target of a node holds where no target above the node is false, and the target would
     not be false for every content of the values that R25 or ADR-0083 R13 refuses, among those in it and those that
     item 4 adds for them. The target `resourceType == 'doc' AND resource.b == 'z'` reads `resource.b` only in a request
     for the type `doc`, and `subject.roles CONTAINS 'R' AND resource.b == 'z'` only for a subject with the role `R`.
  3. It reads nothing of a node that ADR-0100 R15 reduces to its target except that target.
  4. Where a value that it reads under item 1 or 2 belongs to a PIP, `subject.entitledResources`, or
     `subject.permissions`, it reads the header or the claim that the PIP takes, the values of the request that the call
     of the source sends, and those that the keys of the mapping tables name. It reads no claim of the requester's token
     that R29 keeps out of the decision, and nothing for a call that a rule other than R25 leaves out, such as R27, R28,
     or R31. A request that reads the permission scope under R23 reads the `subject.id` that the call sends. Where a
     value that it reads under item 1 or 2 is the result of `subject allowed` or `subject denied`, the request reads
     what the nested decision reads under these items, for the operation and the resource of that decision, and nothing
     for a decision that R32 leaves unevaluated.
  5. A request with a `userId` whose requester does not pass the check of R29 reads the values of that check alone, and
     nothing of the decision for the user.

  A value that only a predicate needs, itself or through the call of a PIP, is not read under these items, so it does
  not refuse the request (R25). Where such a value of the request is over a limit of R20, the agent could not read it: a
  PIP whose call would send it has a source failure without a call, and ADR-0099 R6 decides the answer.

  A condition does not exclude its rule: a rule with the target `true` and the condition
  `resourceType == 'doc' AND resource.b == 'z'` reads `resource.b` in a request for the type `user` too, so the agent
  checks `resource.b` against its limits (R25), and may call the sources that the condition reads, for that request.
- **R23** (`translate`). A request reads the permission scope where the target of a set with `iterate` over it and the
  targets of the sets above it are not false. The targets of the nodes below that set do not count. Where the read
  fails, the policy data declares no PIP for the permission scope, or ADR-0090 R2 makes the read fail,
  `check/resource` denies the resource and `check/filter` answers `DENY`, whatever the nodes below that set and the sets
  beside it give, also where every node below excludes the request. The exception is a set that ADR-0100 R15 reduces to
  its target, and a set below a node that it reduces: the request reads no scope for such a set.

#### Calls per request

- **R9** (`client`). Within one decision request, the agent sends each key at most once. The items of a bulk request
  share the calls, and User Management is called once per `userId`.
- **R10** (`client`). The agent keeps no value of a source from one decision request to the next, including the value of
  a PIP that legacy declares cacheable.

### Justification

Three-valued logic makes the answer independent of the order in which sources are read, which ADR-0097 R3 requires (R1).
An allow that holds for every possible value of the unknown is safe to give, and any other is a denial (R2).

A failed source affects only the resources that read it, and the status no longer depends on whether a failed operand
happened to be read (R3). The named reason lets an operator tell a failure from a policy denial (R4). The owner decided
on 2026-12-26 that, where obligations are on, a request with `obligations=true` for a subject without roles answers 200
with a denial, which allows nothing more than the 500 of legacy. Where they are off, `obligations=true` asks for nothing
that needs the roles, so the policies decide (R3).

During an outage, every request that reads the failed source fails the same way, so one line per request, with the rate
bounded per source and kind of failure, tells the operator which source failed. Its request ID joins the failure to the
request (R13). The counters answer whether to wait or to call the team that runs the source; a second counter is needed
because a value is refused only after its call has counted as a success (R14).

Projects rely on the denial of legacy at a condition that fails on a source, so the owner decided on 2026-11-09 to keep
it (ADR-0097 R1). Whether the condition depends on the failed value is settled by R1, so the order of operands still
does not change the answer (R11).

The owner decided on 2026-11-09 where R11 stops. A PIP that the tenant does not declare, or that the reader isolates, is
a fault that a condition reads in the same way as a failed call, so it is a failed value and R11 denies through it. A
set that legacy never evaluates, an isolated set, and `subject allowed` over a decision that depends on a failed value
are a nested decision that is unknown, so R2 decides them: a resource is allowed only where the answer does not depend
on that decision.

R1 already reads two comparisons of one condition on their own, so `subject.g == 'x' OR subject.g != 'x'` is unknown
while `subject.g` fails. The owner accepted on 2027-01-02 that the targets of a nested decision are read the same way
where they read a PIP that failed or is not declared, although R2 alone asks for the exact answer. The owner decided on
the same day that R33 covers every unknown value, an attribute of the resource in `check/filter` included, so that one
rule holds whatever made a target unknown.

Reading a target on its own only adds combinations, so the error can only be that the operator is unknown where its
exact value is true or false (R33). In `check/resource` and in a bulk request, this error can deny a resource that the
exact value allows, and never the reverse. In `check/filter`, it can leave out a row that `check/resource` allows. Where
the exact value would make the whole answer `DENY` under ADR-0099 R5 item 4 or ADR-0099 R6, it can also replace that
`DENY` with an answer that admits rows. Even then, the answer admits no row that `check/resource` denies, except the
rows that R11 item 2 names. An unknown target of a policy or a set can replace such a `DENY` whatever made the target
unknown, so this effect is not specific to R33.

A policy can ask about its own decision, so the depth needs a bound. The goldens record that a chain of
`subject allowed` whose last operation is allowed gives `true` where that operation is at level 5 and `false` where it
is at level 6 (`access-operator-chain`), and that an ALLOW rule whose condition reaches the same rule again does not
allow under either operator (`u7-has-access`, `u12-subject-denied`, `ax76-184-k19-003`). A definite denial past the
bound would make `subject denied` true there, and the answer to a policy that asks about itself would depend on whether
the bound is odd or even. The owner decided on 2026-12-30 that a decision past the bound is unknown, so that the agent
allows only what holds without it (R32).

Legacy fails the whole decision at some comparisons, such as `IS EMPTY` over a PIP body `null`, as it does for a failed
PIP, although the source answered normally. Reading such a comparison as `false` would make a DENY rule over it
inapplicable and open access that legacy denies, so the owner decided on 2026-11-10 that its result is a failed value
(item 8), and R11 denies through it. On 2026-12-29 the owner limited this to an operand that is `null` as a whole, and
ADR-0083 R19 decides a `null` element of a list. The goldens record that legacy fails at an attribute that is `null`
(`o44-cell-null-contains-c0-deny`, `o44-cell-null-contains-any-c0-deny`, `q15-null-on-the-right-of-in-in-a-deny-rule`)
and, on the right of `CONTAINS ANY`, at a PIP body `null` (`q15-null-body-on-the-right-of-contains-any-in-a-deny-rule`)
and at no scopes (`r78c-rcell-bare-scopes-contains-any-bare`). An attribute `null` on both sides makes none of the
operators fail: the comparison is false (`q17-null-on-both-sides-in`, `q17-null-on-both-sides-contains`,
`q17-null-on-both-sides-contains-any`) and the negated one is true (`q17-null-on-both-sides-not-in`,
`q17-null-on-both-sides-not-contains`, `q17-null-on-both-sides-not-contains-any`). A `subject.serviceAccount` that is
`null` on the right of `CONTAINS` beside such an attribute makes nothing fail either
(`p15-not-contains-res-path-subj-serviceaccount`). The other answers of the table are inferred for legacy. The agent
reads a `subject.serviceAccount` that is `null` on the left of `CONTAINS` and `CONTAINS ANY` and on the right of `IN` as
an attribute of the resource, and there is probably no legacy answer to compare with, because legacy probably refuses
such a condition.

In legacy, a target that reads the permission scope outside an `iterate` makes its node not applicable, as the golden
`r14-scope-outside-iterate-in-a-rule-target-deny` and its neighbors record. For a target such as
`resource.a == 'y' OR subject.permissionScope.region IS EMPTY`, the legacy answer probably changes when the operands are
swapped, a defect of meaning of ADR-0097. The owner decided on 2026-12-22 that only the comparison over the scope is
false (R21).

Legacy calls no PIP for the condition of a rule whose target is false (`sn44-rule-gate-f`). When the permission scope
service fails, it answers 500 to the whole request (`v18g-server-error-dup`, `v18g-server-error-pud`,
`v18g-server-error-do`, `v18g-server-error-po`), probably also where every node below the set with `iterate` excludes
the request. The owner decided on 2026-12-22 to keep the selection by targets (R22) and to read the scope also where the
nodes below that set exclude the request (R23). A policy author who wants a rule to cost nothing for other resource
types writes the type in the target.

The agent changes how it reacts to a failure, not what a response means, so a source's answers keep the meaning legacy
gave them (R5). The permission scope service never returns 404 by its contract: its release of 2026-10-12, called with a
production identity provider, answers 200 with an empty list to a subject without assignments, in a group or not, and
answered no request with 404. A 404 therefore comes from something other than the service, and reading it as an empty
scope would hide the fault (R6).

A proxy error page or the answer of a broken service is a fault, not an answer that the attribute has no value. Reading
such a body as `null`, as legacy does, lets `IS NULL` grant access and a DENY rule over the PIP stay silent because a
service failed, so the owner decided on 2026-11-26 that a body that is not JSON is a failure. Under R2 a failed value
allows only what every value allows, `null` included, so the agent never allows through a failed value a resource that
it would deny with `null`. A body of zero bytes with status 200 is the usual answer of a service that has nothing to
return, so it stays `null`. Every other 2xx status is a failure, as in legacy, so a PIP has one success status (R15).

A value with `/`, `?`, `#`, or `&` changes which resource a PIP call reads: it adds a path segment, starts a query or a
fragment, or adds a parameter, and the call goes there with the agent token. Legacy substitutes only `${subject.id}`
into a URL, and where it ends the URL and the `sub` holds `#` or `?`, the goldens show legacy calling the resource named
by the text before that character (`r28subj-user-04-url`, `r28subj-user-05-url`), which is a defect of legacy, not a
behavior to keep. The owner decided on 2026-11-30 that `${subject.id}` is the only placeholder of a URL, and that its
value passes an allowlist of the unreserved characters of RFC 3986. For such a value, writing it as is and
percent-encoding it give the same bytes, so the agent sends what legacy sends wherever it calls. The owner decided on
2026-12-22 not to widen that allowlist. A list of refused characters would let through `;`, which servers read as the
end of a path segment, and `+` and `=` in a query. An empty value leaves the segment out, `.` and `..` move the path,
and a value right after `%` completes an escape such as `%2F`, so each names another resource. A URL that `java.net.URI`
does not parse names no resource, and legacy makes no call for the braces of `r34gaps-url-with-double-braces`. The
refusals are new behavior under ADR-0097 R6 (R16).

The permission scope service and the entitlements service take the subject in their path, so the same allowlist protects
them (R18). In the path to User Management, legacy looks up the user `parity` for the `userId` `parity?63` or
`parity#63` (`r63ob-encoding`), and so decides for another user than the one the request names (R24). A subject without
an identifier has no scope and no entitlements to read, and the owner decided on 2026-12-01 that the agent does not ask
for the scope or the entitlements of a subject called `null`. Reading the answer of the entitlements service as an empty
list would grant what a condition allows to a user with no entitlements (R18).

The entitlements service stores the entitlements of users, so a call for a service or an anonymous subject would send an
identifier that names no user, and an outage of the service would deny a subject that legacy decides without it. The
owner decided on 2026-12-26 that a comparison over the entitlements of such a subject has the same result as one over an
absent attribute (R18). A PIP that the agent does not call for an anonymous subject has not failed, and whether legacy
allows through an `OR` over it depends on the order of the operands, so the owner decided on 2026-12-26 that a
comparison over it is false, as over an absent attribute (R27). For the subjects of the type `SERVICE` that the goldens
record, legacy does not call the PIP either, but it denies the resource as it does for a PIP that failed, so for every
subject of that type the agent treats the value as failed and not as absent. The owner decided on 2026-12-26 that no
`WARN` line reports it (R28). The type follows the claims that the goldens record and not the name of the account,
because `ts72-service` shows that legacy reads a service account without them as a `USER` (R30).

A PIP that takes an attribute of the resource answers about one row, and `check/filter` has no row to name. An answer
for `null` says nothing about the rows of the list, so the owner decided on 2026-12-28 that the agent does not ask for
it (R31).

The PAP of legacy refuses the upload of a PIP that takes such a value whole, so an export rarely holds one. With `null`
in place of the value, the PIP would answer another question than the policy asks, and its answer could allow too much.
Refusing the whole tenant for one PIP would also hold back the access that the other policies of the same export revoke.
So the owner decided on 2026-12-28 that only the PIP fails (R20). That the agent substitutes `${subject.isM2M}`, which
legacy does not, is a decision of the owner too (R20).

A redirect to another host or port would send the call, and the agent token with it, where the configuration did not
point, and one from `http` to `https` changes the server that answers; limiting the number of redirects ends a loop. The
owner decided on 2026-12-02 that this holds for the entitlements service too, where legacy follows such a redirect. A
request for the client credentials token carries the secret of the client, so the owner decided on 2026-12-26 that it
follows no redirect, one to the same host and port included (R17).

The check that a requester may act for another user asks about the requester, and the requester's token describes the
requester, so a policy can grant that right by a claim, such as a department. The owner decided on 2026-12-26 that the
check reads the claim. The decision for the user is about somebody else, so the requester's claims stay out of it, as in
legacy (R29).

One decision request has to fit the memory and the time of one decision. The agent holds every answer of a request until
the request ends, decoded, and builds one pass of every iterate for each policy of the permission scope, so a source
that answers 200 with a large or deeply nested body could make one request take the memory of the process. A limit turns
such an answer into a source failure that affects only the resources that read it (R19). The owner decided on 2026-12-07
that the limit on the answers of one request may make the answer depend on when each call finishes reading its body and
when each item of a bulk request derives its records, against ADR-0097 R3: the limit is a guard of the memory of the
process, reached only by a request whose answers the agent estimates to be over it (R19 item 2).

Comparing a value takes a record several times its size, more for many small elements, so a value that a condition reads
is bounded too, and only the conditions that read it fail, except in the permission scope, whose passes the agent builds
for every iterate at once. A PIP that got `null` in place of a value the agent refused or could not read would answer
another question than the policy asks, and the agent would decide by that answer, so it does not make the call. The
caller cannot correct a `defaultValue`, which comes from the policy data as the MAPPING tables do, so it fails only the
conditions that read it (R20).

A value over a limit that the request carries is an error of the caller, as a malformed body is, so it refuses the
request instead of denying a resource. The owner decided on 2026-12-26 that one such value refuses the whole request, a
bulk request included, whether the body, a token, or a header carries it (R25). The owner decided on the same date to
deny only the resources that depend on a jsonPath that stops at the work limit (R26).

A call without a timeout can hold a request for as long as the source does not answer, so every call has one, and its
expiry is a failure like any other (R7). An undeclared PIP is a configuration error that lasts until someone fixes the
data, so `/health` shows it rather than only the reason of each denial (R8).

One call per key keeps a condition that reads a value twice consistent within a request, and keeps a bulk request from
calling a source once per item (R9). A value kept between requests can be stale and makes an answer depend on an earlier
request, and no source offers a way to invalidate it (R10).

### Alternatives considered

- **A1. Read a failed value as `false`.** Rejected by R1: a DENY rule that reads the value stops applying, and a deny
  list lets the request through.
- **A2. Let a failed value fail the decision of the resource whenever a condition reads it, as a strict built-in error
  does.** Rejected by ADR-0098 R11 and ADR-0097 R3: whether the failed value is read at all depends on the index, the
  order of clauses, and the evaluator's early exit, so `pipA OR pipB` would get different answers from equivalent
  modules.
- **A3. Answer 500 to the whole request when the User Management lookup or the permission scope service fails, as legacy
  does.** Rejected by R3: one failed call would fail every item of a bulk request.
- **A4. Keep the values of a cacheable PIP between requests, as legacy does.** Rejected by R10.
- **A5. Let a rule whose condition depends on a failed value deny only through the combining algorithm.** Rejected by
  R11: an allowing sibling under `PERMIT_UNLESS_DENY` would allow the resource, where legacy denies it
  (`failed-allow-beside-allow`).
- **A6. Write a `WARN` line for each denied resource.** Rejected by R13: during an outage, a bulk request would write a
  line for each of its items, at the rate of the traffic.
- **A7. Read the whole target as false wherever it is not true, when one of its comparisons reads the permission scope
  outside an `iterate`.** Rejected by R21: it would drop a DENY rule when another source of the target fails, and would
  let `check/filter` admit rows that `check/resource` denies.
- **A8. Percent-encode `subject.id` in the path of the permission scope and entitlements calls, or `userId` in the path
  of the User Management call, instead of refusing it.** Rejected by R18 and R24: legacy writes the value as it is, so
  an encoded value does not reproduce its call either.
- **A9. Leave the requester's token unread also in the check that the requester may act for another user, as legacy
  does.** Rejected by R29: an ALLOW rule with `==` that grants that right to requesters whose token holds a given claim
  value would never apply, and nothing tells the policy author why.
- **A10. Answer 500 to a request with `obligations=true` for a subject without roles, as legacy does with obligations
  on.** Rejected by R3: nothing failed there, and one such answer would tell the caller about a fault that does not
  exist.
- **A11. Link the targets of a nested decision that read the same failed source, and count only the combinations that
  some value of the source gives.** Rejected by R33: `k` such targets have up to 2^k combinations, each a full
  evaluation of the decision, and each needs a check that some value satisfies it
  ([#425](https://github.com/Netcracker/qubership-authz-agent/issues/425)).
  [#428](https://github.com/Netcracker/qubership-authz-agent/issues/428) describes a neighboring case in the decision
  that the request itself asks for: two targets that cannot both be false, where only the denial reason is at stake.

## Consequences

Negative:

- A request that legacy answers with 400, 404, or 500 because the User Management lookup failed or its URL does not
  parse, or with 500 because the permission scope service failed, gets 200 and a denial of the resources that depend on
  the source (R12).
- Without a cache between requests, a source gets one call per key per decision request, which is more calls than legacy
  sends for a cacheable PIP. A parity case whose golden holds a value that legacy took from its cache gets a different
  answer from the agent, which can allow more (R10).
- A permission scope service that answers 404 makes the agent deny where legacy reads an empty scope (R6).
- `subject denied` in an ALLOW rule, and `subject allowed` in a DENY rule, over a decision that fails on a source deny
  the resource, where legacy allows it (item 4 of the unknown values, R2). So they do over a decision nested deeper than
  the bound of R32, where legacy probably allows the resource.
- A rule that asks `subject allowed` or `subject denied` can lead to a denial although every single value of a PIP would
  allow the resource. This happens while the PIP fails, or as long as the tenant does not declare it, where several
  targets of the nested decision, or one target in several passes of an `iterate`, read it (R33).
- Where `subject allowed` or `subject denied` has the same value for every resource, `check/filter` can still read it as
  unknown, although no source failed, and leave out rows that `check/resource` allows. It can do so where several
  targets of the nested decision, or one target in several passes of an `iterate`, read the same attribute of the
  resource (R33).
- The timeout of R7 covers one call. The calls that a decision request makes one after another add up, and nothing
  bounds their sum.
- An entitlements service that redirects to another host or port makes the agent deny where legacy follows the redirect
  and reads its answer (R17). A policy source or a tenant-manager whose address redirects to another scheme, host, or
  port, or a token endpoint that redirects at all, fails the request too: an agent that starts with such an address
  stays not ready, so the operator sets the final address.
- A `USER` whose `subject.id` is `null` or absent makes the agent deny where legacy probably reads its entitlements as
  an empty list (R18). In an agent with no URL of the entitlements service set, every `USER` is denied where the answer
  depends on the entitlements (R18).
- A PIP that answers 200 with plain text, an HTML page, or a truncated document makes the agent deny where legacy reads
  `null` (R15). With the PIP answering the text `v`, `subject.x IS NULL OR resource.a == 'y'` allows a resource with `a`
  equal to `n` in legacy and denies it in the agent; with `a` equal to `y` both allow. The request `true-value` of
  `q15-a-text-body-is-null` records the legacy answer.
- An answer over a limit of R19 is a source failure. A value over a limit of R20 fails the conditions and the targets
  that read it, and one in the permission scope fails the scope.
- A request for one resource type can check a value or call a source that only a rule for another type needs, where that
  rule names its type in the condition. A value of the request over a limit then refuses the request (R22, R25).
- One item of a bulk request whose `resource` holds a value over a limit of R20 refuses the whole request with 400, so
  the caller gets no decision for the other items either. A token or a header with such a value refuses every request
  that carries it and in which a condition or a target reads the value, also where the answer does not depend on the
  value (R25).
- A failed permission scope service can deny a request that every node below the `iterate` excludes (R23).
- A `subject.id` that is empty (`g75-url-sub-empty`), or that holds a character outside the set of R16, such as the `:`
  of an id that an identity provider builds from several parts, makes the permission scope, the entitlements, and each
  PIP whose URL holds `${subject.id}` fail (R16, R18). A `userId` with such a character makes the User Management lookup
  fail, also where legacy finds the user, as with `parity+63` (R24).
- A request whose subject comes from a Kubernetes service account token has a source failure of the permission scope
  (R16, R18). Such a token without `Incoming-Token` gives one of two subjects, as it probably does in legacy. Without
  `Authorization-Type: anonymous`, the subject has the type `SERVICE` and a `subject.id` of `null`, so the agent calls
  no GENERAL or FILTERED PIP for it, and a condition that depends on one denies (R28). With that header, it has the type
  `ANONYMOUS`, and its `subject.id` is the whole `sub`, such as `system:serviceaccount:ns:app`, whose `:` R16 refuses.
- An M2M token without the claim `client_id` gives a subject whose `subject.id` is `null` (`ts73-m2m`), so each request
  with that subject that reaches a set with `iterate` over the permission scope is denied (R18, R23).
- A policy that grants the right to act for another user by a claim of the requester's token grants it in the agent and
  not in legacy (R12). Where a condition over the claim uses `!=` or `IS NULL`, or its rule is a DENY rule, the agent
  can also deny the requester where legacy probably lets the requester act for the user (R29).
- Where obligations are on, a subject without roles is denied in a request with `obligations=true` also where a policy
  without a condition on roles allows it, while the same request without `obligations=true` is decided by the policies
  (`r36gaps-ra-no-roles`). A Kubernetes token has no claim `realm_access.roles`, so its subject is denied in every such
  request (R3).
- A resource that one rule allows is denied when the condition of another applicable rule depends on a failed source
  (R11), as in legacy under `PERMIT_UNLESS_DENY` and `DENY_OVERRIDES`. At `MATCH` and `NOT MATCH` over a failed PIP
  legacy ends only the rule, so a deny list such as `subject.segment MATCH blocked*` denies every resource during an
  outage of the PIP, where legacy allows them (ADR-0083 R15).
