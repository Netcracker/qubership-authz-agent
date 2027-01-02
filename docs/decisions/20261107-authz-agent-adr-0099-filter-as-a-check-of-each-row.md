# Answer check/filter with exactly the rows that a check of each row would allow

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

vlsi

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) set this principle on 2026-10-21 and approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0083: Compare two scalars by one rule in every operator, and two lists or two objects exactly](20261024-authz-agent-adr-0083-operands-as-java-values.md)
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md)
- [authz-agent-ADR-0100: Reject a tenant's candidate snapshot whole when it holds a form the agent cannot evaluate](20261107-authz-agent-adr-0100-forms-the-agent-cannot-evaluate.md)

## Context

`check/filter` does not answer yes or no. It answers with a predicate that the application adds to its own query, in
the dialects a rule declares: `rsqlPredicate`, `sqlPredicate`, `mongodbPredicate`, `predicate` for QueryDSL, and
`customPredicate`. The answer has two steps: the algebra of the filter chooses and combines the predicates of rules, and
each dialect turns the result into text.

Legacy builds the filter by rules of its own that do not follow the decision of `check/resource`. For some policy data
the legacy filter admits rows that `check/resource` denies for the same row: it returns the predicate of an ALLOW rule
alone where a DENY rule should subtract rows, and it writes the wrong opposite of some operators when it negates a DENY
predicate. ADR-0097 calls this a defect of meaning. The text of a legacy filter comes only from the templates of rules,
and holds the template of a rule that has one whatever the rule's condition gives. A rule without a template whose
condition reads the resource is left out (`resource-equals-without-predicate-beside-a-predicate`) or lifts the filter
(`resource-is-null-without-predicate-alone`).

RSQL fixes the syntax of a comparison, not how the comparison matches; the consumer that parses the text decides. The
[rsql-parser](https://github.com/jirutka/rsql-parser) library, on which RSQL consumers commonly build, only parses the
text, and its README writes `actor==*Bale` for a pattern. The
[rsql-jpa-specification](https://github.com/perplexhub/rsql-jpa-specification) library turns `==` and `!=` on a string
that holds `*` into `LIKE` and `NOT LIKE`, and on a string that holds `^` into a comparison that ignores case, unless
its `strictEquality` setting is on. A consumer can also preprocess an argument before it compares: replace an argument
of the form `{{name}}` with a value of its own, read the argument `EMPTY` as a missing value, or turn an ISO 8601
duration or a `YYYY-MM-DD` date into a time or a range of times. The agent does not know which consumer reads its text.

## Decision

We will build the answer of `check/filter` as the set of rows that `check/resource` would allow, row by row, taking the
predicate of each rule as its condition on the row, and narrow that set where a dialect cannot write it exactly.

### Terms

- **Row**: one resource that the application's query can return.
- **Dialect**: one of the five forms in which a rule declares its predicate and the answer returns it: RSQL
  (`rsqlPredicate`, returned in `rsqlFilterCondition`), SQL (`sqlPredicate`, in `sqlFilterCondition`), mongodb
  (`mongodbPredicate`, in `mongodbFilterCondition`), QueryDSL (`predicate`, in `filterCondition`), and the custom
  predicate (`customPredicate`, in `customFilterCondition`).
- **Predicate of a rule**: the condition on a row that the rule's template in a dialect states.
- **Allowed rows and denied rows of a node**: the rows for which a node of the policy tree, evaluated on that row,
  gives ALLOW and DENY. A node that gives neither on a row is not applicable to it.
- **All rows** and **no rows**: the two sets that need no predicate.
- **Node that can deny**: a rule, a policy, or a set whose outcome, evaluated on this request with its own target taken
  as true, can be DENY under ADR-0098 R1 or ADR-0098 R11. A decision of item 5 or 7 of the unknown values of ADR-0098
  can be DENY, so a node with such a decision of its own is a node that can deny, and so is a policy or a set that such
  a child can make deny. The values of the request are known, and in `check/filter` the attributes of the resource are
  unknown. A DENY rule whose condition is not false for the subject, and a policy or a set with the algorithm
  `DENY_UNLESS_PERMIT` whose children do not allow every row, are such nodes. An ALLOW rule whose condition can stay
  unknown through a failed value is one too, under ADR-0098 R11, and so is a policy or a set with such a rule below it
  where neither the target of the rule nor a target between the two is false on this request. A DENY rule whose
  condition is false for the subject is not, and neither is a `DENY_UNLESS_PERMIT` node with a child that allows every
  row, unless a rule below it makes it one under ADR-0098 R11. Any other node can only allow or not apply.
- **Target of a simplified policy**: its resource type, its operation, and its roles.
- **Unknown target**: a target that is neither true nor false, under ADR-0098 R1, on the request or on a row: it reads
  an attribute of the resource during `check/filter`, or another unknown value of ADR-0098.
- **Expression that can hold without the resource**: a condition or a target that ADR-0098 R1 can make true while every
  comparison that reads an attribute of the resource, or a value of item 11 of the unknown values of ADR-0098, is
  unknown, where each other comparison may be true or false. An `OR` is such an expression when one of its operands is,
  and an `AND` when all of them are: `subject.x == 'admin' OR resource.owner == 'v'` is one, and the same with `AND` is
  not. `resourceType` and `operation` are not attributes of the resource.
- **Node that can list rows**: a node of the policy tree that is an ALLOW rule with a predicate, an ALLOW rule whose
  condition can hold without the resource, or a policy or a set with the algorithm `PERMIT_UNLESS_DENY`, where its own
  target and the target of every node above it can hold without the resource.

### Rules

#### The set of rows

- **R1** (`translate`). The rows that a `check/filter` answer admits are the rows that `check/resource` would allow for
  the same subject and operation, where the predicate of each rule is its condition on the row. ADR-0099 R3, for a
  condition that stays unknown, ADR-0099 R5, ADR-0099 R6, ADR-0099 R9, ADR-0099 R12, ADR-0099 R16, ADR-0098 R11, and
  ADR-0098 R23 are the exceptions. The filter can admit a row that `check/resource` denies where ADR-0098 R11 denies
  it because of a value that `check/filter` does not read: an attribute of the resource that is `null` (ADR-0098 R11
  item 2), a PIP that ADR-0098 R31 leaves uncalled, or a jsonPath over the resource that stops at the limit of
  ADR-0098 R26.
- **R2** (`translate`). With A the allowed rows and D the denied rows of the children of a node, the node gets these
  sets:

  | Algorithm | Allowed rows | Denied rows |
  | --- | --- | --- |
  | `DENY_OVERRIDES` | ∪A ∖ ∪D | ∪D |
  | `PERMIT_OVERRIDES` | ∪A | ∪D ∖ ∪A |
  | `DENY_UNLESS_PERMIT` | ∪A | all rows except ∪A |
  | `PERMIT_UNLESS_DENY` | all rows except ∪D | ∪D |

  ADR-0098 R11 and ADR-0098 R23 are the exceptions: no algorithm allows a row that one of them denies.

- **R3** (`translate`). The target and the condition of a rule are evaluated with every attribute of the resource
  unknown. Where the target of the rule is not an unknown target, and ADR-0098 R11 does not decide the rule, the
  three-valued result gives the rule its rows:

  | Result | Rule with a predicate | Rule without a predicate |
  | --- | --- | --- |
  | true | the rows of the predicate | all rows |
  | false | no rows | no rows |
  | unknown only through attributes of the resource | the rows of the predicate | an ALLOW rule: no rows; a DENY rule: denied rows that are unknown |
  | unknown through another unknown value of ADR-0098, with or without attributes of the resource | an ALLOW rule: no rows; a DENY rule: denied rows that are unknown | an ALLOW rule: no rows; a DENY rule: denied rows that are unknown |

  A rule with a predicate whose condition is false for the subject gives no rows, even where legacy returns its
  predicate. R9 gives its rows to a rule whose target is an unknown target, and ADR-0098 R11 gives the answer where a
  condition stays unknown because of a failed value. A condition that holds a failed value and that ADR-0098 R1 settles
  without it, such as an `OR` with a true operand, gets its row here.

  The result of `subject allowed` or `subject denied` that item 4 of the unknown values of ADR-0098 makes unknown is
  itself another unknown value of ADR-0098, also where the decision that it reads depends only on attributes of the
  resource. So is a value of item 11, although the PIP depends on the row. A condition that is unknown through such a
  result or such a value is therefore never "unknown only through attributes of the resource", in the table and in
  R9 item 1.
- **R9** (`translate`). In `check/filter`, where ADR-0098 R11 does not give the answer, a rule, a policy, or a set whose
  target is an unknown target gets its rows as follows, whatever made the target unknown:
  1. a DENY rule with a predicate keeps it where the condition of the rule is true, or is unknown only through
     attributes of the resource, and the predicate holds no placeholder whose value the agent could not read (R6): the
     rule gets the rows of its predicate as denied rows and no allowed rows;
  2. any other node that can deny gets denied rows that are unknown and no allowed rows;
  3. a node that cannot deny is not applicable to any row.
- **R10** (`translate`). In `check/resource`, a rule, a policy, or a set whose target is an unknown target on the
  resource gives DENY if it is a node that can deny, and is not applicable otherwise. ADR-0098 R11 and ADR-0098 R23 are
  the exceptions: a resource that one of them denies stays denied, whatever this rule gives the node and whatever its
  siblings allow. Neither this rule nor R9 decides what `subject allowed` or `subject denied` gives over a nested
  decision with an unknown target: ADR-0098 R33 does.
- **R4** (`translate`). The children of the root are the top-level policy sets of the tenant, and the root combines them
  as `PERMIT_OVERRIDES` does, as in legacy (`two-external-ids-allow-and-deny`, `t16-02`). A row on which the tree is not
  applicable is denied. The answer is `DENY` when the allowed rows of the root are no rows, `ALLOW` when they are all
  rows, and `USE_FILTER_CONDITION` with the predicate text otherwise. R5 states the exception for a dialect that would
  be `null`, and R16 the one for the operation `ALL`.
- **R16** (`translate`). `check/filter` for the operation `ALL` answers `DENY`, whatever the policies allow, a
  simplified policy with the operation `ALL` included. Legacy gives the same answer where the rules name other
  operations (`filter-without-an-operation`, request `filter-with-the-operation-all`).

#### Narrowing

- **R5** (`translate`). The agent computes the sets of R2 for each dialect apart. Where a dialect cannot write a set of
  rows exactly, the answer admits fewer rows in that dialect, never more:
  1. Where R3 or R9 item 1 gives a rule the rows of its predicate and the rule declares none in the dialect, an ALLOW
     rule gives no rows in it, and a DENY rule gives denied rows that are unknown in it.
  2. A set of denied rows that is unknown is never read as no rows. It makes the allowed rows of its parent no rows
     under `DENY_OVERRIDES` and `PERMIT_UNLESS_DENY`, and the denied rows of the parent unknown in turn, except under
     `DENY_UNLESS_PERMIT`, whose denied rows follow from its allowed rows alone. A node never denies a row that it
     allows, so the unknown denied rows of a node do not include its own allowed rows, whatever its algorithm: the
     parent keeps those rows where no other child can deny them.
  3. A node that has no rows in a dialect under item 1 or 2 has none for itself alone. The rows that other nodes allow
     stay in that dialect, unless item 2 removes them at a node above.
  4. Under this rule, only the root decides that a dialect is `null` or that the whole answer is `DENY`. A dialect in
     which the root allows no rows is `null`. Beside `USE_FILTER_CONDITION`, `null` stands for no rows, so an
     application that reads that dialect must list nothing. The whole answer is `DENY` where it would be
     `USE_FILTER_CONDITION` with `null` for a dialect in which a rule that counts, an ALLOW or a DENY rule, declares a
     predicate, whatever the other dialects hold. A rule counts where R3 or R9 item 1 gives it the rows of its predicate
     and no node above it has a target that is false or an unknown target, also where the algorithms above it leave its
     rows without effect on the allowed rows of the root. A dialect in which no such rule declares a predicate stays
     `null` beside `USE_FILTER_CONDITION`, so DENY rules that all have a predicate in SQL alone, beside an ALLOW rule
     without a predicate, give an SQL filter. The answer is `DENY` too when no dialect is left.

  Where item 4 gives `DENY`, the denial reason names each dialect in which a rule that counts declares a predicate and
  the root allows no rows. If no rule that counts declares a predicate in any dialect, it names all five dialects. For
  each dialect that it names, it also names the cause. The cause is a set of rules that have no predicate in the
  dialect, none of them a DENY rule to which R3 gives all rows: if each of them declared one, the root would allow rows
  in the dialect, and if any of them still had none, it would not. Inside an `iterate`, a rule counts once per pass, so
  the reason can name a rule that another pass makes unnecessary. The denial reason names one ALLOW rule and one DENY
  rule of such a set, each where the set holds one. Where no such set exists, such as where the target of a policy that
  can deny reads the resource (R9), it names the dialect alone. An answer of `ALLOW` or `DENY` holds `null` in every
  dialect.
- **R6** (`translate`). A placeholder whose value the agent could not read makes the answer `DENY`, with three
  exceptions. In or below a rule, a policy, or a set whose target is false, the placeholder changes nothing, because
  that node gives no rows. In or below one whose target is an unknown target, R9 gives that node its rows. In or below a
  node that ADR-0100 R15 reduces to its target, the placeholder changes nothing, because the agent does not evaluate the
  rule that holds it. A placeholder that reads one of these is a placeholder whose value the agent could not read too:
  - a GENERAL or FILTERED PIP that the agent does not call because the request names an anonymous subject, although
    ADR-0098 R27 gives a comparison over that PIP a result;
  - `subject.id` of a subject that has no id, such as that of an M2M token without the claim `client_id`. An anonymous
    subject whose token has a `sub` has an id, and the agent substitutes it;
  - `subject.name` of a subject that has no name. Legacy probably leaves the text of the placeholder in the predicate,
    and the `DENY` is a narrowing departure. This is an inference from `ob75-filter-placeholders`, request
    `m2m-filter-as-a-user`, where legacy leaves the text `${subject.id}`;
  - `subject.permissionScope.<key>` in a pass whose grant does not hold the key, although ADR-0083 R18 gives a
    comparison over that key a result (`r35gaps-filter-scope-key-the-grant-lacks`);
  - a value of item 11 of the unknown values of ADR-0098;
  - a value that the request carries, such as a header or a claim, and that is over a limit of ADR-0098 R20.
- **R12** (`translate`). The answer is `DENY`, with a denial reason that names the bound, when the filter passes either
  of two bounds:
  1. Depth: the filter evaluates the children of a set deeper than level 8, where a set at the root of the tree is at
     level 1. A set counts when the filter evaluates its children: its target is true, or it is an unknown target that
     R9 evaluates. A set whose target is false does not count. A set with `iterate` counts as any other set. A tree of
     8 nested sets gets its text; a tree of 9 gets `DENY`. The load refuses a tenant with a set deeper than level 8
     (ADR-0100 R14), so this bound fires on no loaded tree; it stays in force where the load bound is removed or raised.
  2. Size: the text of any dialect of the answer is longer than the limit of the agent. The text of
     `customFilterCondition` is its compact JSON. Each text is measured on its own and in bytes of UTF-8, so a text in
     Cyrillic can pass the bound with fewer characters than one in Latin letters, and one dialect, such as mongodb, can
     pass it alone. Compact JSON has no space after `,` or `:`, and `<`, `>`, and `&` count as one byte each, as
     ADR-0097 R7 writes them. A predicate counts only in the texts of the answer that contain it. A predicate counts in
     none of them where its rule gives no rows, where a rule without a predicate allows every row, or where the dialect
     is `null` in the answer. The agent substitutes values (R13) only into a text of the answer, and stops the
     substitution as soon as the part it has written passes the bound. A failed source of a predicate that counts in no
     text still gives `DENY` under R6, except where R6 exempts the placeholder.

#### The text of a predicate

- **R7** (`translate`). The text of a predicate is the legacy text of ADR-0097 R7, with these changes of meaning:
  1. In mongodb, the agent always wraps a group of DENY predicates in `$and`.
  2. The agent negates the template of a DENY predicate before it substitutes the values (R13), so an operator or a
     connective inside a value stays as it is: `a==${subject.h}` with the value `1",b=="2` gives `a!="1",b=="2"`. The
     negation writes the correct opposite of every operator and of every connective, such as `;` as `,`, with
     parentheses where the precedence of the dialect needs them, and keeps the legacy text wherever legacy writes the
     correct opposite, such as `=gt=` as `=le=`, `$lt` as `$gte`, or `=in=` as `=out=`. Where legacy writes a wrong one,
     the agent writes the correct one. The goldens of the parity suite record these: legacy leaves the mongodb `$gt` as
     `$gt` and writes `$lte` as `$gtee`, writes the RSQL `<=` and `>=` as `>==` and `<==`, and replaces an operator
     inside a quoted value as well, so `a>"x==y"` becomes `a<="x!=y"`. The agent negates `$gt` as `$lte`, `$lte` as
     `$gt`, `<=` as `>`, `>=` as `<`, and `a>"x==y"` as `a<="x==y"`. It negates the RSQL `a==1;b==2,c==3` as
     `(a!=1,b!=2);c!=3`, where legacy leaves out the parentheses (`fs69-c-d2r46-88a321f61d`). SQL and QueryDSL negate by
     wrapping, `NOT (...)` and `(...).not()`.
  3. A mongodb fragment that has no opposite operator, such as a bare value, is negated by wrapping it in `$nor`.
- **R11** (`translate`). The text of a predicate depends only on the rule's template in that dialect and on the values
  substituted into it under R13, not on the rule's condition. The author of the policies is responsible for the
  agreement of the target, the condition, and the predicates of a rule, and of the predicates of different dialects with
  each other. Examples of a disagreement are policies that allow every row in one dialect and deny every row in another,
  and a DENY rule whose SQL predicate and RSQL predicate select different rows. The agent neither detects nor corrects
  one, and the answer that follows from it is not a defect of the agent. A dialect in which a rule declares no predicate
  is the one difference that the agent acts on, under R5 and R15. Both decide by the presence of the predicate field
  alone, such as `sqlPredicate` or `rsqlPredicate`: the agent does not parse a predicate to check what it says, and does
  not compare the predicates of different dialects. The negation of R7 rewrites the operators of a predicate and checks
  nothing. So the agent adds no guard to a negated predicate for a case where the condition and the template can differ,
  such as a comparison that ignores case, a missing attribute, or a value of another type. A wrong negation,
  substitution, or combination of the predicates by the agent is a defect of the agent.
- **R13** (`translate`). The agent substitutes the value of a placeholder into the text of a predicate in every dialect
  without escaping any character of it: a quote, a separator, or an operator of the dialect inside the value stays in
  the text. Where R6 does not make the answer `DENY`, the quotes and the form that surround a value, or stand for a
  value that is empty or that legacy does not substitute, are those legacy writes under ADR-0097 R7; `${subject.id}`,
  for one, is written without quotes. The agent substitutes only the placeholders that the template of the rule holds,
  and each of them once: a placeholder inside a substituted value stays in the text as the source returned it, where
  legacy substitutes it again. `$${name}` in a template is written as the text `${name}`. The agent leaves every `null`
  element (ADR-0083 R19) out of a list that it substitutes, in `params` of a `customPredicate` too, and writes a list
  without other elements as it writes an empty list. In `customPredicate` the agent returns `predicate` as the template
  states it and puts each value only into `params`. For a request with a `userId`, a placeholder such as `${subject.id}`
  or `${subject.name}` takes the value that a condition reads in the decision for the user that the `userId` names,
  where legacy writes the value of the requester (`ob75-filter-placeholders`, request `filter-as-a-user`). R8 names the
  departures of this rule that allow more.
- **R14** (`translate`). The agent writes no text that it derives from the condition or the target of a rule, or from
  the target of a policy or a set above it.
- **R15** (`snapshot`). When a load brings a rule that can shorten the list, and the previous snapshot of the tenant did
  not hold the rule or the rule could not shorten the list there, the agent writes one `WARN` line for the rule. The
  line names the tenant, the policy set, the policy, and the rule, and one of these:
  - for a DENY rule without a predicate, that it has none, and that `check/filter` can answer `DENY` because of it,
    whatever dialect the client reads;
  - for a DENY rule with a predicate, the dialects that it lacks, one other rule that declares such a dialect, and that
    the list of a client that reads one of these dialects can lack rows because of it. The line always says too that the
    answer can be `DENY` for the clients of every dialect if nothing else leaves rows in such a dialect;
  - for an ALLOW rule, which always has a predicate here, each dialect for which its conditions hold, one DENY rule of
    item 2 of these conditions for each such dialect, and that `check/filter` can answer `DENY` for the clients of every
    dialect because the ALLOW rule lacks the dialects that the line names.

  The line changes neither the candidate snapshot nor an answer. A DENY rule without a predicate can shorten the list
  when all of these hold:
  1. the rule has no predicate in any dialect;
  2. its condition or its own target reads an attribute of the resource, such as `resource.x`, or a value of item 11 of
     the unknown values of ADR-0098, or holds `subject allowed` or `subject denied`, whose decision can depend on an
     attribute of the resource;
  3. some policy or set above the rule has the algorithm `PERMIT_UNLESS_DENY` and is a node that can list rows, or has
     the algorithm `DENY_OVERRIDES` and holds, at any depth, a node that can list rows;
  4. every node between the rule and that policy or set that has the algorithm `DENY_UNLESS_PERMIT` has a target that
     reads an attribute of the resource or a value of item 11 of the unknown values of ADR-0098, or lies below another
     node between them that has such a target.

  A DENY rule with a predicate can shorten the list when all of these hold for some dialect in which it has none:
  1. some policy or set above the rule has the algorithm `PERMIT_UNLESS_DENY` and is a node that can list rows, or has
     the algorithm `DENY_OVERRIDES` and holds a node that can list rows in another child than the one that holds the
     DENY rule, where a child can be the rule itself;
  2. that policy or set also holds, at any depth, an ALLOW or a DENY rule that declares a predicate in that dialect;
  3. every node between the DENY rule and that policy or set has a target that can hold without the resource;
  4. every node between them with the algorithm `DENY_UNLESS_PERMIT` has below it a policy or a set that holds the DENY
     rule and has the algorithm `PERMIT_UNLESS_DENY`, or has `DENY_OVERRIDES` and an ALLOW rule in or as another child.

  An ALLOW rule with a predicate can shorten the list when all of these hold for some dialect in which it has none:
  1. the rule is a node that can list rows, and no policy or set above it has the algorithm `PERMIT_UNLESS_DENY`;
  2. some policy or set above the rule also holds, at any depth, a DENY rule that declares a predicate in that dialect,
     where the target of every policy and set above the DENY rule can hold without the resource. This item holds under
     every algorithm, also where the DENY rule removes no rows, such as beside the ALLOW rule under
     `DENY_UNLESS_PERMIT`;
  3. that policy or set holds none of these nodes that can list rows:
     - an ALLOW rule that declares a predicate in that dialect;
     - an ALLOW rule that has no predicate in any dialect and applies wherever the rule that lacks the dialect does: its
       condition, its target, and the target of each policy and set that holds it and does not hold the rule that lacks
       the dialect are `true`, `null`, or left out;
     - a policy or a set with the algorithm `PERMIT_UNLESS_DENY`.

  The `combiningAlgorithm` of an `iterate` counts as the algorithm of one more node, with the target of the set that
  holds the `iterate`, between that set and its parent, and each pass counts as another child of that node. The check
  evaluates no condition and no target and does not compute the rows of other nodes, so a rule that it names can leave
  the answer as it is for some subjects, or for all of them. Examples are targets of the DENY rule and of the ALLOW rule
  that never hold together, and, for the line about an ALLOW rule, a node outside the policy or set of item 2 that gives
  rows in the dialect, or an ALLOW rule without a predicate whose condition or target, or the target of a policy or a
  set above it, names a role, an operation, or a resource type and holds wherever the named rule applies. The line
  covers no other cause of a shorter list, such as:
  - a target of a policy or a set that reads the resource (R9);
  - a DENY rule with a predicate that lacks a dialect which no rule inside a policy or a set of item 1 of its conditions
    declares;
  - an ALLOW rule that lacks a dialect which no DENY rule of item 2 of its conditions declares, such as one that only
    another ALLOW rule or a DENY rule in another top-level policy set declares;
  - an ALLOW rule that lacks a dialect beside a node of item 3 of its conditions, or below a node with the algorithm
    `PERMIT_UNLESS_DENY`, where that node gives the subject no rows in the dialect or another node denies them.

#### Departures that allow more

- **R8** (`parity`). Each row that R1, R2, R3, and R4 admit and the legacy filter does not admit is a departure that
  allows more under ADR-0097 R5, and so are the rows that the text of R7 and R13 adds. The known forms are:
  1. a rule with a predicate whose condition is false for the subject gives no rows (R3), where legacy subtracts or adds
     its predicate;
  2. an ALLOW rule without a predicate that allows all rows makes the predicates of the other ALLOW rules restrict
     nothing (R2), where legacy keeps them (`t16-10`), and a tree whose allowed rows are all rows gets `ALLOW` (R4),
     where legacy answers `USE_FILTER_CONDITION`, with every predicate `null`
     (`deny-without-predicate-false-beside-a-predicate-under-permit-unless-deny`) or with the predicates of ALLOW rules
     that restrict nothing under `PERMIT_UNLESS_DENY` (`d2r46-47b162e91c`);
  3. the corrected negation of a DENY predicate (R7), where the legacy negation selects other rows or is not a valid
     query;
  4. a placeholder inside a substituted value written as text (R13), where legacy substitutes it again;
  5. a rule without a predicate whose condition holds without its comparison over the resource gives all rows (R3), such
     as `resource.x == 'a' OR subject.roles CONTAINS 'R'` for a subject with the role `R`, where legacy leaves the rule
     out (`resource-or-subject-without-predicate-alone`);
  6. the value of the user that a `userId` names in place of the value of the requester (R13): the predicate
     `owner==${subject.id}` admits the rows of the user, where legacy admits those of the requester;
  7. a subject without a `subject.id`, such as that of an M2M token without the claim `client_id`, gets the rows that
     the policies allow (R1), where legacy answers `DENY` as soon as a rule contributes a predicate, also one without a
     placeholder (`ax76-158-r30open-replace-without-effect-with-predicate`, request `filter-before`);
  8. a `null` element left out of a substituted list (R13), where legacy is inferred to write a text for it: with
     `["v", null]`, the predicate `a NOT IN (${subject.p})` admits a row whose `a` is that text, and
     `a IN (${subject.p})` in a DENY rule does not subtract it.

### Justification

An application uses the filter instead of calling `check/resource` for each row, so the two answers have to agree.
Defining the filter as a check of each row makes that agreement the rule rather than a property to test case by case,
and settles each case that would otherwise need its own decision (R1). The algebra of sets is the algebra of the
combining algorithms, restated for rows (R2).

The attributes of a resource are unknown when the filter is built, which is the case ADR-0098 R1 handles. The part of a
condition that reads the subject is known, so a rule whose subject part is false gives nothing, and the predicate
describes the part that reads the resource. A condition that a failed value leaves unknown is decided by ADR-0098 R11,
because a predicate cannot describe the value that failed (R3). An application cannot add an answer whose every
predicate is `null`, as legacy sometimes writes, to its query, so a tree that allows every row answers `ALLOW` (R4).

The limits of a dialect must not open a row, so where a dialect cannot express the exact set, the agent gives a smaller
one. The client libraries do not interpret a `null` dialect beside `USE_FILTER_CONDITION`, so an application could read
it as no condition and list every row. A rule that declares a predicate in a dialect shows that some client reads that
dialect, so the owner decided that the answer is `DENY` there, on 2026-12-28 for an ALLOW rule and on 2026-12-30 for a
DENY rule (R5), and that the custom predicate is a dialect as the other four are. The price is that a new dialect of one
rule can stop the clients of another: under `DENY_OVERRIDES`, a `customPredicate` added to a working ALLOW rule with an
SQL predicate empties the list of the SQL clients where a DENY rule beside it has no `customPredicate`. A DENY rule with
an SQL and an RSQL predicate empties it too where every ALLOW rule has an SQL predicate alone, except under
`PERMIT_UNLESS_DENY`. Nothing in the answer shows this, so the denial reason names the dialect and rules that lack it
and are the cause (R5). The owner decided on 2026-12-30 that the load warns about such an ALLOW rule too, as it does
about a DENY rule (R15). An ALLOW rule without a predicate holds this warning back only where it applies wherever the
rule that lacks the dialect does, because one that applies to administrators alone leaves every other subject with
`DENY`.

A subtraction that one node cannot write says nothing about the rows of its siblings, so the owner decided on 2026-12-30
that only that node loses its rows in the dialect. This opens nothing. In each dialect, the allowed rows of a node can
only be too few and its denied rows only too many, and each algorithm of R2 keeps it so up to the root (R5). The list of
a client of that dialect can then lack rows while the answer stays `USE_FILTER_CONDITION`, which only the load reports,
in the cases of R15.

A DENY rule without a predicate whose condition reads the resource can empty the list in every dialect. The owner
decided on 2026-12-26 that the answer stays `DENY`, and that a warning at the load tells the policy author which rule
empties the list (R15). A placeholder without a value would leave a predicate that matches the wrong rows (R6).

Under R2 the allowed rows and the denied rows of a node both refer to both sets of each child. In nested sets that
alternate `PERMIT_OVERRIDES` and `DENY_OVERRIDES`, the parts the two sets share grow exponentially with depth, and so
does the exact text: 20 levels give 219 244 characters of RSQL, where legacy writes 421, and 25 levels do not finish in
8 seconds. The owner decided on 2026-11-10 to answer `DENY` past a bound on the depth and a bound on the text. `DENY`
admits fewer rows than R1 states, in the direction R5 allows, and legacy has neither bound (R12).

Legacy substitutes the placeholders inside a substituted value again, so the value of a source becomes part of the
template. A caller that sets the header of a HEADER PIP can then read `${resourceType}` and the values of other PIPs in
the filter, and make the agent call any GENERAL PIP the tenant declares. Values that refer to each other also grow the
text exponentially: d HEADER PIPs whose values each hold k references to the next give a text of about k^d bytes. The
owner decided on 2026-11-26 that a substituted value is final text (R13). The predicate then matches the placeholder
text where legacy matches the value it stands for. An allowing predicate admits a row whose attribute holds that text,
such as `a` equal to `${subject.id}`, and a DENY predicate excludes that row in place of the subject's own row, which
the filter then admits. Either can admit a row that legacy does not admit (R8).

A request with a `userId` asks which rows that user may see. A predicate with the values of the requester would list
other rows than `check/resource` allows for the user, so the owner decided on 2026-12-28 that the predicate takes the
values of the user (R13).

A `null` element of a list equals nothing in a condition, and a query cannot say so. The text `null` in its place would
match a row that holds that string, and in SQL `a NOT IN ('v', NULL)` returns no row, so the filter would differ from
`check/resource`. The owner decided on 2026-12-29 that the element is left out (R13).

Checking the size while the text is written bounds each text of the answer whatever the values hold. A value that no
text of the answer contains costs the client nothing, so it does not count: an answer of `ALLOW`, or a short answer in
SQL, does not become `DENY` because of a predicate it leaves out (R12).

A node whose target is unknown either applies or does not, and ADR-0098 R2 allows a resource only if it is allowed both
ways. A node that can deny may deny when its target holds, so `check/resource` denies, and the filter gives the node
denied rows it cannot name, which R5 turns into a narrower answer. A node that cannot deny only allows or does not
apply, so reading it as not applicable denies nothing that it would allow both ways, and keeps the rows its siblings
allow. Legacy answers so as well. The rule is the same whatever made the target unknown, a resource attribute in the
filter or a failed source, because ADR-0098 R1 does not tell them apart (R9, R10).

A DENY rule with a predicate already names the rows it denies, so under an unknown target the filter subtracts those
rows rather than every row. That denies each row `check/resource` denies through the rule, and also the rows where the
target does not hold (R9).

The predicate does not name every row the rule denies where the condition of the rule depends on a failed value. With
the condition `subject.g == 'y' OR resource.a == 'n'`, the predicate `a==n`, and a failed `subject.g`, `check/resource`
also denies the rows whose `a` is not `n`, because their condition is unknown. A filter that subtracted only the
predicate would admit those rows, so the answer is `DENY` (ADR-0098 R11).

The legacy text of a DENY group in mongodb and of some negated operators changes which rows the query matches, so these
are changes of meaning that ADR-0097 R7 allows. The pairs that legacy already writes correctly keep their text, because
an application may compare or parse it (R7).

The author of a policy writes the condition and the template of a rule separately, in different languages, and they are
evaluated by different rules. `==` in a condition ignores case and converts types, and a comparison in SQL, RSQL, or
mongodb follows the collation and the column types of the application's store. The author knows the store and the
consumer that reads the text, so keeping the target, the condition, and the templates of every dialect in step is the
author's task, as the owner confirmed on 2026-12-28 (R11). The agent knows neither, so it writes no text of its own for
the rows that a failed value denies, which the condition describes and no template does. The owner decided on 2026-11-26
that the agent writes no such text (R14), and the filter answers `DENY` there (ADR-0098 R11).

Each of the departures of R8 agrees with `check/resource`, and still admits rows that a project may never have seen in a
legacy filter (R8).

### Alternatives considered

- **A1. Reproduce the legacy filter algebra.** Rejected by R1: the legacy filter admits rows that `check/resource`
  denies.
- **A2. Return the ALLOW predicate alone where a DENY subtraction cannot be written, as legacy does.** Rejected by R5:
  the answer would admit rows that `check/resource` denies.
- **A3. Keep the legacy negation of `$gt`, `$lte`, `<=`, and `>=`.** Rejected by R7: the negated predicate selects the
  rows the DENY rule denies, or is not a valid query.
- **A4. Leave every policy or set whose target reads the resource out of the filter, as legacy does.** Rejected by R9:
  under `DENY_OVERRIDES` a DENY policy left out lets its siblings admit rows that `check/resource` denies.
- **A5. Give unknown denied rows to every policy or set whose target reads the resource.** Rejected by R9: a policy of
  ALLOW rules alone under `DENY_OVERRIDES` would empty the rows its siblings allow, where `check/resource` and legacy
  allow them.
- **A6. Deny in `check/resource` for every rule, policy, or set whose target is unknown.** Rejected by R10: a policy of
  ALLOW rules alone would override the permissions of its siblings under `DENY_OVERRIDES`, although it cannot deny on
  any value of its target, and legacy treats it as not applicable.
- **A7. Decide whether a node can deny from its effect and algorithm alone.** Rejected by R9 and R10: a DENY rule whose
  condition is false for the subject would deny where its outcome on the request is never DENY, and legacy treats it as
  not applicable.
- **A8. Guard the negation of a DENY predicate with `LOWER(...)`, `IS NOT NULL`, `$exists`, or `DENY` for a value of
  another type.** Rejected by R11: a guard guesses at the collation and the types of the store, changes text that an
  application may compare or parse, and could keep the database from using an index. `LOWER(...)` and `IS NOT NULL`
  cannot be written in an RSQL dialect whose parser has no such operator.
- **A9. Answer `null` in every dialect for a DENY predicate whose condition can differ from its template.** Rejected
  for its cost: almost every DENY predicate on a string qualifies, so deny lists would stop working in `check/filter`.
- **A10. Write the parts shared by the allowed and the denied rows once.** Rejected by R12: the parts can be shared in
  memory, but RSQL, SQL, QueryDSL, and mongodb have no way to name a part of a predicate and refer to it again.
- **A11. Build the exact text at any depth and size.** Rejected by R12: the text and the time to build it grow
  exponentially with the depth of alternating sets.
- **A12. Escape each value for its dialect before substitution.** Rejected by R13: existing templates already write
  quotes around the placeholder, and some substitute a list that forms part of the syntax, so escaping would change the
  predicates they produce today. Failing the request on a value that holds a separator or an operator would refuse those
  templates.
- **A13. Derive the text of the rows that a failed value denies from the condition, such as `a=="y"` for
  `resource.a == 'y'`.** Rejected by R14: the text compares by the rules of the store, and an RSQL text also by those of
  its consumer, so where another rule allows a row, the text can admit it although `check/resource` denies it. With
  `subject.x == 'v' AND resource.a == 'y'` and a failed `subject.x`, `check/resource` denies every row whose `a` equals
  `y` ignoring case, and in a store that compares case-sensitively the text `a=="y"` misses `{"a":"Y"}`. With
  `subject.x == 'v' AND resource.a != 'y*'` and a failed `subject.x`, `check/resource` denies every row whose `a`
  differs from `y*` ignoring case, and at a consumer that reads `*` as a pattern the text `a!="y*"` misses
  `{"a":"yes"}`. Legacy writes no text derived from a condition, so ADR-0097 R6 would require a rule for it, and that
  rule would have to accept such rows against R1 and R5.
- **A14. Derive that text only where it admits fewer rows than the rows that the failed value does not deny, such as
  `a=="y"` for `subject.x == 'v' OR resource.a == 'y'` in a store that compares case-sensitively.** Rejected by R14: a
  store whose collation ignores accents or trailing spaces matches rows that `==` does not, because `==` folds only
  case, so the text can still admit a row that `check/resource` denies.

## Consequences

Negative:

- Where a DENY subtraction leaves the root no rows in a dialect that an ALLOW rule or another DENY rule declares, the
  answer is `DENY`, where legacy answers with a predicate that admits more rows. An application that reads only a
  dialect in which the subtraction can be written gets an empty list too, until the DENY rule declares its predicate in
  each dialect that the other rules declare (R5). The load names the DENY rule in the cases of R15.
- A dialect added to a DENY rule can make the answer `DENY` for the clients of every dialect, as where every ALLOW rule
  has a predicate in another dialect alone and no node has the algorithm `PERMIT_UNLESS_DENY`, until the ALLOW rules
  declare the new one too. The denial reason names the dialect and an ALLOW rule that lacks it (R5), and the load names
  each such ALLOW rule in the cases of R15.
- Where a DENY subtraction cannot be written in a dialect and other nodes still leave rows in it, the client of that
  dialect gets a list without the rows of the node that holds the DENY rule, and the answer does not show this (R5). The
  load names the DENY rule and the dialect in the cases of R15.
- A DENY rule without a predicate next to a condition on the resource, under `DENY_OVERRIDES` or `PERMIT_UNLESS_DENY`,
  leaves its parent no rows (R5). The answer is then `DENY` where no other node allows rows, while legacy returns the
  ALLOW predicate. An application that lists rows of such a resource type gets an empty or a shorter list until the
  author gives the rule a predicate, and the load names the rule (R15).
- An M2M token without the claim `client_id` lists rows wherever the policies allow them, where legacy answers `DENY` as
  soon as a rule contributes a predicate (R8 item 7).
- A DENY rule whose condition reads a PIP with `${resource.id}` as a value of its `requestAttributes` leaves its parent
  no rows under `DENY_OVERRIDES` or `PERMIT_UNLESS_DENY`, also where the rule has a predicate, so the answer is `DENY`
  where no other node allows rows. An ALLOW rule with such a condition gives no rows (ADR-0098 R31, ADR-0099 R3,
  ADR-0099 R5). Legacy probably decides by the answer of the PIP for `null`.
- A tree whose allowed rows are all rows gets `ALLOW` where legacy answers `USE_FILTER_CONDITION` (R8).
- A node that can deny and whose target reads the resource leaves a `DENY_OVERRIDES` or `PERMIT_UNLESS_DENY` parent no
  rows, unless the node is a DENY rule that R9 item 1 decides, so the answer is `DENY` where no other node allows rows
  (R9, R5). Legacy leaves the node out and returns the predicates of its siblings. In `check/resource` a node that can
  deny denies where its target depends on a failed value (R10), and legacy leaves it out there too
  (`q15-failing-entitlements-in-a-rule-target`).
- A rule with a predicate whose condition stays unknown through `subject allowed` or `subject denied` over a decision
  that depends on the resource gives no allowed rows, and as a DENY rule denied rows that are unknown (R3), where legacy
  probably writes its predicate whatever the condition gives.
- A tree whose answer passes the bound on the size of a text gets `DENY` (R12), where legacy, which has no such bound,
  answers with a predicate.
- Where the template of a DENY rule selects fewer rows than its condition denies, `check/filter` admits rows that
  `check/resource` denies, as legacy does (R11). With the condition `resource.segment == "VIP"` and the SQL template
  `segment = 'VIP'`, a row with `segment = 'vip'` appears in the list, and `check/resource` denies it because `==`
  ignores case. A value of another type, such as `5` against `"5"`, and, in mongodb, a document without the attribute
  differ in the same way.
- A row on which a condition fails only because of the value of an attribute can appear in the list although
  `check/resource` denies it, as in legacy (ADR-0098 R11). With an ALLOW rule `true` beside the ALLOW rule
  `resource.tags CONTAINS 'public'`, a row whose `tags` is `null` is such a row. Leaving those rows out would make
  nearly every filter over a condition with `CONTAINS` answer `DENY`.
- A predicate is only as safe as the values substituted into it (R13). A value that holds a quote, a separator, or an
  operator of the dialect changes the structure of the predicate, and the predicate can then select rows the policy
  does not allow. In RSQL, a value that holds `*` or `^`, has the form `{{name}}`, or is `EMPTY` keeps the structure of
  the predicate and still changes the rows that some consumers select: with the value `Pay*`, the template
  `owner=="${subject.name}"` selects every owner whose name starts with `Pay`. The policy author decides which values
  a template substitutes: a value whose characters a caller or a user controls, such as a token claim or a PIP answer
  built from the request, belongs in `customPredicate` instead, where the application binds it as a parameter.
- A PIP value that holds a placeholder reaches the filter as that text (R13). With the template
  `a=in=(${subject.parityIdiomGen})` and a GENERAL PIP that returns `["${subject.id}"]`, legacy writes the subject's id
  in the filter and the agent writes `a=in=("${subject.id}")`. The parity case `regular/id44-template-0/filter` of
  `check-filter-v1-outcome` records the legacy answer; `id44-template-1` (`$${...}`) and `id44-template-2`
  (`${...:-d}`) answer the same in both.
- A filter with a condition that a failed value leaves unknown answers `DENY` (ADR-0098 R11), also for the rows that
  `check/resource` allows there, such as the rows with `a` equal to `y` for `subject.x == 'v' OR resource.a == 'y'`. The
  state lasts as long as the value is failed: during an outage of its source, on every request of a subject of the type
  `SERVICE` for a GENERAL or FILTERED PIP (ADR-0098 R28), and on every request of a subject without roles or a subject
  without scopes for a comparison over them that item 8 of the unknown values of ADR-0098 makes a failed value.

Follow-ups:

- A page for policy authors that states how a value is substituted into each dialect, and that `customPredicate` is the
  form for a value a caller controls (R13), is #268.
- An option of a policy set that turns on escaping of substituted values, off by default, is a compatible way to fix
  R13 later (#269).
