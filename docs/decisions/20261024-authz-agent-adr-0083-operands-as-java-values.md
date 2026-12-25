# Compare operands as the Java values legacy reads, and a number by value

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Date

#### Owner

vlsi

#### Participants and approvers

The Netcracker/qubership-authz-agent maintainers. Assumption: the approvers' GitHub accounts are added when this record
is reviewed.

#### Related ADRs

- [authz-agent-ADR-0082: Evaluate jsonPath with our own Go package instead of a third-party library](20261023-authz-agent-adr-0082-own-jsonpath-evaluator.md):
  the same document model, `internal/jsonvalue`, keeps the text of every number, from which this record reads the
  value, and its evaluator decides which paths find nothing, by which R14 defines an absent attribute.
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md):
  ADR-0097 R3 and ADR-0097 R5, under which R12, R14, and R15 depart from legacy.
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md):
  the failed values, which R11 gives to some comparisons and R12 leaves to ADR-0098 R1, item 9 of the unknown values,
  the lists from a source or the MAPPING tables that R13 refuses, ADR-0098 R20, which states what such a list does in
  the permission scope, and ADR-0098 R18 and ADR-0098 R21, the comparisons over entitlements and over the permission
  scope that R11, R14, and R15 name.

## Context

Rego generated from a legacy policy compares value records built by `internal/legacyvalue`, not raw JSON. Each operator
needs a rule for what an operand is, and the parity goldens pin most of those rules:

- `==` compares two scalars by `String.valueOf` ignoring case. A number from the request prints as its digits when it
  is an integer and as `Double.toString` otherwise, so `5.0 == 5` is false and `1e400 == 'Infinity'` is true
  (`r28reach-num-infinity-text`).
- A number literal of a condition prints as `BigDecimal.toString`, so `5.50` does not equal the value `5.5` and `05`
  equals `5` (`sp44-literals-num-fraction-trailing-zero-or`, `x17-number-leading-zero`). An element of a list literal
  prints as written, so `05` there does not equal `5` (`sp44-literals-ln-elem-leading-zero-or`).
- `<`, `<=`, `>`, and `>=` read a string as `new BigDecimal(String)` does (`x16-number-string-*`), and `1e400 > 5` is
  false (`r28reach-num-greater`). So `"5.0" <= 5` and `"5.0" >= 5` hold while `"5.0" == 5` does not.
- `==` between a list or an object and a string compares the string with the Java text of the structure, `[v, w]` or
  `{k=v}`, ignoring case (`x17-eq-structure-as-text-*`, `q19-list-equals-its-printed-text`). Its JSON text does not
  match (`x17-eq-structure-as-json-*`).
- `==` between two lists or two objects holds for an equal pair (`p15-eq-resource-resource`, `v16-eq-049`). Legacy reads
  a resource attribute with Jayway JsonPath and copies a list it selects into a `java.util.HashSet`, so two such lists
  compare as `Set.equals` and two objects as `Map.equals`, each element with its type and case. A list inside an element
  or a member stays a Jayway list, which compares in order. Two objects that differ only in the type of a member,
  `{"x": 1}` and `{"x": "1"}`, or only in the case of a string are not equal (`on67-number-text-eq`,
  `on67-string-case-eq`). Two lists that differ only in order or in repeats are equal (`ol69-order-eq`,
  `ol69-repeats-eq`), and two objects whose list member differs in order are not (`ol69-member-list-order-eq`). No
  golden compares two lists or two objects where one comes from the subject or from a PIP.
- `MATCH` and `NOT MATCH` over an attribute that is a number, a boolean, `null`, a list, or an object end the rule.
  `resource.x MATCH v* OR resource.a == 'y'` and the same condition with `NOT MATCH` deny a resource with `a` equal to
  `y` (`vm-match-or`, `vm-not-match-or`, `ce-match-or`, `ce-not-match-or`, `nc-match`, `nx-not-match`), and a DENY rule
  whose condition is the comparison alone does not apply (`q15-match-over-a-non-string-in-a-deny-rule`,
  `q15-not-match-over-a-non-string-in-a-deny-rule`, `o44-cell-null-match-c0-deny`, `o44-cell-null-not-match-c0-deny`). A
  number that prints as `Infinity` ends no rule: legacy tests that text, so `resource.x MATCH Inf.*` holds for `1e400`
  (`ol69-match-infinity`, `ol69-match-infinity-deny`).
- A comparison over an attribute that the resource does not hold ends the rule under every operator that a golden
  records except `IS NULL` and `IS NOT NULL`, a negated operator included: `resource.x == 'v' OR resource.a == 'y'` and
  `resource.x != 'v' OR resource.a == 'y'` deny a resource with `a` equal to `y` and no `x` (`s10-absent-or-true`,
  `ak-not-equals`), while `resource.a == 'y' OR resource.x == 'v'` allows it (`s9-true-or-absent`). Only the rule ends:
  another policy still allows the resource (`d1-failing-policy-first`), and a DENY rule with such a comparison does not
  apply (`r14-absent-key-on-the-right-in-a-deny-rule-equals`). The rule ends the same way at an index past the end of a
  list (`co-equals-or`) and at a key under a list (`x16-path-array-parent-maps-1`). `IS NULL` over an attribute that the
  resource does not hold is true (`x16-path-key-fold-2`), and `IS NOT NULL` over an index past the end is false without
  ending the rule (`co-is-not-null-or`). `.first()` of an empty list or of an object and `.min()` over an empty list or
  over strings deny beside a true operand too, in the only ALLOW rule (`r28reach-jpfn-first-of-empty`,
  `r35gaps-jp-first-of-an-object`, `r28reach-jpfn-min-of-empty`, `r28reach-jpfn-min-of-strings`).
- Where the other operand of such a comparison failed, the answer depends on the operator and on the side of the
  attribute. With the attribute on the left of `==` or `!=` and a PIP that answers 500, only the rule ends
  (`e21-absent-key-equals-in-a-deny-rule`, `e21-absent-key-not-equals-in-a-deny-rule`). Under `IN` with a PIP that
  answers 404, or with a key of the permission scope outside an `iterate`, a DENY rule whose condition is the comparison
  alone denies the resource, so legacy fails the whole decision (`pt44-rf-absent-in-failed-deny`,
  `r33open-scope-index-past-the-end-in`). Under `IS NOT SUBSET` with such a key, legacy does not fail the whole decision
  (`c20-004489`): an ALLOW rule overrides the DENY rule there, so the golden does not show whether the comparison ends
  the rule or is true. With a PIP whose whole body is `[null]` on the left, legacy fails the whole decision under `<`,
  `<=`, `>`, and `>=` (`o78ar-null-body-lt-deny`, `o78ar-null-body-le-deny`, `o78ar-null-body-gt-deny`,
  `o78ar-null-body-ge-deny`) and ends only the rule under `CONTAINS` and `NOT CONTAINS`
  (`o78ar-null-body-contains-deny`, `o78ar-null-body-not-contains-deny`). No golden records two more cases, for which
  the source code of legacy gives the answer. At `==` it reads the left operand first, so a failed call of the PIP in
  `subject.p == resource.x` fails the whole decision. It reads the operands of `!=`, `NOT IN`, `NOT CONTAINS`,
  `NOT CONTAINS ANY`, and `IS NOT SUBSET` before it compares them, so with a left operand that is `null` or an empty
  list, as in `subject.p NOT CONTAINS resource.x` with the PIP body `[]`, legacy ends only the rule.
- The right side of `MATCH` and `NOT MATCH` is the text of a pattern, also where it is written as an attribute:
  `operation MATCH resource.y` is false for the operation `READ` and a `y` of `READ` (`p15-match-operation-res-path`).
  So an attribute that the resource does not hold ends no rule there: `resource.v MATCH resource.x OR resource.a == 'y'`
  allows a resource with `a` equal to `y` and no `x`, and `resource.v NOT MATCH resource.x` allows it without the `OR`
  (`ra-match-or`, `ra-not-match-alone`).
- A GENERAL PIP whose whole body is `[true]`, `[null]`, or `[{"k": "v"}]` makes a comparison that reads one value deny
  even where the other operand of an `OR` is true, as with `==`, `!=`, `IS NULL`, and `IS NOT NULL`, with `IN` and
  `NOT MATCH` where the PIP is on the left (`g16-eq-066`, `g16-ne-003`, `g16-ne-067`, `g16-is-null-105`,
  `g16-is-not-null-117`, `g16-in-073`, `c20-001553`), and with `CONTAINS` and `NOT CONTAINS` where it is on the right
  (`g16-contains-203`, `g16-not-contains-220`). `IS NOT EMPTY` and `NOT CONTAINS` with the PIP on the left read the body
  as a list (`g16-is-not-empty-138`, `g16-not-contains-175`). With `[null]`, `IS NOT EMPTY` is true
  (`g16-is-not-empty-027`), while `CONTAINS`, `CONTAINS ANY`, and their negations with the PIP on the left deny
  (`g16-contains-018`, `g16-not-contains-039`, `g16-contains-any-040`, `g16-not-contains-any-047`), also where the right
  operand is the literal `null` (`g16-contains-038`, `g16-not-contains-045`, `g16-contains-any-046`,
  `g16-not-contains-any-053`). They do not deny where the right operand is an attribute that is `null` and, under
  `CONTAINS ANY` and `NOT CONTAINS ANY`, where it is an empty list (`g16-contains-049`, `g16-not-contains-054`,
  `g16-contains-any-056`, `g16-not-contains-any-060`). `[null]` denies too under `IN` and `NOT IN` with the PIP on the
  right (`g16-in-037`, `g16-not-in-044`). In each case the comparison stands in the only ALLOW rule, so none of them
  shows whether legacy ends only the rule there or fails the whole decision. The cases declare no jsonPath either, so
  none of them shows what legacy does with a list that a jsonPath selected.
- `<`, `<=`, `>`, and `>=` with a number that a jsonPath of a GENERAL PIP selected, on either side, stop the condition
  there. So `resource.amount <= subject.limit OR resource.a == 'y'` denies, while
  `resource.a == 'y' OR resource.amount <= subject.limit` allows the same resource (`nv-number-amount-at-most-the-pip`,
  `nv-number-pip-at-least-the-amount`, each with its `-control` case). With a PIP that reads `$.maxAmount` from
  `{"maxAmount": 1000}`, `resource.amount <= subject.parityMetaMaxAmount` denies a resource with `amount` equal to 500
  (`general-pip-dict`). The same selected number stops the condition under `==` with a string and under `IS NOT NULL`
  too (`nv-number-pip-equals-the-string`, `nv-number-pip-is-not-null`). Under `!=` with a string, a selected number and
  a selected boolean each deny the resource even beside an ALLOW rule whose condition is `true`
  (`non-string-pip-beside-allow-permit-unless-deny` and `non-string-pip-beside-allow-deny-overrides`, requests
  `number-allow-beside-allow` and `boolean-allow-beside-allow`), so there legacy fails the whole decision. A GENERAL PIP
  whose whole body is `true` does not stop the condition under the order operators:
  `'v' < subject.p OR resource.a == 'y'` allows a resource with `a` equal to `y` (`z26-g-002`). No golden records a
  boolean that a jsonPath selected under them. With a PIP whose whole body is the number `5` and a resource attribute
  that is an empty list, `resource.x <= subject.p OR resource.a == 'y'` allows with `a` equal to `y` (`z26-g-012`); no
  golden compares such a body with a number. In the `nv-number-*` cases and in `general-pip-dict` the comparison stands
  in the only ALLOW rule, so none of them shows whether legacy ends only the rule there or fails the whole decision. The
  legacy code reads the answer of a FILTERED PIP by the same path as the answer of a GENERAL PIP, but no golden records
  a number or a boolean of a FILTERED PIP.

These goldens are consistent with one assumption: legacy reads the request with Jackson in its default configuration, an
integer as `Integer`, `Long`, or `BigInteger` and any other number as `Double`, and each operator works on that object:
on its `String.valueOf` text, except `==` between two lists or two objects, and except a number, a boolean, or a list of
one element other than a string that a GENERAL PIP returned. Two goldens tell this reading apart from one that orders
numbers by the document's text: `0.300000000000000010 > 0.3` and `1e-400 > 0` are both false (`on67-rel-gt-near`,
`on67-rel-gt-underflow`).

A first version of the record mixed the two readings. Its key for `==` came from the `Double`, and its number for `<`
from the document's text, so `0.300000000000000010` was equal to `0.3` and greater than it at once.

Comparing a number by text makes equality depend on how a client formats its JSON. `5.50` does not equal `5.5`,
`5.0` does not equal `5`, `"5.0"` does not equal `5`, and `{"a": 1}` does not equal `{"a": 1.0}` under `Map.equals`. A
policy author who writes `5.50` means the number 5.5. A number prints in many forms (`5`, `5.0`, `5.00`), while a string
that holds a number reads as one value.

## Decision

We will read every operand once into the Java value legacy holds, and define every operator over that value. There are
five exceptions. We will compare a number with a number or a string by value, where legacy compares their texts. The
order operators over a number or a boolean that a GENERAL or FILTERED PIP returned are false (R12), and so are a
comparison over an attribute that the resource does not hold (R14) and `MATCH` or `NOT MATCH` over an operand that is
neither a string nor a number whose value is infinite (R15). A comparison that reads one value from a PIP answer that is
a list of one element other than a string is a failed value (R11).

The value of an operand:

- a number from a document is its digits when it is an integer and its `Double` otherwise, so `1e-400` is `0.0` and
  `1e400` is `Infinity`;
- a number literal of a condition is a `BigDecimal`, and an element of a list literal is the number its text reads as;
- a list read from a document is the set of its elements, and a list inside an element or a member stays a list. The
  agent reads a list of the subject or of a PIP response the same way as a list of the resource, and R11 states the
  exceptions for a list of a PIP;
- a string, a boolean, and an object are themselves.

The operators, where R11, R12, R14, or R15 does not decide the comparison:

- `==` between two numbers holds when `new BigDecimal(String.valueOf(v))` of each compares equal, and between two
  numbers whose value is the same infinity.
- `==` between a number and a string holds when `new BigDecimal` reads the string and the two values compare equal, so
  `"5.0"` equals `5`. A string that `new BigDecimal` refuses, such as `"abc"` or `"Infinity"`, equals no number.
- `==` between two lists or two objects compares them as `Set.equals` and `Map.equals` do: the elements of a list in
  any order and without repeats, the members of an object in any order, each element with its type, and each string
  and key with its case. So `[1, 2]` equals `[2, 1]` and `[1, 1]` equals `[1]`, while `{"a": 1}` differs from
  `{"a": "1"}`, and `["X"]` from `["x"]`. A list inside an element or a member compares in order, as `List.equals`
  does. A number inside compares with a number by value, where Java's `Integer` does not equal a `Double`: this is the
  number exception, so `{"a": 1}` equals `{"a": 1.0}` and `[1]` equals `[1.0]`. A number inside never equals a
  string.
- `==` between a list or an object and a string compares the Java text of the structure with the string, ignoring
  case, as legacy does.
- `==` between any other two operands, two strings included, compares their `String.valueOf` texts ignoring case, as
  legacy does: `"5.0"` does not equal `"5"`.
- `<`, `<=`, `>`, and `>=` compare `new BigDecimal(String.valueOf(v))` of each operand, and are false where either side
  is not a number `BigDecimal` reads, such as `Infinity`.
- `MATCH` and `NOT MATCH` test a string against the pattern on the right.

In the record, `ck` is the `String.valueOf` text, `k` is its folded form, the number is the one `new BigDecimal(ck)`
reads, and the key `o` of a list or an object keys each number inside by its value. The record holds no other text of a
number. A string has a number wherever `new BigDecimal` reads it, so generated code compares a number with a string by
that number alone.

### Rules

- **R11** (`translate`). The agent drops the repeats of a list that a GENERAL or FILTERED PIP answers. Two numbers are
  repeats where `==` between two numbers holds for them, and two other elements where they have the same JSON type and
  the same text: `[5, 5.0]` is the one value `5`, `["a", "a"]` the one value `"a"`, and `5` and `"5"` are two values. A
  list left with one value is that value, a number included. The exception is a list with one element, and that element
  not a string, such as `[5]`, `[true]`, `[null]`, or `[{"k": "v"}]`, that is the whole body of the answer or the value
  its jsonPath selects: it stays a list of one value. The result of a comparison that reads one value from such a list
  is a failed value of ADR-0098: under `==`, `!=`, `<`, `<=`, `>`, `>=`, `IS NULL`, and `IS NOT NULL`, on the left of
  `IN`, `NOT IN`, `MATCH`, and `NOT MATCH`, and on the right of `CONTAINS` and `NOT CONTAINS`. So is the result with
  `[null]` on the right of `IN` or `NOT IN`. With `[null]` on the left of `CONTAINS`, `NOT CONTAINS`, `CONTAINS ANY`, or
  `NOT CONTAINS ANY`, the result is a failed value too, also where the right operand is the literal `null`, unless the
  right operand is an attribute that is `null` or, under `CONTAINS ANY` and `NOT CONTAINS ANY`, an empty list. A
  comparison that R14 or ADR-0098 R18 makes false is false with such a list too. Legacy keys a number by its text, so
  `[5, 5.0]` is two values for it. Under `subject.p IS SUBSET '5','v'` legacy denies where the agent allows, and this
  departure allows more under ADR-0097 R5. Under `subject.p == '5' OR …` legacy stops the condition at `==` over two
  values, where the agent compares the value `5`. No golden records a list that repeats an element other than a string,
  such as `[true, true]`. If legacy fails on it as on `[true]`, reading it as one value allows more under ADR-0097 R5
  too.
- **R12** (`translate`). A comparison under `<`, `<=`, `>`, or `>=` is false where either operand is a number or a
  boolean that a GENERAL or FILTERED PIP returned and the other operand is neither a failed value of ADR-0098 nor a key
  of the permission scope for which ADR-0098 R21 makes the result a failed value, and the agent evaluates the rest of
  the condition. The exception is a comparison whose other operand is a list for which R11 makes the result a failed
  value: that result stays a failed value. An attribute of the resource during `check/filter` is not a failed value, so
  the comparison is false there too. Where legacy stops at such a comparison of a number, an ALLOW rule whose condition
  ADR-0098 R1 settles as true without the comparison, such as `resource.amount <= subject.limit OR resource.a == 'y'`
  with `a` equal to `y`, allows a resource that legacy denies, and this departure allows more under ADR-0097 R5. No
  golden records whether legacy ends only the rule there or fails the whole decision. If it fails the decision, the
  agent also allows a resource that the rest of the policies allow without that rule, whatever the effect of the rule,
  and legacy denies it: the departure allows more there too. No golden records what legacy does at a boolean that a
  jsonPath selected, or at a value that a FILTERED PIP returned. Where legacy stops there, the departure allows more in
  the same cases as for a number of a GENERAL PIP.
- **R13** (`translate`). A **crowded list** holds elements that are written differently and can all equal one value
  under this record, such as the numbers `"1"`, `"1.0"`, and `"01"` written as strings, or a list and a string with the
  same text, so many of them that looking that value up among the elements takes more steps than the agent's limit
  allows. A repeated element counts once, and so do two strings that differ only in case. The agent refuses a crowded
  list on the left of `IS SUBSET` or `IS NOT SUBSET` where the value on the right can change while the list stays the
  same. A value can change with the item of a bulk request, with the operation, and with the pass of the permission
  scope; the operands of the condition decide it, not the number of items, operations, or passes that a request has. The
  refusal depends on where the list comes from:
  1. a list that the request carries, in its body, its token, or its headers, fails the request with 400 and a message
     that starts with the operand and names the elements that equal one value;
  2. a list that a pass of the permission scope holds is a source failure of the permission scope service, as
     ADR-0098 R20 states;
  3. a list that another source returns, that the tenant's MAPPING tables grant as the subject's permissions, or that
     the `defaultValue` of a HEADER or TOKEN PIP gives is a failed value of ADR-0098 (item 9 of its unknown values).
     Where the call of the source depends on the resource, the value of that call alone is failed.

  The agent compares a crowded list in every other place: on the right of the operator, under another operator, and with
  a value that is the same wherever the list is the same. Legacy evaluates a crowded list everywhere.
- **R14** (`translate`). An **absent attribute** is an attribute of the resource for whose path the evaluator of
  ADR-0082 finds nothing, such as a key that its object does not hold, an index past the end of its list, a key under a
  list, a string, a number, or `null`, or `.min()` over an empty list. An attribute that is `null` is not absent, and
  neither is the empty list that a path which can select several values gives, such as one with a filter, a wildcard, a
  slice, or `..key`, where the list or the object that it selects from exists. A comparison over an absent attribute is
  false under every operator other than `IS NULL`, the negated operators such as `!=` and `NOT IN` included, and the
  agent evaluates the rest of the condition or of the target. `IS NULL` over an absent attribute is true. The right side
  of `MATCH` and `NOT MATCH` is the text of a pattern, so an attribute written there is never absent. A comparison over
  an absent attribute is false on whichever side the attribute stands, and also where the other operand is a failed
  value of ADR-0098, a list for which R11 would make the result a failed value, or a key of the permission scope for
  which ADR-0098 R21 would. During `check/filter` an attribute of the resource is an unknown value of ADR-0098, not an
  absent attribute. Where legacy ends the rule at the comparison, or does not apply the node whose target holds it, an
  ALLOW rule whose condition holds without the comparison, such as one with the condition
  `resource.x == 'v' OR resource.a == 'y'` for a resource with `a` equal to `y` and no `x`, allows a resource that
  legacy denies. A rule, a policy, or a policy set whose target holds without the comparison can do so too. Where legacy
  fails the whole decision at the comparison, as it does at `resource.x IN subject.p` and `subject.p == resource.x` with
  a failed `subject.p`, at `resource.x IN subject.permissionScope.region` outside an `iterate`, and at
  `subject.p < resource.x` with the PIP body `[null]`, the agent also allows a resource that the rest of the policies
  allow without that rule, whatever the effect of the rule. All these departures allow more under ADR-0097 R5.
- **R15** (`translate`). A comparison under `MATCH` or `NOT MATCH` is false where its left operand is not a string, such
  as a number, a boolean, `null`, a list, or an object, and the agent evaluates the rest of the condition or of the
  target. The exception is a number whose value under this record is `Infinity` or `-Infinity`, such as `1e400`: `MATCH`
  and `NOT MATCH` test that text, as in legacy, and O3 asks whether they should. An integer is its digits however long
  it is, so the comparison over it is false. A comparison whose left operand is a failed value of ADR-0098, or whose
  result R11 or ADR-0098 R21 makes a failed value, stays one. During `check/filter` an attribute of the resource is an
  unknown value of ADR-0098, so the comparison over it is unknown. Where legacy ends the rule at the comparison, or does
  not apply the node whose target holds it, an ALLOW rule whose condition holds without the comparison, such as one with
  the condition `resource.x MATCH v* OR resource.a == 'y'` for a resource with `x` equal to the number `5` and `a` equal
  to `y`, allows a resource that legacy denies. A rule, a policy, or a policy set whose target holds without the
  comparison can do so too. No golden records `MATCH` or `NOT MATCH` over a number or a boolean that a jsonPath of a
  GENERAL PIP selected or that a FILTERED PIP returned. If legacy fails the whole decision there, the agent also allows
  a resource that the rest of the policies allow without that rule, whatever the effect of the rule. These departures
  allow more under ADR-0097 R5.

### Justification

- One reading per source, with operators defined over it, leaves no special case per operator other than those of R11,
  R12, R14, and R15. The overflow case needs a rule only for `MATCH` (R15). For the order operators, and for `==` with a
  string, it needs none, because `Infinity` is a text `BigDecimal` refuses, and the key and the number of one record
  cannot disagree. The definition of `==` between two numbers names two equal infinities.
- Legacy stops at a number that a jsonPath of a GENERAL PIP selected under the order operators, so whether an `OR`
  allows depends on which operand legacy reads first. ADR-0097 R3 does not let the agent reproduce that point. A false
  comparison gives the recorded answer of an ALLOW rule that the comparison alone decides, and legacy does not stop at a
  whole body `true` either. Comparing by value would open access that legacy never gave, such as `500 <= 1000` with the
  limit from a PIP. The owner chose a false comparison on 2026-11-29 over a failed value of ADR-0098, which would make a
  DENY rule over the comparison alone deny, where legacy does not apply it if it ends only the rule. With a failed value
  on the other side, the comparison stays unknown, so ADR-0098 R11 still denies through the failed source (R12).
- Whether an `OR` over an absent attribute allows depends in legacy on which operand it reads first, and ADR-0097 R3
  does not let the agent reproduce that point. The owner decided on 2026-09-22 that a comparison over an absent
  attribute is false. A negated operator is false too, because legacy does not apply a rule whose only comparison is
  `resource.x != 'v'` over an absent `x`, and reading it as true would grant access through a rule that legacy ends. The
  owner decided on 2026-12-26 that the comparison is false beside a failed operand too, in any order: it would be false
  for every value of the other operand, so the failure does not change its result, as in `false AND unknown` (R14).
- Whether an `OR` over `MATCH` allows depends in legacy on the order of its operands too, where the left operand of
  `MATCH` is not a string. The owner decided on 2026-12-26 that `MATCH` and `NOT MATCH` are both false there. If
  `NOT MATCH` were the opposite of `MATCH`, an ALLOW rule whose only comparison is `resource.x NOT MATCH secret*` would
  allow a resource with `x` equal to `5`, which legacy denies (R15).
- Two numbers compared by value match what a policy author writes. JSON serializers differ on whether 5 prints as `5`
  or `5.0`, and a decision should not change with the serializer.
- A string compared with a number by value makes `==` agree with `<` and `>`, which read the string as a number
  already. Reading a string as a number gives one value, where printing a number gives one of several texts. SQL
  databases and JavaScript's `==` also convert the string to a number in this comparison. A value a HEADER PIP
  returns is always a string, and it now compares with a number literal by value.
- Comparing two strings by value was rejected: `"007"` would equal `"7"`, and identifiers are strings. Two numeric
  strings therefore keep the legacy gap where `"5.0" <= "5"` and `"5.0" >= "5"` hold and `"5.0" == "5"` does not.
- Falling back to text for a string `new BigDecimal` refuses was rejected. It differs from the strict rule only for
  `1e400 == 'Infinity'`, which holds in legacy because `Double.toString` prints an overflow as `Infinity`.
- A request and the answers of sources are untrusted input, so the cost of evaluating them has to stay linear in their
  size. `IS SUBSET` looks for each element of the left list on the right. Where one list on the left meets many values,
  each of them short, the agent looks the elements of each value up in the list instead, and equal elements written in
  many ways make one lookup visit each spelling: the cost would be the number of spellings times the number of values.
  A single comparison, a list on the right, and the other operators have no such product. A list whose equal elements
  are written the same way is not crowded, so a client that writes each value in one way never gets the 400 (R13).
- A list whose repeats differ only in how a number is written holds one value for a policy author, and keying the
  repeats by value keeps a serializer that prints `5` as `5.0` from changing the decision. The owner chose that key
  (R11).
- Reading only ASCII digits in a string was rejected. `new BigDecimal` reads digits of any script, and a second reader
  for `==` would let it disagree with `<` on such a string.
- Repeating legacy exactly was rejected: `5.50` against `5.5` and `5` against `5.0` would then depend on formatting.
- Reading only the literals as a `Double` was rejected. It makes `5.50` equal `5.5` and keeps `5` unequal to `5.0`,
  which depends on formatting just the same.
- Reading every number from the document's text exactly was rejected: it makes `1e400 > 5` true and
  `1e400 == 'Infinity'` false, and the goldens pin both the other way.

## Consequences

- A request whose resource holds a crowded list gets 400 where a condition compares that list by `IS SUBSET` with the
  operation or with the permission scope. Legacy evaluates such a request (R13).
- These pairs are equal: `5.50` and `5.5`, `5`, `5.0`, and `5e0`, `05` and `5` in a list literal, `"5.0"` and `5`,
  `{"a": 1}` and `{"a": 1.0}`, `[1]` and `[1.0]`, `[1, 2]` and `[2, 1]`, `[1, 1]` and `[1]`, and `0.0` and `-0.0`.
- These pairs differ: `{"a": 1}` and `{"a": "1"}`, and `["X"]` and `["x"]`, because a list or an object compares each
  element with its type and case; `{"a": [1, 2]}` and `{"a": [2, 1]}`, because a list inside a member compares in
  order; `"5.0"` and `"5"`; and `1e400` and `"Infinity"`.
- `==` is not transitive. `"5.0"` equals `5` and `5` equals `"5.00"`, but `"5.0"` does not equal `"5.00"`, because two
  strings compare by text. `[5]` equals `[5.0]` and `[5.0]` equals the string `"[5.0]"`, but `[5]` does not, because a
  list compares with a string by its Java text. Likewise `[1, 1]` equals `[1]` and `[1]` equals `"[1]"`, but `[1, 1]`
  does not equal `"[1]"`. Code that groups operands by equality, such as a rule index, cannot treat `==` as an
  equivalence.
- A string equals a number wherever `new BigDecimal` reads it as the same value, so `"+5"` and `"٥"` equal `5`, where
  legacy compares the texts. A string keeps every digit it holds while a number from a document is a `Double`, so
  `"0.300000000000000010"` does not equal the number `0.300000000000000010`, which is `0.3`.
- A number that is not written as an integer and has more digits than a `Double` holds is the `Double` under every
  operator: `0.300000000000000010` equals `0.3` and is not greater than it, and `1e-400` is `0`.
- A number whose value is `Infinity` or `-Infinity`, such as `1e400`, prints as that text, which `BigDecimal` refuses.
  It orders against nothing, and equals another such number of the same sign.
- The agent gives a different answer from legacy wherever a golden compares a number with a number or a string of
  another spelling. A replay of the executable specification counts 64 such answers. Two numbers account for 35, among
  them `c1-number-literal/float`, `vn2-*`, `vm-*-decimal-integral`, and the `sp44` and `sp46` trailing-zero and
  leading-zero cases. A number and a string account for 27, among them `vm-*-decimal-string`, `vt1-*`,
  `x16-decimal-text-*`, and the `sp46` HEADER and GENERAL string cases. `r28reach-num-infinity-text` and
  `r28reach-num-negative-infinity-text` account for the last 2. The parity suite has to record them as accepted
  divergences.
- A number that a GENERAL or FILTERED PIP returned gets a different answer under `<`, `<=`, `>`, and `>=` wherever the
  rest of the condition decides the rule (R12). A DENY rule whose condition is the comparison alone does not apply. With
  `a` equal to `y`, the DENY rule `resource.amount <= subject.limit OR resource.a == 'y'` applies, where legacy stops at
  the comparison, and the ALLOW rule with that condition allows, where legacy denies. The parity cases
  `nv-number-amount-at-most-the-pip` and `nv-number-pip-at-least-the-amount` record the legacy answer for a GENERAL PIP.
  A whole body `true` gets the legacy answer, and no golden records the legacy answer for a boolean that a jsonPath
  selected.
- A rule that compares an absent attribute gets a different answer wherever the rest of its condition or target holds
  (R14). With `a` equal to `y` and no `x`, the ALLOW rule `resource.x == 'v' OR resource.a == 'y'` allows, where legacy
  denies (`s10-absent-or-true`), and the DENY rule with that condition applies, where legacy ends it. With a failed
  `subject.p`, the DENY rule `resource.x IN subject.p` does not apply to a resource with no `x`, so an ALLOW rule beside
  it can allow, where legacy denies (`pt44-rf-absent-in-failed-deny`).
- A rule with `MATCH` or `NOT MATCH` over an operand that is not a string gets a different answer wherever the rest of
  its condition or target holds (R15). With `x` equal to `5` and `a` equal to `y`, the ALLOW rule
  `resource.x MATCH v* OR resource.a == 'y'` allows, where legacy denies (`vm-match-or`), and the DENY rule with that
  condition applies, where legacy ends it.
- The rule that a list of the subject or of a PIP compares without order or repeats follows the reading of a resource
  attribute, not a golden. A golden that shows legacy comparing such a list in order revises that rule.
- The Java text of a list that a structure compares with a string keeps the document's order and repeats, where the
  text of a `HashSet` follows its hash order and drops repeats. The agent does not reproduce that text: `[2, 1]`
  equals `"[2, 1]"` and `[1, 1]` equals `"[1, 1]"`, where legacy prints `[1, 2]` and `[1]`. The parity suite has to
  record a golden that depends on that text as an accepted divergence.

## Open points

- **O1.** What the agent does with a number or a boolean that a jsonPath of a GENERAL PIP selected or that a FILTERED
  PIP returned, under `==` or `!=` with a string and under `IS NOT NULL`. Legacy stops at a selected number under `==`
  and `IS NOT NULL` as well as under the order operators (`nv-number-pip-equals-the-string`,
  `nv-number-pip-is-not-null`). Under `!=` it denies for a number and for a boolean, also beside an ALLOW rule that
  holds (`non-string-pip-beside-allow-permit-unless-deny` and `non-string-pip-beside-allow-deny-overrides`, requests
  `number-allow-beside-allow` and `boolean-allow-beside-allow`). No golden records a FILTERED PIP there. The answers
  under consideration for these three operators: compare the value, as the operators of the Decision state, which allows
  more than legacy; make the result a failed value under ADR-0098 item 8; or make it false, as R12 does for the order
  operators, which also allows more, because another operand or another ALLOW rule can then allow the resource. The
  owner of the policy decision code (`vlsi`) decides. No golden compares a whole PIP body that is a number with a number
  under the order operators; R12 makes that comparison false. The point affects R12 and ADR-0098 item 8.
- **O3.** Whether `MATCH` and `NOT MATCH` over a number whose value is `Infinity` or `-Infinity`, such as `1e400`, test
  its text, as R15 states and legacy does (`ol69-match-infinity`, `ol69-match-infinity-deny`), or are false, as over any
  other number. If they are false, the DENY rule `resource.x MATCH Inf.*` does not apply to `1e400`, and the agent
  allows a resource that legacy denies although no other operand makes a condition true. The owner of the policy
  decision code (`vlsi`) decides. The point affects R15.
