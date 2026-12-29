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

- [authz-agent-ADR-0082: Evaluate jsonPath with our own Go package instead of a third-party library](20261023-authz-agent-adr-0082-own-jsonpath-evaluator.md)
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md)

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
  golden compares two lists where one comes from the subject, or two objects where one comes from the subject or from a
  PIP.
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
- A comparison that reads one value from a HEADER or GENERAL PIP ends the rule where the PIP gives more than one value,
  a negated operator, `IS NULL`, and `IS NOT NULL` included. With the header `v,w` or the body `["v", "w"]`,
  `subject.p != 5 OR resource.a == 'y'` denies a resource with `a` equal to `y` (`h16-ne-014`, `g17-ne-002`;
  `h16-is-null-028`, `h16-is-not-null-032`, `g17-is-null-012`, and `g17-is-not-null-016` for the two operators), and
  `resource.y == subject.p OR resource.a == 'y'` denies it even where `y` is the list `["v", "w"]` (`h17-eq-001`). A
  DENY rule whose condition is the comparison alone does not apply (`q17-header-list-eq-in-a-deny-rule`,
  `q18-general-list-equals-in-a-deny-rule`), so only the rule ends. A repeated value counts once: `subject.p == 'v'`
  holds for the header `v,v` (`r29doc-header-repeated-value`) and the body `["v", "v"]`
  (`r29doc-general-repeated-value`). A claim that is a list of one string compares as that string (`sl-claim-equals`).
  The source code of legacy reads the values of every type of PIP, FILTERED and TOKEN included, by the same path and
  ends the rule at several values. It reads the left operand of `==` first, so with a failed `subject.q`,
  `subject.p == subject.q` ends only the rule, while `subject.q == subject.p` fails the whole decision.
- The literal `null` in a condition reads the attribute of the resource named `null` (`s16-null-key-on-the-right`,
  `s16-null-key-on-the-left`, `c20-020849`). Where the resource has no such attribute, a comparison with the literal
  ends the rule under every operator other than `IS NULL` and `IS NOT NULL`, also where the other operand is `null` or
  is itself absent: `resource.x == null OR resource.a == 'y'` and the same condition with `!=` deny a resource with `a`
  equal to `y` (`v17-eq-016`, `v17-ne-017`), and so does `null == 'v' OR resource.a == 'y'` (`lr-null-literal-equals`).
  A DENY rule with such a comparison does not apply (`dead-form-in-a-deny-rule`). `null IS NULL` is true there, and
  `null IS NOT NULL` is false without ending the rule (`dn-is-null-over-the-null-literal`,
  `dn-is-not-null-over-the-null-literal`). With a failed `subject.p`, a DENY rule with the condition `subject.p == null`
  denies, so legacy fails the whole decision (`q19-failing-equals-bare-null-in-a-deny-rule`). Where the resource has
  that attribute, legacy compares its value. With the value `null`, `null IS NOT EMPTY` is true (`c20-010995`). With the
  value `null` or `[]`, `null != 5` is inferred to be true, so a DENY rule with that condition applies. On the right of
  `MATCH` and `NOT MATCH`, `null` is the text of a pattern and not the literal: `subject.p NOT MATCH null` holds for the
  header `v` (`k19-004`).
- Legacy stops the condition at some comparisons over a number or a boolean that a GENERAL PIP returned, where the same
  number or boolean of a resource attribute lets it go on. It stops under `<=`, `>=`, `==` with a string, and
  `IS NOT NULL` at a number that a jsonPath selected: `resource.amount <= subject.limit OR resource.a == 'y'` denies,
  while `resource.a == 'y' OR resource.amount <= subject.limit` allows the same resource
  (`nv-number-amount-at-most-the-pip`, `nv-number-pip-at-least-the-amount`, `nv-number-pip-equals-the-string`,
  `nv-number-pip-is-not-null`, each with its `-control` case). In these cases the comparison stands in the only ALLOW
  rule, so none of them shows whether legacy ends only the rule there or fails the whole decision. Under `!=` with a
  string, a selected number and a selected boolean each deny the resource even beside an ALLOW rule whose condition is
  `true` (`non-string-pip-beside-allow-permit-unless-deny` and `non-string-pip-beside-allow-deny-overrides`, requests
  `number-allow-beside-allow` and `boolean-allow-beside-allow`), so there legacy fails the whole decision. No golden
  records a selected number or boolean under another operator, or a selected boolean under any operator but `!=`.
- A number or a boolean that is the whole body of the answer of a GENERAL PIP does not stop the condition on the right
  of an order operator (`z26-g-002`, `z26-g-012`), of `==`, or of `!=` (`z26-g-009`, `z26-g-028`), or under `IN` and
  `NOT IN` (`g21-num-in-in-an-allow-rule`, `op58-scalar-body-not-in`), `CONTAINS` and `NOT CONTAINS`
  (`g21-num-contains-in-an-allow-rule`, `z26-g-065`), or `IS SUBSET` and `IS NOT SUBSET` (`q18-five-body-is-subset`,
  `q19-five-body-is-not-subset`). Under `IN`, `CONTAINS`, `CONTAINS ANY`, and `IS SUBSET` it matches nothing, not even
  its own text: with the body `5`, `subject.p IN '5','x'`, `subject.p CONTAINS '5'`, `subject.p CONTAINS ANY '5','x'`,
  and `subject.p IS SUBSET resource.x` with an `x` of `["5"]` are false (`g21-num-in-in-an-allow-rule`,
  `g21-num-contains-in-an-allow-rule`, `g21-num-contains-any-in-an-allow-rule`, `q18-five-body-is-subset`), and so is
  `resource.x CONTAINS subject.p` with that `x` (`q19-five-body-on-the-right-of-contains`). `NOT IN`, `NOT CONTAINS`,
  and `IS NOT SUBSET` are true there (`op58-scalar-body-not-in`, `op58-scalar-body-not-in-deny`,
  `g21-num-not-contains-in-an-allow-rule`, `q19-five-body-is-not-subset`). The number `5` of a resource attribute
  matches `'5'` under these operators (`v16-contains-101`, `v16-not-contains-017`, `v17-is-subset-038`,
  `v17-is-not-subset-041`). No golden shows how legacy compares such a body with a number under an order operator, or
  with an equal value under `==` or `!=`. Legacy does stop at such a body on the right of `CONTAINS ANY` and
  `NOT CONTAINS ANY` (`z26-g-066`, `z26-g-064`, `z26-g-072`, `z26-g-070`), where it fails the whole decision under
  `NOT CONTAINS ANY`: a DENY rule whose only condition is `resource.items[0].x NOT CONTAINS ANY subject.p`, with `5` on
  both sides, denies the resource (`x19-r17-residual-030-in-a-deny-rule`). It fails the whole decision under `IS EMPTY`
  at the bodies `5` and `true` (`o21-c20-008383`, `c21-010223`), and it stops at the body `5` under `IS NULL`
  (`c20-030476`), at the body `true` under `IS NOT EMPTY` (`c20-006775`), and on the left of `NOT MATCH` (`z26-g-016`).
  The number 5 of a resource attribute on the right of `CONTAINS ANY` does not stop the condition
  (`v16-contains-any-121`), and `IS NOT EMPTY` over a number or a boolean of a resource attribute is true
  (`vm-is-not-empty-alone`). The legacy code reads the answer of a FILTERED PIP by the same path as the answer of a
  GENERAL PIP, but no golden records a number or a boolean of a FILTERED PIP.

These goldens are consistent with one assumption: legacy reads the request with Jackson in its default configuration, an
integer as `Integer`, `Long`, or `BigInteger` and any other number as `Double`, and each operator works on that object:
on its `String.valueOf` text, except `==` between two lists or two objects, and except a number, a boolean, or a list of
one element other than a string that a GENERAL PIP returned. Two goldens tell this reading apart from one that orders
numbers by the document's text: `0.300000000000000010 > 0.3` and `1e-400 > 0` are both false (`on67-rel-gt-near`,
`on67-rel-gt-underflow`).

Comparing a number by text makes equality depend on how a client formats its JSON. `5.50` does not equal `5.5`,
`5.0` does not equal `5`, `"5.0"` does not equal `5`, and `{"a": 1}` does not equal `{"a": 1.0}` under `Map.equals`. A
number prints in many forms (`5`, `5.0`, `5.00`), while a string that holds a number reads as one value.

## Decision

We will read every operand once into the Java value legacy holds, and define every operator over that value. There are
eight exceptions. We will compare a number with a number or a string by value, where legacy compares their texts. A
number or a boolean that a GENERAL, FILTERED, or TOKEN PIP gives compares as the same number or boolean of a resource
attribute, where legacy denies at some of these comparisons and finds no match at others. A comparison over an attribute
that the resource does not hold, or over a key of the permission scope that the grant does not hold, is false, and so
are `MATCH` and `NOT MATCH` over an operand that is not a string, a comparison that reads one value from a PIP that
gives several, or, on the right of `CONTAINS` and `NOT CONTAINS`, from a multi-valued subject attribute that holds
several, and a comparison with the literal `null` where the resource has no attribute of that name or that attribute is
`null` or an empty list. An operator that looks a value up in a list finds no match at a `null` element, where legacy
denies at most such comparisons. A comparison that reads one value from a list that a GENERAL, FILTERED, or TOKEN PIP
gives, and whose only element is not a string, is a failed value.

The value of an operand:

- a number from a document is its digits when it is an integer and its `Double` otherwise, so `1e-400` is `0.0` and
  `1e400` is `Infinity`;
- a number literal of a condition is a `BigDecimal`, and an element of a list literal is the number its text reads as;
- a list read from a document is the set of its elements, and a list inside an element or a member stays a list. The
  agent reads a list of the subject or of a PIP the same way as a list of the resource. R11 and R16 state the exceptions
  for a list of a PIP, and R16 states one for a multi-valued subject attribute. A list of a HEADER PIP that holds one
  string, repeated or not, is that string;
- a string or an object that is the whole body of the answer of a GENERAL or FILTERED PIP is `null`, as if the body were
  `null`. Legacy reads such a body of a GENERAL PIP so (`ok-general-string-equals`, `ok-general-string-is-null`,
  `q15-an-object-body-equals`, `q15-an-object-body-is-null`), and by its source code that of a FILTERED PIP too;
- any other string, a boolean, and any other object are themselves;
- the literal `null` is the value of the attribute of the resource named `null`, as in legacy.

The operators, where R11, R14, R15, R16, R17, R18, or R19 does not decide the comparison:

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
  legacy does: `"5.0"` does not equal `"5"`. The exception is an operand that is `null`: it equals no other operand,
  neither another `null` (`q17-null-on-both-sides-eq`, `q17-null-on-both-sides-ne`) nor the string `'null'`, for which
  the source code of legacy gives the same, and `!=` is true there.
- `<`, `<=`, `>`, and `>=` compare `new BigDecimal(String.valueOf(v))` of each operand, and are false where either side
  is not a number `BigDecimal` reads, such as `Infinity`.
- `MATCH` and `NOT MATCH` test a string against the pattern on the right.

In the record, `ck` is the `String.valueOf` text, `k` is its folded form, the number is the one `new BigDecimal(ck)`
reads, and the key `o` of a list or an object keys each number inside by its value. The record holds no other text of a
number. A string has a number wherever `new BigDecimal` reads it, so generated code compares a number with a string by
that number alone.

### Terms

- **Multi-valued subject attribute**: `subject.roles`, `subject.scopes`, `subject.permissions`, or
  `subject.entitledResources.of(...).as(...)`.

### Rules

- **R11** (`translate`). The agent drops the repeats of a list that a GENERAL, FILTERED, or TOKEN PIP gives. Two numbers
  are repeats where `==` between two numbers holds for them, and two other elements where they have the same JSON type
  and the same text: `[5, 5.0]` is the one value `5`, `["a", "a"]` the one value `"a"`, and `5` and `"5"` are two
  values. A list left with one value is that value, a number included. The exception is a list with one element, and
  that element not a string, such as `[5]`, `[true]`, `[null]`, or `[{"k": "v"}]`, that is the whole body of the answer,
  the value its jsonPath selects, or the value of the claim: it stays a list of one value. A list that holds only `null`
  elements, such as `[null, null]`, is `[null]` and stays a list too. The result of a comparison that reads one value
  from such a list is a failed value of ADR-0098: under `==`, `!=`, `<`, `<=`, `>`, `>=`, `IS NULL`, and `IS NOT NULL`,
  on the left of `IN`, `NOT IN`, `MATCH`, and `NOT MATCH`, and on the right of `CONTAINS` and `NOT CONTAINS`. A
  comparison that ADR-0083 R14, ADR-0083 R16, ADR-0083 R18, ADR-0098 R18, ADR-0098 R27, or, in a target, ADR-0098 R21
  makes false is false with such a list too. Legacy keys a number by its text, so `[5, 5.0]` is two values for it. With
  that body, `subject.p IS SUBSET '5','v'` is false in legacy (`id44-pip-set-key-1-or`, `id44-pip-set-key-1-deny`) and
  true in the agent, and this departure allows more under ADR-0097 R5. Under `subject.p == '5' OR …` legacy stops the
  condition at `==` over two values, where the agent compares the value `5`. If legacy fails on `[true, true]` as on
  `[true]`, reading it as one value allows more under ADR-0097 R5 too.
- **R12** (`translate`). The agent compares a number or a boolean that a GENERAL, FILTERED, or TOKEN PIP gives, as the
  whole body of the answer, as the value that its jsonPath selects, or as the value of the claim, under every operator
  as it compares the same number or boolean of a resource attribute. With the number `1000` from the PIP,
  `subject.p == '1000'`, `subject.p IS NOT NULL`, and `resource.amount <= subject.p` for an `amount` of `500` are true,
  and `subject.p NOT IN '1000','x'` and `subject.p MATCH 1*` are false (R15 for `MATCH`). A result that is a failed
  value because of the other operand, under ADR-0083 R11, ADR-0098 R21, or item 8 of the unknown values of ADR-0098,
  stays one. Legacy denies at some of these comparisons, so the agent can allow a resource that legacy denies, and this
  departure allows more under ADR-0097 R5: an ALLOW rule can hold through the comparison or through another operand of
  an `OR`, and where legacy fails the whole decision, the rest of the policies can allow the resource whatever the
  comparison gives. Legacy also finds no match for a whole body that is a number or a boolean where the agent finds one,
  under `IN`, `NOT IN`, `CONTAINS`, `NOT CONTAINS`, `CONTAINS ANY`, `IS SUBSET`, and `IS NOT SUBSET`. With the body `5`,
  the ALLOW rule `subject.p IN '5','x'` applies in the agent and not in legacy (`g21-num-in-in-an-allow-rule`), and the
  DENY rule `subject.p NOT IN '5','b'` applies in legacy and not in the agent (`op58-scalar-body-not-in-deny`), so both
  allow more. The goldens record the denial of legacy at a number that a jsonPath selected under `<=`, `>=`, `==`, and
  `IS NOT NULL` (`nv-number-*`, `general-pip-dict`), at a number and a boolean that a jsonPath selected under `!=`
  (`non-string-pip-beside-allow-permit-unless-deny`, `non-string-pip-beside-allow-deny-overrides`), and at a whole body
  that is a number or a boolean on the right of `CONTAINS ANY` and `NOT CONTAINS ANY` (`z26-g-066`, `z26-g-064`,
  `z26-g-072`, `z26-g-070`), at the number `5` under `IS NULL` and `IS EMPTY` (`c20-030476`, `o21-c20-008383`), and at
  the boolean `true` under `IS EMPTY` and `IS NOT EMPTY` (`c21-010223`, `c20-006775`). Where legacy denies or finds no
  match for a number or a boolean that a jsonPath selected under another operator, or that a FILTERED or TOKEN PIP
  gives, the departure allows more there too.
- **R13** (`translate`). A **crowded list** holds elements that are written differently and can all equal one value
  under this record, such as the numbers `"1"`, `"1.0"`, and `"01"` written as strings, or a list and a string with the
  same text, so many of them that looking that value up among the elements takes more steps than the agent's limit
  allows. A repeated element counts once, and so do two strings that differ only in case. The agent refuses a crowded
  list on the left of `IS SUBSET` or `IS NOT SUBSET` where the value on the right can change while the list stays the
  same. A value can change with the item of a bulk request, with the operation, and with the pass of the permission
  scope; the operands of the condition decide it, not the number of items, operations, or passes that a request has. The
  refusal depends on where the list comes from:
  1. a list that the request carries, in its body, its token, or its headers, fails a request that reads it, as
     ADR-0098 R22 defines it, with 400 and a message that starts with the operand and names the elements that equal one
     value;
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
  slice, or `..key`, where the list or the object that it selects from exists. The literal `null` is not an absent
  attribute, whatever the resource holds: ADR-0083 R17 decides a comparison with it. A comparison over an absent
  attribute is false under every operator other than `IS NULL`, the negated operators such as `!=` and `NOT IN`
  included, and the agent evaluates the rest of the condition or of the target. `IS NULL` over an absent attribute is
  true. The right side of `MATCH` and `NOT MATCH` is the text of a pattern, so an attribute written there is never
  absent. A comparison over an absent attribute is false on whichever side the attribute stands, and also where the
  other operand is a failed value of ADR-0098, a list for which ADR-0083 R11 would make the result a failed value, or a
  key of the permission scope for which ADR-0098 R21 would. During `check/filter` an attribute of the resource is an
  unknown value of ADR-0098, not an absent attribute. Where legacy ends the rule at the comparison, or does not apply
  the node whose target holds it, an ALLOW rule whose condition holds without the comparison, such as one with the
  condition `resource.x == 'v' OR resource.a == 'y'` for a resource with `a` equal to `y` and no `x`, allows a resource
  that legacy denies. A rule, a policy, or a policy set whose target holds without the comparison can do so too. Where
  legacy fails the whole decision at the comparison, as it does at `resource.x IN subject.p` and
  `subject.p == resource.x` with a failed `subject.p`, at `resource.x IN subject.permissionScope.region` outside an
  `iterate`, and at `subject.p < resource.x` with the PIP body `[null]`, the agent also allows a resource that the rest
  of the policies allow without that rule, whatever the effect of the rule. All these departures allow more under
  ADR-0097 R5.
- **R15** (`translate`). A comparison under `MATCH` or `NOT MATCH` is false where its left operand is not a string, such
  as a number, a boolean, `null`, a list, or an object, whichever source it comes from, and the agent evaluates the rest
  of the condition or of the target. A number is not a string whatever its value prints as, so both are false over
  `1e400`, whose text is `Infinity`. A comparison whose left operand is a failed value of ADR-0098, or whose result
  ADR-0083 R11 or ADR-0098 R21 makes a failed value, stays one. Where a PIP on the left failed, legacy ends only the
  rule (`r13-failing-pip-in-a-deny-rule-match`, `r13-failing-pip-in-a-deny-rule-not-match`), so there the agent denies
  the resource, where legacy leaves it to the other rules. During `check/filter` an attribute of the resource is an
  unknown value of ADR-0098, so the comparison over it is unknown. Where legacy ends the rule at the comparison, or does
  not apply the node whose target holds it, an ALLOW rule whose condition holds without the comparison, such as one with
  the condition `resource.x MATCH v* OR resource.a == 'y'` for a resource with `x` equal to the number `5` and `a` equal
  to `y`, allows a resource that legacy denies. A rule, a policy, or a policy set whose target holds without the
  comparison can do so too. Legacy tests the text of a number whose value is `Infinity` or `-Infinity`, so there a DENY
  rule with the condition `resource.x MATCH Inf.*` applies to an `x` of `1e400` (`ol69-match-infinity-deny`). In the
  agent that rule does not apply, and an ALLOW rule beside it can allow the resource. If legacy fails the whole decision
  for `MATCH` or `NOT MATCH` over a number or a boolean that a jsonPath of a GENERAL PIP selected or that a FILTERED PIP
  returned, the agent also allows a resource that the rest of the policies allow without that rule, whatever the effect
  of the rule. These departures allow more under ADR-0097 R5.
- **R16** (`translate`). A HEADER, GENERAL, FILTERED, or TOKEN PIP has **several values** where two or more elements of
  the list that it gives are left after the repeats, as ADR-0083 R11 defines them, are dropped, such as the header
  `v,w`. An answer that repeats one list, such as `[["x", "y"], ["x", "y"]]`, has one value, that list. A list that is
  itself a failed value of ADR-0098, such as one over a limit of ADR-0098 R20, the `subject.permissions` of a tenant
  without a MAPPING PIP, or the entitlements of a `USER` after a source failure, does not count as several values. A
  comparison that reads one value from a PIP with several values, under the operators and on the sides that ADR-0083 R11
  names for reading one value, is false, and the agent evaluates the rest of the condition or of the target. The negated
  operators, `IS NULL`, and `IS NOT NULL` are false too: for `v,w`, both `subject.p == 'v'` and `subject.p != 'v'` are
  false. On the right of `CONTAINS` and `NOT CONTAINS`, the agent reads every multi-valued subject attribute in the same
  way, after it drops the repeats. Where such an attribute has one value, the agent reads that value itself: where `r1`
  is the only role, `resource.tags CONTAINS subject.roles` is true for the `tags` `["r1"]`, and `NOT CONTAINS` is false.
  With two or more values both operators are false: `resource.tags NOT CONTAINS subject.roles` is false for the roles
  `r1` and `r2`. This rule changes nothing for an empty list, for a subject without roles, as ADR-0098 defines it, or
  for the entitlements of a subject of the type `SERVICE` or `ANONYMOUS`, whose comparisons ADR-0098 R18 decides. These
  answers are an inference, because the grammar of legacy accepts no such condition. The goldens record that for the
  roles and the scopes (`ok-subject-roles-contains-on-the-right`, `ok-subject-roles-not-contains-on-the-right`,
  `ok-subject-scopes-contains-on-the-right`, `ok-subject-scopes-not-contains-on-the-right`), and the grammar treats the
  permissions and the entitlements as it treats them. A comparison that this rule makes false because of several values,
  of a PIP or of a multi-valued subject attribute, is false whatever its other operand is, also a failed value of
  ADR-0098, a list for which ADR-0083 R11 would make the result a failed value, a key of the permission scope for which
  ADR-0098 R21 would, or an attribute of the resource during `check/filter`. In every other place the operator reads the
  list as a list. Where legacy ends the rule at the comparison, or does not apply the node whose target holds it, an
  ALLOW rule whose condition holds without the comparison, such as `subject.p != 5 OR resource.a == 'y'` for `v,w` and
  `a` equal to `y`, allows a resource that legacy denies. A rule, a policy, or a policy set whose target holds without
  the comparison can do so too. Where legacy fails the whole decision, as it does at `subject.q == subject.p` with a
  failed `subject.q`, the agent also allows a resource that the rest of the policies allow without that rule, whatever
  the effect of the rule: a DENY rule with that condition does not apply, so `PERMIT_UNLESS_DENY` allows. These
  departures allow more under ADR-0097 R5.
- **R17** (`translate`). Where the resource has no attribute named `null`, or that attribute is `null` or an empty list,
  a comparison with the literal `null` on either side is false, the negated operators such as `!=` and `NOT IN`
  included, and the agent evaluates the rest of the condition or of the target, subject to the exceptions below.
  `null IS NULL` is true in all three cases. Of the three, `null IS EMPTY` is true only for the empty list, and
  `null IS NOT EMPTY` only where the attribute is `null`. The rule covers the literal alone: an attribute that the
  condition names, such as `resource.x`, is compared as a list where its value is `[]`. On the right of `MATCH` and
  `NOT MATCH`, `null` is the text of a pattern, which this rule does not decide. A comparison with the literal is not
  false where its other operand is a failed value of ADR-0098, or where ADR-0083 R11 or ADR-0098 R21 makes its result a
  failed value: it stays a failed value, on whichever side the literal stands. So with a failed `subject.p`, a DENY rule
  with the condition `subject.p == null` denies, as in legacy (`q19-failing-equals-bare-null-in-a-deny-rule`). During
  `check/filter` the literal is an unknown value of ADR-0098, as every attribute of the resource is. The literal does
  not test whether an operand has a value: `IS NULL` and `IS NOT NULL` do. Where legacy ends the rule at the comparison,
  or does not apply the node whose target holds it, an ALLOW rule whose condition holds without the comparison, such as
  `resource.x == null OR resource.a == 'y'` for a resource with `a` equal to `y` and no attribute `null`, allows a
  resource that legacy denies. A rule, a policy, or a policy set whose target holds without the comparison can do so
  too. Where the attribute `null` is `null` or an empty list, a DENY rule with the condition `null != 5` does not apply,
  so `PERMIT_UNLESS_DENY` allows, where legacy is inferred to apply the rule and deny. Where the attribute is `null`,
  legacy is also inferred to fail the whole decision at `null CONTAINS 'v'`, as it does at `resource.x CONTAINS 'v'`
  with an `x` of `null` (`o44-cell-null-contains-c0-deny`, `o44-cell-null-not-contains-c0-deny`). There the agent also
  allows a resource that the rest of the policies allow without that rule, whatever the effect of the rule. These
  departures allow more under ADR-0097 R5.
- **R18** (`translate`). A comparison in a pass of an `iterate` over the permission scope that reads
  `subject.permissionScope.<key>`, where the grant of the pass does not hold the key, is true under `IS NULL` and false
  under every other operator, such as `!=`, `IS NOT NULL`, and `IS EMPTY`. The grant of a pass is the one policy in the
  answer of the permission scope service that the pass reads. The agent evaluates the rest of the condition or of the
  target. The comparison is false on whichever side the key stands, and also where the other operand is a failed value
  of ADR-0098, a list for which ADR-0083 R11 would make the result a failed value, or an attribute of the resource
  during `check/filter`. A key that the grant holds with an empty list of values is an empty list, and the rule does not
  cover it. Nor does it cover a read of the permission scope that failed, which ADR-0098 R23 decides, or a comparison
  outside a pass, which ADR-0098 R21 decides. On the right side of `MATCH` and `NOT MATCH` the key is the text of a
  pattern. Legacy evaluates `IS NULL` over such a key as true too
  (`permission-scope/two-grants-one-key-each/resource-in-the-granted-region-only`). Under the other operators it ends
  the rule at the comparison: with a grant of `region` alone, an ALLOW rule whose condition is
  `subject.permissionScope.category IS EMPTY` allows nothing (`r13-scope-key-no-grant-carries-one-grant-r1`). So an
  ALLOW rule whose condition holds without the comparison, such as one with the condition
  `subject.permissionScope.category CONTAINS 'v' OR resource.a == 'y'` for a grant of `region` alone and `a` equal to
  `y`, allows a resource that legacy denies. A rule, a policy, or a policy set whose target holds without the comparison
  can do so too. Where legacy fails the whole decision because of the other operand, the agent also allows a resource
  that the rest of the policies allow without that rule. These departures allow more under ADR-0097 R5.
- **R19** (`translate`). A `null` element of a list is a value that the agent read, and it equals nothing, not even
  another `null`, as an operand that is `null` does under `==`. This holds under `IN`, `CONTAINS`, `CONTAINS ANY`,
  `IS SUBSET`, and their negations, on either side of the operator, for a list of any source, such as the resource, a
  PIP, a claim, or the permission scope, in a condition, in a target, and in `check/filter`. The other elements compare
  as in any list. Where `subject.p` is `["v", null]`, `resource.a IN subject.p` is true for an `a` of `v` and false for
  an `a` of `w`, and `subject.p CONTAINS 'v'` and `subject.p NOT CONTAINS 'w'` are true. With `[null]` on the right of
  `IN`, on the left of `CONTAINS`, or on either side of `CONTAINS ANY`, the operator is false and its negation is true.
  `IS SUBSET` is false for a list on the left that has such an element. `==` between two lists compares them whole, and
  `[null]` equals `[null]` there, as in legacy (`v16-eq-049`). The element stays in the list: `[null]` is not empty
  under `IS EMPTY`, and a PIP that gives `["v", null]` has several values (R16). A comparison that another rule of this
  record or ADR-0098 decides keeps that result, such as the failed value of ADR-0083 R11 for a comparison that reads one
  value from the PIP list `[null]`, or that of item 8 of the unknown values of ADR-0098 where the other operand is
  `null` as a whole. Legacy denies at an attribute `[null]` on the right of `IN` and on the left of `CONTAINS` and
  `CONTAINS ANY` (`v17-in-000`, `v17-contains-002`, `v17-contains-any-003`), also in a DENY rule
  (`q19-null-element-in-an-attribute-list-in-a-deny-rule`), and at such a list of a PIP (`g16-in-037`,
  `g16-contains-018`). It does not deny under `CONTAINS ANY` beside another `[null]` (`v16-not-contains-any-005`), nor
  at `[null, "zz"]` beside a `subject.serviceAccount` that is `null` (`p15-contains-res-path-subj-serviceaccount`,
  `p15-in-subj-serviceaccount-res-path`). That it denies at a list with other elements beside any other operand is an
  inference. So where `subject.p` is `["v", null]` and `a` is `w`, the ALLOW rule `resource.a NOT IN subject.p` allows a
  resource that legacy denies, and the DENY rule `resource.a IN subject.p` does not apply, so an ALLOW rule beside it
  can allow that resource. A rule, a policy, or a policy set whose target holds can apply in the same way
  (`ax77-75-v17-in-000`). These departures allow more under ADR-0097 R5.

### Justification

One reading per source, with operators defined over it, leaves no special case per operator other than those of R11,
R14, R15, R16, R17, R18, and R19, and the key and the number of one record cannot disagree.

Two numbers compared by value match what a policy author writes: `5.50` means the number 5.5. JSON serializers differ on
whether 5 prints as `5` or `5.0`, and a decision should not change with the serializer. A string compared with a number
by value makes `==` agree with `<` and `>`, which read the string as a number already. A value a HEADER PIP returns is
always a string, and it compares with a number literal by value too.

A list whose repeats differ only in how a number is written holds one value for a policy author, so the repeats are
keyed by value, and a serializer that prints `5` as `5.0` does not change the decision. The owner chose that key (R11).

A policy author should not have to know where a number came from: `resource.amount <= subject.limit` reads the same
whether the limit is a claim, an attribute, or an answer of a PIP. The owner decided on 2026-12-26 that one rule covers
them all, although the agent then allows what legacy denied (R12).

A request and the answers of sources are untrusted input, so the cost of evaluating them has to stay linear in their
size. `IS SUBSET` looks for each element of the left list on the right. Where one list on the left meets many values,
each of them short, the agent looks the elements of each value up in the list instead, and equal elements written in
many ways make one lookup visit each spelling: the cost would be the number of spellings times the number of values. A
single comparison, a list on the right, and the other operators have no such product. A list whose equal elements are
written the same way is not crowded, so a client that writes each value in one way never gets the 400 (R13).

Whether an `OR` over an absent attribute allows depends in legacy on which operand it reads first, and ADR-0097 R3 does
not let the agent reproduce that point. The owner decided on 2026-09-22 that a comparison over an absent attribute is
false. A negated operator is false too, because legacy does not apply a rule whose only comparison is
`resource.x != 'v'` over an absent `x`, and reading it as true would grant access through a rule that legacy ends. The
owner decided on 2026-12-26 that the comparison is false beside a failed operand too, in any order: it would be false
for every value of the other operand, so the failure does not change its result, as in `false AND unknown` (R14).

Whether an `OR` over `MATCH` allows depends in legacy on the order of its operands too, where the left operand of
`MATCH` is not a string. The owner decided on 2026-12-26 that `MATCH` and `NOT MATCH` are both false there, over a
number that prints as `Infinity` too (R15).

Whether an `OR` over a PIP with several values allows depends in legacy on the order of its operands, and so does the
effect of a failed operand beside such a PIP. The owner decided on 2026-12-26 that a comparison that reads one value
from several is false whatever the other operand is, although the agent then allows some resources that legacy denies:
several values equal no single value, so a failure of the other operand does not change the result (R16). On 2026-12-29
the owner extended this to the multi-valued subject attributes on the right of `CONTAINS` and `NOT CONTAINS`, and
decided that one value there is read as that value.

The same dependence on the order holds for the literal `null` where the resource has no attribute of that name. The
owner decided on 2026-12-26 that the comparison is false there and also where that attribute is `null` or an empty list.
In the last two cases a DENY rule such as `null != 5` does not apply, although legacy is inferred to apply it. Beside a
failed operand it stays a failed value on either side, as legacy treats `subject.p == null` (R17).

A key that the grant does not hold ends the rule in legacy as an absent attribute does, with the same dependence on the
order of an `OR`. The owner decided on 2026-12-28 that the agent compares it as an absent attribute (R18).

A list with a `null` element was read normally, and the element is one more value that equals nothing, as `null` does
under `==`. Legacy itself compares such a list so under `IS NOT SUBSET`, which is true for `[null]` against `[null]`
(`v16-is-not-subset-003`). The owner decided on 2026-12-29 that one rule covers the operators that look a value up in a
list, although the agent then allows some resources that legacy denies (R19).

### Alternatives considered

- **A1. Compare two strings by value.** `"007"` would equal `"7"`, and identifiers are strings. Two numeric strings
  therefore keep the legacy gap where `"5.0" <= "5"` and `"5.0" >= "5"` hold and `"5.0" == "5"` does not.
- **A6. Fall back to text for a string that `new BigDecimal` refuses.** It differs from the strict rule only for
  `1e400 == 'Infinity'`, which holds in legacy because `Double.toString` prints an overflow as `Infinity`.
- **A7. Read only ASCII digits in a string.** `new BigDecimal` reads digits of any script, and a second reader for `==`
  would let it disagree with `<` on such a string.
- **A8. Compare every number by its text, as legacy does.** `5.50` against `5.5` and `5` against `5.0` would then depend
  on formatting.
- **A9. Read only the literals as a `Double`.** It makes `5.50` equal `5.5` and keeps `5` unequal to `5.0`, which
  depends on formatting just the same.
- **A10. Read every number from the document's text exactly.** It makes `1e400 > 5` true, and the golden
  `r28reach-num-greater` pins it false.
- **A11. Make an order comparison over a number from a PIP always false.** Rejected by R12: it makes a limit from a PIP
  unusable and gives `<=` another meaning than `==` over one value. This reverses the choice of the owner on 2026-11-29,
  made because such a comparison grants nothing through itself.
- **A12. Give a comparison over a number from a PIP a failed value of ADR-0098.** Rejected by R12: it denies the
  resource although the source answered normally.
- **A13. Test the text of a number that prints as `Infinity` against the pattern of `MATCH`, as legacy does.** Rejected
  by R15: a pattern would then match one number and no other.
- **A14. Make `NOT MATCH` over an operand that is not a string the opposite of `MATCH`.** Rejected by R15: an ALLOW rule
  whose only comparison is `resource.x NOT MATCH secret*` would allow a resource with `x` equal to `5`, which legacy
  denies.
- **A15. Give a comparison that reads one value from a PIP with several values a failed value of ADR-0098.** Rejected by
  R16: a rule over such a PIP would deny the resource whatever the other rules give, where legacy ends only that rule.
- **A16. Read a comparison with the literal `null` as `IS NULL`, and one under `!=` as `IS NOT NULL`.** Rejected by R17:
  an ALLOW rule whose only condition is `resource.x != null` would apply to every resource whose `x` is not `null`,
  where legacy ends it.
- **A17. Fail at a list with a `null` element, as legacy does.** Rejected by R19: one `null` in the answer of a PIP
  would deny every resource whose answer depends on the list and make `check/filter` answer `DENY`, although the source
  answered normally.
- **A18. Read a `null` element as an unknown value of ADR-0098.** Rejected by R19: every comparison in which no other
  element matches would be unknown and deny in the same way, and `IN` would differ from `==`, under which `null` is an
  ordinary value that equals nothing.

## Consequences

Negative:

- A request whose resource holds a crowded list gets 400 where a condition compares that list by `IS SUBSET` with the
  operation or with the permission scope. Legacy evaluates such a request (R13).
- The agent gives a different answer from legacy wherever a golden compares a number with a number or a string of
  another spelling. A replay counts 64 such answers. Two numbers account for 35, among them `c1-number-literal/float`,
  `vn2-*`, `vm-*-decimal-integral`, and the `sp44` and `sp46` trailing-zero and leading-zero cases. A number and a
  string account for 27, among them `vm-*-decimal-string`, `vt1-*`, `x16-decimal-text-*`, and the `sp46` HEADER and
  GENERAL string cases. `r28reach-num-infinity-text` and `r28reach-num-negative-infinity-text` account for the last 2.
- `==` also holds between `5e0` and `5`, between `05` and `5` in a list literal, and between `0.0` and `-0.0`. A string
  equals a number wherever `new BigDecimal` reads it as the same value, so `"+5"` and `"٥"` equal `5`.
- `==` is not transitive. `"5.0"` equals `5` and `5` equals `"5.00"`, but `"5.0"` does not equal `"5.00"`, because two
  strings compare by text. `[5]` equals `[5.0]` and `[5.0]` equals the string `"[5.0]"`, but `[5]` does not, because a
  list compares with a string by its Java text. Likewise `[1, 1]` equals `[1]` and `[1]` equals `"[1]"`, but `[1, 1]`
  does not equal `"[1]"`. Code that groups operands by equality, such as a rule index, cannot treat `==` as an
  equivalence.
- A number that is not written as an integer and has more digits than a `Double` holds is the `Double` under every
  operator: `0.300000000000000010` equals `0.3` and is not greater than it, and `1e-400` is `0`. A string keeps every
  digit it holds, so `"0.300000000000000010"` does not equal the number `0.300000000000000010`.
- A comparison over a number or a boolean from a GENERAL, FILTERED, or TOKEN PIP gets a different answer wherever
  legacy denies at it or finds no match for it (R12). With the limit `1000` from a jsonPath of a PIP, the ALLOW rule
  `resource.amount <= subject.limit` allows an `amount` of 500, where legacy denies, and a DENY rule with that condition
  applies. With the whole body `5`, the ALLOW rule `subject.p NOT IN '5','b'` denies, where legacy allows
  (`op58-scalar-body-not-in`).
- A rule that compares an absent attribute gets a different answer wherever the rest of its condition or target holds
  (R14). With `a` equal to `y` and no `x`, the ALLOW rule `resource.x == 'v' OR resource.a == 'y'` allows, where legacy
  denies, and the DENY rule with that condition applies, where legacy ends it. With a failed `subject.p`, the DENY rule
  `resource.x IN subject.p` does not apply to a resource with no `x`, so an ALLOW rule beside it can allow, where legacy
  denies.
- A rule with `MATCH` or `NOT MATCH` over an operand that is not a string gets a different answer wherever the rest of
  its condition or target holds (R15). With `x` equal to `5` and `a` equal to `y`, the ALLOW rule
  `resource.x MATCH v* OR resource.a == 'y'` allows, where legacy denies, and the DENY rule with that condition applies,
  where legacy ends it. With `x` equal to `1e400`, the ALLOW rule `resource.x MATCH Inf.* OR resource.a == 'y'` denies a
  resource with `a` equal to `n`, where legacy allows (`ol69-match-infinity`).
- A comparison that reads one value from a PIP with several values gets a different answer wherever the rest of its
  condition or target holds (R16). With the header `v,w`, the ALLOW rule `subject.p != 5 OR resource.a == 'y'` allows a
  resource with `a` equal to `y`, where legacy denies, and the DENY rule with that condition applies, where legacy ends
  it.
- A comparison over a key of the permission scope that the grant does not hold gets a different answer in the same way
  (R18).
- A comparison with the literal `null` gets a different answer in the same way (R17). An author who writes
  `resource.x != null` to require a value gets a rule that never applies to a resource without an attribute `null`, as
  in legacy. Where the attribute `null` is `null` or an empty list, the DENY rule `null != 5` does not apply, so
  `PERMIT_UNLESS_DENY` allows a resource that legacy is inferred to deny.
- A comparison with a list that has a `null` element gets a different answer wherever legacy denies at it (R19). One
  `null` in the answer of a PIP closes a resource in legacy, by inference where the list has other elements or the rule
  is a DENY rule, and not in the agent: the DENY rule `resource.a IN subject.p` does not apply where the list does not
  hold `a`.
- A list of the subject compares without order or repeats because the agent reads it as a list of the resource, not
  because a golden records it. A golden that shows legacy comparing such a list in order revises that reading.
- The Java text of a list that a structure compares with a string keeps the document's order and repeats, where the text
  of a `HashSet` follows its hash order and drops repeats. The agent does not reproduce that text: `[2, 1]` equals
  `"[2, 1]"` and `[1, 1]` equals `"[1, 1]"`, where legacy prints `[1, 2]` and `[1]`.
