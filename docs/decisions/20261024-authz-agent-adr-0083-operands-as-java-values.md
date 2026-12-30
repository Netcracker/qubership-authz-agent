# Compare two scalars by one rule in every operator, and two lists or two objects exactly

## Status

Accepted

<!-- markdownlint-disable-next-line MD001 -->
#### Date

2026-11-12

#### Owner

vlsi

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) approves the rules and the departures they name.
- The Netcracker/qubership-authz-agent maintainers.

#### Related ADRs

- [authz-agent-ADR-0082: Evaluate jsonPath with our own Go package instead of a third-party library](20261023-authz-agent-adr-0082-own-jsonpath-evaluator.md):
  the same document model, `internal/jsonvalue`, keeps the text of every number, from which R1 reads its value.
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md)

## Context

Rego generated from a legacy policy compares value records built by `internal/legacyvalue`, not raw JSON. A condition
compares two values in ten operators: `==`, `!=`, `IN`, `NOT IN`, `CONTAINS`, `NOT CONTAINS`, `CONTAINS ANY`,
`NOT CONTAINS ANY`, `IS SUBSET`, and `IS NOT SUBSET`. The goldens of legacy access-control 6.1.6 show how legacy reads
an operand and three different equalities behind those operators:

- `==`, `IN`, `CONTAINS`, and `CONTAINS ANY` compare two scalars by their `String.valueOf` text ignoring case. A
  number from the request prints as its digits when it is an integer and as `Double.toString` otherwise, so `5.0 == 5`
  is false, `5 == '5'` is true, and `1e400 == 'Infinity'` is true (`r28reach-num-infinity-text`).
- A number literal of a condition prints as `BigDecimal.toString`, so `5.50` does not equal the value `5.5` and `05`
  equals `5` (`sp44-literals-num-fraction-trailing-zero-or`, `x17-number-leading-zero`). An element of a list literal
  prints as written, so `05` there does not equal `5` (`sp44-literals-ln-elem-leading-zero-or`).
- `IS SUBSET` compares with case (`vm-is-subset-strings-alone/upper-case-string`). When a resource attribute or a PIP
  is on its right, an element that is not a string equals nothing, so `5 IS SUBSET resource.y` is false for `y = 5`
  (`v16-is-subset-119`, `k18-is-subset-003`).
- Two lists or two objects compare as `Set.equals` and `Map.equals` over the values Jackson reads: a list of a resource
  attribute in any order and without repeats, a list inside an element or a member in order (`ol69-order-eq`,
  `ol69-repeats-eq`, `ol69-member-list-order-eq`, `l27-strings-in-another-order-in-a-deny-rule`), each string with its
  case, and a number never equal to a string (`p15-eq-resource-resource`, `v16-eq-049`, `ol69-case-eq`,
  `on67-number-text-eq`). That legacy compares a list of the subject, and an object of the subject or of a PIP, in the
  same way is an inference from these goldens.
- `==` between a list or an object and a string compares the string with the printed text of the structure, `[v, w]` or
  `{k=v}`, ignoring case (`x17-eq-structure-as-text-*`, `q19-list-equals-its-printed-text`). Its JSON text does not
  match (`x17-eq-structure-as-json-*`). The goldens show how a number of the structure prints at four points:
  `1.2345678912345679E8` as `123456789.12345679` (`ol69-text-double-eq`), `1e3` as `1000.0` (`f72-num-list-1e3-double`),
  `1e7` as `1.0E7` (`f72-num-object-1e7-double`), and `1.0` as `1.0` (`g75-list-text-eq`). The first, second, and fourth
  are `BigDecimal.toString` of `new BigDecimal(Double.toString(d))`, whose scale is positive, and the third is
  `Double.toString(d)` itself, because `BigDecimal.toString` of its negative scale prints `1.0E+7`. No golden shows a
  number below `1e-3`, and R8 prints it by `BigDecimal.toString`: `1e-7` as `1.0E-7`. No golden shows a number whose
  `BigDecimal` has scale `0` either, and R8 prints it by `Double.toString`: `1.2345678e7` as `1.2345678E7`, where
  `BigDecimal.toString` would print `12345678`. A member that is a list or an object prints as JSON
  (`ol69-text-member-json-eq`); no golden shows how a number inside such a member prints.
- `<`, `<=`, `>`, and `>=` read a string as `new BigDecimal(String)` does (`x16-number-string-*`), and `1e400 > 5` is
  false (`r28reach-num-greater`). So `"5.0" <= 5` and `"5.0" >= 5` hold while `"5.0" == 5` does not.
- `MATCH` tests a string against a pattern with case (`vm-match-*`).
- `MATCH` and `NOT MATCH` over an attribute that is a number, a boolean, `null`, a list, or an object end the rule.
  `resource.x MATCH v* OR resource.a == 'y'` and the same condition with `NOT MATCH` deny a resource with `a` equal to
  `y` (`vm-match-or`, `vm-not-match-or`, `ce-match-or`, `ce-not-match-or`, `nc-match`, `nx-not-match`), and a DENY rule
  whose condition is the comparison alone does not apply (`q15-match-over-a-non-string-in-a-deny-rule`,
  `q15-not-match-over-a-non-string-in-a-deny-rule`, `o44-cell-null-match-c0-deny`, `o44-cell-null-not-match-c0-deny`). A
  number that prints as `Infinity` ends no rule: `resource.x MATCH Inf.*` holds for `1e400` (`ol69-match-infinity`,
  `ol69-match-infinity-deny`).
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
  (`o78ar-null-body-contains-deny`, `o78ar-null-body-not-contains-deny`). With a failed PIP on the left of `==`, as in
  `subject.p == resource.x`, legacy probably fails the whole decision. This is an inference from
  `q19-failing-equals-bare-null-in-a-deny-rule`, where the literal `null` stands for an attribute that the resource does
  not hold, and `r13-failing-pip-in-a-deny-rule-equals`.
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
  Legacy probably ends the rule at several values of a FILTERED or a TOKEN PIP too. With a failed `subject.q`, it
  probably ends only the rule at `subject.p == subject.q` and fails the whole decision at `subject.q == subject.p`.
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
  `number-allow-beside-allow` and `boolean-allow-beside-allow`), so there legacy fails the whole decision.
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
  `v17-is-not-subset-041`). Legacy does stop at such a body on the right of `CONTAINS ANY` and `NOT CONTAINS ANY`
  (`z26-g-066`, `z26-g-064`, `z26-g-072`, `z26-g-070`), where it fails the whole decision under `NOT CONTAINS ANY`: a
  DENY rule whose only condition is `resource.items[0].x NOT CONTAINS ANY subject.p`, with `5` on both sides, denies the
  resource (`x19-r17-residual-030-in-a-deny-rule`). It fails the whole decision under `IS EMPTY` at the bodies `5` and
  `true` (`o21-c20-008383`, `c21-010223`), and it stops at the body `5` under `IS NULL` (`c20-030476`), at the body
  `true` under `IS NOT EMPTY` (`c20-006775`), and on the left of `NOT MATCH` (`z26-g-016`). The number 5 of a resource
  attribute on the right of `CONTAINS ANY` does not stop the condition (`v16-contains-any-121`), and `IS NOT EMPTY` over
  a number or a boolean of a resource attribute is true (`vm-is-not-empty-alone`). Legacy probably treats a number or a
  boolean of a FILTERED PIP as it treats one of a GENERAL PIP.

These goldens agree with one reading: legacy reads the request with Jackson in its default configuration, an integer
as `Integer`, `Long`, or `BigInteger` and any other number as `Double`. Round 67 tells this reading apart from one by
the text of the document: `0.300000000000000010 > 0.3` and `1e-400 > 0` are false and `0.300000000000000010 == 0.3` is
true (`on67-rel-gt-near`, `on67-rel-gt-underflow`, `on67-eq-near`).

Comparing a number by text makes equality depend on how a client formats its JSON: `5.50` does not equal `5.5`, and
`"5.0"` does not equal `5`. Applying a fix to `==` alone leaves the three equalities in place: `resource.b CONTAINS
'5.0'` would hold for `b = [5]` while `["5.0"] IS SUBSET resource.b` would not. A policy author could not tell from two
scalars alone whether they are equal.

Equality cannot be one key per scalar without comparing two strings by value. That makes `"007"` equal `"7"`, and
identifiers are strings: the conditions of the projects' policy data hold several thousand comparisons of one
attribute with another, almost all of them `IN` and `CONTAINS ANY` over lists of identifiers.

## Decision

We will compare two scalars by one rule wherever a condition compares them: a number with a number, or with a string
that `BigDecimal` reads, by value, and any other two scalars by their text ignoring case. We will compare two lists or
two objects exactly, as legacy does, except that a number inside equals a number of the same value. Every other reading
of an operand stays as legacy reads it, with the exceptions that follow. A number or a boolean that a GENERAL, FILTERED,
or TOKEN PIP gives compares as the same number or boolean of a resource attribute, where legacy denies at some of these
comparisons and finds no match at others. A comparison over an attribute that the resource does not hold, or over a key
of the permission scope that the grant does not hold, is false, and so are `MATCH` and `NOT MATCH` over an operand that
is not a string, a comparison that reads one value from a PIP that gives several, or, on the right of `CONTAINS` and
`NOT CONTAINS`, from a multi-valued subject attribute that holds several, and a comparison with the literal `null` where
the resource has no attribute of that name or that attribute is `null` or an empty list. An operator that looks a value
up in a list finds no match at a `null` element, where legacy denies at most such comparisons. A comparison that reads
one value from a list that a GENERAL, FILTERED, or TOKEN PIP gives, and whose only element is not a string, is a failed
value.

### Terms

- **Scalar**: a string, a number, or a boolean. `null` is not a scalar.
- **Numeric string**: a string that `new BigDecimal(String)` of Java 21 reads without an exception: a sign, digits of
  any script, a point, and an exponent, with no character beyond the Basic Multilingual Plane and a scale within the
  range of `int`. `"Infinity"` and `"abc"` are not numeric strings.
- **Comparing operator**: `==`, `!=`, `IN`, `NOT IN`, `CONTAINS`, `NOT CONTAINS`, `CONTAINS ANY`, `NOT CONTAINS ANY`,
  `IS SUBSET`, and `IS NOT SUBSET`.
- **Text of a scalar**: a string itself; `true` or `false` for a boolean.
- **Ignoring case**: as `String.equalsIgnoreCase` of Java compares two texts.
- **Multi-valued subject attribute**: `subject.roles`, `subject.scopes`, `subject.permissions`, or
  `subject.entitledResources.of(...).as(...)`.

### The value of an operand

R1 gives the value of a number. For any other operand:

- a list read from a document is the set of its elements, and a list inside an element or a member stays a list. The
  agent reads a list of the subject or of a PIP the same way as a list of the resource. R11 and R16 state the exceptions
  for a list of a PIP, and R16 states one for a multi-valued subject attribute. A list of a HEADER PIP that holds one
  string, repeated or not, is that string;
- a GENERAL PIP gives the value that its `jsonPath` selects only where its `type` is `JSON`. With the `type` `REGULAR`,
  or without one, it gives the whole body, as in legacy (`r29pipfield-type-regular-with-jsonpath`,
  `r32gaps-pip-json-path`);
- a string or an object that is the whole body of the answer of a GENERAL or FILTERED PIP is `null`, as if the body were
  `null`. Legacy reads such a body of a GENERAL PIP so (`ok-general-string-equals`, `ok-general-string-is-null`,
  `q15-an-object-body-equals`, `q15-an-object-body-is-null`), and probably that of a FILTERED PIP too;
- any other string, a boolean, and any other object are themselves;
- the literal `null` is the value of the attribute of the resource named `null`, as in legacy.

### Rules

R2 to R10 decide a comparison only where R11, R14, R15, R16, R17, R18, and R19 do not.

#### The value of a number

- **R1** (`translate`). The value of a number from the request, a resource, the subject, or a PIP is its digits when
  it is an integer and its `Double` otherwise, so `1e-400` is `0` and `1e400` is beyond the range of a `Double`. The
  value of a number literal, and of a number in a list literal, is the `BigDecimal` of its own text.

#### Two scalars

- **R2** (`translate`). Two numbers are equal when their values are equal: `5`, `5.0`, and `5e0` are equal, and so
  are `5.50` and `5.5`. A number beyond the range of a `Double` equals only a number beyond the range with the same
  sign.
- **R3** (`translate`). A number and a string are equal when the string is a numeric string whose value equals the
  value of the number: `"5.0"` equals `5`. A string that is not a numeric string equals no number.
- **R4** (`translate`). Two scalars that R2 and R3 do not cover, that is two strings, two booleans, or a string and a
  boolean, are equal when their texts are equal ignoring case: `"abc"` equals `"ABC"`, `true` equals `"TRUE"`, and
  `"5.0"` does not equal `"5"`. A boolean never equals a number.

#### Where the rule applies

- **R5** (`translate`). Every comparing operator decides whether two scalars are equal by R2, R3, and R4 and by no
  other test, whichever side each scalar is on, and whether it is a literal, an element of a list literal, a resource
  attribute, a subject attribute, a PIP value, or an element of a list that is an operand. R6 decides instead where
  two lists or two objects are compared, for the scalars inside them and for the elements of two lists that `==` and
  `!=` compare. Under `==` and `!=`, an operand that is `null` equals no other operand, neither another `null`
  (`q17-null-on-both-sides-eq`, `q17-null-on-both-sides-ne`) nor the string `'null'`, so `!=` is true there. Legacy
  probably answers the same for the string `'null'`.
- **R6** (`translate`). Two lists, or two objects, are equal exactly: a number equals a number of the same value by
  R1 and R2, a string equals only the same string with case, a boolean only the same boolean, `null` only `null`, and a
  string never equals a number or a boolean. A list of the resource, the subject, or a PIP that is an operand of `==`
  or `!=` compares as a set: in any order, with repeats ignored, each element compared with the elements of the other
  list by this rule. A list inside an element or a member compares in order. An object compares its members by name,
  with case. This holds wherever a list or an object is compared with a list or an object: as an operand, as an
  element, and as a member.
- **R7** (`translate`). `IS SUBSET` holds when its left operand has at least one element and each element of it
  equals some element of its right operand by R5. The elements of a resource attribute, a subject attribute, or a PIP
  value on the right are candidates in the same way as the elements of a list literal. An object on the right equals
  no element.

#### Comparisons that are not equality

- **R8** (`translate`). A list or an object and a string are equal under a comparing operator when the string equals the
  text of the list or the object, such as `[v, w]` or `{k=v}`, ignoring case. The text lists the elements of a list in
  the order and with the repeats of the document. A number that is an element of the list or a member of the object and
  is written without a point or an exponent prints as the digits of its integer value, so `-0` prints as `0`. Any other
  number that is an element or a member prints as `BigDecimal.toString` of `new BigDecimal(Double.toString(d))`, where
  `d` is its `Double`, when that `BigDecimal` has a positive scale, and as `Double.toString(d)` otherwise. So `1.0`
  prints as `1.0`, `1e3` as `1000.0`, `1e-6` as `0.0000010`, `1e-7` as `1.0E-7`, and `1.2345678912345679E8` as
  `123456789.12345679`, while `1e7` prints as `1.0E7`. This rule does not decide the text of a number whose `Double` is
  negative zero and that is written with a point or an exponent, such as `-0.0` or `-1e-400`. A list or an object that
  is an element of the list or a member of the object prints as compact JSON, with its elements or members in the order
  of the document and each number as the document writes it, so `[1e-5, [1e-5]]` prints as `[0.000010, [1e-5]]` and
  `{"k": ["a"]}` as `{k=["a"]}`.
- **R9** (`translate`). `<`, `<=`, `>`, and `>=` compare the values of a number or a numeric string on each side, and
  are false where either side is neither, or is a number beyond the range of a `Double`.
- **R10** (`translate`). `MATCH` and `NOT MATCH` test the text of a string against the pattern on the right, with case.
  R15 decides them for an operand that is not a string. No comparing operator compares two scalars with case, except as
  members of two lists or two objects that R6 compares.

#### Values that end a rule in legacy, and lists of a PIP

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
  makes false is false with such a list too. For legacy, `[5, 5.0]` holds two values. With that body,
  `subject.p IS SUBSET '5','v'` is false in legacy (`id44-pip-set-key-1-or`, `id44-pip-set-key-1-deny`) and true in the
  agent, and this departure allows more under ADR-0097 R5. Under `subject.p == '5' OR …` legacy stops the condition at
  `==` over two values, where the agent compares the value `5`. If legacy fails on `[true, true]` as on `[true]`,
  reading it as one value allows more under ADR-0097 R5 too.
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
  slice, or `..key`, where the list or the object that it selects from exists. Where the whole `resource` is `null`,
  `resource` itself and every attribute of it are absent, as they probably are in legacy, so `resource CONTAINS 'v'` and
  `resource NOT CONTAINS 'v'` are both false. The literal `null` is not an absent attribute, whatever the resource
  holds: ADR-0083 R17 decides a comparison with it. A comparison over an absent attribute is false under every operator
  other than `IS NULL`, the negated operators such as `!=` and `NOT IN` included, and the agent evaluates the rest of
  the condition or of the target. `IS NULL` over an absent attribute is true. The right side of `MATCH` and `NOT MATCH`
  is the text of a pattern, so an attribute written there is never absent. A comparison over an absent attribute is
  false on whichever side the attribute stands, and also where the other operand is a failed value of ADR-0098, a list
  for which ADR-0083 R11 would make the result a failed value, or a key of the permission scope for which ADR-0098 R21
  would. During `check/filter` an attribute of the resource is an unknown value of ADR-0098, not an absent attribute.
  Where legacy ends the rule at the comparison, or does not apply the node whose target holds it, an ALLOW rule whose
  condition holds without the comparison, such as one with the condition `resource.x == 'v' OR resource.a == 'y'` for a
  resource with `a` equal to `y` and no `x`, allows a resource that legacy denies. A rule, a policy, or a policy set
  whose target holds without the comparison can do so too. Where legacy fails the whole decision at the comparison, the
  agent also allows a resource that the rest of the policies allow without that rule, whatever the effect of the rule.
  Legacy does so at `resource.x IN subject.p` with a failed `subject.p`, at
  `resource.x IN subject.permissionScope.region` outside an `iterate`, and at `subject.p < resource.x` with the PIP body
  `[null]`, and probably at `subject.p == resource.x` with a failed `subject.p`. All these departures allow more under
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
  comparison can do so too. In legacy, a DENY rule with the condition `resource.x MATCH Inf.*` applies to an `x` of
  `1e400` (`ol69-match-infinity-deny`). In the agent a DENY rule does not apply through a match of a number that prints
  as `Infinity` or `-Infinity`, and an ALLOW rule beside it can allow the resource. If legacy fails the whole decision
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
  `r1` and `r2`. This rule changes nothing for an empty list, for a subject without roles or a subject without scopes,
  as ADR-0098 defines them, or for the entitlements of a subject of the type `SERVICE` or `ANONYMOUS`, whose comparisons
  ADR-0098 R18 decides. There is no legacy answer to compare with where legacy refuses the condition, as the goldens
  record for the roles and the scopes (`ok-subject-roles-contains-on-the-right`,
  `ok-subject-roles-not-contains-on-the-right`, `ok-subject-scopes-contains-on-the-right`,
  `ok-subject-scopes-not-contains-on-the-right`), and it probably refuses the permissions and the entitlements there
  too. A comparison that this rule makes false because of several values, of a PIP or of a multi-valued subject
  attribute, is false whatever its other operand is, also a failed value of ADR-0098, a list for which ADR-0083 R11
  would make the result a failed value, a key of the permission scope for which ADR-0098 R21 would, or an attribute of
  the resource during `check/filter`. In every other place the operator reads the list as a list. Where legacy ends the
  rule at the comparison, or does not apply the node whose target holds it, an ALLOW rule whose condition holds without
  the comparison, such as `subject.p != 5 OR resource.a == 'y'` for `v,w` and `a` equal to `y`, allows a resource that
  legacy denies. A rule, a policy, or a policy set whose target holds without the comparison can do so too. Where legacy
  fails the whole decision, as it probably does at `subject.q == subject.p` with a failed `subject.q`, the agent also
  allows a resource that the rest of the policies allow without that rule, whatever the effect of the rule: a DENY rule
  with that condition does not apply, so `PERMIT_UNLESS_DENY` allows. These departures allow more under ADR-0097 R5.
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

#### Departures of the rules for scalars, lists, and order

- **R20** (`translate`). These departures of R2 to R9 from legacy allow more under ADR-0097 R5. Where the agent finds a
  match that legacy does not, an ALLOW rule with the operator can apply, and a DENY rule with its negation can stop
  applying. Where legacy finds a match and the agent does not, an ALLOW rule with the negation can apply, and a DENY
  rule with the operator can stop applying.
  1. A number equals a number of the same value (R2), also inside two lists or two objects (R6), and a number outside
     them equals a numeric string that holds its value (R3), as in `vm-in-numbers-alone/decimal-integral`,
     `on67-list-int-double-eq`, and `sp44-literals-ln-elem-leading-zero-or/a-n`.
  2. A number beyond the range of a `Double` does not equal the string `'Infinity'` or `'-Infinity'` (R3), where legacy
     finds them equal (`r28reach-num-infinity-text`, `r28reach-num-negative-infinity-text`).
  3. `IS SUBSET` ignores case (R4, R5), as in `vm-is-subset-strings-alone/upper-case-string`, and matches an element
     that is not a string on its right (R7), as in `v16-is-subset-119/p13-a-n`.
  4. A list compares with its text in the order and with the repeats of the document (R8), where legacy prints it in
     hash order and without repeats, as in `ol69-text-order-ne` and `ol69-text-repeats-ne`.
  5. An order comparison of the whole `resource` with a number is false (R9), where legacy ends the rule, as in
     `ok-whole-resource-greater-than-or`, whose condition is `resource > 5 OR resource.a == 'y'`.
  6. An empty list of the resource or the subject equals another empty list (R6) and the string `'[]'` (R8), where
     legacy is inferred to find no match; no golden compares two empty lists.

### Justification

- One rule for two scalars lets a reader decide whether two scalars that R5 compares are equal without knowing the
  operator, the side, or the depth; inside two lists or two objects R6 applies instead. The goldens of rounds 16, 17,
  18, 67, and 69 show that legacy has three equalities, and their parity cannot be kept without keeping the cases in
  which `CONTAINS` and `IS SUBSET` disagree about the same pair (R5, R6, R7).
- Two numbers compared by value match what a policy author writes. JSON serializers differ on whether 5 prints as `5`
  or `5.0`, and a decision should not change with the serializer (R2).
- A string compared with a number by value makes `==` agree with `<` and `>`, which read the string as a number
  already. Reading a string as a number gives one value, where printing a number gives one of several texts. SQL
  databases and the `==` of JavaScript also convert the string to a number in this comparison. A value a HEADER PIP
  returns is always a string, and it compares with a number literal by value (R3, R9).
- Two strings compare by text because identifiers are strings: `"007"` and `"7"`, `"1.0"` and `"1.00"` name different
  things (R4).
- Case is ignored because legacy ignores it in `==`, `IN`, `CONTAINS`, and `CONTAINS ANY`, which hold almost every
  comparison in the projects' policy data, and in the resource type, the roles, and the operation. `IS SUBSET` is the
  one comparing operator that keeps case, and its other quirks show that this is not a designed choice: it also finds
  `5` absent from `[5]` when the list is an attribute (R4, R5, R10).
- An attribute or a PIP on the right of `IS SUBSET` is a list of candidates like a literal, because the author writes
  the same condition either way (R7).
- Two lists or two objects compare exactly because legacy compares them as `Set.equals` and `Map.equals`, and an
  answer that departs from it there would allow what legacy denies: `["A"] == ["a"]` and `[5] == ["5"]` are false in
  legacy. No condition of the projects' policy data is known to compare two structures, while thousands compare an
  element of a list with a scalar, which R5 keeps ignoring case. An exact comparison is an equivalence, so the
  generated code looks a list or an object up by one key, where R5 at every depth would make it match the spellings
  of each number inside, at a cost that grows with their product. A number inside compares by value for the reason R2
  gives (R6).
- Reading every operand once, as legacy reads it, leaves no special case per operator other than those of R11, R14, R15,
  R16, R17, R18, and R19. A number beyond the range of a `Double` needs no rule of its own in `==`, because `Infinity`
  is not a numeric string (R1, R3).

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

Whether an `OR` over an absent attribute allows depends in legacy on the order of its operands, and ADR-0097 R3 does not
let the agent reproduce that. The owner decided on 2026-09-22 that a comparison over an absent attribute is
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

- **A1. One key per scalar: a numeric string by its value against any scalar.** Rejected by R4: `"007"` would equal
  `"7"`, and `"+5"` would equal `"5"`. It would make equality transitive and let the generator give each scalar one
  token instead of two.
- **A2. A number never equals a string.** Rejected by R3: `5 == '5'` holds in legacy, and a HEADER PIP value would
  equal no number literal. It changes the answer to 158 goldens.
- **A3. Compare two lists or two objects by R5 at every depth: each string ignoring case, a number equal to a string
  of its value.** Rejected by R6: it allows what legacy denies in 6 goldens (`ol69-case-eq`, `on67-string-case-eq`,
  `ol69-number-text-eq`, `ol69-member-text-number-eq`, `on67-number-text-eq`, `on67-list-number-text-eq`) and denies
  what legacy allows in their 6 `-ne` pairs. Its equality has no key, so a lookup of a nested list among many has to
  be bounded, and a request over the bound fails with 400. It would make `5 == "5"` and `[5] == ["5"]` agree.
- **A4. Keep `IS SUBSET` with case, and an attribute or a PIP on its right as one value.** Rejected by R5 and R7:
  `["5.0"] IS SUBSET resource.b` would stay false for `b = [5]` while `resource.b CONTAINS '5.0'` holds.
- **A5. A comparing operator, or a new form of `==`, that compares two strings with case.** Rejected by R10: no golden
  and no condition of the projects' policy data asks for it, and a new form needs a rule of its own under ADR-0097 R6
  and the support of the policy administration point.
- **A6. Fall back to text for a string that `new BigDecimal` refuses.** Rejected by R3. It differs from the rule only
  for `1e400 == 'Infinity'`, which holds in legacy because `Double.toString` prints an overflow as `Infinity`.
- **A7. Read only ASCII digits in a string.** Rejected by R3 and R9: `new BigDecimal` reads digits of any script, and
  a second reader for `==` would let it disagree with `<` on such a string.
- **A8. Repeat legacy exactly.** Rejected by R2 and R3: `5.50` against `5.5` and `5` against `5.0` would then depend
  on formatting.
- **A9. Read only the literals as a `Double`.** Rejected by R1 and R2. It makes `5.50` equal `5.5` and keeps `5`
  unequal to `5.0`, which depends on formatting just the same.
- **A10. Read every number from the text of the document exactly.** Rejected by R1: it makes `1e400 > 5` true, and the
  golden `r28reach-num-greater` pins it false.
- **A11. Make an order comparison over a number from a PIP always false.** Rejected by R12: it makes a limit from a PIP
  unusable and gives `<=` another meaning than `==` over one value. This reverses the choice of the owner on 2026-11-29,
  made because such a comparison grants nothing through itself.
- **A12. Give a comparison over a number from a PIP a failed value of ADR-0098.** Rejected by R12: it denies the
  resource although the source answered normally.
- **A13. Match a number that prints as `Infinity` or `-Infinity` against the pattern of `MATCH`, as in legacy.**
  Rejected by R15: a pattern would then match these numbers and no other.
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

- The condition language has no equality of two strings with case, except inside two lists or two objects that R6
  compares. `MATCH` is the only test with case of a string operand, and it compares a string exactly only when the
  pattern holds none of `*`, `?`, `(`, `)`, and `.`, which match more than themselves, and none of `[`, `]`, `{`, `}`,
  `+`, `^`, `$`, `|`, and `\`, which keep their meaning in a regular expression.
- `"a" IN resource.l` holds for `l = ["A"]`, while `resource.l == ["a"]` cannot hold for it: a list literal is not an
  operand of `==`, and `resource.l == resource.m` is false for `m = ["a"]`. A string element compares ignoring case
  against a scalar, and with case against the element of another list under `==`.
- Equality is not transitive. `"5.0"` equals `5` and `5` equals `"5.00"`, but `"5.0"` does not equal `"5.00"`.
  `"5.0" <= "5"` and `"5.0" >= "5"` hold while `"5.0" == "5"` does not. `[5]` equals `[5.0]` and `[5.0]` equals the
  string `"[5.0]"`, but `[5]` does not, because a list compares with a string by its text (R8). Likewise `[1, 1]`
  equals `[1]` and `[1]` equals `"[1]"`, but `[1, 1]` does not equal `"[1]"`. Code that groups scalars by equality,
  such as a rule index, cannot treat it as an equivalence. Two lists or two objects that R6 compares have one key each.
- A request whose resource holds a crowded list gets 400 where a condition compares that list by `IS SUBSET` with the
  operation or with the permission scope. Legacy evaluates such a request (R13).
- These pairs are equal: `5.50` and `5.5`; `5`, `5.0`, and `5e0`; `05` and `5` in a list literal; `"5.0"` and `5`;
  `"+5"`, `"٥"`, and `5`; `0.0` and `-0.0`; `"X"` and `"x"`; `true` and `"TRUE"`; `{"a": 1}` and `{"a": 1.0}`;
  `[1, 2]` and `[2, 1]`; `[1, 1]` and `[1]`; `[1e-5]` and `"[0.000010]"`; `[1e-7]` and `"[1.0E-7]"`.
- These pairs differ: `"5.0"` and `"5"`; `["X"]` and `["x"]`; `{"a": 1}` and `{"a": "1"}`; `[true]` and `["true"]`;
  `{"a": [1, 2]}` and `{"a": [2, 1]}`, because a list inside a member compares in order; `[1.0]` and `"[1]"`;
  `[1e-5]` and `"[1.0E-5]"`; `1e400` and `"Infinity"`; `"0.300000000000000010"` and the number
  `0.300000000000000010`, which is the `Double` `0.3`.
- A number that is not written as an integer and has more digits than a `Double` holds is the `Double` under every
  operator: `0.300000000000000010` equals `0.3` and is not greater than it, and `1e-400` is `0`. A number beyond the
  range orders against nothing.
- The text of a list that R8 compares with a string keeps the order and repeats of the document, where legacy prints a
  `HashSet` in hash order and without repeats: `[2, 1]` equals `"[2, 1]"` and `[1, 1]` equals `"[1, 1]"`, where legacy
  prints `[1, 2]` and `[1]` (`o72-list-text`, `ol69-text-repeats-eq`).
- The agent answers unlike legacy wherever a golden compares a number with a number or a string of another spelling. A
  replay of the executable specification counts 64 such answers. Two numbers account for 35, among them
  `c1-number-literal/float`, `vn2-*`, `vm-*/decimal-integral`, and the `sp44` and `sp46` trailing-zero and leading-zero
  cases. A number and a string account for 27, among them `vm-*/decimal-string`, `vt1-*`, `x16-decimal-text-*`, and the
  `sp46` HEADER and GENERAL string cases. `r28reach-num-infinity-text` and `r28reach-num-negative-infinity-text` account
  for the last 2.
- R4, R5, and R7 change the answer to 43 more goldens; the departures of R11 to R19 are not in this count. 24 of the 43
  allow what legacy denies (R20):
  - R4 and R5 in `IS SUBSET`, 7 goldens: `vm-is-subset-strings-alone/upper-case-string`,
    `vm-is-not-subset-strings-alone/upper-case-string`, `h17-is-subset-004/p01`, `h17-is-not-subset-006/p01`,
    `v17-is-subset-038/p01`, `v17-is-not-subset-041/p01`, and `v16-is-subset-119/p01`. The `IS SUBSET` cases allow
    more.
  - R7, 36 goldens: `v16-is-subset-119` (9 requests), `v16-is-not-subset-003` (10 requests), `k18-is-subset-003`,
    `-004`, `-007`, `k18-is-not-subset-012`, `-018`, `g17-is-subset-033`, `g17-is-not-subset-036`,
    `q18-five-list-body-on-the-right-of-is-subset` (2 requests), `q17-string-true-is-subset-of-a-true-body`
    (2 requests), `r16-residual-002`, `r18-residual-016`, `h16-is-subset-010`, `h16-is-not-subset-000`, and
    `c21-018835` (2 requests). 20 of them allow more.
- An installation that relies on `IS SUBSET` with case, or on an attribute or a PIP on its right holding numbers or
  booleans that match nothing, gets more grants on upgrade.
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

Follow-ups:

- The documentation of the condition language states that no comparison of two scalars keeps case, that two lists or
  two objects compare exactly, and that `MATCH` is the test with case.
- The executable specification sets its `agent` profile to these rules, `IS SUBSET` ignoring case among them, and
  accepts these 43 goldens.
