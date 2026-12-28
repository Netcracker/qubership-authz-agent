# Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

vlsi

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) set these principles on 2026-10-21 and approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0082: Evaluate jsonPath with our own Go package instead of a third-party library](20261023-authz-agent-adr-0082-own-jsonpath-evaluator.md)
- [authz-agent-ADR-0083: Compare operands as the Java values legacy reads, and a number by value](20261024-authz-agent-adr-0083-operands-as-java-values.md)
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md)
- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md)
- [authz-agent-ADR-0095: Refuse a check request before policy evaluation](20261029-authz-agent-adr-0095-refuse-before-policy-evaluation.md)
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md)
- [authz-agent-ADR-0099: Answer check/filter with exactly the rows that a check of each row would allow](20261107-authz-agent-adr-0099-filter-as-a-check-of-each-row.md)

## Context

The agent replaces the PDP of legacy access-control. Projects wrote and tuned their policies against the answers of
legacy, and their applications append the text of a `check/filter` predicate to their own queries as legacy writes it.

The parity suite records the answers of a live access-control 6.1.6 as goldens and compares the agent with them. Some
recorded answers are defects: for the same policy data and the same request, the answer depends on the order in which
legacy evaluates the operands of a condition, or on which of two sources failed. The suite lists each case where the
agent answers differently, still runs it, and compares the agent with the recorded entry.

## Decision

We will give the legacy answer by default, depart from it without a separate decision only to remove a defect of
meaning and only toward less access, and record every other departure in an ADR rule that a parity entry can cite.

### Terms

- **Legacy answer**: the HTTP status and the body that the PDP of access-control 6.1.6 returns for a request, as the
  goldens of the parity suite record it.
- **Denies**: legacy, or a golden, denies each resource and each row that the legacy answer does not allow, also where
  the status of that answer is not 200.
- **Departure**: a request for which the agent's status or body differs from the legacy answer.
- **Defect of meaning**: a legacy answer that, for policy data the legacy PAP accepts, has one of these properties:
  1. it changes when the operands of an `AND` or an `OR` are swapped;
  2. it depends on which of the sources a request reads failed, or in which order they failed;
  3. a `check/filter` answer admits a row that `check/resource` denies for that row, with the predicate of each rule
     taken as its condition on the row, as in ADR-0099 R1.
- **Narrowing departure**: a departure where every resource the agent allows, legacy allows too, and every row the
  agent's filter admits, the legacy filter admits too.
- **Defect of the agent**: a fault of the agent that makes its answer differ from the legacy answer where neither R2 nor
  a rule of an ADR allows the difference. One parity case can have several such defects, and a fault that another one
  hides is a defect of the agent too. A defect of meaning, and any other defect of legacy, is a property of the legacy
  answer and not a defect of the agent.

### Rules

#### The default

- **R1** (`translate`, `snapshot`, `client`, `handler`, `verify`). The agent gives the legacy answer to every request,
  except where R2 allows the departure or a rule of an ADR names it. A legacy behavior that allows access is kept until
  such a rule names it.

#### Departures without a separate decision

- **R2** (`translate`). A departure that removes a defect of meaning needs no ADR of its own, provided it is a narrowing
  departure. A departure that removes a defect of meaning and allows more than legacy is governed by R5.
- **R3** (`translate`). The answer does not depend on the order of the operands of an `AND` or an `OR`. The agent
  evaluates every operand that can change the result, and does not reproduce the point at which legacy stops evaluating
  a condition. ADR-0098 R19 item 2 is the exception: when the answers of one decision request pass the limit of that
  item, which source fails can depend on when each call finishes reading its body and when each item of a bulk
  request derives its records.

#### Departures that need a decision

- **R4** (`translate`, `snapshot`, `client`, `handler`, `verify`). A departure that is not a narrowing departure, or
  that has a cause other than a defect of meaning, exists only where a rule of an ADR names it. Code that departs from
  the legacy answer without such a rule violates R1. A rule of an ADR, here and in R1, R5, R6, R8, and R9, is a numbered
  rule; a Context, a Consequence, or a record without numbered rules does not name a departure.
- **R5** (`translate`, `snapshot`, `client`, `handler`, `verify`). A departure that allows a resource or a row that
  legacy denies is named in a rule of an ADR as allowing more, whatever its cause.
- **R6** (`translate`, `snapshot`, `client`, `handler`, `verify`). A behavior legacy does not have, such as an input it
  does not read, a placeholder it does not substitute, or a check it does not make, is added only by a rule of an ADR.

- **R15** (`translate`). `subject allowed` and `subject denied` read the decision that the agent gives, not the one that
  legacy would give. Where the agent gives another definite decision than legacy, the decision that reads it can change
  in either direction, and this is a departure that allows more under R5. A denial that legacy does not give allows more
  through `subject denied` in an ALLOW rule or `subject allowed` in a DENY rule, and a permission that legacy does not
  give allows more through `subject allowed` in an ALLOW rule or `subject denied` in a DENY rule. The rule covers every
  departure of this and other ADRs. Where a rule calls its departure a narrowing departure, or says that it allows
  nothing more, it speaks of the decision in which the departure occurs, not of a decision that reads it. A decision
  that depends on an unknown value is not definite: item 4 of the unknown values of ADR-0098 decides it.

#### The text of an answer

- **R7** (`translate`, `handler`). The body of an answer matches the legacy answer byte for byte, including the
  escaping, the quotation marks, the URL encoding, and a mongodb predicate that is not valid JSON. The JSON of a
  `check/filter` answer writes `<`, `>`, and `&` as they are, not as `\u003c`, `\u003e`, and `\u0026`. ADR-0099 R13
  states how a value from the policy data or the request is substituted into a predicate. A departure under R2 or R4
  changes the bytes that its change of meaning needs and no others. Where legacy writes the elements of a list or the
  terms of a predicate in an order that changes from one run of legacy to the next, that order is not part of the legacy
  answer, and any order matches it. Neither is the text of an error in an answer whose status is not 200, such as the
  message of a 400, so any text matches it. The status of that answer is part of the legacy answer. A rule of an ADR can
  still state the text that the agent writes, as R12 and R13 do.

#### The record of departures

- **R8** (`parity`). Every parity case that the agent answers differently from its golden has an entry in
  `test/parity/suite/accepted_divergences.go`, and the `Decision` of the entry names the ADR and the rule that allow the
  departure, as `ADR-0097 R3`. An entry without such a rule fails the suite. The entry records the answer of the agent,
  and any other answer, that of the golden included, fails the suite. A normalization in the comparison of the suite
  that removes only an order or the text of an error that R7 excludes from the legacy answer is not a departure and
  needs no entry; any other normalization that hides a difference needs one. R11 states the exception for a known defect
  of the agent.
- **R9** (`parity`). An entry whose agent answer allows a resource or a row that the golden denies is marked as allowing
  more (`AllowsMore`), and its `Decision` names a rule under R5.
- **R10** (`parity`). A golden stays as it was recorded when the agent departs from it. The agent's answer goes into
  the entry, never into the golden.
- **R11** (`parity`). A parity case that the agent answers differently from its golden because of a defect of the agent
  may have an entry in a list of known defects, kept apart from the entries of R8, instead of an entry under R8. Only a
  case that the agent already answered wrongly before the change that adds the entry may have one. A golden that the
  change adds is such a case where the agent without the rest of the change answers it wrongly too. Where the agent,
  before the change, answered a case as its golden or as its entry under R8 records, the case gets no entry in this
  list, whether or not an issue reports the defect. The entry names the issue that reports the defect, and an entry
  without an issue fails the suite. The entry records the answer that the agent gave to each of its cases before the
  change that adds the entry, and any other answer fails the suite, the answer of the golden included. A change after
  which the agent gives the answer of the golden, or an answer that has an entry under R8, removes the case from the
  list. Any other answer in place of the recorded one is a regression, and the entry does not take it. The one exception
  is a change that fixes some of the defects of the case but not all of them. The entry then records the new answer,
  provided that all of these hold:
  1. A part of the difference from the golden is gone, and no new difference has appeared. Where the golden allows A, B,
     and C, and the agent allowed only A, the answer that allows A and B meets this item. The answer that allows only B
     loses A and does not meet it, and neither does a 500 or an answer that allows nothing.
  2. The entry names an issue for each remaining defect.
  3. The change shows that the agent had each remaining defect before it. A defect that came to light only once the
     first one was fixed can meet this item too.

  Under the same conditions, such a change may add an entry with the new answer for a case that had none. Where item 1
  cannot be established, as can happen with two predicates of `check/filter`, the recorded answer stays until a change
  removes the case from the list. An agent answer that allows a resource or a row that the golden denies, and that no
  rule under R5 names, fails the suite whatever the list holds, also after a change that fixes only some of the defects.

#### The size of a request

- **R12** (`handler`). The number of items that a check request asks about has a limit. Each element of the request
  array of `check/resource/bulk` counts as one item. In `check/resource/bulk/operations`, v1 and v2, each element of the
  `operations` array of every item or entry counts as one item, a `null` operation included, summed over all items of
  the request. A request over the limit is refused with 400 and the message `The request asks for more than <limit>
  decisions: one for each element of a check/resource/bulk body, or one for each operation of every item or entry of a
  bulk/operations body. The limit bounds the memory and the time one request takes; split the request into requests of
  at most <limit> decisions.`, where `<limit>` is the number, before any decision is made and at the point among the
  checks of the request that ADR-0095 R22 gives. Legacy sets no such limit and answers 200 to a bulk request of 3000
  items; the limit is new behavior under R6.
- **R14** (`handler`). In a request to `check/resource/bulk/operations`, v1 or v2, the length of the `id` of each item
  or entry, in bytes of UTF-8, times the number of elements of its `operations`, summed over all items, has a limit. A
  request over the limit is refused with 400, before any decision is made and at the point among the checks of the
  request that ADR-0095 R22 gives. Legacy sets no such limit; the limit is new behavior under R6.

#### The body of a check request

- **R13** (`handler`). A body of `check/resource`, `check/resource/bulk`, or `check/resource/bulk/operations`, in v1 and
  in v2, is refused with 400, before any decision is made and at the point among the checks of the request that
  ADR-0095 R22 gives, when it holds a key that appears twice in one object at any depth, bytes that are not valid UTF-8,
  or a `\u` escape that is one half of a surrogate pair without the other. The same key in two different objects is not
  a repeat. Keys are compared after their escapes are decoded, so `"a"` and `"\u0061"` are one key and `type` and `Type`
  are two, and a repeated key is refused whether or not it names a field of the request. Legacy decides a body with a
  repeated key on the last value of that key; the refusal is a check legacy does not make, under R6. The goldens do not
  record the legacy answer to invalid UTF-8, to an unpaired surrogate escape, or to a body that is not JSON; the three
  messages of 400 that follow are the agent's own.

  A body is readable when it is one JSON value nested no deeper than the agent's limit, with no key repeated within one
  object, with text that is valid UTF-8 and holds no `\u` escape of an unpaired surrogate, and with nothing but space,
  tab, line feed, or carriage return before or after the value. A body that is empty or holds only those four characters
  gets `bad request`. Any other body that is not readable gets 400 with one of three messages:

  1. A body that would be readable if a key could repeat gets `The request body repeats a key within one JSON object.
     Send each key once: parsers differ in which value of a repeated key they read, so a proxy in front of the agent
     and the agent could decide about different resources.`
  2. A body that would be readable if each byte that is not part of valid UTF-8 and each unpaired surrogate escape
     were replaced with U+FFFD gets `The request body is not valid UTF-8, or it holds a \u escape of an unpaired
     surrogate. Send the body as UTF-8, and escape a character outside the Basic Multilingual Plane as a pair of \u
     escapes.`
  3. Every other body that is not readable gets `The request body cannot be read. Send one JSON value, nested at most
     <limit> levels deep, that repeats no key within one JSON object and is valid UTF-8 with no \u escape of an unpaired
     surrogate.`, where `<limit>` is the number. Examples are a body that is not JSON, is cut off, holds two values,
     nests deeper than the limit, holds both a repeated key and invalid text, or holds either of those together with a
     syntax error.

  A sentence that locates the fault follows each of the three messages: `The JSON reader stopped at byte offset 5 from
  the start of the decoded request body.` The offset counts from zero. Where the fault is in an item of a bulk request,
  the sentence names the item too: `The JSON reader stopped in bulk item 0, at byte offset 7 from the start of the
  decoded request body.` The message quotes no part of the body.

  A readable body of a kind the route does not read, such as an array where the route reads an object, gets `bad
  request`. A body that R12 refuses too gets 400 with the message of either rule.

### Justification

A project that tuned its policies against legacy relies on today's denials as much as on its permissions, so the default
is the legacy answer, the defects of legacy included (R1). A legacy defect that allows access is still kept until
someone decides to remove it, because removing it can break a project that, knowingly or not, depends on it.

A defect of meaning is different: the same request gets different answers from equivalent policy data, so no project can
rely on any one of them. Removing it toward less access cannot open anything a project expects closed (R2).

Every other departure changes an answer that a project could have relied on, so it needs a decision that a reviewer can
find and argue with (R4). A departure that allows more is the one that can open data, so it is named as such wherever it
is recorded, including when it follows from a rule about unknown values (R5, R9). New behavior is a departure too: a
policy that works only on the agent cannot move back to legacy (R6).

The agent cannot know what legacy would decide for the operation that `subject allowed` or `subject denied` names, so a
departure in that decision carries over to the one that reads it. The owner decided on 2026-12-28 to accept this for
every departure, in both directions (R15).

Escaping a value or adding brackets would change what the query of an application matches, so the bytes stay. The text
of an error is written for a person, and a client reacts to the status, so the owner decided on 2026-12-28 that the text
is not part of the contract (R7).

The goldens are the evidence of what legacy did, so they are never edited to match the agent (R10).

A defect of the agent is not a decision, so its entry names no rule. Keeping it apart, with its issue, stops the defect
from reading as an accepted departure, and keeps a profile that runs every case in CI from failing on a difference whose
fix is already filed. A list that also took a case that the change itself broke would let a regression pass with an
issue in place of a fix, so only an older defect gets an entry. For the same reason a listed case may not change from
one wrong answer to another: that the case was wrong before does not show that the new answer is no worse. The suite
therefore accepts the recorded answer alone, which also catches an entry that a fix makes stale. A case can have several
defects, and a fix of one of them is worth merging before the others are fixed, so the owner approved the exception for
such a fix and its conditions on 2026-12-26. A defect of the agent that allows more could open data, so the list never
accepts it (R11).

One request of the agent has to fit the memory and the time of one decision. The limit is above the size of a bulk
request in production, which `AGENTS.md` states, so it refuses no request a project sends today. The owner approved the
limit on 2026-12-02 (R12).

The answer of `check/resource/bulk/operations` names an item once under each operation it allows, so a body of 1 MiB
with one long `id` and 200 operations got an answer of 200 MiB. The format fixes the repetition, so the limit is on the
request. A request with as many operations as R12 allows still has room for an `id` many times longer than a UUID in
each of them. The owner approved the limit on 2026-12-22 (R14).

A proxy or a PEP in front of the agent may read the first value of a repeated key, where legacy reads the last. The PEP
then checks one resource, and the agent decides about another. Invalid UTF-8 and an unpaired surrogate escape open the
same gap, because JSON parsers differ in whether they replace such text, keep it, or refuse it. Refusing the body leaves
one reading of every body the agent decides, and it allows nothing that legacy denies. The owner decided on 2026-12-07
to keep the refusal (R13).

A body that a parser reads whole once one kind of fault is allowed gets a message that names that kind, so the client
can fix the body. Every other unreadable body gets one message that lists every rule: which fault a parser reports first
depends on how it recovers from the faults before it, so a message chosen by the first fault would change with the
parser (R13).

### Alternatives considered

- **A1. Fix every legacy defect the team finds, including those that allow less than intended.** Rejected by R1 and
  R4: a project whose policies rely on such a defect would lose access on migration with no decision anyone can point
  to.
- **A2. Reproduce the order in which legacy evaluates a condition.** Rejected by R3: in the agent, the order of clauses
  comes from the generated module and from the evaluator's early exit, so the answer would change when the module is
  regenerated.
- **A3. Write a mongodb predicate as valid JSON.** Rejected by R7: an application that appends or parses the predicate
  would get a different query. ADR-0099 A12 rejects escaping a substituted value.
- **A4. Accept a divergence with a free-text reason or a design note outside the ADRs.** Rejected by R8: the reason
  cannot be checked against a rule, and a note outside the records drifts from the code.

## Consequences

Negative:

- Legacy defects that allow access stay in the agent until an ADR names each of them.
- A check request that asks about more items than the limit of the agent gets 400, where legacy answers it (R12).
- A `check/resource/bulk/operations` request whose ids, each counted once per operation, take more bytes than the limit
  of the agent gets 400, where legacy answers it (R14).
- A check body with a key repeated in one object gets 400, where legacy decides it on the last value (R13). A body that
  has invalid UTF-8 or an unpaired surrogate escape, is not JSON, is cut off, or nests too deep gets 400 too, and the
  goldens do not record the legacy answer to it (R13).
- A fix of some of the defects of a listed parity case waits for the fixes of the others where nobody can establish that
  the new answer corrects a part of the difference from the golden and adds no new one, as can happen with two
  predicates of `check/filter` (R11).
- A parity case whose legacy answer depends on the order of operands or on which source failed gets a different answer
  from the agent. Its entry in `accepted_divergences.go` names `ADR-0097 R3` for a narrowing departure in the order of
  operands, `ADR-0097 R2` for another narrowing departure, and the rule under R5 that names it otherwise, such as
  ADR-0098 R12.

Follow-ups:

- The entries for `general-pip-dict` in `test/parity/suite/accepted_divergences.go` name
  `docs/parity/general-pip-dict-divergences.md`, which is not in the repository, and they allow what legacy denies. The
  departure is the one that ADR-0083 R12 names, so R8 requires the entries to cite that rule (#266, #267).
- The substitution of `${subject.isM2M}` in `requestAttributes`, which legacy does not perform, is a decision of the
  owner without a record. It needs an ADR rule under R6.
- Three records depart from legacy without a numbered rule that names the departure, so their parity entries have no
  rule to cite under R8. Each needs a rule that names it, as ADR-0083 R12 does for a number or a boolean that a PIP
  gives:
  1. ADR-0082, whose first Negative table lists the bugs of Jayway 2.9.0 that the agent does not repeat, some of which
     allow more, such as `=~` over a missing member in the condition of a DENY rule.
  2. ADR-0093, whose first Negative bullet turns `tenant-claim/tc7-claim-in-the-end-user-token` from `false` to `true`.
  3. ADR-0083 (#266), whose rules numbered below 11, which PR #205 adds, define how two values compare and name none of
     these departures, each of which can allow more: a number equals a number of the same value
     (`vm-in-numbers-alone/decimal-integral`, `sp44-literals-ln-elem-leading-zero-or/a-n`) and a string that holds it;
     `IS SUBSET` ignores case (`vm-is-subset-strings-alone/upper-case-string`); an element that is not a string matches
     on the right of `IS SUBSET` (`v16-is-subset-119/p13-a-n`, `v16-is-subset-119/p09-a-n`); a list compares with its
     text in document order; and an order comparison with the whole `resource`, such as
     `resource > 5 OR resource.a == 'y'`, is false, where legacy ends the rule (`ok-whole-resource-greater-than-or`).
