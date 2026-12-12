# Check every write with the agent's reader, and refuse a write whole with a list of errors

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.
- The Netcracker/qubership-authz-agent maintainers (`kichasov`) set the limit values of R9 to R13, R16, and R18.

#### Related ADRs

- [authz-agent-ADR-0082: Evaluate jsonPath with our own Go package instead of a third-party library](20261023-authz-agent-adr-0082-own-jsonpath-evaluator.md):
  the JSONPath subset that R20 checks.
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the reader that checks a write.
- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the administration routes (R2).
- [authz-agent-ADR-0109: Keep tenant configurations in PostgreSQL, one JSON document per top-level policy set](20261203-authz-agent-adr-0109-policy-admin-storage.md):
  a write commits whole (R7) and after the previous write to its tenant (R8); the `jsonb` values whose stored size R12
  and R16 limit (R4, R5), and the form of their numbers (R18).
- [authz-agent-ADR-0110: Distribute the configuration of all tenants, and hold a poll that has nothing new](20261203-authz-agent-adr-0110-policy-admin-distribution.md):
  the collection routes, whose responses R13 limits.
- [authz-agent-ADR-0111: Verify every token on the routes of authz-policy-admin, and let tenant administrators and policy managers write](20261203-authz-agent-adr-0111-policy-admin-access.md):
  the callers that may write.

## Context

ADR-0090 decides that the agent reads the policy sets and PIP declarations of a tenant through one strict reader. An
element that the reader cannot read, or an unsupported form (ADR-0090), makes the agent reject the new snapshot of that
tenant: the tenant keeps its previous configuration and gets no later change until the element is fixed, and the agent
denies the requests of a tenant with no snapshot yet. The author of the policy learns of it only from the agent's logs
and metrics. The agent does not read obligations.

The administration routes of ADR-0108 R2 write policy sets, PIP declarations, obligations, and permissions; some build
the stored policy set from the fields of the request.

## Decision

We will check the policy sets and PIP declarations a write adds or changes with the reader of authz-policy-admin's own
release, which the agent of that release uses, check every body against its request format and semantic PIP rules, and
answer a refused write with a list of its errors, as R1 to R20 state.

### Terms

- **write**: a request that ADR-0111 allows, to a route of ADR-0108 R2 other than a `GET` route.
- **stored form**: an element as authz-policy-admin stores it, after it builds the element from the fields of the
  request where the route does so.
- **stored size**: of one or more tenant configurations, the sum of the lengths in bytes, in UTF-8, of the canonical
  JSON text of each `jsonb` value that holds their top-level policy sets, PIP declarations, and obligations (ADR-0109
  R4, R5, R18). Canonical JSON here is compact UTF-8 JSON with object keys in ascending byte order, numbers in the form
  of ADR-0109 R18, and Go `encoding/json` string escaping with HTML escaping disabled (`\"`, `\\`, `\b`, `\f`, `\n`,
  `\r`, and `\t` as two-byte escapes; other characters below `U+0020`, `U+2028`, and `U+2029` as lowercase `\uXXXX`;
  `<`, `>`, `&`, and all other UTF-8 characters unescaped). Both a value read back from the database and a value a
  write would store are canonicalized into this form before measurement.
- **blank string**: a string that is empty or holds only Unicode white-space characters.
- **built-in subject attribute**: one of `subject.id`, `subject.name`, `subject.type`, `subject.serviceAccount`,
  `subject.roles`, `subject.scopes`, `subject.permissions`, or `subject.isM2M` (`subject.permissionScope` and
  `subject.permissionScope.*` are not in this set).
- **written element**: a top-level policy set that a write adds or changes, or a PIP declaration that a write adds or
  replaces. A write changes a top-level policy set when it replaces the set, changes its own fields or its status, or
  adds, changes, or removes an element the set contains. A policy set or a PIP declaration that the write removes is not
  a written element.
- **reader**: the reader of ADR-0090.
- **request format**: the format of the body of a route in the OpenAPI document of authz-policy-admin.
- **collection response**: the body of a collection route of ADR-0110 with no `resource_types` filter.

### Rules

#### Content

- **R1** (`policy-admin`). A write is refused when the reader fails or isolates a written element in its stored form,
  finds in it an unsupported form, or marks a policy set in it as failing every evaluation, except as R17 states. A
  written top-level policy set is read whatever its status. Top-level policy sets and PIP declarations that the write
  leaves unchanged are not checked.
- **R19** (`policy-admin`). Before invoking the reader on a written PIP declaration, authz-policy-admin checks whether
  its stored form carries an explicit `pipType` that is a blank string; except as R17 states, such a declaration gets
  one `FORMAT_INVALID` error under R20 and is not passed to the reader. For every other written element,
  authz-policy-admin has the reader build the tree from its stored form. For an element whose tree the reader built,
  authz-policy-admin applies the checks of R1 and R2 and the depth limit of R10 to that tree, and applies the length
  limit of R10 and the remaining checks of R20 to the stored form of the element. Except as R17 states, a written
  element whose tree the reader does not build gets one error under R1, with the reader's text, and R1, R2, R10, and
  R20 report no other error for it.
- **R2** (`policy-admin`). A write is refused when a written element reads a PIP that the tenant configuration the write
  would leave does not declare, except as R17 states.
- **R3** (`policy-admin`). A write that removes or replaces a PIP declaration is not refused because a stored policy set
  reads that PIP.
- **R4** (`policy-admin`). A write is refused when its body holds two policy sets, two policies, or two rules with one
  id, or two PIP declarations with one name; when, in the tenant configuration it would leave, a PIP name that the write
  declares is declared in two domains; or when, in that configuration, two policy sets, two policies, or two rules have
  one id and at least one of the two is a written element or is contained in one. Ids are compared at every depth of the
  configuration, and a policy set, a policy, and a rule may share an id with one another. R17 limits this rule.
- **R5** (`policy-admin`). authz-policy-admin stores every element of a write, nested elements included, with the tenant
  of the request (ADR-0111 R4) as its tenant.
- **R6** (`policy-admin`). A member of the body of a write that its request format does not know is dropped, is not
  stored, and does not refuse the write, except as R18 states.
- **R7** (`policy-admin`). A write whose body does not match its request format is refused.
- **R18** (`policy-admin`). A write is refused when its body holds an object with two members of one name, a string with
  the escape `\u0000` or with a `\u` escape of a surrogate that is not part of a pair, a number outside the range of the
  PostgreSQL type `numeric`, or a number whose form under ADR-0109 R18 is longer than 64 characters.
- **R8** (`policy-admin`). authz-policy-admin checks a write with the reader of its own release, the one the agent of
  that release uses, and keeps no copy of its rules.
- **R20** (`policy-admin`). When building the stored form of a PIP declaration, authz-policy-admin defaults an absent or
  `null` `pipType` to `GENERAL`, defaults an absent or `null` `type` to `UUID`, trims surrounding Unicode white space
  and characters up to `U+0020` from a non-null `type`, and drops `httpMethod` on every `pipType` other than `GENERAL`.
  A `pipType` that is a non-blank string other than `GENERAL`, `FILTERED`, `HEADER`, `TOKEN`, `MAPPING`, or
  `PERMISSION_SCOPE`, or a PIP name without the `subject.` prefix, fails tree build with `ELEMENT_UNREADABLE` under R1
  and R19. Except as R17 states, authz-policy-admin refuses a write when a written PIP declaration breaks any of these
  semantic rules on its stored form:
  - An explicit `pipType` that is a blank string is refused with `FORMAT_INVALID` before the reader runs (R19).
  - `name` matches `^subject(\.[a-zA-Z_][a-zA-Z0-9_]*)+$`; `subject.permissions` and `subject.permissions.*` are
    reserved for and required on `MAPPING` declarations, and `subject.permissionScope` and `subject.permissionScope.*`
    are reserved for and required on `PERMISSION_SCOPE` declarations (`FORMAT_INVALID`).
  - `type` is exact-case `UUID`, `REGULAR`, or `JSON`; a `type` that is a blank string or another unrecognized value is
    refused (`FORMAT_INVALID`). `type: JSON` is allowed only on `GENERAL` and requires `jsonPath` to be a non-blank
    string of at most 256 characters starting with `$` (`FORMAT_INVALID`). Only when `pipType` is `GENERAL`, `type` is
    `JSON`, and `jsonPath` passes those checks does authz-policy-admin compile the `jsonPath` expression in the JSONPath
    subset of ADR-0082 (`FORM_NOT_EXECUTABLE`).
  - `HEADER` requires `header` to be a non-blank string that, after trimming surrounding Unicode white space, is
    neither `authorization` nor `tenant` (case-insensitive); `TOKEN` requires `claim` to be a non-blank string;
    `PERMISSION_SCOPE` requires `url` to be a non-blank string of at most 2048 characters allowing only `${subject.id}`
    among `${subject}` and `${subject.*}` placeholders (`FORMAT_INVALID`).
  - `GENERAL` and `FILTERED` require `url` or `beanName` to be a non-blank string (`FORMAT_INVALID`). When `url` is a
    non-blank string, authz-policy-admin enforces four URL-mode checks (`FORMAT_INVALID`), and declarations whose `url`
    is absent or a blank string skip them: `url` obeys the 2048-character and `${subject.id}`-only rules; each item of
    `headers` (a comma-separated segment of a non-empty string, or an element of a string array), trimmed of surrounding
    Unicode white space, is neither empty nor `authorization` or `tenant` (case-insensitive); `FILTERED` requires
    `resourceType` to be a non-blank string; and `GENERAL` allows an absent or `null` `httpMethod` and requires any
    non-null `httpMethod` to be exact-case `GET` or `POST`, refusing explicit `""` or any other value.
  - `GENERAL` and `FILTERED` validate `requestAttributes` regardless of `url` or `beanName`. Object keys at any depth
    may not contain `${...}` placeholders (`FORMAT_INVALID`). In string values at any depth, bare `${subject}`, bare
    `${resource}`, and any `${resource.*}` not matching `^resource(\.[a-zA-Z_][a-zA-Z0-9_]*(\[(?:[0-9]+|\*)\])*)+$` are
    refused (`FORMAT_INVALID`), while placeholders outside `${subject}`, `${subject.*}`, `${resource}`, and
    `${resource.*}` are allowed. Each `${subject.*}` reference other than a built-in subject attribute is checked in
    order: invalid identifier syntax against `^subject(\.[a-zA-Z_][a-zA-Z0-9_]*)+$` gives `FORMAT_INVALID` (taking
    precedence over declaration lookup); an undeclared name in the tenant configuration the write would leave gives
    `PIP_NOT_DECLARED` on verbatim name lookup; and a declared PIP whose `pipType` is neither `HEADER` nor `TOKEN` gives
    `FORMAT_INVALID`.
  - `MAPPING` validates each outer key of `productMapping` and `customMapping` as a bare attribute name (without
    `${...}`). A key not starting with `subject.` followed by at least one character gives `FORMAT_INVALID`. Every
    other key follows the same ordered check as `${subject.*}` references in `requestAttributes` (built-in subject
    attribute, identifier syntax, verbatim declaration lookup, and `HEADER` or `TOKEN` `pipType`).
- **R17** (`policy-admin`). A write whose every change removes an element of the tenant configuration or sets the status
  of a policy set to a value other than `ACTIVE` is not refused by R1, R2, R4, R10, R12, R16, or R20.

#### Limits

- **R9** (`policy-admin`). A write whose body is larger than 10 MiB (10485760 bytes) gets 413 with the body of R15 and
  changes nothing.
- **R10** (`policy-admin`). A write is refused when a written element holds a policy set nested deeper than 8 levels
  (counting a top-level policy set as level 1), or a target or a condition longer than 65536 characters, except as R17
  states.
- **R11** (`policy-admin`). A write is refused when the tenant configuration it would leave holds more than 50000 policy
  sets, policies, rules, and PIP declarations counted together, and more than before the write.
- **R12** (`policy-admin`). A write is refused when the stored size of the tenant configuration it would leave is larger
  than 16 MiB (16777216 bytes), and larger than before the write, except as R17 states.
- **R13** (`policy-admin`). A write is refused when, after it, a collection response would be larger than 24 MiB
  (25165824 bytes), and larger than before the write. Writes that make a collection response larger take effect one
  after the other across all tenants, each checked on what the previous one committed.
- **R16** (`policy-admin`). A write is refused when, after it, the stored size of the tenant configurations of all
  tenants is larger than 64 MiB (67108864 bytes) and larger than before the write, or those configurations hold more
  than 150000 policy sets, policies, rules, and PIP declarations counted together and more than before the write. Each
  of the two limits refuses on its own. Writes that make either measure larger take effect one after the other across
  all tenants, each checked on what the previous one committed. R17 limits this rule.

#### Refusal

- **R14** (`policy-admin`). A write that a rule of this record refuses changes nothing and gets 400, except as R9
  states. The checks of this record read the tenant configuration that the previous write to the tenant committed
  (ADR-0109 R8).
- **R15** (`policy-admin`). The body of a refusal under R1, R2, R4, R7, R9 to R13, R16, R18, or R20 is JSON with a
  `message` and a list of every error that the checks of this record report, with at least one for each written element
  and each limit that a check refuses. Each error names its code, a text, and, where it concerns an element, that
  element by its id or name. The codes are `FORM_NOT_EXECUTABLE` (R1, an unsupported form or a policy set marked as
  failing every evaluation; R20, an unsupported `jsonPath` expression), `ELEMENT_UNREADABLE` (R1, the other cases),
  `PIP_NOT_DECLARED` (R2; R20, an undeclared PIP referenced in `requestAttributes` or `MAPPING`), `DUPLICATE_ELEMENT`
  (R4), `FORMAT_INVALID` (R7, R18, and the other cases of R20), and `LIMIT_EXCEEDED` (R9 to R13, R16).

### Implementation notes

Adds no requirement. The reader reads each written element on its own, so one failing element does not hide another. The
reader builds the tree of an element, and authz-policy-admin walks a built tree for isolated elements, unsupported
forms, policy sets that fail every evaluation, the PIPs it reads, and its depth. authz-policy-admin computes the length
of a number under R18 from its digits and its exponent, before it writes the number out. authz-policy-admin
canonicalizes both the value a write stores and the value read back from PostgreSQL `jsonb` before measuring `stored
size`, so `jsonb` key reordering and `\u` escapes produce no size drift between write and readback.

### Justification

A write the agent cannot load would hold back every later change of its tenant, so the author hears of it in the answer
instead (R1, R8). An element whose tree is not built has nothing to walk, so its one error is the reader's (R19). A tree
keeps the parsed target or condition and not its text, so the length of the text is measured on the stored form (R19).
Checking semantic PIP metadata on write catches missing fields, invalid `jsonPath` expressions, cyclic or invalid PIP
references, and prohibited `authorization` or `tenant` header forwarding before a runtime call fails, while accepting
`beanName` without `url` keeps in-process evaluators working during migration (R20). The limits of R9 to R13, R16, and
R18 are sized for 3 tenants and 10000 policies in all with headroom below gateway and agent response budgets.
`jsonb` cannot hold a string with `\u0000` or with a `\u` escape of a surrogate that is not part of a pair, or a number
outside `numeric` (R18). Of two members with one name, it keeps only the last, which drops a member without an error
(R18). The database returns a number written out in full, so a number of a few bytes with a large exponent would take up
to 131072 digits in every read, in authz-policy-admin and in the agent (R18). A write that only removes elements or
takes top-level policy sets out of `ACTIVE` lets an author take a broken policy set out of use without repairing it
first, including one stored before these checks and one in a tenant over a size limit (R17). A count or size limit
refuses only a write that grows past it, so a tenant over a limit can still shrink (R11 to R13, R16). A request with an
M2M token names its tenant (ADR-0111 R3), so limits per tenant do not bound the database: inactive policy sets under
ever new tenants would pass R11 to R13 (R16). A refusal names a policy set, a policy, or a rule by its id (R15), and the
routes under `/access/v1/policySets/{id}` name a policy set by its id, so an id names one element of its kind in a
tenant (R4). Deployments often replace PIP declarations before the policies that read them (R3). Tools that send fields
of another version keep working (R6).

### Alternatives considered

- **A1. Check only the format of a write.** Rejected by R1.
- **A2. Check the whole tenant configuration on every write.** Rejected by R1: an element stored before this check would
  block every write to its tenant.
- **A3. Refuse the removal of a PIP that a stored policy set reads.** Rejected by R3.
- **A4. Refuse a write with an unknown member.** Rejected by R6.
- **A5. Keep a copy of the agent's reading rules in authz-policy-admin.** Rejected by R8: the copies would drift.

## Consequences

Negative:

- A construct that in-process evaluators execute and the agent does not support yet is refused on a write (R1).
- A change to a top-level policy set that R1, R2, R4, or R10 refuses because of an element the write leaves as it is,
  such as a policy that reads a PIP removed under R3, is refused until the write also repairs that set, unless R17
  covers the write.
- When a collection response is over 24 MiB, a status change of a contained policy set that makes it larger is refused,
  while taking its top-level policy set out of `ACTIVE` is not (R13, R17).
- A policy set that reads a removed PIP stays stored (R3).
- A typo in a member name is dropped without an error (R6).
- A body with two members of one name is refused, even in a field whose value is free JSON (R18).
- A number with a large exponent, such as `1e100000`, is refused even though its body text is short (R18).
- A `GENERAL` or `FILTERED` PIP declaration that names only `beanName` is accepted for in-process evaluators even
  though the agent cannot invoke Java beans (R20).
- Writes that make a collection response or the installation larger run one at a time across all tenants (R13, R16).
- Once the installation is full, a write that grows a tenant is refused even when that tenant is far below its own
  limits (R16).
- An agent older than authz-policy-admin may reject an element that authz-policy-admin accepted (R8).

Follow-ups:

- The record on the import of existing tenant configurations (ADR-0108 R8).
- The upgrade page orders the agent no later than authz-policy-admin (R8).
- The OpenAPI document states the request formats and the body of a refusal (R6, R7, R15, R20).
