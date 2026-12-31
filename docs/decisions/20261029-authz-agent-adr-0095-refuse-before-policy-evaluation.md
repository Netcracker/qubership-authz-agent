# Refuse a check request before policy evaluation

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) approves this record. On 2026-11-23 the owner and the project
  architect (`mr-joom`) agreed to drop the M2M modes, and with them `TOKEN_KIND_NOT_ALLOWED`.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0080: Replace Envoy, the Lua filters, and the OPA container with one Go service that embeds OPA](20260907-authz-agent-adr-0080-single-go-service-with-embedded-opa.md):
  ADR-0095 R6 replaces, for a 401 and a 403, its statement in **Decision** that "the check family keeps its legacy error
  bodies".
- [authz-agent-ADR-0083: Compare two scalars by one rule in every operator, and two lists or two objects exactly](20261024-authz-agent-adr-0083-operands-as-java-values.md)
- [authz-agent-ADR-0091: Verify tokens before policy evaluation against the keys of trusted issuers](20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md)
- [authz-agent-ADR-0092: Accept any verified token in Authorization and limit a caller that is not M2M to its tenant](20261029-authz-agent-adr-0092-tokens-in-authorization.md)
- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md)
- [authz-agent-ADR-0094: Accept Kubernetes service account tokens from the namespaces of the installation](20261029-authz-agent-adr-0094-kubernetes-service-account-tokens.md)
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md)
- [authz-agent-ADR-0099: Answer check/filter with exactly the rows that a check of each row would allow](20261107-authz-agent-adr-0099-filter-as-a-check-of-each-row.md)
- [authz-agent-ADR-0103: Deny every request of a tenant without a published snapshot, and keep readiness on /ready](20261112-authz-agent-adr-0103-tenant-without-a-snapshot.md)
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](20261123-authz-agent-adr-0104-trusted-provider-files.md)

## Context

A check request carries a caller's token, optionally a user's token, and a tenant. ADR-0091, ADR-0092, ADR-0093,
ADR-0094, and ADR-0104 decide how each is verified and what each may reach, and each of them can refuse the request. The
tenant depends on the verified `Incoming-Token`, and the check of a caller depends on the tenant, so the steps need one
order.

Policies read the roles of the subject from the claim `realm_access.roles`, which Keycloak writes as a list of strings
by default. The goldens record two kinds of token whose claim is a string, each sent in `Incoming-Token` beside an M2M
token in `Authorization`:

- For a token that Keycloak issued through a mapper that writes a string, legacy allows a resource by a policy whose
  condition is `true`. A policy whose condition reads `subject.roles` denies, even where the other operand of its `OR`
  is true (`check-resource-v1-outcome/regular/ts69-scalar-roles/`, allowed in `token-accepted`).
- For a token that the parity suite built and signed, legacy denies under every recorded policy
  (`check-resource-v1-outcome/regular/ic72-roles-string/`) and allows nothing on the bulk routes and `check/filter`
  (`o78-bulk-ic72-roles-string/`, `o78-bulkops-ic72-roles-string/`, `o78-filter-ic72-roles-string/`). Each of these
  policies has a condition that reads `subject.id`, `subject.name`, or `subject.roles`.

The goldens do not show why the answers differ: the tokens differ in their signer and in other claims.

Policies read the identifier of the subject from the claim `sub`, which RFC 7519 defines as a string. Legacy evaluates
the policies for an `Incoming-Token` whose `sub` is a list or a number. For a list, `subject.id` and `subject.name` are
`null`, and the role that the token holds does not match, although the token also holds a name. A condition that tests
`subject.roles IS EMPTY` then denies, even where the other operand of its `OR` is true
(`check-resource-v1-outcome/regular/ic72-sub-array/`). For a number, the name and the roles are read, and `subject.id`
is not `null` (`ic72-sub-number/`). With an absent `sub` or one that is `null`, only `subject.id` is `null`
(`ic72-sub-absent/`, `ic72-sub-null/`).

## Decision

We will run the checks of a request in one order before policy evaluation, the parsing of its body included. A refusal
there has an empty response body, and its reason code goes to the audit and a metric. A request whose parameters or body
the agent cannot accept gets a 400 with a message instead, or a 413 where the body is too large.

### Terms

- **Refusal**: the end of a check request before policy evaluation, with a status and a reason code of R16. A token can
  be refused without a refusal of the request, as R3 states. The answers that R22 lists with a status, those of
  the HTTP server included, have no reason code, so they are not refusals in this sense.

### Rules

#### The steps before policy evaluation

- **R1** (`handler`). The agent runs these steps in this order, and checks the parameters and the body where R22 states:
  1. Read and verify the token in `Authorization`: ADR-0092 R1, the checks of ADR-0091, ADR-0094, and ADR-0104,
     ADR-0095 R19, and ADR-0095 R21.
  2. Verify the token in `Incoming-Token`: the checks of ADR-0091, ADR-0094, and ADR-0104, ADR-0095 R19, and
     ADR-0095 R21.
  3. Take the tenant of the decision (ADR-0093 R1) and log a mismatch (ADR-0093 R8).
  4. Compare a caller that is not M2M with that tenant (ADR-0092 R4, ADR-0092 R5).
  5. Refuse a request that ADR-0093 R22 item 2 names, and evaluate the policies of that tenant for every other one,
     except where R5, R18, or R20 gives a denial instead.
- **R2** (`handler`). A refusal in step 1 is a 401, or a 503 for `TOKEN_KEYS_UNAVAILABLE`.
- **R22** (`handler`). The agent checks the parameters and the body of the request after step 1 of R1 and before
  step 2. A request that step 1 refuses gets the refusal of R2 whatever its parameters and its body hold. The exception
  is a request that the HTTP server does not receive whole: it takes too long to arrive, its headers or its body are too
  large, or it is not valid HTTP. The HTTP server answers it before step 1 with 408, 431, 413, or 400, and no step runs.
  A request that passes step 1 and that this rule refuses gets the status of its item, and no later step runs, whatever
  that step would answer, such as a 503, a 403, or the denial of every resource:
  1. 400 with a message under ADR-0097 R12, ADR-0097 R13, or ADR-0097 R14, and where legacy answers 400 to the request
     whatever the policies hold, such as a request to `check/filter` without `resourceType`, a body of another route
     with no value in `type`, `operation`, or `operations` (`rp44-088`, `g75-types-bulk`), or a bulk body with two items
     of one `id`;
  2. 400 with a message where the agent cannot decompress the body, whose `Content-Encoding` names a coding such as
     `gzip`;
  3. 413 where the body is over a limit once decompressed.

  The agent reads no body of a request to `check/filter`. The 400 of ADR-0098 R25 and of ADR-0083 R13 comes from the
  evaluation in step 5, so a request that R5, R18, or R20 answers instead of the evaluation does not get it.
- **R3** (`handler`). A failure in step 2 does not end the request: R18 gives its answer in step 5. The exception is
  `TOKEN_KEYS_UNAVAILABLE`, which ends the request with a 503, because the tenant of step 3 cannot be known.
- **R18** (`handler`). In step 5, a request that is not refused and whose `Incoming-Token` failed in step 2 with a
  reason code other than `TOKEN_KEYS_UNAVAILABLE` gets, instead of policy evaluation, status 200 and the denial of every
  resource of ADR-0103 R1, with the reason code as the denial reason. This holds on every check route of ADR-0092,
  `check/filter` and the bulk routes included. This rule comes before item 1 of R20: the agent does not read the claim
  `tenant-id` of an `Incoming-Token` that failed in step 2.
- **R4** (`handler`). A refusal in step 4 is a 403, or a 503 for `DEFAULT_TENANT_NOT_TRANSLATED` of ADR-0093 R22.
- **R5** (`handler`). In step 5 a request whose tenant of the decision is a tenant without a snapshot, as ADR-0103
  defines it, gets the denial of ADR-0103 R1 with the denial reason of ADR-0103 R2, where neither R18 nor R20 answers
  the request.
- **R20** (`handler`). A claim `tenant-id` that is a number, a boolean, a list, or an object is a non-empty claim that
  names a tenant equal to no other tenant, the default tenant included, and equal to no key of the policy data. A claim
  that is `null` counts as absent. Two results follow:
  1. where the claim of the `Incoming-Token` selects the tenant of the decision under ADR-0093 R1 item 1, a request that
     reaches step 5 gets status 200 and the denial of every resource of ADR-0103 R1, whatever `tenant_id`, the `Tenant`
     header, and the policies hold, and the denial reason says that the claim is not a string;
  2. a caller that is not M2M gets the 403 of ADR-0092 R4 with `CALLER_TENANT_MISMATCH` where its own claim or the claim
     of item 1 has such a value, also where both tokens hold the same value.

#### The roles of a token

- **R19** (`verify`, `handler`). A token in `Authorization` or in `Incoming-Token` fails with `TOKEN_ROLES_INVALID` when
  its claim `realm_access` is present, is not `null`, and is not an object, or when `realm_access.roles` is a string, a
  number, a boolean, or an object, or a list with a `null`, a list, or an object among its elements. A `realm_access` or
  a `realm_access.roles` that is missing or `null`, and a list without such an element, pass this check. So a number or
  a boolean among the elements passes it, as in `[123, true]`. A token in `Authorization` that fails it is refused under
  R2, and a request whose `Incoming-Token` fails it gets the denial of R18. The check is a narrowing departure under
  ADR-0097 R6.

#### The subject of a token

- **R21** (`verify`, `handler`). A token in `Authorization` or in `Incoming-Token` fails with `TOKEN_SUBJECT_INVALID`
  when its claim `sub` is a number, a boolean, a list, or an object. A missing claim and a claim whose value is `null`
  pass this check; ADR-0094 R16 still refuses a Kubernetes token with either. A token in `Authorization` that fails it
  is refused under R2, and a request whose `Incoming-Token` fails it gets the denial of R18. The check is a narrowing
  departure under ADR-0097 R6.

#### Refusals

- **R6** (`handler`). A refusal has an empty body.
- **R7** (`handler`). A 503 carries `Retry-After: 60`.
- **R8** (`handler`). A 401 carries `WWW-Authenticate: Bearer` for `TOKEN_MISSING` and `TOKEN_SCHEME_INVALID`, and
  `WWW-Authenticate: Bearer error="invalid_token"` for every other code, as RFC 6750 requires.
- **R9** (`handler`). Every refusal carries `X-Request-Id` in the response.
- **R10** (`handler`). The reason code goes to the audit and a metric, and an operator finds the event by the
  `X-Request-Id` of R9.
- **R11** (`handler`). A refusal writes an audit record and a CEF event, within the limit of R12, and neither ever holds
  the token.
- **R12** (`handler`). Audit records and CEF events of refusals are rate-limited per client address and reason code.
  Past the limit no event is written, and the metric of R13 still counts the refusal.
- **R13** (`handler`). The metric counts every refusal, labeled by the reason code and never by the `iss` or the realm
  of an unverified token.
- **R17** (`handler`). An audit record or a CEF event names the source of a token only as ADR-0091 R74 allows.
- **R14** (`handler`). A refusal writes one line in the application log, which has no stack trace and is not an error.
- **R15** (`handler`). `api/openapi.yaml` drops the body of a 401 and documents the 403, the 408, the 413, and the 503.

#### The reason codes

- **R16** (`handler`). This table indexes every code of a refusal. The rule in a row states when the code applies:

  | Status | `reasonCode` | Rule |
  | --- | --- | --- |
  | 401 | `TOKEN_MISSING`, `TOKEN_SCHEME_INVALID` | ADR-0092 R1 |
  | 401 | `TOKEN_FORMAT_INVALID` | ADR-0091 R40 |
  | 401 | `TOKEN_ALG_NOT_ALLOWED` | ADR-0091 R41, ADR-0091 R79 |
  | 401 | `TOKEN_ISSUER_UNKNOWN` | ADR-0104 R21 |
  | 401 | `TOKEN_KID_MISSING` | ADR-0091 R22 |
  | 401 | `TOKEN_KID_UNKNOWN` | ADR-0091 R23, ADR-0091 R39 |
  | 401 | `TOKEN_SIGNATURE_INVALID` | ADR-0091 R43 |
  | 401 | `TOKEN_AUDIENCE_MISSING`, `TOKEN_AUDIENCE_INVALID` | ADR-0094 R14; ADR-0104 R26 |
  | 401 | `TOKEN_EXP_MISSING`, `TOKEN_EXPIRED`, `TOKEN_NOT_YET_VALID` | ADR-0091 R44, ADR-0091 R45 |
  | 401 | `TOKEN_IAT_MISSING`, `TOKEN_IAT_INVALID` | ADR-0091 R46, ADR-0091 R47, ADR-0091 R48 |
  | 401 | `TOKEN_NAMESPACE_NOT_ALLOWED` | ADR-0094 R25 |
  | 401 | `TOKEN_SUBJECT_INVALID` | ADR-0094 R16; ADR-0095 R21 |
  | 401 | `TOKEN_ROLES_INVALID` | R19 |
  | 403 | `CALLER_TENANT_MISMATCH` | ADR-0092 R4; ADR-0095 R20 |
  | 503 | `TOKEN_KEYS_UNAVAILABLE` | ADR-0091 R23, ADR-0091 R37, ADR-0091 R38, for either header |
  | 503 | `DEFAULT_TENANT_NOT_TRANSLATED` | ADR-0093 R22 |

### Implementation notes

Adds no requirement. Under R19, the roles of a token that reaches policy evaluation are missing, `null`, or a list
without a `null`, a list, or an object among its elements. The translator may therefore leave every other form out of
the values that `subject.roles` can take from a token. On a request with `userId` the roles come from User Management.
Where that lookup fails, they are an unknown value of ADR-0098, and a target over them is an unknown target, as ADR-0099
Terms define it, so the translator still needs a branch for it.

### Justification

The owner decided on 2026-12-26 that the token in `Authorization` comes before the body, so the agent parses no body of
a caller whose token it did not verify, and that the body comes before every other step, so a body that R22 refuses gets
the same answer whatever the user token and the tenant are. The owner decided the same for the parameters on 2026-12-28.
The 400 of ADR-0098 R25 and ADR-0083 R13 depends on what the evaluation reads, so it belongs to step 5 (R22).
The HTTP server passes a request on only once it has received it whole, so its own answers come before the token (R22).

The reason of a refusal stays where an operator looks, under the `X-Request-Id` (R9, R10). The `WWW-Authenticate` of a
401 reveals nothing beyond the status (R8). The rate limit keeps a stream of invented tokens from writing one event per
request (R12).

The 503 says that the fault is not the caller's token, and `Retry-After` keeps a client from adding traffic during the
outage (R2, R7). Its 60 seconds is the minute of ADR-0091 R31, in which a source of keys is not asked again.

A user token that fails a check names no user the agent can trust, so no route may answer as if it named someone. The
denial takes the forms of ADR-0103 R1, so a caller sees no answer it does not already handle (R18).

A `tenant-id` that is not a string states a tenant the agent cannot read. Reading the number `1` as the text `1` could
reach a tenant that the issuer did not name. Two such values are not compared, because neither names a tenant that the
caller could belong to (R20).

A `realm_access` that is not an object, a string, a number, a boolean, or an object in `realm_access.roles`, or a
`null`, a list, or an object among its elements, does not come from the default mapper of Keycloak but from a token
built by hand or from a broken protocol mapper, so no project can rely on how legacy evaluates it (R19). R19 covers both
kinds of ADR-0104 R22: the translator can drop these forms only if no kind of token brings them into policy evaluation.

Keeping a string makes the translator build, for each target over the roles, a branch where that target is unknown,
whether or not such a token ever arrives, and more branches for a node with two or more such targets. A `null` element
had the same effect when the cost was measured, and has none under ADR-0083 R19, so the figures are for the two forms
together. On 1113 real policy sets, a translation that leaves out both had these effects. The worst time to evaluate
whether a target is unknown fell from 27.7 ms to 1.06 ms. The rule bodies for nodes with two or more unknown targets
fell from 56744 to 5968. The decision modules shrank by 17%. None of the answers to 4280 requests changed. A refused
request gets no resource, so R19 allows nothing that legacy denies. The measurement keeps a claim that is a number, a
boolean, or an object, and a list or an object among the elements, so refusing these forms gains no speed. The owner
chose to refuse them, and a `null` element too, so that the roles reach policy evaluation only as a flat list without a
`null`, as Keycloak issues them by default. A number or a boolean among the elements passes, because policy evaluation
reads it as a value and compares it under ADR-0083. A comparison such as `subject.roles CONTAINS '123'` over the role
`123` has one definite result there, so refusing such a role would simplify nothing (R19).

A number, a boolean, a list, or an object in `sub` makes the token malformed, and one rule for all four is simpler to
predict than a separate result for each. A refused request gets no resource, so R21 allows nothing that legacy denies. A
token whose `sub` is missing or `null` names no subject but still states its other claims, and legacy reads them, so it
passes (R21).

### Alternatives considered

- **A1. Carry `reasonCode` in the response body.** Rejected by R6: a caller gains nothing it can act on, and the error
  would be formatted in two places.
- **A2. Report keys that could not be loaded as `TOKEN_KID_UNKNOWN`.** Rejected by ADR-0091 R23: an outage of Keycloak
  would look like a token with an invented `kid`.
- **A3. Answer 401 for keys that cannot be loaded.** Rejected by R2: that is the status of a bad token. With an empty
  body a caller cannot tell the two apart, and a client that reacts to a 401 by fetching a new token and retrying adds
  traffic at the worst moment.
- **A4. Evaluate a request whose user token failed for that reason.** Rejected by R3: the decision would move to the
  tenant the request names or to the default tenant, and move back when the keys arrive.
- **A5. Deny on `check/resource` only, and evaluate the other check routes as a subject without claims.** Rejected by
  R18: `check/filter` would admit rows that `check/resource` denies for the same request, against ADR-0099 R1, and a
  forged user token would get on those routes whatever the policies allow a subject without claims.
- **A6. Answer a failed `Incoming-Token` with a 401.** Rejected by R18: a 401 is the status of a bad token in
  `Authorization` (R2). The caller's own token is good, and a client that reacts to a 401 by fetching a new token and
  retrying gets the same answer.
- **A7. Evaluate a token whose `realm_access.roles` is not a list, or a list with a `null`, a list, or an object among
  its elements, as legacy does.** Rejected by R19: Keycloak issues none of these forms by default, and for a string
  every target that names roles would keep a branch for the unknown case, whose cost the Justification describes.
- **A8. Read a `tenant-id` that is not a string as an absent claim.** Rejected by R20: the decision would move to the
  tenant that the request names or to the default tenant, so the request would choose the tenant of a user whose token
  holds one.
- **A9. Evaluate a token whose `sub` is a list as a subject without an identifier, a name, or roles, and one whose `sub`
  is a number with its name and roles, as legacy does.** Rejected by R21: both tokens are malformed. A DENY rule over a
  role that the first token holds would not apply to it, and legacy allows the resource there
  (`ic72-sub-array/roles-contain-reader-deny`).

## Consequences

Negative:

- A caller cannot tell from the response why it was refused, so its owner needs the operator or the logs.
- A request with a good token in `Authorization` fails with a 503 when the keys of its `Incoming-Token` cannot be loaded
  (R3).
- A request whose `Incoming-Token` fails a check gets a denial on every check route (R18), where legacy access-control
  reads the claims of any token that decodes and decides by them. The goldens
  `check-resource-v1-outcome/regular/it72-signed/`, `it72-alg-none/`, `it72-expired/`, `it72-future/`, and
  `it72-foreign-iss/` record the legacy answer.
- A token in either header whose `realm_access` or `realm_access.roles` has a form that R19 does not accept is refused,
  or the request denied, where legacy allows a resource for one of the two recorded kinds of `Incoming-Token` whose
  claim is a string.
- A token in either header whose `sub` is a number, a boolean, a list, or an object is refused, or the request denied
  (R21). In legacy, a rule for subjects without an identifier allows a token whose `sub` is a list
  (`check-resource-v1-outcome/regular/ic72-sub-array/id-is-null-a-n`).
- A user whose token holds a `tenant-id` that is not a string is denied everything until the issuer is fixed, whatever
  tenant the request names (R20).

Follow-ups:

- When this record is accepted, the status of ADR-0080 names the statement it supersedes.
