# authz-policy-admin

`authz-policy-admin` is the supported policy source for `qubership-authz-agent`.
It implements a subset of the access-control v3 configuration API so that
teams without a platform access-control installation can load policies into the
agent through the same pull path that production uses.

It has a Helm chart of its own, `helm-templates/authz-policy-admin`: a
Deployment with its Service and HorizontalPodAutoscaler, the mesh route of its
upload API, and the objects that ask the DBaaS Operator for its database (see
[Database](#database)).  Install it beside the agent's chart
and point the agent's `AUTHZ_PAP_CLIENT_SOURCE_URL` at its Service,
`http://authz-policy-admin:18090` with the chart's defaults. The chart takes
its sizing from one of its resource profiles, `resource-profiles/dev.yaml` for
a dev install, passed with `-f`.

## HTTP API

[`api/openapi.yaml`](api/openapi.yaml) states the request and response formats of every route on the public port, and
the contract test of `internal/server` checks the service's answers against it. The sections below summarize the routes.

### Simplified-policy API (northbound, for seeding policies)

These paths match those of the existing service. Every route requires a verified Bearer JWT; see
[Authentication and access control](#authentication-and-access-control) for caller roles and tenant selection.

```text
GET    /access/v1/simplifiedPolicies/domainPolicies/{domainName}
PUT    /access/v1/simplifiedPolicies/domainPolicies/{domainName}

GET    /access/v1/simplifiedPolicies/domainPIPs/{domainName}
PUT    /access/v1/simplifiedPolicies/domainPIPs/{domainName}
POST   /access/v1/simplifiedPolicies/domainPIPs/{domainName}
DELETE /access/v1/simplifiedPolicies/domainPIPs/{domainName}

GET    /access/v1/simplifiedPolicies/allDomains
PUT    /access/v1/simplifiedPolicies/allDomains
```

Each request reads and writes one tenant determined by caller class (see
[Authentication and access control](#authentication-and-access-control)): M2M callers use the query parameter
`tenant_id` where it is not empty, else the header `Tenant` where it is not empty, else the default tenant (see
[Default tenant](#default-tenant)); tenant administrators always operate on their token `tenant-id` claim. A `tenant_id`
query parameter, `Tenant` header, or `domainName` longer than 128 bytes, not valid UTF-8, or holding a control
character (or `/` on `domainName`) answers 400; a user token `tenant-id` claim that is blank, longer than 128 bytes,
not valid UTF-8, or holds a control character answers 401 (`TOKEN_FORMAT_INVALID`).

- `PUT .../domainPolicies/{domainName}` takes a JSON array of simplified policies. Each needs non-blank `component`,
  `resourceType`, and `operation`, and a subject: a role in `roles`, a service account in `serviceAccounts`, or
  `allowM2MAccess: true`. `resourceType` `"ALL"` is allowed only when `component` is `"ALL"`, and when `component` is
  `"ALL"`, `resourceType` and `operation` must both be `"ALL"` with no `condition`, `rsqlPredicate`, or `predicates`
  (exact case, no surrounding white space; ADR-0112 R7). A supplied non-null `condition` cannot be blank; after
  trimming characters up to `U+0020` at both ends, it cannot contain non-space white space outside single-quoted
  literals, cannot use a mixed-case whole boolean literal, and (for conditions up to 65536 runes; longer added or
  modified conditions are refused with 400 `LIMIT_EXCEEDED`) cannot use the `operation` operand. The service builds
  policy sets from them, one for each `component` and
  `resourceType`, one policy for each operation in it, and one rule for each record, and stores the sets in place of
  the ACTIVE simplified policy sets of the domain. It answers 200 with no body.
- `GET .../domainPolicies/{domainName}` returns one record for each rule of the domain's simplified policy sets that
  restores cleanly, in the order of the IDs of the policy sets, then of their policies and rules. Legacy stored
  componentless sets remain readable on `GET` (with `component` omitted), while writing them back via `PUT` requires a
  non-blank `component`. The order of the `PUT` is not kept. A rule that no record gives back is left out, and the
  service logs a warning that counts such rules and names the first ten. `?applicableForFrontend=true` returns only
  the rules of type `APPLICABLE_FOR_FRONTEND`.
- `PUT .../domainPIPs/{domainName}` takes a JSON array of PIP declarations, normalizes defaults (`pipType`, `type`,
  `cacheable`, `cachePeriod`, `httpMethod`) as specified in [`api/openapi.yaml`](api/openapi.yaml), stores each in the
  domain of the path, and answers 201 with the declarations of the domain as the next `GET` returns them.
- `POST .../domainPIPs/{domainName}` creates PIP declarations for a domain that currently has none. It applies the same
  body validation and defaults as `PUT .../domainPIPs/{domainName}`, answers 409 with no body when the domain already
  holds any PIP declaration, and otherwise stores them and answers 201 with the domain's declarations.
- `DELETE .../domainPIPs/{domainName}` deletes every PIP declaration of the domain (leaving other domains, domainless
  PIPs, and policy sets untouched) and answers 200 with no body, 404 with no body when the domain has none, or 400 when
  deleting a `HEADER` or `TOKEN` declaration breaks a remaining PIP reference or when removing `MAPPING` declarations
  leaves a lone `subject.permissions` declaration whose v3 projection grows `v3_pips` past 24 MiB (`LIMIT_EXCEEDED`).
- `GET .../domainPIPs/{domainName}` returns the declarations of the domain in the byte order of their names, or 404
  with no body when the domain has none.
- `GET .../allDomains` exports simplified policies from every `SIMPLIFIED` policy set of the tenant (at any depth and
  in any status, excluding `DEFAULT` sets) and domain-scoped PIP declarations (excluding domainless and
  whitespace-only-domain PIPs) from one consistent snapshot. Empty sections are omitted (`{}` when none). An optional
  `?domain=<name>` query parameter filters to one domain (blank or invalid values answer 400 with `errors: []`);
  unfiltered export preserves domainless `SIMPLIFIED` policy sets with `domain` omitted. Candidate inspection and
  response encoding are each capped at 24 MiB (`500` if exceeded).
- `PUT .../allDomains` atomically replaces `ACTIVE` top-level `SIMPLIFIED` policy sets for domains listed in
  `domainPolicies` and PIP declarations for domains listed in `domainPIPs`, leaving untouched domains, `DEFAULT` sets,
  non-`ACTIVE` `SIMPLIFIED` sets, and domainless PIPs intact. Absent, `null`, or blank `domain` entries default to
  `"default"`. The body must hold 1 to 50000 combined entries (exceeding 50000 answers 400 `LIMIT_EXCEEDED`). A PIP
  name that collides with a PIP stored outside the domains listed in `domainPIPs` (or without a domain) rolls back the
  transaction and answers 409 Conflict with an `Error` body carrying the conflicts and any independent errors. The
  ADR-0112 R17 removal-only exemption applies across both arrays together.

Before storing, the domain `PUT` and `POST` write routes keep string values verbatim without rewriting white space and
validate every member's JSON type strictly without converting between types (including requiring strings for PIP
`headers` and `defaultValue`). A `PUT` keeps the members it does not know that the stored policy set, policy, rule, or
declaration of the same ID or name held; domain writes drop unknown members the body sends. A write that leaves the
stored values as they are changes nothing that v3 serves, its time included.

A domain `PUT` or `POST` that breaks a validation rule answers 400 and stores nothing. The `errors` of the answer hold
every error reported for the write, with the code `ELEMENT_UNREADABLE`, `FORM_NOT_EXECUTABLE`, `PIP_NOT_DECLARED`,
`DUPLICATE_ELEMENT`, `FORMAT_INVALID`, or `LIMIT_EXCEEDED`, and the ID of the policy set, policy, or rule, or the name
of the declaration in `element` where the error concerns one. A record-level error without `element` names the record
by its index in the body, as in `record 0: reason: the object has two members of this name`; whole-body errors and
tenant or installation `LIMIT_EXCEEDED` errors carry neither `element` nor a `record <i>:` prefix. Upload PIP
declarations before policy sets that reference them. A write is refused when:

- a record lacks a required member, holds a member of the wrong type, or has an `id` that is not a UUID;
- two records build one ID, or two declarations share a name;
- a policy set, policy, or rule the `PUT` writes has the ID of one of the same kind that another policy set of the
  tenant holds, or a declaration's name is declared in another domain of the tenant or without a domain;
- a string holds `\u0000` or a `\u` escape of a lone surrogate, an object holds two members of one name, or a number
  is one PostgreSQL `numeric` refuses or takes more than 64 characters in the form PostgreSQL stores;
- a written policy set or PIP declaration fails or is isolated by the policy reader (`ELEMENT_UNREADABLE`), carries an
  unsupported form such as invalid condition syntax, unsupported JSONPath, nested `iterate`, or PIP extension fields
  `query`, `body`, `timeoutSeconds`, or `response` (`FORM_NOT_EXECUTABLE`), or references a PIP not declared in the
  tenant configuration (`PIP_NOT_DECLARED`);
- a written PIP declaration breaks the semantic rules in [`api/openapi.yaml`](api/openapi.yaml) (`FORMAT_INVALID`,
  `PIP_NOT_DECLARED`, or `FORM_NOT_EXECUTABLE`);
- a written policy set nests deeper than 8 levels or holds a target or condition longer than 65,536 characters
  (`LIMIT_EXCEEDED`);
- the write grows the tenant past 50,000 elements or 16 MiB stored JSON, grows the installation past 150,000 elements
  or 64 MiB stored JSON, or grows the v3 or v4 `policySets` response or the v3 `pips` response past 24 MiB (25165824
  bytes) (`LIMIT_EXCEEDED`).

A `PUT` that only removes elements is not refused by reader, policy-to-PIP reference, stored-duplicate, expression,
depth, tenant-size, or installation limits. Duplicate IDs or names within the request body, broken inter-PIP
dependencies from remaining declarations to a removed or retyped `HEADER` or `TOKEN` declaration, and growth of a
distribution response past 24 MiB are still refused. Removing or replacing a PIP declaration is never refused because an
unchanged stored policy set reads it.

A domain `PUT` or `POST` body is at most 10 MiB, is read as sent, with no `Content-Encoding`, and needs `Content-Type`
`application/json`; anything else answers 415. Every error answers a JSON object with a `message` and an `errors`
array, except the empty-body 401/403/503 access refusals, the empty-body 404/409 responses on `domainPIPs`, and the
501/431 responses that [`api/openapi.yaml`](api/openapi.yaml) names.

### Authentication and access control

Every request whose path starts with `/access/` requires a valid `Authorization: Bearer <jwt>` token verified before
routing against the trusted providers configured under `/etc/authz/providers` (ADR-0111, ADR-0104). `GET /api-version`
requires no token and reads no database.

Callers are classified from the verified token claims and configured roles:

- **Tenant administrator**: a user token carrying a syntactically valid `tenant-id` claim and the realm role configured
  in `AUTHZ_TENANT_ADMIN_ROLE` (`ROLE_TENANT-ADMIN` by default, matched byte for byte). Every tenant-scoped request of a
  user token operates only on its `tenant-id` claim. On non-distribution routes, `tenant_id` query and `Tenant` header
  syntax and repeated-value conflict checks run first (`400` `FORMAT_INVALID` on invalid or conflicting values), after
  which any valid non-empty selector differing from the token's `tenant-id` claim answers `403`
  (`CALLER_TENANT_MISMATCH`). On distribution routes, selector syntax and conflict checks are skipped so M2M selectors
  are ignored while any non-empty user selector differing from `tenant-id` answers `403` (`CALLER_TENANT_MISMATCH`).
- **Policy manager**: an M2M token (an `identity-provider` token carrying the realm role `ROLE_M2M` matched byte for
  byte, or a `level` claim of `m2m` or `key-manager` matched case-insensitively, or a Kubernetes ServiceAccount token
  admitted by `/etc/topology/data` and `MICROSERVICE_NAMESPACE`) whose realm roles include an entry of
  `AUTHZ_POLICY_MANAGER_ROLES`, or whose Kubernetes ServiceAccount name `<name>` matches `ROLE_<name>` in
  `AUTHZ_POLICY_MANAGER_ROLES`.
- **Read-only M2M**: any verified M2M token without a configured policy manager role.

| Route group | Allowed callers | Tenant selection |
| --- | --- | --- |
| Distribution (`/access/v3/config/*`, `/access/v4/config/policySets`, `/access/v1/config/export/all/active`, `/access/v1/pip/export/all`) | Any M2M caller; tenant administrator whose `tenant-id` equals the resolved default tenant | Installation-wide; user `tenant-id` mismatch still answers `403` |
| Simplified read (`GET /access/v1/simplifiedPolicies/domainPolicies/{domainName}`, `GET /access/v1/simplifiedPolicies/allDomains`) | Any M2M caller; any tenant administrator | M2M: `tenant_id` query, else `Tenant` header, else default tenant. User: `tenant-id` claim |
| Default tenant (`GET /access/v1/technical/defaultTenant`) | Any M2M caller; any tenant administrator | Returns the resolved default tenant key as `text/plain`; validates `tenant_id` and `Tenant` selectors (`400` on invalid/conflicting) |
| Administration (all other `/access/*` routes) | Policy manager; any tenant administrator | M2M: `tenant_id` query, else `Tenant` header, else default tenant. User: `tenant-id` claim |

Authentication, authorization, and readiness refusals follow ADR-0095: they return an empty body, no `Content-Type`
header, and an `X-Request-Id` header. `401` responses include `WWW-Authenticate: Bearer` for `TOKEN_MISSING` and
`TOKEN_SCHEME_INVALID`, and `WWW-Authenticate: Bearer error="invalid_token"` for every other `401` refusal; `503`
refusals (`TOKEN_KEYS_UNAVAILABLE` and `DEFAULT_TENANT_NOT_TRANSLATED`) include `Retry-After: 60`. Every refusal
increments `authz_policy_admin_refusals_total{reason_code}` and emits a refusal log line (`authz-policy-admin.refusal`)
plus rate-limited audit (`authz-policy-admin.audit`) and CEF (`authz-policy-admin.cef`) records independent of
`LOG_LEVEL`. Default-tenant resolution exposes `authz_policy_admin_default_tenant_ready` (`0` or `1`) and
`authz_policy_admin_default_tenant_translation_failures_total` on `/prometheus`.

### Policy-set API (northbound, for full policy sets)

These routes require a verified Bearer JWT and manage full policy sets (both `DEFAULT` and `SIMPLIFIED`) for one
tenant, selected by caller class under [Authentication and access control](#authentication-and-access-control):

```text
POST   /access/v1/config/import
GET    /access/v1/config/export
POST   /access/v1/config/clear
POST   /access/v1/policySets
GET    /access/v1/policySets/{id}
PATCH  /access/v1/policySets/{id}
POST   /access/v1/policySets/{id}
DELETE /access/v1/policySets/{id}
PATCH  /access/v1/policySets/{id}/activate
PATCH  /access/v1/policySets/{id}/deactivate
PATCH  /access/v1/policySets/{id}/draft
PATCH  /access/v1/policySets/{id}/archive
```

- `POST /access/v1/config/import` takes a JSON array of policy sets (up to 10 MiB, `Content-Type: application/json`,
  no `Content-Encoding` other than `identity`). The characters `U+0000` through `U+0020` are trimmed from both ends of
  each `policySetId`, `policyId`, and `ruleId`; an ID that is absent, `null`, or empty after trimming receives a random
  lowercase UUID v4 value, and any other ID must be a UUID of any version and is stored in lower case (an ID padded
  with other white space, such as `U+00A0`, answers `400 FORMAT_INVALID`, and so does an ID that holds `\u0000`, as any
  string of the body that holds it does). Absent or `null` `status` inherits the stored status of the policy set with
  the same ID or defaults to `ACTIVE`; `type` defaults to `DEFAULT`, `combiningAlgorithm` to `DENY_UNLESS_PERMIT`,
  `target` and `condition` to `"true"`, `ruleType` to `DEFAULT`, and `effect` is required (`ALLOW`, `DENY`,
  `NOT_APPLICABLE`, or `USE_FILTER_CONDITION`). `description` and `deprecated` are stored with strict type checking.
  Each top-level set replaces any stored top-level set of the same `policySetId` or promotes a matching nested set out
  of its parent, keeping stored unknown keys and refusing to overwrite or indirectly mutate (through a replaced or
  promoted ancestor or a promoted descendant) an already-stored `SIMPLIFIED` policy set (`400 DUPLICATE_ELEMENT`).
  Targets and conditions are stored as sent without role conversion. The response is 200 with the stored policy sets in
  request order, without `tenantId`.
- `GET /access/v1/config/export` returns every top-level policy set of the tenant regardless of status (`ACTIVE`,
  `INACTIVE`, `DRAFT`, `ARCHIVED`) and type (`DEFAULT` and `SIMPLIFIED`), with nested policy sets, sorted by
  `policySetId`, without `tenantId` and without role conversion (`[]` when none).
- `POST /access/v1/config/clear` deletes every policy set of the tenant regardless of status or type while leaving PIP
  declarations untouched, and answers 200 with no body. It requires no request body and no `Content-Type` header.
- `POST /access/v1/policySets` creates a top-level `DEFAULT` policy set without child `policies` or child `policySets`
  (empty `[]` is preserved; non-empty arrays and `type: SIMPLIFIED` answer 400 `FORMAT_INVALID`). Absent or `null`
  `status` defaults to `ACTIVE`; non-empty `domain` must satisfy `MaxDomainBytes` and domain format rules verbatim.
  Answers 200 with the created policy set without `tenantId`.
- `GET /access/v1/policySets/{id}` fetches a policy set by ID (top-level or nested, searching top-level rows first,
  matched case-insensitively as a UUID) without mutating stored state, or answers 404 when absent.
- `PATCH /access/v1/policySets/{id}` updates `name`, `status`, `target`, and/or `combiningAlgorithm` on a
  non-`SIMPLIFIED` policy set (top-level or nested). Absent or `null` fields and `"name": ""` leave stored values
  unchanged; `"target": ""` or whitespace-only answers 400 `FORMAT_INVALID`. Status transitions follow
  `DRAFT <-> INACTIVE <-> ACTIVE <-> ARCHIVED`, with `DRAFT -> INACTIVE` requiring at least one direct policy holding at
  least one rule. A no-op patch changes neither the database nor v3 revisions; a status-only change on a top-level
  policy set to a non-`ACTIVE` status receives the ADR-0112 R17 exemption.
- `POST /access/v1/policySets/{id}` appends a new child `DEFAULT` policy set (without child `policies` or `policySets`)
  under parent `{id}` and answers 200 with the created child. A non-UUID `{id}` answers 404; a valid UUID absent from
  the tenant answers 400 with `errors: []`; a `SIMPLIFIED` parent or ancestor answers 400 `FORMAT_INVALID`.
- `PATCH /access/v1/policySets/{id}/{activate,deactivate,draft,archive}` transitions the policy set to `ACTIVE`,
  `INACTIVE`, `DRAFT`, or `ARCHIVED` under the same lifecycle and `SIMPLIFIED` rules as
  `PATCH /access/v1/policySets/{id}` without requiring a `Content-Type` header.
- `DELETE /access/v1/policySets/{id}` deletes a top-level policy set or excises a nested policy set from its parent
  document (matching `id` case-insensitively as a UUID) and answers 200 with no body, or 404 with
  `{"message":"Policy set with id=<id> doesn't exist","errors":[]}` when absent.

All write validation rules and limits of [`api/openapi.yaml`](api/openapi.yaml) apply to
`POST /access/v1/config/import` and `/access/v1/policySets*`.
A write whose every change removes elements or sets the status of a top-level policy set to a value other than `ACTIVE`
is not refused by reader, PIP-reference, stored-duplicate, expression, depth, tenant-size, or installation limits;
duplicate IDs within the request body, status changes on nested policy sets, and growth of a distribution response past
24 MiB are not exempted.

### PIP API (northbound, for tenant-wide PIP declarations)

These routes require a verified Bearer JWT and manage domain-scoped and domainless PIP declarations for one tenant,
selected by caller class under [Authentication and access control](#authentication-and-access-control):

```text
POST   /access/v1/pip/import
GET    /access/v1/pip/export
PUT    /access/v1/pip/replaceAll
DELETE /access/v1/pip/delete/{name}
```

- `POST /access/v1/pip/import` takes a JSON array of PIP declarations (up to 10 MiB, `Content-Type: application/json`,
  no `Content-Encoding` other than `identity`). Each element upserts by `name` within the tenant (replacing any stored
  declaration of that name and updating or clearing its `domain`), preserves stored unknown keys, and preserves stored
  `productMapping` on `MAPPING` declarations that omit `productMapping` or send `null`. `domain` is optional: absent,
  `null`, or `""` stores a domainless PIP; a non-empty `domain` must satisfy the domain rules verbatim without
  whitespace normalization. Answers 200 with the stored declarations in request order, without `tenantId`.
- `GET /access/v1/pip/export` returns every PIP declaration of the tenant (domain-scoped and domainless) in byte order
  of `name`, without `tenantId` and without merging `MAPPING` declarations (`[]` when none).
- `PUT /access/v1/pip/replaceAll` atomically replaces every PIP declaration of the tenant with the body (keeping stored
  unknown keys for matching names, without inheriting `productMapping`), and answers 200 with the stored declarations in
  request order, without `tenantId`. A write that only removes declarations (including `[]`) is not refused by reader,
  semantic, stored-duplicate, tenant-size, or installation limits; duplicate names within the request body, broken
  inter-PIP dependencies on remaining declarations, and growth of a distribution response past 24 MiB are still refused.
- `DELETE /access/v1/pip/delete/{name}` removes the named PIP declaration from the tenant (leaving other tenants and
  policy sets untouched) and answers 200 with no body whether or not it existed, or 400 when removing a `HEADER` or
  `TOKEN` declaration breaks a reference from another remaining PIP declaration of the tenant or when removing a
  `MAPPING` declaration leaves a lone `subject.permissions` declaration whose v3 projection grows `v3_pips` past 24 MiB
  (`LIMIT_EXCEEDED`).

All PIP format, uniqueness, reader, semantic, and limit rules of [`api/openapi.yaml`](api/openapi.yaml) apply to
`POST /access/v1/pip/import` and `PUT /access/v1/pip/replaceAll`. Removing or replacing a PIP declaration is never
refused because a stored policy set reads it.

### Obligations and permissions API (northbound)

These routes require a verified Bearer JWT and manage domain field-level obligations and role-permission mappings for
one tenant, selected by caller class under [Authentication and access control](#authentication-and-access-control):

```text
PUT    /access/v2/obligations/domainObligations/{domainName}
GET    /access/v1/permissions/list
GET    /access/v1/permissions/list/{role}
POST   /access/v1/permissions/assign
```

- `PUT /access/v2/obligations/domainObligations/{domainName}` atomically replaces all stored field-level obligations of
  `{domainName}` and returns the stored obligations array (`[]` clears the domain). Blank domain names (including
  whitespace-only values such as `%20` and `%C2%A0`), blank `roles` or `fields` entries, entries containing `#`,
  non-UUID `id` values, and duplicate `id` values within the body or across domains of the same tenant answer `400`.
  Obligations count toward tenant and installation stored bytes (`MaxTenantBytes`, `MaxTotalBytes`) and the `24 MiB`
  `v3_obligations` collection response limit, and do not count toward element limits. Subset removals receive the
  ADR-0112 R17 exemption for tenant and installation byte limits; duplicate IDs within the body and growth of the
  `v3_obligations` response past 24 MiB are not exempted.
- `GET /access/v1/permissions/list` extracts and aggregates all permissions referenced through `subject.permissions`
  across `ACTIVE` top-level policy sets of the tenant (`IN`/`NOT IN`, `CONTAINS`/`NOT CONTAINS`,
  `CONTAINS ANY`/`NOT CONTAINS ANY`), inheriting `deprecated` down the tree and combining multiple references with
  logical `AND`, joining distinct entity names and descriptions with `\n` (`null` when empty), bounded at 24 MiB.
- `GET /access/v1/permissions/list/{role}` returns the permissions assigned to `{role}` at the requested `?level=`
  (`product` or `custom`) or effective mapping level (`custom` if any permission `MAPPING` PIP of the tenant holds a
  non-null `customMapping`, else `product`), together with the sorted names of the permission `MAPPING` PIPs holding
  each permission, bounded at 24 MiB. `{role}` is kept verbatim without whitespace normalization; malformed
  percent-escapes, invalid UTF-8, blank strings, and control characters answer `400`.
- `POST /access/v1/permissions/assign` atomically assigns or unassigns permissions for `role` at `level` (absent or
  `null` resolves to the effective level; `""` answers `400 FORMAT_INVALID`, while `GET /access/v1/permissions/list/{role}`
  keeps empty `?level=` as the effective level). Repeated `permission` entries are merged by unioning their explicit
  and fallback targets; sending `"mapping": []` on a tenant with no `MAPPING` PIPs creates a bare domainless
  `subject.permissions` declaration with no mapping fields when the name `subject.permissions` is free (if a
  non-`MAPPING` declaration already occupies `subject.permissions`, the request is refused with `400 FORMAT_INVALID`).
  It answers `200` with no body once committed.

### Distribution and version discovery (southbound, read by evaluators and the agent)

These routes serve committed configuration snapshots to `authz-agent` and in-process evaluators:

```text
GET  /access/v3/config/policySets
GET  /access/v4/config/policySets
GET  /access/v3/config/pips
GET  /access/v3/config/obligations
GET  /access/v3/config/polling
GET  /access/v1/config/export/all/active
GET  /access/v1/pip/export/all
GET  /api-version
```

All seven distribution routes under `/access/` (the six collection routes and `GET /access/v3/config/polling`) verify a
Bearer JWT under the rules in [Authentication and access control](#authentication-and-access-control) and admit any M2M
caller or a default-tenant administrator. `GET /api-version` checks no token, reads no database, and returns the
supported `/access` API major versions (`1`, `2`, `3`, and `4`).

- `GET /access/v3/config/policySets` and `GET /access/v4/config/policySets` return the `ACTIVE` top-level policy sets of
  every tenant (each with `tenantId` at every depth and non-nil `policySets` arrays) wrapped in `{hash,
  lastModificationTimestamp, policySets}`. `v3` rewrites positive and negated M2M predicates into role form (and answers
  `503 Service Unavailable` if an active policy set carries an M2M expression with no role-form equivalent); `v4`
  returns every stored `target` and `condition` unchanged and continues to answer `200`. Both share the same `hash` and
  `lastModificationTimestamp`.
- `GET /access/v1/config/export/all/active` returns the same v3 role-form `ACTIVE` policy sets as a bare JSON array with
  no envelope (and answers `503 Service Unavailable` under the same role-form failure condition as v3).
- `GET /access/v3/config/pips` returns the PIP declarations of every tenant wrapped in `{hash,
  lastModificationTimestamp, pips}`. A lone `subject.permissions` `MAPPING` declaration preserves its stored `domain`,
  `cacheable`, and mapping fields (and is emitted even when both mapping fields are absent); multiple or suffixed
  `MAPPING` declarations merge into one `subject.permissions` entry with `cacheable: true`, no `domain`,
  `productMapping` (emitted as `{}` when no merged declaration has non-empty entries), and `customMapping` whenever at
  least one merged declaration carries a non-null `customMapping`. `GET /access/v1/pip/export/all` returns the same
  projected PIP items as a bare JSON array with no envelope.
- `GET /access/v3/config/obligations` streams the merged obligations of every tenant wrapped in `{hash,
  lastModificationTimestamp, obligations}`. Concrete resource types are matched case-insensitively across domains and
  roles of each tenant using the lexicographically smallest UTF-8 stored spelling; operation `ALL` expands to both
  `READ` and `WRITE`; `FULL_ACCESS` dominates `WHITELIST`; wildcard (`all`) obligations expand into every concrete
  resource type of the tenant and also retain an `"all"` entry in UTF-8 byte order alongside concrete types.
- `GET /access/v3/config/polling` compares `policy_sets_hash`, `pips_hash`, and `obligations_hash` query parameters
  against one coherent committed revision across all three collections. It answers `400` (`FORMAT_INVALID`) before
  reading PostgreSQL when `timeout` is repeated or non-empty and not a base-10 integer, `200` with
  `{"policySetsUpdated":bool,"pipsUpdated":bool,"obligationsUpdated":bool}` at once when any hash is missing or differs,
  or holds the request for up to the shorter of `timeout` seconds and `25s` (`maxPollHold`, measured from receipt) when
  `timeout` is a positive integer, defaulting to `25s` when `timeout` is missing, empty, zero, or negative. Held
  requests wake early on local revision-bumping commits, release their hold slot immediately when the TCP peer
  disconnects, and verify committed state when the hold ends (bounded by `500ms`) before answering `204` with no body.
  It answers `503` when PostgreSQL cannot be read or when the replica has reached `128` (`maxConcurrentPolls`)
  concurrently held polls for a matching poll with remaining hold time (matching polls whose hold budget expired before
  entering the hold complete without taking a hold slot, answering `204` when still unchanged), and wakes every held
  poll with `204` and `Connection: close` on replica shutdown.

Each v3/v4 collection envelope carries a 64-character lowercase SHA-256 hex `hash` computed from the collection's
distributed content (independent of route version and `resource_types`), `lastModificationTimestamp`, the time of the
last write that changed the collection, and an `X-Authz-Snapshot` header holding the committed snapshot vector. Each
replica caches one immutable snapshot per collection and checks the committed collection revision in PostgreSQL on every
request, so every replica serves the same committed state and answers `503 Service Unavailable` when the database cannot
be read.

`GET /access/v3/config/policySets`, `GET /access/v4/config/policySets`, `GET /access/v1/config/export/all/active`, and
`GET /access/v3/config/obligations` accept an optional `resource_types` query parameter containing comma-separated
resource type names (ignoring empty values, capped at 1000 non-empty entries, else `400 LIMIT_EXCEEDED`; absent, blank,
or containing `*` disables filtering). If any filtered response exceeds 24 MiB (25165824 bytes), the route answers
`400 LIMIT_EXCEEDED`:

- On policy-set routes, filtering omits a top-level policy set only when its `target` parses and every disjunct
  restricts `resourceType` through exact case-insensitive membership constraints (`=`, `==`, `EQUALS`, `!=`,
  `NOT EQUALS`, `IN`, `NOT IN` against quoted strings) exclusively to values outside the requested set. Every other
  top-level policy set is included, and `hash` and `lastModificationTimestamp` stay those of the full collection.
- On `GET /access/v3/config/obligations`, requested names are deduplicated case-insensitively keeping the first
  requested spelling; wildcard obligations expand into every requested type (using the tenant's canonical spelling for
  matched concrete types, the requested spelling for unlisted types, and `all` when `all` is requested), unrequested
  concrete types are omitted, and `hash` and `lastModificationTimestamp` stay those of the full collection.

`authz-agent` currently merges all tenants into one policy document rather than isolating per-tenant snapshots. While
running the current agent, restrict writes to a single tenant (for example, through single-tenant IdP claims and
`AUTHZ_POLICY_MANAGER_ROLES` operational controls) rather than assuming isolated multi-tenant evaluation.

### Default tenant

```text
GET  /access/v1/technical/defaultTenant
```

Returns the resolved key of the default tenant (the translated UUID when `AUTHZ_TENANT_MANAGER_URL` is set, or the
literal `AUTHZ_DEFAULT_TENANT` / `default` when empty) as `text/plain`. Requires a valid Bearer JWT of an M2M caller or
a tenant administrator, validates `tenant_id` and `Tenant` selectors (`400` on invalid or conflicting values), and
answers `503` (`Retry-After: 60`, empty body) until default-tenant translation finishes.

### Internal port

The routes above are on the public port, `AUTHZ_POLICY_ADMIN_PORT`. The
internal port, `8181`, serves the probes and the metrics:

```text
GET  /health       200 {"status":"healthy"} while the process serves
GET  /ready        200 {"status":"ready"} once migrations, listener, required keys, and default tenant are ready;
                   503 {"status":"starting","unmet":[...]} while starting; 503 {"status":"stopping"} on shutdown
GET  /prometheus   metrics in the Prometheus text format
```

The Helm chart probes `/health` for startup and liveness and `/ready` for
readiness, and the Docker Compose health check of the SVT stack reads `/ready`.
On the public port, requests under `/access/` run pre-routing JWT authentication
(`401` when missing or invalid, `503` when signing keys are unavailable); after
authentication succeeds, unmatched paths under `/access/` answer 404 or 405.
Unmatched paths under `/template/` on the public port and unmatched paths on the
internal port answer 404 or 405 without authentication. On both ports, an
unsupported HTTP method answers 501 before routing.

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `LOG_LEVEL` | `info` | Level of the platform logger: `debug`, `info`, `warn`, `error`, or `fatal`, in any case. A non-empty `LOGGING_LEVEL_ROOT` takes precedence over it. Mandatory refusal, audit, CEF, and auth diagnostics still emit regardless of `LOG_LEVEL` |
| `AUTHZ_POLICY_ADMIN_PORT` | `18090` | TCP port of the public routes, from 1 to 65535 other than 8181, the internal port |
| `MICROSERVICE_NAME` | none | The `microserviceName` of the classifier of the database; see [Database](#database). The Helm chart sets it to `SERVICE_NAME` |
| `MICROSERVICE_NAMESPACE` | none | The `namespace` of the classifier of the database and the own-namespace fallback for Kubernetes ServiceAccount token admission. The Helm chart sets it to the namespace of the Pod |
| `AUTHZ_DEFAULT_TENANT` | `default` | Name of the default tenant (used when an M2M caller omits both `tenant_id` and `Tenant`). When `AUTHZ_TENANT_MANAGER_URL` is empty, used verbatim (1 to 128 bytes of UTF-8 without control characters). When `AUTHZ_TENANT_MANAGER_URL` is set, must match `^[A-Za-z0-9._-]{1,128}$` and is translated to its UUID via `tenant-manager` |
| `AUTHZ_TENANT_MANAGER_URL` | empty (`http://tenant-manager:8080` in chart) | Base HTTP or HTTPS URL of `tenant-manager` (no userinfo, query, or fragment). When set, enables default-tenant translation and activates ADR-0096 outbound M2M token loading |
| `AUTHZ_TENANT_ADMIN_ROLE` | `ROLE_TENANT-ADMIN` | Realm role that makes a user token carrying a valid `tenant-id` claim a tenant administrator (matched byte for byte; blank or whitespace-only uses the default) |
| `AUTHZ_POLICY_MANAGER_ROLES` | empty | Comma-separated list of roles (trimmed, empty entries skipped, deduplicated) that grant M2M callers policy-manager access (realm roles for `identity-provider`; `ROLE_<serviceAccount>` for Kubernetes tokens). Empty grants no caller policy-manager access |
| `M2M_AUTH_MODE` | `legacy` | Outbound M2M token mode (`legacy`, `hybrid`, or `k8s`, case-insensitive; read for outbound tokens only when `AUTHZ_TENANT_MANAGER_URL` is non-empty). In `hybrid`, a present `/var/run/secrets/tokens/netcracker/token` selects file-based tokens with no fallback to client credentials |
| `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` | empty | OAuth2 client-credentials token endpoint (HTTP/HTTPS URL without userinfo, query, or fragment). Read only when `AUTHZ_TENANT_MANAGER_URL` is non-empty; required when client-credentials mode is selected |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE` | `/etc/secret/username` | Path to a readable, non-blank regular file holding the OAuth2 client ID (read only when `AUTHZ_TENANT_MANAGER_URL` is non-empty and client-credentials mode is selected) |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE` | `/etc/secret/password` | Path to a readable, non-blank regular file holding the OAuth2 client secret (read only when `AUTHZ_TENANT_MANAGER_URL` is non-empty and client-credentials mode is selected) |
| `AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS` | `60` | Lead time in seconds (`0` to `9223372036`) before token expiry to refresh client-credentials tokens (read only when `AUTHZ_TENANT_MANAGER_URL` is non-empty) |

The service also reads three fixed mount paths that are not configurable through environment variables:

- `/etc/authz/providers`: trusted JWT provider configuration directory holding one or more non-hidden `*.json`
  provider files (required at startup; an invalid or missing provider configuration stops start with exit status 1).
  The Helm chart renders its providers into `providers.json`, and its default `kubernetes` provider configures
  `jwksBearerTokenFile: /var/run/secrets/tokens/apiserver/token` (mounted by default unless
  `AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED=false`; any configured `jwksBearerTokenFile` must be readable at startup or
  start stops with exit status 1).
- `/etc/topology/data`: optional installation namespace allowlist ConfigMap for Kubernetes ServiceAccount token
  admission.
- `/var/run/secrets/tokens/netcracker/token`: projected `netcracker`-audience ServiceAccount token used for outbound
  `tenant-manager` calls in `k8s` and `hybrid` modes when `AUTHZ_TENANT_MANAGER_URL` is set.

An empty variable takes its default; `MICROSERVICE_NAME` and
`MICROSERVICE_NAMESPACE` have none. The service checks these variables before
it listens, and stops with exit status 1 on:

- a value that its row does not accept;
- `MICROSERVICE_NAME` or `MICROSERVICE_NAMESPACE` unset or empty, with
  `MICROSERVICE_NAME is not set; the DBaaS client puts it in the classifier of the database it looks for`;
- an invalid or missing ADR-0096 token source when `AUTHZ_TENANT_MANAGER_URL` is set;
- a set variable whose name, in upper case, begins with `AUTHZ_POLICY_ADMIN_`
  and that is not a row of this table as written, such as
  `AUTHZ_POLICY_ADMIN_DATA_DIR` or `authz_policy_admin_data_dir`. A name that
  contains `_SERVICE_` or `_PORT_`, or ends in `_PORT`, is left alone: it is
  how Kubernetes passes the address of a Service.

Kubernetes passes the address of the Service `authz-policy-admin` as
`AUTHZ_POLICY_ADMIN_PORT=tcp://<address>:<port>` to a Pod that does not set
`enableServiceLinks: false`, and the service then stops with
`AUTHZ_POLICY_ADMIN_PORT holds an address where a port number from 1 to 65535 is expected`.
The Helm chart sets `enableServiceLinks: false`.

Whatever the level, `fatal` included, the service writes one line to stderr, in
the format of a log record at the level `error`, that says why it exits with
status 1. The message names each variable it refused, and not the value of an
unknown one.

## Database

`authz-policy-admin` keeps the policies and PIPs it stores in a PostgreSQL 14
or later database with `UTF8` encoding (authz-agent-ADR-0109), so a restart
keeps the last uploaded state and every replica serves the same content.
PostgreSQL 14+ is required for both DBaaS-provisioned databases and
operator-provided connection secrets (`idle_session_timeout` is set on the
startup migration session). It reaches the database through the DBaaS client,
which reads the connection properties from a Secret mounted under
`/etc/secrets/dbaas-secrets`: the Secret whose `metadata.json` names the type
`postgresql` and the classifier `microserviceName` `MICROSERVICE_NAME`,
`namespace` `MICROSERVICE_NAMESPACE`, `scope` `service`. The DBaaS client
receives no M2M token and does not ask DBaaS for a database over the network
(outbound M2M tokens are used only for `tenant-manager` when
`AUTHZ_TENANT_MANAGER_URL` is set). Until it finds such a Secret, confirms
`UTF8` encoding, and finishes schema migrations, it does not report ready;
while retrying, it logs
`the database of the classifier ... is unreachable after <n> attempts` or
`the database of the classifier ... lost its startup session after <n> attempts`.

The Helm chart mounts the Secret in one of two ways:

- By default it creates an `InternalDatabase` and a `DatabaseSecretClaim`, and
  the DBaaS Operator creates the database and writes the Secret
  `<SERVICE_NAME>-postgresql-service-default-credentials`. The chart reads the
  namespace of the DBaaS Operator from the host of `API_DBAAS_ADDRESS`, the
  address of the DBaaS aggregator, `http://<aggregator>.<namespace>:<port>`.
  The install needs the DBaaS Operator on the cluster, and fails on the unknown
  kinds without it.
- `AUTHZ_POLICY_ADMIN_DATABASE_SECRET` names an existing Secret to mount
  instead, with the keys `metadata.json` and `connectionProperties.json` of a
  Secret the DBaaS Operator writes. The chart then creates no DBaaS object and
  does not read `API_DBAAS_ADDRESS`. The kind harnesses install the chart this
  way, with the PostgreSQL of the `authz-test-stand` chart.

With neither value set, the install fails with
`API_DBAAS_ADDRESS is empty and AUTHZ_POLICY_ADMIN_DATABASE_SECRET is not set, so authz-policy-admin gets no database.`
An address whose host has no second label fails with
`API_DBAAS_ADDRESS "<value>" names no namespace. Set it to http://<aggregator>.<namespace>:<port>.`

### Upgrading from release v0.1.0

The chart of release v0.1.0 kept the policies on the PersistentVolumeClaim
`<SERVICE_NAME>-data`, their only copy. With `AUTHZ_POLICY_ADMIN_STORAGE_RETAIN`
true, its default, it marks the claim to be kept, so `helm upgrade` leaves the
claim in place. The database does not take the policies over:

1. Before `helm upgrade`, list the domains with `GET /authz-policy-admin/hash`,
   and save each domain with `GET` on its
   `/access/v1/simplifiedPolicies/domainPIPs/{domainName}` and
   `/access/v1/simplifiedPolicies/domainPolicies/{domainName}`.
2. After it, `PUT` every saved `domainPIPs` body first and then every saved
   `domainPolicies` body back to the same path, so policy validation finds
   every declared PIP. The service checks each body, and v0.1.0 took any array:
   a refused `PUT` names what it refused in `errors`. Fix the body and send it
   again.
3. Delete the claim:

   ```bash
   kubectl delete pvc authz-policy-admin-data
   ```

### Upgrading from unauthenticated pre-Stage-6 deployments

Rolling in place from an unauthenticated pre-Stage-6 deployment would keep routing traffic to unauthenticated Pods
while new authenticated Pods wait for JWKS and `tenant-manager` readiness. Upgrading across the authentication boundary
requires quiescing traffic and scaling the old deployment to `REPLICAS=0` (or performing a clean reinstall) before
deploying Stage 6. Never roll back to an unauthenticated pre-Stage-6 image in any environment reachable by untrusted
callers.

In addition, Stage 6 enables `AUTHZ_TENANT_MANAGER_URL` by default in the Helm chart (`http://tenant-manager:8080`) and
does not perform in-place tenant-key remapping of an existing pre-Stage-6 database. Before starting Stage 6 against any
existing pre-Stage-6 database (whether `AUTHZ_TENANT_MANAGER_URL` is set or empty), keep writers and pulling
`authz-agent` consumers isolated during the upgrade window and:

1. Inventory persisted tenant keys from PostgreSQL using the `tenant` column (`SELECT DISTINCT tenant` across
   `policy_sets`, `pips`, and `obligations`) and compare every key against both the Stage 6 default tenant key (the
   translated UUID when `AUTHZ_TENANT_MANAGER_URL` is set, or literal `AUTHZ_DEFAULT_TENANT` when empty) and the
   `tenant-id` claims issued to admitted tenant administrators.
2. **Matching keys**: if every persisted `tenant` key already matches the Stage 6 target keys, keep the existing
   database directly after scaling down the old replicas.
3. **Mismatched or stale keys**: never directly SQL-rename or SQL-delete rows in `policy_sets`, `pips`, or
   `obligations` (which corrupts `tenant_collection_sizes`, item sizes, `collection_state` revisions, and installation
   counters), and do not attempt ad-hoc in-place HTTP rekeying. For disposable dev/test installations, start Stage 6 on
   a fresh database and re-seed from authoritative sources under the Stage 6 target tenant key. For any non-disposable
   installation with mismatched keys, block the upgrade until a dedicated offline rekey procedure is designed and
   approved.

### Mixed-version upgrades and rollback with schema-barrier migrations

Four migrations install fail-closed PostgreSQL write barriers so pre-migration replicas cannot silently drift
accounting or bypass collection-size limits (cross-release mixed-version policy is tracked in issue `#500`):

- `20261221000001_obligations_table` creates `obligations`, adds `obligations_count` and `obligations_bytes` to
  `admin_state`, seeds `collection_state('obligations')` and `collection_sizes('v3_obligations')`, and installs
  `reject_legacy_write_with_obligations` (`BEFORE UPDATE ON admin_state`) rejecting writes from pre-obligations
  replicas whenever `admin_state.obligations_count > 0`.
- `20261222000001_v4_policysets_size` locks `admin_state FOR UPDATE`, backfills `collection_sizes('v4_policySets')`
  from `ACTIVE` top-level `policy_sets`, and installs `reject_legacy_write_without_v4_policysets` (`BEFORE UPDATE ON
  collection_sizes FOR EACH ROW WHEN (NEW.form = 'v3_policySets')`) rejecting `ACTIVE` policy-set writes from
  pre-v4-distribution replicas that do not set `authz.v4_policysets_aware = '1'` with PostgreSQL error
  `cannot update ACTIVE policy sets from a pre-v4-distribution replica after migration 20261222000001_v4_policysets_size`.
- `20261228000001_reconcile_parity_collection_sizes` locks `admin_state FOR UPDATE`, reconciles `v3_pips`,
  `v3_policySets`, and `v4_policySets` counters (and `tenant_collection_sizes` for `v3_pips`) to the parity
  serialization (`MergeMappingPIPs` single-vs-merged projection and omitted absent `PolicySet.Domain`), fails cleanly
  with an actionable error if any `ACTIVE` policy set holds a target or condition exceeding `65536` runes
  (`MaxExprCharsForSizing`) instead of allocating unbounded expression-parser tables, bumps affected collection
  revisions and `admin_state.snapshot_revision` once, marks `admin_state.parity_sizes_reconciled = true`, and installs
  `reject_pre_parity_sizes_write` (`BEFORE UPDATE ON collection_sizes FOR EACH ROW WHEN (NEW.form IN ('v3_pips',
  'v3_policySets', 'v4_policySets'))`) rejecting writes that update `v3_pips`, `v3_policySets`, or `v4_policySets` from
  pre-parity replicas that do not set `authz.parity_sizes_aware = '1'` with PostgreSQL error
  `cannot update distributed collection sizes from a pre-parity replica after migration 20261228000001_reconcile_parity_collection_sizes`.

- `20261229000001_reconcile_bare_merged_mapping_pips` locks `admin_state FOR UPDATE`, reconciles `v3_pips`
  `collection_sizes` and `tenant_collection_sizes` (bumping `collection_state('pips')` and `snapshot_revision` if
  counters change) for databases that already completed `20261228000001_reconcile_parity_collection_sizes` before
  `MergeMappingPIPs` emitted merged `subject.permissions` entries for bare or empty suffixed `MAPPING` declarations,
  marks `admin_state.bare_mapping_pips_reconciled = true`, and installs `reject_pre_bare_mapping_pips_write` (`BEFORE
  UPDATE ON collection_sizes FOR EACH ROW WHEN (NEW.form = 'v3_pips')`) rejecting `v3_pips` writes from older replicas
  (including pre-bare-mapping-pips replicas that already set `authz.parity_sizes_aware = '1'`) that do not set
  `authz.bare_mapping_pips_aware = '1'` with PostgreSQL error
  `cannot update v3_pips collection sizes from a pre-bare-mapping-pips replica after migration 20261229000001_reconcile_bare_merged_mapping_pips`.

Concurrent mixed-version writes across `20261222000001_v4_policysets_size`,
`20261228000001_reconcile_parity_collection_sizes`, or `20261229000001_reconcile_bare_merged_mapping_pips` are
unsupported; for policy-set and PIP writes touching `v3_pips`, `v3_policySets`, or `v4_policySets`, PostgreSQL rejects
and rolls back transactions from unaware replicas so distributed collection accounting and ADR-0112 R13 enforcement
cannot drift. Note that `reject_pre_parity_sizes_write` fires only on `collection_sizes` rows for `v3_pips`,
`v3_policySets`, and `v4_policySets`, and `reject_pre_bare_mapping_pips_write` fires only on `v3_pips`: an
obligations-aware pre-parity replica can still commit obligations-only writes (updating `v3_obligations` and
`admin_state`) and policy-set writes whose affected top-level roots remain non-`ACTIVE` both before and after the write
(such as creating a new top-level `DRAFT` policy set, which does not update `v3_policySets` or `v4_policySets`).
Operators relying on read-only rollback must enforce read-only routing at the ingress or load-balancer layer rather
than relying on the trigger alone. Because `20261228000001_reconcile_parity_collection_sizes` and
`20261229000001_reconcile_bare_merged_mapping_pips` accompany v3/v4 distribution serialization changes (bare
`subject.permissions`, bare merged suffixed `MAPPING` declarations, and omitted absent `PolicySet.Domain`), mixing
older and newer replicas behind distribution or polling traffic produces differing collection hashes on the same
committed rows; drain both write and distribution/polling traffic during the transition.

- **Required upgrade procedure (across `20261222000001_v4_policysets_size`,
  `20261228000001_reconcile_parity_collection_sizes`, and `20261229000001_reconcile_bare_merged_mapping_pips`):**
  1. Drain write, distribution, and polling traffic from older replicas and wait for every in-flight request to finish
     (for example, scale older replicas to `REPLICAS=0` and wait for Pod termination).
  2. Start the new replicas; migrations run to completion, reconcile collection sizes, and install the fail-closed
     barriers before opening the public listener and answering `/ready` with `200`.
  3. Resume write, distribution, and polling routing to the new replicas only after `/ready` answers `200`.
- **Safe in-place rollback (read-only on older replicas):** Block write traffic at routing or ingress when rolling back
  without tearing down the barriers; all rows stay intact and reads and distribution keep working on older replicas,
  while `reject_pre_bare_mapping_pips_write` fences `v3_pips` writes from pre-bare-mapping-pips replicas and
  `reject_pre_parity_sizes_write` additionally fences writes that update `v3_pips`, `v3_policySets`, or
  `v4_policySets` with `500` (obligations-only writes and policy-set writes whose affected top-level roots remain
  non-`ACTIVE` both before and after the write from obligations-aware pre-parity replicas are not fenced by these
  triggers) until a newer release is restored.
  When rolling back across `20261228000001_reconcile_parity_collection_sizes` or
  `20261229000001_reconcile_bare_merged_mapping_pips`, older replicas serve the earlier projection (omitting bare
  `subject.permissions`, omitting bare merged suffixed `MAPPING` declarations, or emitting `"domain":""` on domainless
  policy sets) until upgraded again.
- **Full rollback re-enabling legacy writes:**
  1. Quiesce write, distribution, and polling traffic (scale to `REPLICAS=0`) and wait for all in-flight requests to
     finish.
  2. In one PostgreSQL transaction after locking `admin_state` (`SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`),
     run `SELECT set_config('authz.obligations_aware', '1', true)` (required whenever
     `admin_state.obligations_count > 0` because updating `admin_state` fires `reject_legacy_write_with_obligations`).
     To roll back `20261229000001_reconcile_bare_merged_mapping_pips`, drop trigger
     `reject_pre_bare_mapping_pips_write` on `collection_sizes`, drop function
     `reject_pre_bare_mapping_pips_write()`, run
     `UPDATE admin_state SET bare_mapping_pips_reconciled = false WHERE id = 1`, and delete
     `20261229000001_reconcile_bare_merged_mapping_pips` from `bun_migrations`. To also roll back
     `20261228000001_reconcile_parity_collection_sizes`, drop trigger `reject_pre_parity_sizes_write` on
     `collection_sizes`, drop function `reject_pre_parity_sizes_write()`, run
     `UPDATE admin_state SET parity_sizes_reconciled = false WHERE id = 1`, and delete
     `20261228000001_reconcile_parity_collection_sizes` from `bun_migrations`. Because older replicas enforce
     ADR-0112 R13 (24 MiB) by applying earlier-projection size deltas to `collection_sizes` (for example, omitting bare
     merged suffixed `MAPPING` declarations or emitting `"domain":""` on domainless policy sets against newer
     baselines), do not resume legacy writes until you either restore a pre-upgrade backup or explicitly reconcile
     `collection_sizes` (`v3_pips`, `v3_policySets`, `v4_policySets`) and `tenant_collection_sizes` (`v3_pips`) back to
     the target release's serialized totals inside the same locked transaction — setting the awareness GUC for every
     barrier migration kept installed (for example, `SELECT set_config('authz.parity_sizes_aware', '1', true)` when
     rolling back only `20261229000001_reconcile_bare_merged_mapping_pips` while keeping
     `20261228000001_reconcile_parity_collection_sizes`, and `SELECT set_config('authz.v4_policysets_aware', '1',
     true)` when updating `v3_policySets` while keeping `20261222000001_v4_policysets_size`); otherwise stay on
     read-only rollback.
     Re-upgrading later while quiesced automatically re-runs only the migrations whose `bun_migrations` records and
     reconciliation markers were reset, restoring their counters and barriers; rolling back only
     `20261229000001_reconcile_bare_merged_mapping_pips` does not re-run
     `20261228000001_reconcile_parity_collection_sizes`. When
     also rolling back `20261222000001_v4_policysets_size`, drop trigger `reject_legacy_write_without_v4_policysets` on
     `collection_sizes`, drop function `reject_legacy_write_without_v4_policysets()`, delete `'v4_policySets'` from
     `collection_sizes`, and delete `20261222000001_v4_policysets_size` from `bun_migrations`.
  3. When also rolling back to a pre-obligations release (across `20261221000001_obligations_table`), run in the same
     transaction `SELECT set_config('authz.obligations_aware', '1', true)`, export raw rows from `obligations`
     (including `accounted_bytes`), `tenant_collection_sizes WHERE form = 'v3_obligations'`,
     `collection_sizes WHERE form = 'v3_obligations'`, `saved_revision = collection_state.revision`
     (`WHERE collection = 'obligations'`), `saved_obligations_bytes = admin_state.obligations_bytes`, and
     `saved_obligations_count = admin_state.obligations_count`, then run `DELETE FROM obligations`,
     `DELETE FROM tenant_collection_sizes WHERE form = 'v3_obligations'`,
     `UPDATE collection_sizes SET item_bytes = 0, item_count = 0 WHERE form = 'v3_obligations'`, and
     `UPDATE admin_state SET source_bytes = GREATEST(0, source_bytes - obligations_bytes), obligations_bytes = 0,
     obligations_count = 0 WHERE id = 1`, and commit.
  4. Start the target older replicas and resume write routing after `/ready` answers `200`.
  5. When re-upgrading later while quiesced, `20261222000001_v4_policysets_size` re-runs automatically to backfill
     `v4_policySets` and reinstall its barrier; if obligations were exported in step 3, restore them before admitting
     distribution reads in one transaction under `admin_state FOR UPDATE` with
     `set_config('authz.obligations_aware', '1', true)`: insert the exported rows into `obligations` and
     `tenant_collection_sizes` (`form = 'v3_obligations'`), update the existing `collection_sizes` row
     (`WHERE form = 'v3_obligations'`) in place with the saved `item_bytes` and `item_count`, update `admin_state` with
     `source_bytes = source_bytes + saved_obligations_bytes, obligations_bytes = saved_obligations_bytes,
     obligations_count = saved_obligations_count` (preserving policy and PIP bytes written during rollback), and update
     the existing `collection_state` row (`WHERE collection = 'obligations'`) in place with
     `revision = GREATEST(revision, saved_revision) + 1, last_modified = now()` so any replica that cached the empty
     collection before restore immediately invalidates its cache.

## Replicas and autoscaling

`REPLICAS` sets the number of Pods an install starts with: 1 without a resource
profile, 2 in the `dev-ha` and `prod` profiles. With the autoscaler on, the
autoscaler then keeps the count between `HPA_MIN_REPLICAS` and
`HPA_MAX_REPLICAS`. `REPLICAS` 0 stops the service, with the autoscaler on or
off.

The Helm chart renders a HorizontalPodAutoscaler on every install, with the
keys of the `authz-agent` chart. It is off without a profile and in the `dev`
profile: `HPA_ENABLED` is unset or false, and the autoscaler never scales. The
`dev-ha`, `prod-nonha`, and `prod` profiles turn it on. In them,
`HPA_MIN_REPLICAS` equals the profile's `REPLICAS`, and `HPA_MAX_REPLICAS` is 5.
The autoscaler keeps the Pods' average CPU use at
`HPA_AVG_CPU_UTILIZATION_TARGET_PERCENT` of `CPU_LIMIT`, which is 75 in the
profiles. Where `HPA_MIN_REPLICAS` is not set, the floor is `REPLICAS`. Where
`HPA_SCALING_DOWN_STABILIZATION_WINDOW_SECONDS` is not set, the scale-down
window is 300 seconds; a window of 0 is kept as 0.

`CPU_REQUEST` and `CPU_LIMIT` are written in cores, such as `1` or `0.5`, or in
millicores, such as `500m`. The install fails on:

- another unit, with
  `CPU_LIMIT is 500000u: the HorizontalPodAutoscaler reads CPU only in cores, such as 1 or 0.5, or in millicores, such as 500m.`;
- `HPA_ENABLED` true and a `CPU_REQUEST` of 0, with
  `HPA_ENABLED=true requires CPU_REQUEST above 0: the autoscaler's CPU target is a share of CPU_REQUEST. Set CPU_REQUEST above 0, or set HPA_ENABLED to false.`
  With the autoscaler off, a request of 0 is accepted;
- `HPA_ENABLED` true without `HPA_MAX_REPLICAS`, with
  `HPA_ENABLED=true requires HPA_MAX_REPLICAS: …`;
- a scaling policy's `*_VALUE` without its `*_PERIOD_SECONDS`, with
  `HPA_SCALING_UP_PODS_VALUE is set without HPA_SCALING_UP_PODS_PERIOD_SECONDS: …`.

## Limits

Operational HTTP server, request-body, and startup database limits whose numbers no ADR rule fixes are defined as named
constants in code (limits fixed by ADR rules, such as the write body size of ADR-0112 R9 and stored number length of
ADR-0112 R18, are defined in their owning ADRs):

| Limit | Value | Constant | Scope and behavior |
| --- | --- | --- | --- |
| Request header size | `10240 bytes` | `headerLimit` (`internal/server/server.go`) | Maximum size of the request line and headers, including the trailing blank line; larger requests answer 431 |
| Response write timeout | `30s` | `defaultWriteTimeout` (`internal/server/server.go`) | Maximum time allowed to write one HTTP response after its handler returns, bounding stalled or slow readers so superseded distribution snapshots are not retained indefinitely |
| Tenant selector length | `128 bytes` | `maxTenantBytes` (`internal/access/access.go`) | Maximum UTF-8 byte length of a `tenant_id` query parameter or `Tenant` header on non-distribution routes (longer request selectors answer 400 `FORMAT_INVALID`; distribution routes skip selector syntax checks and ignore M2M selectors while still refusing user mismatches with 403) and of a user token `tenant-id` claim on any `/access/` route (longer claims answer 401 `TOKEN_FORMAT_INVALID`) <!-- ADR-0108 R10 --> |
| Refusal retry-after delay | `60` | `retryAfterSeconds` (`internal/access/access.go`) | `Retry-After` header value in seconds sent on ADR-0095 503 refusals (`TOKEN_KEYS_UNAVAILABLE`, `DEFAULT_TENANT_NOT_TRANSLATED`) <!-- ADR-0095 R7 --> |
| Refusal rate-limiter table size | `4096` | `maxRefusalLimiterEntries` (`internal/access/access.go`) | Maximum number of `(clientIP, reasonCode)` keys retained in the in-memory refusal audit/CEF rate limiter |
| Refusal audit sustained rate | `5` | `refusalAuditRatePerSec` (`internal/access/access.go`) | Sustained rate per second of audit, CEF, and `TOKEN_ISSUER_UNKNOWN` issuer logs per `(clientIP, reasonCode)` key |
| Refusal audit burst | `10` | `refusalAuditBurst` (`internal/access/access.go`) | Burst allowance of audit, CEF, and `TOKEN_ISSUER_UNKNOWN` issuer logs per `(clientIP, reasonCode)` key |
| Refusal log path length | `256 bytes` | `maxLogPathBytes` (`internal/access/access.go`) | Maximum request path byte length written into refusal logs, audit records, and CEF events |
| Readiness poll interval | `100ms` | `readinessPollInterval` (`main.go`) | Polling interval of the startup readiness watcher until `/ready` latches 200 |
| JWKS HTTP request timeout | `5s` | `DefaultHTTPTimeout` (`../../internal/token/keys/keys.go`) | Maximum duration of one HTTP fetch to a trusted provider's JWKS endpoint |
| JWKS on-demand reload wait | `3s` | `DefaultReloadWait` (`../../internal/token/keys/keys.go`) | Maximum time an incoming request waits for an in-flight on-demand JWKS reload before answering 503 `TOKEN_KEYS_UNAVAILABLE` <!-- ADR-0091 R71 --> |
| JWKS scheduled refresh interval | `1h` | `DefaultRefreshInterval` (`../../internal/token/keys/keys.go`) | Scheduled background reload interval for every trusted provider source (with up to 10% per-source jitter) <!-- ADR-0091 R25 --> |
| JWKS initial retry delay | `1s` | `defaultFirstRetryDelay` (`../../internal/token/keys/keys.go`) | Initial backoff delay after the first failed startup load of a required JWKS source (doubling on subsequent failures) |
| JWKS maximum retry delay | `10s` | `maxRetryDelay` (`../../internal/token/keys/keys.go`) | Maximum backoff delay between failed startup loads of a required JWKS source <!-- ADR-0091 R19 --> |
| JWKS per-source on-demand reload interval | `1m` | `reloadInterval` (`../../internal/token/keys/keys.go`) | Minimum interval between two on-demand JWKS loads of the same source (and cooldown for a realm that failed to load) <!-- ADR-0091 R31 --> |
| JWKS on-demand loads per provider per minute | `10` | `maxLoadsPerMinute` (`../../internal/token/keys/keys.go`) | Maximum number of on-demand JWKS loads started per provider per minute across all sources <!-- ADR-0091 R33 --> |
| JWKS cached realms per provider | `1000` | `defaultMaxRealms` (`../../internal/token/keys/keys.go`) | Maximum number of `identity-provider` realms retained in the JWKS cache <!-- ADR-0091 R34 --> |
| JWKS realm name length | `255 bytes` | `maxRealmNameBytes` (`../../internal/token/keys/config.go`) | Maximum decoded UTF-8 byte length of an `identity-provider` realm name in `readinessRealms` or incoming token `iss` claims <!-- ADR-0104 R20 --> |
| JWKS concurrent refresh fetches | `8` | `reloadConcurrency` (`../../internal/token/keys/keys.go`) | Maximum number of JWKS sources fetched concurrently during a scheduled refresh |
| JWKS response body size | `1 MiB` | `maxResponseBytes` (`../../internal/token/keys/fetch.go`) | Maximum decoded response body size accepted from a JWKS endpoint (non-404 responses exceeding it are refused) <!-- ADR-0091 R80 --> |
| Token time-claim leeway | `30s` | `DefaultLeeway` (`../../internal/token/verify/verify.go`) | Clock-skew leeway applied to `exp`, `nbf`, and Kubernetes future `iat` checks <!-- ADR-0091 R44, R48 --> |
| Verified token cache size | `10000` | `DefaultCacheSize` (`../../internal/token/verify/verify.go`) | Maximum number of verified JWT entries retained in the in-memory LRU cache <!-- ADR-0091 R63 --> |
| Tenant-manager request timeout | `5s` | `requestTimeout` (`../../internal/tenant/default.go`) | Maximum duration of one default-tenant translation request to `AUTHZ_TENANT_MANAGER_URL` |
| Tenant-manager initial retry delay | `1s` | `firstRetryDelay` (`../../internal/tenant/default.go`) | Initial backoff delay after the first failed default-tenant translation attempt (doubling on subsequent failures) |
| Tenant-manager maximum retry delay | `10s` | `maxRetryDelay` (`../../internal/tenant/default.go`) | Maximum backoff delay between failed default-tenant translation attempts |
| Tenant-manager response body size | `1024 bytes` | `maxResponseBytes` (`../../internal/tenant/default.go`) | Maximum response body size read from the tenant-manager translation endpoint |
| Projected M2M token watch interval | `15s` | `DefaultWatchInterval` (`../../internal/token/m2m/m2m.go`) | Watch interval for re-reading `/var/run/secrets/tokens/netcracker/token` in `k8s` and `hybrid` modes when `AUTHZ_TENANT_MANAGER_URL` is set <!-- ADR-0096 R22 --> |
| Client-credentials token HTTP timeout | `30s` | `tokenHTTPTimeout` (`../../internal/token/m2m/m2m.go`) | Maximum duration of one OAuth2 client-credentials token request when using client-credentials authentication |
| Client-credentials token response body size | `1 MiB` | `maxTokenResponseBytes` (`../../internal/token/m2m/m2m.go`) | Maximum response body size read from the OAuth2 client-credentials token endpoint |
| Client-credentials minimum renewal interval | `1s` | `minRenewalInterval` (`../../internal/token/m2m/m2m.go`) | Minimum wait between consecutive OAuth2 client-credentials token refreshes |
| Client-credentials initial retry backoff | `2s` | `initialBackoff` (`../../internal/token/m2m/m2m.go`) | Initial backoff delay after a failed OAuth2 client-credentials token fetch (doubling on subsequent failures) |
| Client-credentials maximum retry backoff | `5m` | `maxBackoff` (`../../internal/token/m2m/m2m.go`) | Maximum backoff delay between failed OAuth2 client-credentials token fetches |
| Topology namespace refresh interval | `20s` | `DefaultRefreshInterval` (`../../internal/token/namespaces/namespaces.go`) | Refresh interval for re-reading `/etc/topology/data` to update admitted Kubernetes namespaces <!-- ADR-0094 R21 --> |
| Domain name length | `128 bytes` | `MaxDomainBytes` (`internal/model/body.go`) | Maximum UTF-8 byte length of a percent-decoded `{domainName}` path parameter or `?domain=` query parameter (longer names answer 400 with an empty `errors` array), or of a non-empty `domain` field in PIP import/replaceAll, `allDomains`, and `POST /access/v1/policySets*` (longer names answer 400 `FORMAT_INVALID`) |
| Policy expression length | `65536 characters` | `defaultMaxExprChars` (`internal/validate/limits.go`) | Maximum Unicode scalar value length of a stored policy set `target`, policy `target`, rule `target`, or rule `condition` on added or modified policy sets; longer expressions answer 400 `LIMIT_EXCEEDED` <!-- ADR-0112 R10 --> |
| Condition and role-form parse cutoff | `65536 characters` | `MaxExprCharsForSizing` (`internal/model/v3policyset.go`) | Maximum Unicode scalar value length parsed by `policyir.ParseConditionSpans` for write-time `operation`-operand checks, rewritten by `roleform.ToRoleForm` during candidate sizing, and permitted on `ACTIVE` policy sets during migration `20261228000001_reconcile_parity_collection_sizes` before failing with an actionable error; aligns with `defaultMaxExprChars` to bound parse-table memory |
| Distributed collection response size | `24 MiB` | `defaultMaxCollectionBytes` (`internal/validate/limits.go`) | Maximum encoded byte size of a distributed v3 or v4 collection response (`v3_pips`, `v3_policySets`, `v4_policySets`, `v3_obligations`); any write or PIP deletion that grows a collection response past 24 MiB answers 400 `LIMIT_EXCEEDED` <!-- ADR-0112 R13 --> |
| Write body JSON nesting depth | `64 levels` | `maxDepth` (`internal/model/body.go`) | Maximum nesting depth of JSON arrays and objects in a write body (the outer array or object is level 1); deeper bodies answer 400 `FORMAT_INVALID` |
| All-domains upload entry count | `50000` | `maxAllDomainsUploadEntries` (`internal/model/body.go`) | Maximum combined number of entries across `domainPolicies` and `domainPIPs` in one `PUT /access/v1/simplifiedPolicies/allDomains` request (enforced before deduplication or R17 removal); larger bodies answer 400 `LIMIT_EXCEEDED` |
| All-domains restore work budget | `24 MiB` | `maxAllDomainsRestoreWorkBytes` (`internal/server/handlers.go`) | Maximum candidate-rule inspection work budget for one `GET /access/v1/simplifiedPolicies/allDomains` request (counting all inspected candidates, including skipped rules); larger reads answer 500 |
| All-domains export response budget | `24 MiB` | `maxAllDomainsExportBytes` (`internal/server/handlers.go`) | Maximum encoded JSON response size for one `GET /access/v1/simplifiedPolicies/allDomains` request; larger responses answer 500 |
| Obligation upload entry count | `50000` | `maxObligationUploadEntries` (`internal/model/obligations.go`) | Maximum number of obligation objects in one `PUT /access/v2/obligations/domainObligations/{domainName}` request; larger bodies answer 400 `LIMIT_EXCEEDED` |
| Obligation write diagnostic count | `64` | `MaxObligationDiagnostics` (`internal/model/obligations.go`) | Maximum number of diagnostic errors reported for one obligation write request across body validation or store duplicate checks |
| Permission assignment entry count | `50000` | `maxAssignUploadEntries` (`internal/model/permissions.go`) | Maximum number of entries in `mapping` for one `POST /access/v1/permissions/assign` request; larger bodies answer 400 `LIMIT_EXCEEDED` |
| Permission assignment diagnostic count | `64` | `MaxAssignDiagnostics` (`internal/model/permissions.go`) | Maximum number of diagnostic errors reported for one `POST /access/v1/permissions/assign` request across body validation or target PIP checks |
| Permissions export response budget | `24 MiB` | `maxPermissionsExportBytes` (`internal/server/handlers.go`) | Maximum encoded JSON response size for one `GET /access/v1/permissions/list` or `GET /access/v1/permissions/list/{role}` request; larger responses answer 500 |
| Obligations snapshot field-policy cache cap | `24 MiB` | `maxObligationsPolicyPoolBytes` (`internal/server/handlers.go`) | Maximum combined byte size of pre-encoded field policies and collapsed field-set slices cached per tenant in an obligations snapshot; entries beyond the cap stream directly from stored field sets without refusing requests |
| PIP declaration name length | `256 characters` | `maxPIPName` (`internal/model/body.go`) | Maximum Unicode character length of a PIP declaration's `name`; longer names answer 400 `FORMAT_INVALID` |
| PIP JSONPath length | `256 characters` | `maxPIPJSONPathChars` (`internal/validate/pip.go`) | Maximum Unicode character length of `jsonPath` on a `GENERAL` `type: JSON` PIP declaration; longer expressions answer 400 `FORMAT_INVALID` |
| PIP URL length | `2048 characters` | `maxPIPURLChars` (`internal/validate/pip.go`) | Maximum Unicode character length of a non-blank `url` on a `GENERAL`, `FILTERED`, or `PERMISSION_SCOPE` PIP declaration; longer URLs answer 400 `FORMAT_INVALID` |
| Error element non-UUID ID length | `64 characters` | `maxIDElement` (`internal/model/body.go`) | Maximum Unicode character length of a non-UUID ID that an error echoes in `element`: a simplified-policy `id` as sent, or a `policySetId`, `policyId`, or `ruleId` after trimming. A format error on a `config/import` element whose ID is longer, blank, or not a string names the nearest enclosing policy set or policy whose ID it can echo; a stored-value error (ADR-0112 R18) names only the top-level `policySetId`. An error with no ID to echo omits `element` and prefixes its text with `record <i>:` on array routes, `domainPolicies[<i>]:` or `domainPIPs[<i>]:` on `allDomains`, or no index prefix on single-object routes |
| Error JSON path text length | `200 characters` | `maxPathText` (`internal/model/storable.go`) | Maximum character length of a JSON path echoed in `CheckStorable` error text; longer paths are truncated with `...` |
| Resource types filter count | `1000` | `maxResourceTypesFilter` (`internal/server/resource_filter.go`) | Maximum number of non-empty entries accepted in the `resource_types` query parameter on filtered collection routes; larger filters answer 400 `LIMIT_EXCEEDED` (ADR-0110 R16) |
| Poll maximum hold duration | `25s` | `maxPollHold` (`internal/server/polling.go`) | Maximum duration a replica holds an unchanged `GET /access/v3/config/polling` request (measured from receipt) before running its answer-time comparison (ADR-0110 R10) |
| Poll initial check timeout | `5s` | `maxPollInitialCheck` (`internal/server/polling.go`) | Maximum duration of the initial committed-state comparison or a local wakeup recheck on `GET /access/v3/config/polling` before answering 503 |
| Poll final check timeout | `500ms` | `maxPollFinalCheck` (`internal/server/polling.go`) | Maximum duration of the answer-time committed-state comparison run when a held `GET /access/v3/config/polling` hold ends, and maximum cache warm-up lead before expiry (ADR-0110 R10) |
| Concurrent held polls per replica | `128` | `maxConcurrentPolls` (`internal/server/polling.go`) | Maximum number of concurrently held `GET /access/v3/config/polling` requests per replica; further matching polls with remaining hold time answer 503 at once (matching polls whose hold budget expired before entering the hold complete without taking a hold slot) (ADR-0110 R11) |
| Port shutdown wait | `1s` | `shutdownTimeout` (`main.go`) | Maximum drain time a stopping port waits for in-flight handlers after stopping acceptance (held polls wake immediately with 204 and `Connection: close` before draining); logs a warning if the deadline expires |
| Migration lock wait and apply | `120s` | `migrationTimeout` (`database.go`) | Combined bound from the first advisory-lock try through applying all pending schema migrations and unlocking; refreshes PostgreSQL `statement_timeout` (remaining floor) before statements and `idle_session_timeout` and `idle_in_transaction_session_timeout` (remaining ceiling, set outside transactions before `BEGIN` so an aborted transaction cannot revert to an older value), ending the statement and session and exiting with status 1 if exceeded (ADR-0109 R10; requires PostgreSQL 14+) |
| Migration table-lock wait | `10s` | `tableLockTimeout` (`database.go`) | Maximum wait of each schema migration statement for a PostgreSQL table lock (`lock_timeout`); exceeding it ends the statement and session and exits with status 1 without running a down migration (ADR-0109 R10, R13) |
| Migration lock poll interval | `1s` | `lockPoll` (`database.go`) | Pause between attempts to acquire the PostgreSQL migration advisory lock |
| Database connection check timeout | `10s` | `connectTimeout` (`database.go`) | Maximum duration of one startup database connection check, encoding check, advisory-lock or unlock try, migration transaction rollback, or bounded session cleanup wait |
| Database retry initial delay | `1s` | `retryFirst` (`database.go`) | Initial pause before retrying after the database is unreachable or a startup session is lost; doubles on each retry up to `retryMax` (ADR-0109 R14) |
| Database retry maximum delay | `30s` | `retryMax` (`database.go`) | Maximum pause between consecutive startup database retries (ADR-0109 R14) |
| Database startup retry warning interval | `30s` | `warnEvery` (`database.go`) | Minimum interval between warning log records while the database is unreachable or losing its startup session (ADR-0109 R14) |

## Image

Built from `build/authz-policy-admin/Dockerfile`.  Published as
`ghcr.io/netcracker/qubership-authz-policy-admin`: `qubership-` plus the
service name, as the platform names its images, and no `authz-agent-` prefix
because it is a service of its own rather than a container of the agent Pod.

## Relationship to the platform's access-control service

When a platform access-control service is available (for example, in a
production Netcracker environment), set `AUTHZ_PAP_CLIENT_SOURCE_URL` to point
the agent at it directly.  `authz-policy-admin` is then not needed.

`authz-policy-admin` implements the subset of the API that the agent and its
test suites use: the simplified-policy upload and `allDomains` paths, the
policy-set import/export/clear/CRUD/lifecycle paths, the PIP
import/export/replaceAll/delete paths, the domain obligations and permissions
administration paths, the v1/v3/v4 distribution paths, and `/api-version`.  It
returns 405 on `PATCH` for `domainPIPs`, on `POST`/`PATCH`/`DELETE` for
`domainPolicies`, and does not implement tenant-management routes.

## PAP parity suite

`internal/papparity/replay` replays 58 frozen capture files (1064 sequence cases and 4791 PAP observations across 12
operation bindings covering 11 administration and distribution operations) against an in-process `authz-policy-admin`
instance backed by PostgreSQL (ADR-0114). The frozen captures live under
[`test/parity/suite/testdata/`](../../test/parity/suite/testdata/) and are never edited when service responses change.

Run the full replay suite (requires Docker for the ephemeral PostgreSQL container):

```bash
go test -race -count=1 -timeout 10m ./components/authz-policy-admin/internal/papparity/...
```

Run only the pure-Go unit tests for fixture loading, normalization, and allowlist validation (no Docker required):

```bash
go test -race -count=1 ./components/authz-policy-admin/internal/papparity
```

Two YAML manifests under `internal/papparity/replay/` govern expected differences and non-2xx responses:

- [`internal/papparity/replay/allowed-differences.yaml`](internal/papparity/replay/allowed-differences.yaml) records
  every intentional departure from the frozen capture (citing a numbered ADR rule, its `departure_class`, explicit
  `widens_access`, and exact `got_error_codes`, plus `caused_by` causal links on consequential read departures and
  `expected_got_body_sha256` on `body_mismatch` read deltas) together with the three reviewed recording-stand artifact
  classes defined in `internal/papparity/allowlist.go`. Any unlisted difference or stale allowlist entry fails the run.
- [`internal/papparity/replay/expected-error-codes.yaml`](internal/papparity/replay/expected-error-codes.yaml) pins
  the exact HTTP `status` and ADR-0112 R15 `got_error_codes` returned on every equal-status non-2xx observation. Any
  unmatched or stale pin fails the run.
