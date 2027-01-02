# Recommended Test Cases

## Purpose

This file defines the recommended regression test set for `authz-agent`.
It is aligned with the repository architecture and compatibility contract:

1. The agent serves the check API, and every check route is answered by the Rego module the agent
   generates for the tenant of the request.
2. The tenant of a request is the one the non-empty `tenant-id` claim of an accepted, non-M2M `Incoming-Token` names,
   else the one `tenant_id` names, else the one the `Tenant` header names, else the default tenant; a caller whose token
   is not M2M may ask only about its own tenant.
3. The check routes take bearer tokens in the `Authorization` and `Incoming-Token` headers, which the agent
   verifies with the keys of the issuer that each token names.

## Priority Levels

- `P0`: required for every compatibility-affecting change and CI gate.
- `P1`: required when changing endpoint mappings, policy normalization, or auth handling.
- `P2`: scheduled regression or scale coverage.

## Runtime Integration Test Steps

This table is the committed source-of-truth for all Testify runtime integration steps.
Every step name below must exist in the Go catalog (`test/integration/testify/catalog.go`)
and every catalog entry must appear in this table. Validation tests enforce bidirectional parity.

| Step Name | Username | Endpoint | Resource | Operation | Token Roles |
| ----------- | ---------- | ---------- | ---------- | ----------- | ------------- |
| `setup.wait_for_keycloak` | n/a | `GET (Keycloak OIDC discovery)` | - | - | none |
| `setup.token_acquire_expired` | order-reader, admin | `POST (Keycloak /token)` | - | - | ROLE_ORDER_MANAGEMENT_RO_USER, ROLE_ADMINISTRATOR |
| `setup.token_expiry_wait` | n/a | `-` | - | - | none |
| `setup.token_acquire_valid` | order-reader, admin | `POST (Keycloak /token)` | - | - | ROLE_ORDER_MANAGEMENT_RO_USER, ROLE_ADMINISTRATOR |
| `setup.wait_for_authz_policy_admin` | n/a | `GET /authz-policy-admin/hash` | - | - | none |
| `setup.policy_upload` | n/a | `PUT /access/v1/simplifiedPolicies/domainPolicies/{domain}` | - | - | none |
| `setup.pip_upload` | n/a | `PUT /access/v1/simplifiedPolicies/domainPIPs/{domain}` | - | - | none |
| `setup.wait_for_agent` | admin | `POST /access/v1/check/resource` | - | - | ROLE_ADMINISTRATOR |
| `check.body_over_4_mib.413` | n/a | `POST all check routes` | - | - | none |
| `check_resource.order_read.rls_deny` | order-reader | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_resource.incoming_token_used_for_subject` | order-reader | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_resource.expired_authorization.401` | order-reader | `POST /access/v1/check/resource` | ATTACHMENT | READ | ROLE_ORDER_MANAGEMENT_RO_USER (expired) |
| `check_resource.no_token.401` | n/a | `POST /access/v1/check/resource` | ATTACHMENT | READ | none |
| `check_resource.unknown_tenant_id.403` | order-reader | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_resource.tenant_id_absent` | order-reader | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_resource.null_body.400` | admin | `POST /access/v1/check/resource` | - | - | ROLE_ADMINISTRATOR |
| `check_resource.boolean_response` | admin | `POST /access/v1/check/resource` | ATTACHMENT | READ | ROLE_ADMINISTRATOR |
| `check_resource.missing_fields.400` | admin | `POST /access/v1/check/resource` | - | - | ROLE_ADMINISTRATOR |
| `check_resource.wrong_address.404` | admin | `POST /access/v1/check/resourc` | ATTACHMENT | READ | ROLE_ADMINISTRATOR |
| `check_resource.incoming_token_precedence_over_authorization` | admin+order-reader | `POST /access/v1/check/resource` | BULK_OPEN | READ | ROLE_ADMINISTRATOR (Authorization) / ROLE_ORDER_MANAGEMENT_RO_USER (Incoming-Token) |
| `check_resource.anonymous_subject_marker` | admin | `POST /access/v1/check/resource` | BULK_OPEN | READ | ROLE_ADMINISTRATOR (M2M) / anonymous (subject) |
| `check_resource.incoming_token_stripped_from_header_pip` | admin | `POST /access/v1/check/resource` | ATTACHMENT | READ | ROLE_ADMINISTRATOR |
| `check_resource.invalid_authorization.401` | n/a | `POST /access/v1/check/resource` | ATTACHMENT | READ | none (invalid) |
| `check_resource.authorization_without_bearer.401` | admin | `POST /access/v1/check/resource` | ATTACHMENT | READ | ROLE_ADMINISTRATOR |
| `check_resource.incoming_token_without_bearer.deny` | admin | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ADMINISTRATOR |
| `check_resource.pip_value_substituted` | admin | `POST /access/v1/check/resource` | CUSTOMER | READ | ROLE_ADMINISTRATOR |
| `check_resource_bulk.owner_mismatch.denied` | order-reader | `POST /access/v1/check/resource/bulk` | ORDER | READ | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_resource_bulk.unknown_type.denied` | admin | `POST /access/v1/check/resource/bulk` | INVOICE | READ | ROLE_ADMINISTRATOR |
| `check_resource_bulk.empty_array` | admin | `POST /access/v1/check/resource/bulk` | - | - | ROLE_ADMINISTRATOR |
| `check_resource_bulk.null_body.400` | admin | `POST /access/v1/check/resource/bulk` | - | - | ROLE_ADMINISTRATOR |
| `check_resource_bulk.response_is_array` | admin | `POST /access/v1/check/resource/bulk` | ORDER | READ | ROLE_ADMINISTRATOR |
| `check_resource_bulk.large_1000` | admin | `POST /access/v1/check/resource/bulk` | BULK_OPEN | READ | ROLE_ADMINISTRATOR |
| `check_resource_bulk.over_1000.400` | admin | `POST /access/v1/check/resource/bulk` | BULK_OPEN | READ | ROLE_ADMINISTRATOR |
| `check_resource_bulk.no_token.401` | n/a | `POST /access/v1/check/resource/bulk` | ORDER | READ | none |
| `check_resource_bulk.no_id_empty` | admin | `POST /access/v1/check/resource/bulk` | ORDER | READ | ROLE_ADMINISTRATOR |
| `check_resource_bulk.missing_type_op.400` | admin | `POST /access/v1/check/resource/bulk` | - | - | ROLE_ADMINISTRATOR |
| `check_resource_bulk.duplicate_ids.400` | admin | `POST /access/v1/check/resource/bulk` | ORDER | READ,DELETE | ROLE_ADMINISTRATOR |
| `check_resource_bulk.unknown_tenant_id.403` | order-reader | `POST /access/v1/check/resource/bulk` | ORDER | READ | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_resource_bulk.wrong_address.404` | admin | `POST /access/v1/check/resource/bul` | ORDER | READ | ROLE_ADMINISTRATOR |
| `check_filter.calculation_result_present` | admin | `POST /access/v1/check/filter` | ORDER | READ | ROLE_ADMINISTRATOR |
| `check_filter.unknown_type.deny` | admin | `POST /access/v1/check/filter` | NONEXISTENT | READ | ROLE_ADMINISTRATOR |
| `check_filter.deny_all_fields` | admin | `POST /access/v1/check/filter` | NONEXISTENT | READ | ROLE_ADMINISTRATOR |
| `check_filter.known_resource.not_null` | order-reader | `POST /access/v1/check/filter` | ATTACHMENT | READ | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_filter.missing_operation` | order-reader | `POST /access/v1/check/filter` | ATTACHMENT | - | ROLE_ORDER_MANAGEMENT_RO_USER |
| `check_filter.unknown_tenant_id.403` | admin | `POST /access/v1/check/filter` | NONEXISTENT | READ | ROLE_ADMINISTRATOR |
| `check_filter.no_token.401` | n/a | `POST /access/v1/check/filter` | ORDER | READ | none |
| `check_filter.missing_resource_type.400` | admin | `POST /access/v1/check/filter` | - | READ | ROLE_ADMINISTRATOR |
| `check_filter.empty_resource_type.deny` | admin | `POST /access/v1/check/filter` | - | READ | ROLE_ADMINISTRATOR |
| `check_filter.wrong_address.404` | admin | `POST /access/v1/check/filte` | ORDER | READ | ROLE_ADMINISTRATOR |
| `check_filter.predicate_subject_attr_substituted` | admin | `POST /access/v1/check/filter` | PUBLIC_DOC | READ | ROLE_ADMINISTRATOR |
| `pip_general.stub_reset` | n/a | `POST (pip-stub reset)` | - | - | none |
| `pip_general.upload_pips_for_general` | n/a | `PUT /access/v1/simplifiedPolicies/domainPIPs/{domain}` | CUSTOMER | READ | none |
| `pip_general.active_pip_called` | admin | `POST /access/v1/check/filter` | CUSTOMER | READ | ROLE_ADMINISTRATOR |
| `pip_general.stub_verify_active_called` | n/a | `GET (pip-stub /calls)` | CUSTOMER | READ | none |
| `pip_general.stub_reset_after` | n/a | `POST (pip-stub reset)` | - | - | none |
| `pip_general.inactive_pip_not_called` | admin | `POST /access/v1/check/filter` | DOCUMENT | READ | ROLE_ADMINISTRATOR |
| `pip_general.stub_verify_inactive_not_called` | n/a | `GET (pip-stub /calls)` | DOCUMENT | READ | none |
| `pip_general.bulk_reset_calls` | n/a | `POST (pip-stub reset)` | - | - | none |
| `pip_general.bulk_pin_allowed_subset` | n/a | `PUT (pip-stub configure)` | - | - | none |
| `pip_general.bulk_pip_filters_resources` | admin | `POST /access/v1/check/resource/bulk` | CUSTOMER | READ | ROLE_ADMINISTRATOR |
| `pip_general.bulk_stub_verify_called` | n/a | `GET (pip-stub /calls)` | CUSTOMER | READ | none |
| `pip_general.restore_default_stub` | n/a | `PUT (pip-stub configure)` | - | - | none |
| `pip_jsonpath.stub_reset` | n/a | `POST (pip-stub reset)` | - | - | none |
| `pip_jsonpath.upload_json_pip` | n/a | `PUT /access/v1/simplifiedPolicies/domainPIPs/{domain}` | CUSTOMER | READ | none |
| `pip_jsonpath.pin_json_response` | n/a | `PUT (pip-stub configure)` | - | - | none |
| `pip_jsonpath.bulk_extracts_ids_and_filters` | admin | `POST /access/v1/check/resource/bulk` | CUSTOMER | READ | ROLE_ADMINISTRATOR |
| `pip_jsonpath.restore_legacy_pip` | n/a | `PUT /access/v1/simplifiedPolicies/domainPIPs/{domain}` | CUSTOMER | READ | none |
| `pip_jsonpath.restore_default_stub` | n/a | `PUT (pip-stub configure)` | - | - | none |
| `check_filter.multi_frag.rsql_or_aggregation` | admin | `POST /access/v1/check/filter` | MULTI_FRAG_ITEM | READ | ROLE_ADMINISTRATOR |
| `token_pip_filter.upload_token_pips` | n/a | `PUT /access/v1/simplifiedPolicies/domainPIPs/{domain}` | TOKEN_PIP_POSITIVE,TOKEN_PIP_DEFAULT | READ | none |
| `token_pip_filter.positive_alias_in_filter` | admin | `POST /access/v1/check/filter` | TOKEN_PIP_POSITIVE | READ | ROLE_ADMINISTRATOR |
| `token_pip_filter.default_value_fallback` | admin | `POST /access/v1/check/filter` | TOKEN_PIP_DEFAULT | READ | ROLE_ADMINISTRATOR |
| `pip_deny.upload_broken_pip` | n/a | `PUT /access/v1/simplifiedPolicies/domainPIPs/{domain}` | PIP_FAIL_TEST | READ | none |
| `pip_deny.pip_failure_denied` | admin | `POST /access/v1/check/resource` | PIP_FAIL_TEST | READ | ROLE_ADMINISTRATOR |
| `health.healthy_strict` | n/a | `GET /health` | - | - | none |
| `health.method_not_allowed` | n/a | `POST /health` | - | - | none |
| `health.regression.check_resource` | admin | `POST /access/v1/check/resource` | ATTACHMENT | READ | ROLE_ADMINISTRATOR |
| `entitlements.contains.allow_hit` | admin | `POST /access/v1/check/resource` | ENT_CONTRACT | READ | ROLE_ADMINISTRATOR |
| `entitlements.contains.deny_miss` | admin | `POST /access/v1/check/resource` | ENT_CONTRACT | READ | ROLE_ADMINISTRATOR |
| `entitlements.is_empty.allow_when_empty` | admin | `POST /access/v1/check/resource` | ENT_EMPTY | READ | ROLE_ADMINISTRATOR |
| `entitlements.multi_as_union.allow` | admin | `POST /access/v1/check/resource` | ENT_MULTI | READ | ROLE_ADMINISTRATOR |
| `wildcard_access.upload_wildcard_policies` | n/a | `PUT /access/v1/simplifiedPolicies/domainPolicies/{domain}` | - | - | none |
| `wildcard_access.all_all.no_predicates` | admin | `POST /access/v1/check/filter` | ORDER | READ | ROLE_ADMINISTRATOR |
| `wildcard_access.all_all.exact_type_allowed` | admin | `POST /access/v1/check/resource` | WC_EXACT_ONLY | READ | ROLE_ADMINISTRATOR |
| `wildcard_access.rt_all.reader_any_op` | order-reader | `POST /access/v1/check/filter` | WC_RT_TARGET | DELETE | ROLE_ORDER_MANAGEMENT_RO_USER |
| `wildcard_access.rt_all.reader_other_rt_denied` | order-reader | `POST /access/v1/check/resource` | OTHER_TYPE | DELETE | ROLE_ORDER_MANAGEMENT_RO_USER |
| `wildcard_access.mixed.partial_wildcard` | order-reader | `POST /access/v1/check/resource/bulk` | WC_RT_TARGET,OTHER_TYPE | DELETE,DELETE | ROLE_ORDER_MANAGEMENT_RO_USER |
| `wildcard_access.legacy.check_resource_all_all` | admin | `POST /access/v1/check/resource` | UNKNOWN_TYPE | DELETE | ROLE_ADMINISTRATOR |
| `wildcard_access.legacy.check_resource_bulk_all_all` | admin | `POST /access/v1/check/resource/bulk` | UNKNOWN_TYPE | DELETE | ROLE_ADMINISTRATOR |
| `wildcard_access.restore_original_policies` | n/a | `PUT /access/v1/simplifiedPolicies/domainPolicies/{domain}` | - | - | none |
| `m2m_keycloak.pull_succeeds_with_keycloak_token` | admin | `POST /access/v1/check/resource` | ATTACHMENT | READ | ROLE_ADMINISTRATOR |
| `m2m_keycloak.agent_functional_after_token_refresh` | admin | `POST /access/v1/check/resource` | ATTACHMENT | READ | ROLE_ADMINISTRATOR |
| `lockdown.m2m_read_absent.404` | n/a | `GET /v1/data/m2m (internal port)` | - | - | none |
| `lockdown.store_write_absent.404` | n/a | `PUT /v1/data/lockdown-probe (internal port)` | - | - | none |
| `lockdown.check_explain_ignored.200` | admin | `POST /access/v1/check/resource (plain and with ?explain=full)` | ORDER | READ | ROLE_ADMINISTRATOR |
| `metrics.policy_tenants_exported` | n/a | `GET /prometheus (internal port)` | - | - | none |
| `tenant_realm.resolved_realm_token_accepted` | admin (tenant default) | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ADMINISTRATOR |
| `tenant_realm.unregistered_realm_token_accepted` | admin (tenant unregistered) | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ADMINISTRATOR |
| `tenant_realm.absent_realm_authorization.401` | n/a | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ADMINISTRATOR (absent realm) |
| `tenant_realm.absent_realm_incoming_token.deny` | admin (Authorization) | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ADMINISTRATOR (absent realm) |
| `kubernetes_token.caller_asks_for_a_user` | admin (Incoming-Token) | `POST /access/v1/check/resource` | ORDER | READ | ROLE_ADMINISTRATOR |
| `kubernetes_token.caller_asks_for_itself.deny` | n/a | `POST /access/v1/check/resource` | ORDER | READ | none (service account) |
| `route_security.authorize_hidden.404` | admin | `POST /authorize` | ORDER | READ | ROLE_ADMINISTRATOR |
| `route_security.access_authorize_absent.404` | admin | `POST /access/v1/authorize` | ORDER | READ | ROLE_ADMINISTRATOR |
| `route_security.unknown_path.404` | n/a | `GET /unknown/endpoint` | - | - | none |
| `route_security.v2_check_resource.implemented` | admin | `POST /access/v2/check/resource` | ORDER | READ | ROLE_ADMINISTRATOR |
| `route_security.v1_bulk_operations.implemented` | admin | `POST /access/v1/check/resource/bulk/operations` | ORDER | READ | ROLE_ADMINISTRATOR |
| `route_security.v2_bulk_operations.implemented` | admin | `POST /access/v2/check/resource/bulk/operations` | ORDER | READ | ROLE_ADMINISTRATOR |
| `route_security.v2_check_filter.implemented` | admin | `POST /access/v2/check/filter` | ORDER | READ | ROLE_ADMINISTRATOR |
| `route_security.api_version.static` | n/a | `GET /api-version` | - | - | none |

## Recommended Suite Matrix

| Area | Priority | Recommended cases | Suggested location |
| --- | --- | --- | --- |
| Decision of the generated policies | `P0` | `ALLOW`/`DENY` per item, multi-resource order preservation, denial reasons, the filter condition, one tenant's policies never deciding another tenant's request | Go tests of `internal/regogen` and `components/authz-agent/internal/snapshot`; `make parity` |
| Policy language semantics | `P0` | Operator coverage, precedence, parentheses, JSONPath behavior, `has access`, PIP operands | Go tests of `internal/regogen`; `make parity` |
| Token verification and subject normalization | `P0` | Valid token, expired token, unknown issuer, unknown `kid`, no roles, `realm_access.roles` only, non-realm claim ignored, M2M token, a body that names a subject, `Authorization-Type: anonymous` | Go tests of `internal/token/verify` and `components/authz-agent/internal/server` |
| Legacy v1 endpoint mapping | `P0` | `/access/v1/check/resource`, `/access/v1/check/resource/bulk`, `/access/v1/check/filter` request mapping, response remapping, stable error shape, the `tenant-id` claim of `Incoming-Token`, `tenant_id`, and `Tenant` selecting the tenant, `403` for a caller outside its tenant | Go tests of `components/authz-agent/internal/server` plus runtime checks |
| Runtime auth compatibility | `P0` | Keycloak-issued token flow, `Authorization` admission token and `Incoming-Token` subject token, admission `401` mapping, deterministic DENY reasons, policies pulled from the policy source | the kind harness under `test/k8s/` via `make e2e` |
| Public route wiring | `P1` | Per-route request and response translation, public non-exposure of `/authorize` and `/access/v1/authorize`, malformed body handling, query/header propagation | Runtime stack checks on kind (`test/k8s/`) |
| Simplified policy compatibility | `P1` | Policies without a condition, explicit-role wildcard targets `ALL/ALL` and `<resourceType>/ALL`, the refusal of `ALL/<operation>`, malformed entries | Go tests of `internal/regogen` |
| Bulk operations and preview | `P1` | Both versions of `/access` and `/preview` map each resource and operation to a decision | Go tests of `components/authz-agent/internal/server` and runtime checks |
| Legacy v2 and API version | `P1` | Resource and filter requests, static response of `GET /api-version` | Runtime route checks |
| Large-input and resilience checks | `P2` | Large bulk payloads, large simplified policy import, duplicate IDs, empty optional resource objects, no readiness while the keys of a provider are missing | Dedicated regression suite |

## Required Test Cases By Contract Area

### 1. Decision of the Generated Policies

- Each item of a request gets `ALLOW` or `DENY` from the module of the request's tenant.
- Multi-resource response preserves request order.
- A tenant with no published policies denies every item with the reason `no policies are published for tenant <id>`,
  unless the subject's token is refused.
- The policies of one tenant never decide a request of another tenant.
- Malformed payloads are rejected deterministically.

### 2. Legacy v1 Compatibility Endpoints

- `/access/v1/check/resource` maps to one resource of the decision input and returns JSON boolean.
- `/access/v1/check/resource/bulk` returns only allowed IDs and preserves input-to-output ID association.
- `/access/v1/check/filter` uses `calculationResult` and correct `filterCondition` behavior.
- With no body or only JSON whitespace, `/access/v1/check/resource` and `/access/v1/check/resource/bulk` return
  `400` with `bad request`. For the JSON value `null`, the bulk route gives the same response and the single-resource
  route reports a missing `type`.
- If `type` or `operation` is absent, null, or empty in a single resource or a bulk item, both routes return `400`
  with `The request '<field>' cannot be empty`.
- In the bodies of `check/resource`, `check/resource/bulk`, and the v1 and v2 `bulk/operations` routes, a key counts
  only when it is spelled exactly: `Type` is not `type`, and a key no field names is ignored, as in legacy. A key
  repeated within one object, at any depth of the body, gets `400` with a message that says the body repeats a key,
  where legacy takes the last value. Invalid UTF-8, and an unpaired surrogate escape, get `400` with a
  message that says the body is not valid UTF-8. Each of the two messages answers a body that breaks only its own rule.
  Any other body that cannot be read, such as one that is not JSON or breaks two rules, gets `400` with one message
  that lists every rule: one JSON value nested at most 10000 levels deep, each key once within an object, and UTF-8
  with no lone surrogate escape. The message gives the byte offset of the first fault, counted from the
  start of the decoded body. For a fault within a bulk item it also gives the item index. Both start at zero. In `bulk/operations`, the index
  identifies the item or `entries` element even if it asks for several operations.
- `/access/v1/check/filter` needs the `resourceType` query parameter: without it the route returns `400`. With an empty
  value, `?resourceType=`, the policies decide an empty type.
- Wrong-address variants of implemented compatibility endpoints return `404`.
- The non-empty `tenant-id` claim of an accepted, non-M2M `Incoming-Token`, else `tenant_id`, else the `Tenant` header
  selects the tenant whose policies decide; without any of them, the default tenant decides.
- A caller whose token is not M2M gets `403` with an empty body when the request is for a tenant other than its own.
- A non-empty `userId` query parameter gets `400` on every check, bulk, and filter route, and no policy is evaluated. An
  absent or empty one changes nothing.
- Error responses keep the legacy-compatible `{ "message": "..." }` shape where required.

### 3. Bulk operations, preview and v2 routes

- Check each resource and operation on the v1 and v2 `check/resource/bulk/operations` routes under both `/access`
  and `/preview`.
- Check the resource and filter responses on `/access/v2/check/resource` and `/access/v2/check/filter`.
- Verify the static response of `GET /api-version`.

### 4. Authentication and Token Source

- The token of the caller is in `Authorization`. The token of the subject is `Incoming-Token` when it is present, the
  `Authorization` token otherwise. With `Authorization-Type: anonymous`, an M2M subject is anonymous and a user stays a
  user.
- An `Authorization` token that is missing or invalid returns `401` with an empty body and `WWW-Authenticate`.
- A valid `Authorization` with an invalid `Incoming-Token` returns `200` with a denial.
- A token whose keys cannot be loaded returns `503` with `Retry-After`.
- A body that names a subject or a token changes neither.
- Authorization roles are derived only from `realm_access.roles`; non-realm claims like `groups`, `authorities`, direct
  `roles`, and `resource_access.*.roles` are ignored.

### 5. Simplified Policy Compatibility

- A policy with only `roles/resourceType/operation` allows its target with no condition.
- `ALL/ALL` is the only form of resource type `ALL`: the policy has component `ALL` and no condition or predicates, and
  the stub refuses any other with 400. An export that holds one, such as `ALL/<operation>`, rejects its tenant, listed
  under `rejected` in the internal `/health` at stage `export`.
- A `<resourceType>/ALL` policy covers every operation of its type, and its condition and predicates still apply.
- A simplified policy whose condition does not parse rejects its tenant, listed under `rejected` at stage
  `unsupported`.
- Real sample fixtures (from the internal source repository) stay loadable.

### 6. Runtime and Deployment Wiring

- `make e2e-harness` and `make e2e-install` bring up Keycloak plus the agent from the Helm chart without
  pre-generated JWKS files.
- Runtime tests execute as a Job inside the cluster (Testify suite under `test/integration/testify/`).
- The agent pulls the policies and PIPs the suite uploads to the `authz-policy-admin` stub.
- The agent reports ready only once it holds the keys of the realms in `readinessRealms`.
- The public surface answers every supported check route with the decision of the tenant's generated policies.
- `/access/v1/check/resource/bulk` answers a payload of 1000 allowed IDs without restrictive RLS predicates and refuses
  a payload of 1001 items with `400`.

## Minimum CI Gate

The minimum CI gate for compatibility-sensitive changes should run:

1. `go test ./...`
2. `test/scripts/test-chart-render.sh`, `go test -count=1 -tags charttest -run TestChart ./components/authz-agent/`, and
   `go test -count=1 -tags charttest -run TestDockerStandParity ./test/standparity/` (needs `helm` and `docker compose`)
3. `test/scripts/test-image-ca.sh` (the agent image trusts a CA under `/tmp/cert`; needs the image `make e2e-images`
   builds)
4. `make e2e` (the Testify suite on kind)
5. `make parity` (the parity replay on kind)
6. `make docker-e2e` (the Testify suite under Docker)

For running the runtime suite locally on a clean machine — prerequisites, the
images the stack needs, ports, target platform, and troubleshooting — see
[docs/local-integration-tests.md](../docs/local-integration-tests.md).
