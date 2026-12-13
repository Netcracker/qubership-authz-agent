# Verify every token on the routes of authz-policy-admin, and let tenant administrators and policy managers write

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.

#### Related ADRs

- [authz-agent-ADR-0091: Verify tokens before policy evaluation against the keys of trusted issuers](20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md):
  the verification of a token.
- [authz-agent-ADR-0092: Accept any verified token in Authorization and limit a caller that is not M2M to its tenant](20261029-authz-agent-adr-0092-tokens-in-authorization.md):
  the `Authorization` header (R1), the M2M token (R6, R7, R21), and `CALLER_TENANT_MISMATCH` (R4).
- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md):
  the default tenant (R10 to R14, R22).
- [authz-agent-ADR-0094: Accept Kubernetes service account tokens from the namespaces of the installation](20261029-authz-agent-adr-0094-kubernetes-service-account-tokens.md):
  the checks of a Kubernetes token.
- [authz-agent-ADR-0095: Refuse a check request before policy evaluation](20261029-authz-agent-adr-0095-refuse-before-policy-evaluation.md):
  the form of a refusal (R6 to R14, R17).
- [authz-agent-ADR-0096: Choose the token the agent sends with a setting of its own](20261105-authz-agent-adr-0096-token-the-agent-sends.md):
  the token sent to tenant-manager.
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](20261123-authz-agent-adr-0104-trusted-provider-files.md):
  the providers that issue the tokens.
- [authz-agent-ADR-0108: Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request](20261202-authz-agent-adr-0108-policy-admin-scope.md):
  the administration routes (R2), the distribution routes (R3), and the request for a tenant.
- [authz-agent-ADR-0110: Distribute the configuration of all tenants, and hold a poll that has nothing new](20261203-authz-agent-adr-0110-policy-admin-distribution.md):
  the content of the distribution routes (R1).

## Context

Four kinds of callers use the routes of ADR-0108 R2 and R3. The agent and the Java client libraries of policy decision
points read the distribution routes with an M2M token, polls included. Configuration tools of other services write
tenant configurations with an M2M token that carries no tenant. Administrators of a tenant read and change the
configuration of their tenant with a user token. The deployment of test environments reads the default tenant.

## Decision

We will verify the token of every request to a route of ADR-0108 R2 or R3 as the agent does, take the tenant of a user
token from the token, and allow each route only to the callers that R8 lists, as R1 and R3 to R9 state.

### Terms

- **M2M token**: as ADR-0092 defines it.
- **user token**: a token in `Authorization` that passed verification under R1 and is not an M2M token.
- **default tenant**: the tenant that R5 names.
- **tenant of the request**: the tenant that R3 selects for a request. A request for a tenant, as ADR-0108 uses the
  term, is a request whose tenant of the request is that tenant.
- **tenant administrator**: a caller that R6 makes one.
- **policy manager**: a caller that R7 makes one.

### Rules

#### Tokens

- **R1** (`policy-admin`). A request to a route of ADR-0108 R2 or R3, on any port, needs a token in `Authorization`
  that passes ADR-0092 R1 and the checks of ADR-0091, ADR-0094, and ADR-0104, where the namespaces of the installation
  are those of authz-policy-admin. A `HEAD` request to a path that ADR-0108 R2 or R3 lists with `GET` is handled as
  that `GET` request under R1 and R3 to R9.
  A request that fails gets 401 with the code of the check it failed, or 503 with `TOKEN_KEYS_UNAVAILABLE` when the
  keys of its token cannot be loaded. `GET /api-version` needs no token. R1 runs first, before R3, R5, and R8.

#### Tenant

- **R3** (`policy-admin`). Before R5 runs, a user token whose `tenant-id` claim is present but is not a non-empty
  string (a non-string JSON value, an empty string, or only whitespace) gets 401 with `TOKEN_FORMAT_INVALID`; then any
  request to a route of ADR-0108 R2 with repeated `tenant_id` parameters that have different non-empty values, or
  repeated `Tenant` headers that have different non-empty values, gets 400 as a malformed request. The tenant of the
  request of a user token is its non-empty `tenant-id` claim, or the default tenant when the token has no `tenant-id`
  claim. The tenant of the request of an M2M token on a route of ADR-0108 R2 is the first of the non-empty `tenant_id`
  parameter, the non-empty `Tenant` header, and the default tenant. After R5 passes where applicable, a user token with
  any non-empty `tenant_id` parameter or `Tenant` header that differs from its tenant of the request gets 403 with
  `CALLER_TENANT_MISMATCH`. Tenants are compared byte for byte.
- **R4** (`policy-admin`). A request to a route of ADR-0108 R2 reads and changes only the tenant configuration of its
  tenant of the request, and stores every element it writes, nested elements included, with that tenant as its tenant,
  whatever tenant its body names.
- **R5** (`policy-admin`). authz-policy-admin takes the default tenant from the same settings and in the same way as the
  agent does under ADR-0093 R10 to R14. Until it has the default tenant, it is not ready and answers with 503 and
  `DEFAULT_TENANT_NOT_TRANSLATED` any request that passes R1 and the input-syntax checks of R3 and requires the default
  tenant: `GET /access/v1/technical/defaultTenant`, a request to a route of ADR-0108 R2 whose tenant of the request
  falls back to the default tenant under R3, and a request with a user token to a route of ADR-0108 R3. Only with an
  address in `AUTHZ_TENANT_MANAGER_URL` does authz-policy-admin read the settings of the token that ADR-0096 gives the
  agent, and it sends that token only to the operator-configured `AUTHZ_TENANT_MANAGER_URL`.
  `GET /access/v1/technical/defaultTenant` returns the default tenant.

#### Roles

- **R6** (`policy-admin`). A caller is a tenant administrator when its user token holds, in `realm_access.roles`, the
  role that `AUTHZ_TENANT_ADMIN_ROLE` names, `ROLE_TENANT-ADMIN` when the setting is empty or holds only spaces. Roles
  are compared byte for byte.
- **R7** (`policy-admin`). A caller is a policy manager when its M2M token is an identity-provider token whose
  `realm_access.roles` holds a role that `AUTHZ_POLICY_MANAGER_ROLES` lists, or a Kubernetes token whose service account
  name, the `name` member of `serviceaccount` in the `kubernetes.io` claim, equals a listed role without its leading
  `ROLE_`. A listed role without that prefix matches no Kubernetes token. The setting is a comma-separated list; spaces
  around an entry are ignored, and so is an empty entry. Roles and names are compared byte for byte. The list is empty
  by default, and an empty list makes no caller a policy manager.

#### Routes

- **R8** (`policy-admin`). After R1, R3, and R5 pass in their order, a request is allowed when its caller is in the
  row of its route:

  | Routes | Allowed callers |
  | --- | --- |
  | The routes of ADR-0108 R3 | an M2M token; a tenant administrator of the default tenant |
  | `GET /access/v1/simplifiedPolicies/domainPolicies/{domain}` | an M2M token; a tenant administrator |
  | `GET /access/v1/technical/defaultTenant` | an M2M token; a tenant administrator |
  | Every other route of ADR-0108 R2 | a tenant administrator; a policy manager |

  A tenant administrator of the default tenant is one whose tenant of the request is the default tenant. A request
  whose caller is not in the row of its route gets 403 with `CALLER_NOT_ALLOWED`.
- **R9** (`policy-admin`). A request that R1, R3 (other than its 400 for conflicting tenant parameters or headers), R5,
  or R8 refuses gets the status and the reason code that the rule names, and the refusal takes the form that ADR-0095
  R6 to R14 and R17 give a refusal of the agent.

### Implementation notes

Adds no requirement. authz-policy-admin reuses the token packages of the agent, and takes the tenant of the request
once, before an administration route runs.

### Justification

The distribution routes return every tenant, so every verified M2M caller in the installation is trusted to read all
tenants' configurations for policy evaluation (R8). Operators control the provider files, the topology ConfigMap, the
database connection secret, `AUTHZ_DEFAULT_TENANT`, `AUTHZ_TENANT_MANAGER_URL`, `AUTHZ_TENANT_ADMIN_ROLE`, and
`AUTHZ_POLICY_MANAGER_ROLES`; authz-policy-admin sends its own outgoing token only to `AUTHZ_TENANT_MANAGER_URL` (R5).
Running R1 before R5 keeps unauthenticated requests from revealing readiness state, and scoping R5 to requests that
need the default tenant aligns with ADR-0093 R22 (R1, R5). A user token names its tenant itself, so a request cannot
move it to another tenant, and a malformed `tenant-id` claim never falls back to the default tenant (R3, R4).
Configuration tools write to many tenants with one M2M token, so a policy manager is bound to no tenant, and only roles
that an installation lists make one (R7, R8). The Java clients send a token with a poll (R1).

### Alternatives considered

- **A1. Take the tenant of every request from `tenant_id`, `Tenant`, or the default tenant, and only compare it with
  the claim of a user token.** Rejected by R3: an administrator who sends no `tenant_id` gets the default tenant and a
  403 instead of their own tenant.
- **A2. Let a tenant administrator of any tenant read the distribution routes.** Rejected by R8: they return the
  configuration of every tenant.
- **A3. Answer polls without a token.** Rejected by R1.
- **A4. Ship a default list of policy manager roles in the chart.** Rejected by R7: the holders of those roles would
  write every tenant of every installation that keeps the default.

## Consequences

Positive:

- A request with a user token reaches the tenant of its `tenant-id` claim without naming it (R3).
- A policy manager clears the configuration of a tenant that tenant-manager no longer knows by naming that tenant in
  `tenant_id` (R3, R8).

Negative:

- Any M2M token reads the configuration of every tenant, and the policies of any domain of any tenant (R8). An
  identity-provider M2M token is not limited to the namespaces of the installation (ADR-0094 R17 covers Kubernetes
  tokens only).
- A user token with the role of R6 and no `tenant-id` claim, from any realm, is a tenant administrator of the default
  tenant: it reads every tenant through the distribution routes and writes the default tenant (R3, R8).
- An M2M token of any realm that holds a listed role is a policy manager and writes every tenant, and so is a Kubernetes
  service account with a listed name in any namespace of the installation (R7, ADR-0094 R17).
- Until an installation sets `AUTHZ_POLICY_MANAGER_ROLES`, only tenant administrators write tenant configurations (R7).
- While tenant-manager does not answer at start, a new replica is not ready and answers requests that require the
  default tenant with 503 (R5).

Follow-ups:

- The chart record decides how callers in other namespaces reach the routes, and carries in the chart values
  `AUTHZ_TENANT_ADMIN_ROLE`, `AUTHZ_POLICY_MANAGER_ROLES`, the settings of the default tenant and of the token for
  tenant-manager, and the inputs that the checks of R1 read: the provider files, the token for the API server, and the
  topology ConfigMap.
- The move of each installation to authz-policy-admin sets `AUTHZ_POLICY_MANAGER_ROLES` for that installation.
