# Keycloak Realm Import — `authz-test`

This document describes the repository-managed Keycloak realm import used by the runtime integration test environment.

## Realm

| Property                         | Value                                         |
| -------------------------------- | --------------------------------------------- |
| Realm name                       | `authz-test`                                  |
| Issuer (fixed via `KC_HOSTNAME`) | `http://keycloak:8080/auth/realms/authz-test` |
| OIDC discovery                   | `<issuer>/.well-known/openid-configuration`   |
| JWKS URI                         | `<issuer>/protocol/openid-connect/certs`      |
| Token endpoint                   | `<issuer>/protocol/openid-connect/token`      |
| SSL required                     | `none` (dev mode)                             |
| Access token lifespan            | 30 minutes (realm default)                    |

## Clients

| Client ID             | Secret                       | Public | Direct Access Grants | Standard Flow | Service Accounts |
| --------------------- | ---------------------------- | ------ | -------------------- | ------------- | ---------------- |
| `authz-agent`         | `authz-agent-secret`         | No     | Yes                  | No            | No               |
| `authz-agent-expired` | `authz-agent-expired-secret` | No     | Yes                  | No            | No               |

## Protocol Mappers

| Client                | Mapper Name                    | Type                   | Purpose                                                                                                          |
| --------------------- | ------------------------------ | ---------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `authz-agent`         | `authz-agent-audience`         | `oidc-audience-mapper` | Adds `authz-agent` to the `aud` claim of both access and ID tokens for a provider that checks the audience; the agent in the harness does not |
| `authz-agent-expired` | `authz-agent-expired-audience` | `oidc-audience-mapper` | Adds `authz-agent` to the `aud` claim for short-lived expired-token test flow                                    |

## Token Lifetimes by Client

| Client ID             | Access token lifespan                               | Usage                                            |
| --------------------- | --------------------------------------------------- | ------------------------------------------------ |
| `authz-agent`         | 30 minutes                                          | Default client for all regular runtime scenarios |
| `authz-agent-expired` | 5 seconds (`access.token.lifespan` client override) | Setup step `setup.token_acquire_expired`         |

## Realm-Level Roles Built In by Keycloak

Keycloak natively places realm roles into the `realm_access.roles` JWT claim through the
built-in `realm roles` protocol mapper in the `roles` client scope. No custom mapper is
needed for `realm_access.roles` population.

## Realm Roles

| Role                            | Purpose                                                    |
| ------------------------------- | ---------------------------------------------------------- |
| `ROLE_ADMINISTRATOR`            | Full access to all resource types in runtime test policies |
| `ROLE_ORDER_MANAGEMENT_RO_USER` | Read access to ORDER resources with RLS condition          |

## Test Users

| Username       | Email                      | Password   | Realm Roles                     |
| -------------- | -------------------------- | ---------- | ------------------------------- |
| `order-reader` | `order-reader@example.com` | `password` | `ROLE_ORDER_MANAGEMENT_RO_USER` |
| `admin`        | `admin@example.com`        | `password` | `ROLE_ADMINISTRATOR`            |

Both users have `emailVerified: true` and `enabled: true`.

## Role Assignments and Authorization Behavior

- `order-reader`: has `ROLE_ORDER_MANAGEMENT_RO_USER` which grants OLS access to ORDER/READ.
  RLS for ORDER/READ requires `resource.ownerId == subject.id`; since the Keycloak `sub` claim
  is a UUID, the RLS condition only matches when the test resource `ownerId` equals that UUID.
- `admin`: has `ROLE_ADMINISTRATOR` which grants OLS access to ORDER/READ with open RLS
  (`condition: true`).

## Import Procedure

1. The test-stand chart, `helm-templates/authz-test-stand`, puts the realm JSON files into a
   ConfigMap mounted at `/opt/keycloak/data/import`.
2. The container starts with `start-dev --import-realm` and imports them at every start.
   `KC_HOSTNAME=http://keycloak:8080/auth` fixes the token issuer to the in-cluster Service name, so tokens carry
   `iss: http://keycloak:8080/auth/realms/authz-test`, a realm of the `IDENTITY_PROVIDER_URL` that
   `test/k8s/values.yaml` sets.
3. The import creates the realm, clients, roles, and users from the JSON file. A change to the
   file takes effect after `make e2e-harness`, which regenerates the chart files and restarts
   the Pod.

## How the Runtime Environment Uses This Import

1. `make e2e-harness` installs the test-stand chart with `test/k8s/test-stand-values.yaml`,
   which runs Keycloak with `authz-test-realm.json`, `cloud-common-realm.json`, and the two tenant realms below.
2. The chart of the agent makes a provider file from `IDENTITY_PROVIDER_URL` in `test/k8s/values.yaml`. With it the
   agent trusts every realm at `http://keycloak:8080/auth/realms/`.
3. The agent loads the keys of `cloud-common` and `authz-test` before it reports ready, and the keys of another realm
   when the first token of that realm arrives.
4. The Testify integration suite acquires tokens from Keycloak using the password grant:
   short-lived expired tokens via `authz-agent-expired`, and regular tokens via `authz-agent`.
5. Acquired tokens carry `realm_access.roles` with the assigned realm roles, which is the
   only claim source for authorization-role derivation.

## Token Claims Structure

A Keycloak-issued access token for the `order-reader` user contains (among other standard claims):

```json
{
  "iss": "http://keycloak:8080/auth/realms/authz-test",
  "sub": "<keycloak-generated-uuid>",
  "aud": ["authz-agent"],
  "preferred_username": "order-reader",
  "email": "order-reader@example.com",
  "realm_access": {
    "roles": ["ROLE_ORDER_MANAGEMENT_RO_USER"]
  }
}
```

## Tenant realms

Two realm imports mimic the realms identity-provider creates for tenants: the realm name is an identifier, and the
tenant's name is only the display name. Keycloak's directory import takes a file only when its name is
`<realm name>-realm.json`, so each file is named by its identifier. Each realm holds the `authz-agent` client and the
`admin` user with `ROLE_ADMINISTRATOR`, with the same secret and password as `authz-test`. The client has no audience
mapper, so a tenant token carries no `aud: authz-agent`; the agent does not check the audience of a token of the
identity provider.

| File | Realm name | Display name | Known to the tenant-manager emulator |
| --- | --- | --- | --- |
| `6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b-realm.json` | `6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b` | `default` | Yes |
| `0d9e8f7a-6b5c-4d3e-2f1a-0b9c8d7e6f5a-realm.json` | `0d9e8f7a-6b5c-4d3e-2f1a-0b9c8d7e6f5a` | `unregistered` | No |

The agent accepts the tokens of both realms: it does not ask tenant-manager about a realm. The `tenant_realm.*` steps of
the suite check both. The emulator is `tenantManager` in `test/k8s/test-stand-values.yaml`.

## Artifact Location

| Artifact                 | Path                                                             |
| ------------------------ | ---------------------------------------------------------------- |
| Realm import JSON        | `test/k8s/authn/authz-test-realm.json`                           |
| Tenant realm imports     | `test/k8s/authn/<realm identifier>-realm.json`                   |
| This description         | `test/k8s/authn/REALM-DESCRIPTION.md`                            |
| Identity provider wiring | `IDENTITY_PROVIDER_URL` in `test/k8s/values.yaml`                |
