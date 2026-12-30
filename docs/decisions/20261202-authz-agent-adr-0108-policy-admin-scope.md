# Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.

#### Related ADRs

- [authz-agent-ADR-0080: Replace Envoy, the Lua filters, and the OPA container with one Go service that embeds OPA](20260907-authz-agent-adr-0080-single-go-service-with-embedded-opa.md):
  the agent, which evaluates policies with the configurations that authz-policy-admin serves.
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the reader of the configuration that the agent pulls through two of the routes of R3.
- [authz-agent-ADR-0114: Keep the contract of access-control 6.1.6 in authz-policy-admin, and depart from it only by a numbered ADR rule](20261216-authz-agent-adr-0114-policy-admin-compatibility.md)

## Context

The agent pulls the policy sets and PIP declarations of each tenant over HTTP (ADR-0090); other services read policy
sets, PIP declarations, and obligations and evaluate policies in their own process. Services, configuration tools, and
the deployment of test environments write them through administration routes. `components/authz-policy-admin` holds a
development stub that serves six of these routes without checking a token and keeps the configuration in JSON files.

## Decision

We will build authz-policy-admin in this repository as the service that stores tenant configurations and serves them.
It serves the routes that R2, R3, and R4 list, states their formats in its OpenAPI document (R10), and keeps and
changes tenant configurations as R6 to R9 state.

### Terms

- **covered route**: as ADR-0114 defines it.
- **tenant configuration**: the policy sets, the PIP declarations, and the obligations of one tenant.
- **template**: a policy set, a PIP declaration, or an obligation that belongs to no tenant. The querydsl template
  that a rule of a policy set carries (ADR-0090) is another thing and is not meant here.
- **customization layer**: a set of additions, replacements, and removals of elements of a tenant configuration that
  is stored apart from that configuration and applied over it when the configuration is read.
- **request for a tenant**: a request to a route of R2 whose tenant, as the record on the access to the routes selects
  it, is that tenant.
- **in-process evaluator**: a service other than the agent that reads the tenant configurations through a route of R3
  and evaluates policies in its own process.

### Rules

#### The service

- **R1** (`policy-admin`, `policy-admin-chart`). The code of authz-policy-admin is in `components/authz-policy-admin` of
  this repository, and its Helm chart is in `helm-templates/authz-policy-admin`.

#### Routes

- **R2** (`policy-admin`). authz-policy-admin serves these administration routes:

  | Method | Path |
  | --- | --- |
  | `GET` | `/access/v1/simplifiedPolicies/domainPolicies/{domain}` |
  | `PUT` | `/access/v1/simplifiedPolicies/domainPolicies/{domain}` |
  | `GET` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `PUT` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `PATCH` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `POST` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `DELETE` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `GET` | `/access/v1/simplifiedPolicies/allDomains` |
  | `PUT` | `/access/v1/simplifiedPolicies/allDomains` |
  | `POST` | `/access/v1/config/import` |
  | `GET` | `/access/v1/config/export` |
  | `POST` | `/access/v1/config/clear` |
  | `POST` | `/access/v1/policySets` |
  | `GET` | `/access/v1/policySets/{id}` |
  | `PATCH` | `/access/v1/policySets/{id}` |
  | `POST` | `/access/v1/policySets/{id}` |
  | `DELETE` | `/access/v1/policySets/{id}` |
  | `PATCH` | `/access/v1/policySets/{id}/activate` |
  | `PATCH` | `/access/v1/policySets/{id}/deactivate` |
  | `PATCH` | `/access/v1/policySets/{id}/draft` |
  | `PATCH` | `/access/v1/policySets/{id}/archive` |
  | `GET` | `/access/v1/policySets/externalId/{externalId}` |
  | `PUT` | `/access/v1/policySets/externalId/{externalId}` |
  | `DELETE` | `/access/v1/policySets/externalId/{externalId}` |
  | `POST` | `/access/v1/pip/import` |
  | `GET` | `/access/v1/pip/export` |
  | `DELETE` | `/access/v1/pip/delete/{name}` |
  | `PUT` | `/access/v1/pip/replaceAll` |
  | `GET` | `/access/v1/permissions/list` |
  | `GET` | `/access/v1/permissions/list/{role}` |
  | `POST` | `/access/v1/permissions/assign` |
  | `GET` | `/access/v2/obligations/domainObligations/{domain}` |
  | `PUT` | `/access/v2/obligations/domainObligations/{domain}` |
  | `DELETE` | `/access/v2/obligations/domainObligations/{domain}` |
  | `GET` | `/access/v1/technical/defaultTenant` |

- **R3** (`policy-admin`). authz-policy-admin serves these distribution routes:

  | Method | Path |
  | --- | --- |
  | `GET` | `/access/v3/config/policySets` |
  | `GET` | `/access/v3/config/pips` |
  | `GET` | `/access/v3/config/obligations` |
  | `GET` | `/access/v3/config/polling` |
  | `GET` | `/access/v4/config/policySets` |
  | `GET` | `/access/v1/config/export/all/active` |
  | `GET` | `/access/v1/pip/export/all` |
  | `GET` | `/access/v2/obligations/merged` |
  | `GET` | `/access/v2/obligations/raw` |

- **R4** (`policy-admin`). authz-policy-admin serves `GET /api-version`.
- **R5** (`policy-admin`). On every port that it opens, authz-policy-admin serves, under `/access/`, `/template/`, and
  `/api/`, only the routes of R2 and R3 and `HEAD` on each path that R2 or R3 lists with `GET`. It handles that `HEAD`
  request as the `GET` request and sends no response body. Not serving the covered routes of ADR-0114 that R4 and this
  rule do not allow departs from access-control 6.1.6, which serves them; this departure can widen access, because a
  write or a delete that is not served leaves the older configuration in force (ADR-0114 R2).
- **R10** (`policy-admin`). `components/authz-policy-admin/api/openapi.yaml` is the OpenAPI document of
  authz-policy-admin. It states the request and response formats of the routes of R2, R3, and R4, and contract tests
  check the responses of authz-policy-admin against it.

#### Tenant configuration

- **R6** (`policy-admin`). authz-policy-admin stores no customization layer, and applies none when it serves a route.
  This departs from access-control 6.1.6, which stores the customizations of a tenant and applies them to the
  configuration it serves; the departure can widen access, because a customization that adds a `DENY` rule or removes a
  rule that allows a request is not applied (ADR-0114 R2).
- **R7** (`policy-admin`). authz-policy-admin stores no template, and reads no policy set, PIP declaration, or
  obligation from a Kubernetes object such as a ConfigMap.
- **R8** (`policy-admin`). authz-policy-admin adds, replaces, or removes elements of a tenant configuration only
  while it handles a request for that tenant to a route of R2 other than a `GET` or `HEAD` route, and it copies no
  element of one tenant configuration into another. Creating and deleting a tenant configuration are such changes. No
  timer, start step, or external event such as a notification from tenant-manager changes a tenant configuration. The
  rule does not cover the import of existing tenant configurations that a later record decides, or a rewrite of stored
  elements into another storage format that changes no response of a route of R2 or R3. Changing nothing on a `GET` or
  `HEAD` request departs from access-control 6.1.6, where reading `GET /access/v3/config/policySets` can move the
  policies of one tenant into a policy set of another (ADR-0090); the departure can widen access, because the tenant
  that reads no longer receives a `DENY` rule of the other tenant (ADR-0114 R2).
- **R9** (`policy-admin`). A request to authz-policy-admin adds, replaces, or removes elements of one tenant
  configuration at most.

### Implementation notes

Adds no requirement. Replacing the stub's code route by route keeps the agent's end-to-end tests running against it. A
test that compares the methods and paths under `/access/`, `/template/`, and `/api/` that authz-policy-admin serves with
the tables of R2 and R3, plus `HEAD` on each path that R2 or R3 lists with `GET`, checks which routes are served.

### Justification

Each route costs code, tests, and a compatibility promise, so the set is closed and grows only by a record (R2 to R5).
Callers create, read, and change one policy set, the policy sets it contains, and their status through the routes under
`/access/v1/policySets`, and read and write the simplified configuration of several domains of a tenant in one request
(R2). The distribution routes stay because in-process evaluators stay (R3). The routes of R2 can set every element of a
tenant configuration, so layers and templates would be a second way to change it, with storage and tests of their own
(R6, R7). Writing in the background needs one writer among the replicas, and an installation without Kubernetes has no
Kubernetes objects to read (R7, R8). A request that changes every tenant lets one write token erase them all (R9).
Keeping the route formats in one OpenAPI document lets formats evolve with contract tests instead of duplicating schemas
across records (R10). One repository builds both services from one version of the reader and of the token packages (R1).

### Alternatives considered

- **A1. Serve every route of the configuration API.** Rejected by R5.
- **A2. Store customization layers at two levels over each tenant configuration.** Rejected by R6.
- **A3. Store one customization layer without levels.** Rejected by R6: it is a second way to change a tenant
  configuration next to the routes of R2.
- **A4. Collect templates from labeled ConfigMaps, fill the configuration of each new tenant from them, and copy a
  changed template into every tenant.** Rejected by R7 and R8.
- **A5. Store a shared policy set once, outside any tenant, and serve it to every tenant.** Rejected by R7: it changes
  what a tenant configuration is and gives a tenant no way to change a shared set except by adding its own.
- **A6. Serve the distribution routes only until in-process evaluators move to the agent.** Rejected by the
  architect, who keeps in-process evaluators, so the distribution routes stay.
- **A7. Build authz-policy-admin in a repository of its own.** Rejected by R1: the shared packages would need a library
  with its own releases, and the two services could build from different versions of the reader.
- **A8. Serve a route that deletes the configuration of every tenant at once.** Rejected by R5 and R9.
- **A9. Leave `POST /access/v1/policySets`, the `GET`, `PATCH`, and `POST` routes of `/access/v1/policySets/{id}`, the
  four routes under it that set the status of a policy set, and the two routes of
  `/access/v1/simplifiedPolicies/allDomains` out of the administration routes.** Rejected by R2.

## Consequences

Positive:

- No replica of authz-policy-admin watches tenant-manager or Kubernetes for new tenants or templates.

Negative:

- A caller of a covered route that R4 and R5 do not allow loses that route (R5).
- A new tenant has no configuration until a service or a configuration tool loads one, and the agent denies its requests
  until then (R7, R8).
- A change that should reach every tenant goes to each tenant configuration through a route of R2 (R7, R8).
- The configuration of a tenant that is deleted in tenant-manager stays stored until requests delete it (R8), and the
  routes of R3 that return every tenant keep returning it until then. As in access-control 6.1.6,
  `POST /access/v1/config/clear` removes only the policy sets of the tenant. Its PIP declarations and obligations
  stay, and obligations are deleted by one request for each domain, so the caller has to know the domains of the
  tenant.

Follow-ups:

- Records for the storage, the access to the routes, the change signal and the distribution, the validation of a write,
  and the import of existing tenant configurations. The record on access also decides who can delete the configuration
  of a tenant that tenant-manager no longer knows, and the chart record decides through which gateways callers in other
  namespaces reach the routes of R2 and R3.
- The OpenAPI document of authz-policy-admin, with the request and response formats of the routes of R2, R3, and R4
  and its contract tests (R10).
