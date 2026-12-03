# Serve a fixed set of routes from authz-policy-admin and change a tenant configuration only on a write request

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov) decide O1.

#### Related ADRs

- [authz-agent-ADR-0080: Replace Envoy, the Lua filters, and the OPA container with one Go service that embeds OPA](20260907-authz-agent-adr-0080-single-go-service-with-embedded-opa.md):
  the agent, which evaluates policies with the configurations that authz-policy-admin serves.
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md):
  the reader of the configuration that the agent pulls through two of the routes of R3.

## Context

The agent evaluates policies with the policy sets, the PIP declarations, and the obligations of each tenant, which it
pulls over HTTP (ADR-0090). Other services read the same configurations and evaluate policies in their own process.
Services and configuration tools load the configurations through administration routes, and the deployment of test
environments uses some of those routes too. `components/authz-policy-admin` holds a development stub that serves six
of these routes without checking a token and keeps the configuration in JSON files.

## Decision

We will build authz-policy-admin in this repository as the service that stores tenant configurations and serves them.
It serves the routes that R2, R3, and R4 list, and keeps and changes tenant configurations as R6 to R9 state.

### Terms

- **tenant configuration**: the policy sets, the PIP declarations, and the obligations of one tenant.
- **template**: a policy set, a PIP declaration, or an obligation that belongs to no tenant. The querydsl template
  that a rule of a policy set carries (ADR-0090) is another thing and is not meant here.
- **customization layer**: a set of additions, replacements, and removals of elements of a tenant configuration that
  is stored apart from that configuration and applied over it when the configuration is read.
- **request for a tenant**: a request to a route of R2 that reads or writes the configuration of that tenant. The
  record on the access to the routes decides how a request names its tenant.
- **in-process evaluator**: a service other than the agent that reads the tenant configurations through a route of R3
  and evaluates policies in its own process.

### Rules

#### The service

- **R1** (`policy-admin`, `chart`). The code of authz-policy-admin is in `components/authz-policy-admin` of this
  repository, and its Helm chart is in `helm-templates/authz-policy-admin`.

#### Routes

- **R2** (`policy-admin`). authz-policy-admin serves these administration routes:

  | Method | Path |
  | --- | --- |
  | `GET` | `/access/v1/simplifiedPolicies/domainPolicies/{domain}` |
  | `PUT` | `/access/v1/simplifiedPolicies/domainPolicies/{domain}` |
  | `GET` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `PUT` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `POST` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `DELETE` | `/access/v1/simplifiedPolicies/domainPIPs/{domain}` |
  | `POST` | `/access/v1/config/import` |
  | `GET` | `/access/v1/config/export` |
  | `POST` | `/access/v1/config/clear` |
  | `DELETE` | `/access/v1/policySets/{id}` |
  | `POST` | `/access/v1/pip/import` |
  | `GET` | `/access/v1/pip/export` |
  | `DELETE` | `/access/v1/pip/delete/{name}` |
  | `PUT` | `/access/v1/pip/replaceAll` |
  | `GET` | `/access/v1/permissions/list` and `/access/v1/permissions/list/{role}` |
  | `POST` | `/access/v1/permissions/assign` |
  | `PUT` | `/access/v2/obligations/domainObligations/{domain}` |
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

- **R4** (`policy-admin`). authz-policy-admin serves `GET /api-version`.
- **R5** (`policy-admin`). On a request with a method and a path under `/access/` or `/template/` that R2 and R3 do not
  list, authz-policy-admin changes no tenant configuration and answers with status 404 or 405. This holds on every
  port of authz-policy-admin. A `HEAD` request to a path that R2 or R3 lists with `GET` is outside this rule.

#### Tenant configuration

- **R6** (`policy-admin`). authz-policy-admin stores no customization layer, and applies none when it serves a route.
- **R7** (`policy-admin`). authz-policy-admin stores no template, and reads no policy set, PIP declaration, or
  obligation from a Kubernetes object such as a ConfigMap.
- **R8** (`policy-admin`). authz-policy-admin adds, replaces, or removes elements of a tenant configuration only
  while it handles a request for that tenant to a route of R2 other than a `GET` route, and it copies no element of one
  tenant configuration into another. Creating and deleting a tenant configuration are such changes. So it changes no
  tenant configuration on a timer, at start, or because it learns of a tenant in another way, such as from
  tenant-manager. The rule does not cover the import of existing tenant configurations that a later record decides, or
  a rewrite of stored elements into another storage format that changes no response of a route of R2 or R3.
- **R9** (`policy-admin`). A request to authz-policy-admin adds, replaces, or removes elements of one tenant
  configuration at most.

### Implementation notes

Adds no requirement. The stub in `components/authz-policy-admin` serves four routes of R2 and two of R3, without
checking a token, and with JSON files for storage. Later records decide the storage, the access to the routes, the
change signal and the distribution, the validation of a write, and the import of existing tenant configurations; the
request and response formats of the routes of R2 and R3 go into the OpenAPI document of authz-policy-admin. Replacing
the stub's code route by route lets the agent's end-to-end tests run against it throughout. A test that lists the routes
the router registers under `/access/` and `/template/` and compares them with the tables of R2 and R3 checks which
routes exist. For R5, the matching test sends requests to unlisted routes on each port and checks the status and an
unchanged tenant configuration.

### Justification

The routes of R2 write and read every part of a tenant configuration: policy sets, simplified policies, PIP
declarations, permissions, and obligations. The routes of R3 serve the agent (ADR-0090) and in-process evaluators, and
`GET /api-version` tells a caller which version of the API it talks to. Each route outside them would bring code, tests,
and a compatibility promise, and R5 keeps the set closed, so that a route is added only by a record (R2, R3, R4, R5).

The distribution routes stay without a removal date. In-process evaluators remain a supported way to evaluate
policies, and the agent does not replace them. The agent reads no obligations, so the write route of obligations and
their distribution route stay for in-process evaluators (R2, R3).

The routes of R2 can set every element of a tenant configuration, so a change that a layer would carry can be written
into the configuration itself. Serving customization layers takes their storage, the rules that combine layers, the
routes that write them, and tests of all three (R6).

Services and configuration tools load tenant configurations through the routes of R2, so a request already carries
each change a tenant needs. A task that writes in the background needs one writer among the replicas, and reading
configurations from Kubernetes objects needs access to the Kubernetes API, which an installation without Kubernetes
does not have (R7, R8).

A route that deletes the configuration of every tenant lets one caller with a write token erase all tenants at once
(R5, R9).

In this repository authz-policy-admin uses the agent's reader of the configuration (ADR-0090), its token packages, its
tenant handling, and its CI without copies, and both services build from one version of the reader (R1).

### Alternatives considered

- **A1. Serve every route of the configuration API.** Rejected by R5: each route would need tests and a compatibility
  promise.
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

## Consequences

Positive:

- A route that R2, R3, and R4 do not list needs no code and no compatibility promise in authz-policy-admin.
- No replica of authz-policy-admin watches tenant-manager or Kubernetes for new tenants or templates.

Negative:

- A caller of a route under `/access/` or `/template/` that R2 and R3 do not list gets status 404 or 405 (R5). A
  change to a policy goes into a policy set of the caller's own through a route of R2, and a change to a PIP
  declaration goes to the service that declares the PIP, because a tenant declares a PIP name once (ADR-0090).
- A new tenant has no configuration until a service or a configuration tool loads one, and the agent denies its
  requests until then (R7, R8).
- A change that should reach every tenant goes to each tenant configuration through a route of R2 (R7, R8).
- The configuration of a tenant that is deleted in tenant-manager stays stored until a request deletes it (R8), and
  the routes of R3 that return every tenant keep returning it until then.
- The distribution routes and their formats stay without a removal date, together with their tests (R3).

Follow-ups:

- Records for the storage, the access to the routes, the change signal and the distribution, the validation of a write,
  and the import of existing tenant configurations. The record on access also decides who can delete the configuration
  of a tenant that tenant-manager no longer knows, and the chart record decides through which gateways callers in other
  namespaces reach the routes of R2 and R3.
- The OpenAPI document of authz-policy-admin, with the request and response formats of the routes of R2 and R3.

## Open points

- **O1.** Whether authz-policy-admin also serves `PATCH /access/v1/policySets/{id}`, `GET /access/v1/policySets/{id}`,
  and `POST /access/v1/policySets[/{id}]`. Some development projects may need them, and their owners are asked. The
  answers under consideration: no, and R5 applies to the routes; or yes, and R2 gains the routes they need. The
  maintainers decide on their answer, and where the owners have not answered by the time the routes of R2 are built,
  the maintainers choose "no". It affects R2 and R5.
