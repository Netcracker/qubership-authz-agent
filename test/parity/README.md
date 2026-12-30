# Parity Test Suite

The parity suite replays 129 captured test cases against the authz-agent and
compares the answers with golden files recording how the legacy access-control
service answered the same requests.

## What the goldens are

The JSON files under [`suite/testdata/golden/`](suite/testdata/golden/) are a
**frozen capture** of the legacy `access-control` service's behaviour. They
were recorded against a running instance of the legacy service (which is not
part of this repository) and committed as the reference baseline.

They cannot be regenerated from this repository. If you change authz-agent
behaviour in a way that alters the answers to these cases, leave the goldens
as recorded and add an entry to
[`suite/accepted_divergences.go`](suite/accepted_divergences.go) that names
the ADR rule allowing the departure, as ADR-0097 R8 and ADR-0097 R10
require. A change that moves an answer away from its golden without such a
rule is a regression: fix it. "Goldens, accepted divergences, and the
divergence backlog" says what to do with a case that the agent answered
wrongly before the change. The
goldens are evidence of which cases the authz-agent matches the legacy service
on; they are not a test oracle that can be refreshed
without access to the original service.

## Prerequisites

1. **Docker**, **kind**, **kubectl**, and **helm** on the host, in the versions
   [docs/local-integration-tests.md](../../docs/local-integration-tests.md#2-prerequisites) names.
2. **Go 1.24+** to run the suite module's own unit tests (`cd test/parity/suite && go test ./...`).

## Run the replay suite

```bash
make parity        # cluster, images, harness, chart, suite in namespace authz-parity
make parity-logs   # artifacts into test/artifacts/kind/parity/
```

`make parity` runs the shared `e2e-cluster` and `e2e-images` targets first (every image the replay needs, including
the suite image built from [`suite/Dockerfile`](suite/Dockerfile)), then:

| Target | What it does |
| --- | --- |
| `parity-harness` | The test-stand chart with [`test/k8s/parity/test-stand-values.yaml`](../k8s/parity/test-stand-values.yaml) in namespace `authz-parity`: Keycloak as `idp` in dev mode with the parity realms; `pip-mock`; `entitlements-mock`; the M2M client-credentials Secret |
| `parity-install` | `helm upgrade --install` of the stub chart with its dev resource profile and [`test/k8s/parity/policy-admin-values.yaml`](../k8s/parity/policy-admin-values.yaml), then of the agent chart with its dev resource profile and [`test/k8s/parity/values.yaml`](../k8s/parity/values.yaml) |
| `parity-suite` | The suite Job of the test-stand release, run by `helm test`; its log is streamed. A run in which no case ran without skipping fails; see the [troubleshooting table](../../docs/local-integration-tests.md#8-troubleshooting) |

Expected result: 135/135 cases green against authz-agent. CI runs the same targets (job `Parity on kind` in
`.github/workflows/integration-tests.yaml`).

The suite addresses `authz-agent`, `idp`, `pip-mock`, and `entitlements-mock` by Service name; nothing is published on
the host. To look at the stack from the host, port-forward, for example
`kubectl --context kind-authz-e2e -n authz-parity port-forward svc/authz-agent 28100:8080`.

### Iterating

After a change to the suite, `make e2e-images parity-suite` rebuilds the images and reruns the Job; the harness and
the chart stay. After a change to the product, run `make e2e-images parity-restart parity-suite`: the images keep their
tags, so the running Pods have to be restarted to pick the new build up. `make parity-install parity-suite` picks up
changed values of the agent and authz-policy-admin charts; changed test-stand values, the suite's env and args
included, take `make parity-harness parity-suite`.

### Teardown

```bash
kubectl --context kind-authz-e2e delete namespace authz-parity   # the replay only
make e2e-down                                                     # the whole cluster
```

## Identity provider

The `idp` Deployment runs the public Keycloak image (`quay.io/keycloak/keycloak`, the version the goldens were captured
against) and imports the realms of [`cloud-common-realm.json`](../k8s/parity/idp-seed/cloud-common-realm.json),
[`parity-realm.json`](../k8s/parity/idp-seed/parity-realm.json), and
[`parity-mt-b-realm.json`](../k8s/parity/idp-seed/parity-mt-b-realm.json) at every start. The `parity` realm it imports
also holds the users of [`suite/testdata/realm/`](suite/testdata/realm/README.md), so the cases that need those users
run on the kind harness. `make test-stand-files` adds them and gives them the first name, last
name, and email they have on the stand the goldens were recorded on: their files declare none, and Keycloak refuses a
password grant to such a user with `Account is not fully set up`. The realm files use only built-in Keycloak protocol
mappers and require no custom SPI extensions. The suite calls the standard OIDC token endpoint
(`/auth/realms/parity/protocol/openid-connect/token`) for `client_credentials` and `password` grants; no custom Keycloak
REST APIs are involved.

The chart sets `KC_HTTP_RELATIVE_PATH=/auth` so the realm is reachable at `/auth/realms/parity/...` (Keycloak dropped
the `/auth` prefix in v17; the parity fixtures carry that prefix throughout, so it is restored via config). It prefixes
the management endpoints too, which is why the probes hit `/auth/health/ready`.

## Goldens, accepted divergences, and the divergence backlog

The 129 committed goldens represent the legacy service's answers. The
authz-agent is expected to match all of them; cases where it intentionally
differs are listed in
[`suite/accepted_divergences.go`](suite/accepted_divergences.go). An entry
gives:

- `Reason`: why the answer differs;
- `Decision`: the ADR rule that allows it, such as `ADR-0097 R5`;
- `AllowsMore`: `yes` if the agent allows a resource or a row that the golden
  denies, otherwise `no`.

The answer of the agent goes into `suite/testdata/accepted-divergences/`, under
the path that the golden has in `suite/testdata/golden/`. Where the test stand
differs rather than the agent, the entry gives the URL of the issue in
`StandGap` instead of `Decision` and `AllowsMore`. `TestEveryAcceptedDivergenceIsValid`
checks the entries and the recorded answers.

When the agent answers a case differently from its golden, one of these
applies:

- An ADR rule allows the departure: add an entry to
  `accepted_divergences.go` whose `Decision` names that rule, record the
  agent's answer (ADR-0097 R8), and set `AllowsMore` to `yes` if the agent
  allows what the golden denies (ADR-0097 R9). When the agent gives the golden
  answer again, delete the entry and the recorded answer: the case fails until
  both are gone. A legacy bug that allows access is kept until a rule names it (ADR-0097 R1).
- The answers differ only in an order or in the text of an error that ADR-0097 R7
  leaves out of the legacy answer: normalize it in the comparison of the suite.
  The case gets no entry (ADR-0097 R8).
- Repeated recordings of the legacy service agree on another answer than the golden:
  replace the golden with the recorded answer, never with the answer of the
  agent, and name the recordings in the commit message.
- No ADR rule allows the difference, and the agent gave the same wrong answer
  before your change, as it can for a golden that your change adds: this is an
  older defect of the agent. File an issue unless one already reports it. If
  the agent allows nothing that the golden denies, add an entry to the list of
  known defects that names the issue and records the agent's answer
  (ADR-0097 R11). The change that fixes the defect removes the case from the
  list. If the agent allows more, or the suite does not have that list yet,
  leave the case failing until the defect is fixed.
- No ADR rule allows the difference, and your change fixes some of the defects
  of the case but not all: the entry in the list of known defects, old or new,
  may record the new answer if the change meets every condition of
  ADR-0097 R11. In short, the new answer corrects a part of the difference from
  the golden and adds no new one, it allows nothing that the golden denies, and
  each remaining defect has an issue and is shown to be older than your
  change. If you cannot tell whether the answer adds a new difference, as can
  happen with two predicates of `check/filter`, the recorded answer stays, and
  the fix waits for the fixes of the other defects.
- No ADR rule allows the difference, and your change gave the case a new wrong
  answer that the previous item does not let you record: this is a regression,
  also when your change fixes another defect of the case. Fix it. It gets no
  entry, even if an issue reports it, and an existing entry is not updated to
  it.

Only repeated recordings of the legacy service change a golden file: the goldens
are the record of what the legacy service did, not a living test spec. The
agent's answer goes into the entry (ADR-0097 R10).

## Directory layout

```text
test/parity/
├── README.md                            (this file)
└── suite/                               (Go/testify parity suite)
    ├── Dockerfile                       (suite image for the kind run)
    ├── config.go
    ├── compare.go                       (golden read/diff; no write/record path)
    ├── accepted_divergences.go
    ├── testdata/
    │   ├── golden/                      (129 committed golden JSON files)
    │   └── fixtures/                    (seed policies and PIPs)
    └── test_row*.go                     (one file per parity endpoint row)
```

The harness lives under [`test/k8s/parity/`](../k8s/parity/): the manifests, the chart values, and the realm imports
in `idp-seed/`.
