# Running the integration tests locally, from scratch

Step-by-step guide: bring up a kind cluster on a clean machine, build the images, install the Helm chart with the test
harness around it, and run the **runtime integration tests**: the Testify suite under `test/integration/testify/`,
executed as a Job inside that cluster. CI runs the same Makefile targets
(`.github/workflows/integration-tests.yaml`), and the image CA check of [Related checks](#7-related-checks) after it
builds the images.

> Scope: runtime integration only. OPA contract tests, the chart render check, the image CA check, and the parity replay
> are in [Related checks](#7-related-checks) at the end.

---

## 1. What these tests are

- Orchestrator: the `e2e-*` targets in the [Makefile](../Makefile). `make e2e` runs them in order. The `docker-e2e-*`
  targets run the same suite under Docker; see [Under Docker, without Kubernetes](#under-docker-without-kubernetes).
- The harness: the test-stand chart in `helm-templates/authz-test-stand`, installed with
  [test/k8s/test-stand-values.yaml](../test/k8s/test-stand-values.yaml). It runs Keycloak, which imports the realms of
  `test/k8s/authn/` at start, the `pip-stub` the uploaded PIP definitions call, a second stub instance as
  `entitlements-mock`, and the `tenant-manager` emulator that names the identifier of a tenant realm. Chart values
  under [test/k8s/](../test/k8s/) point the agent at them.
- The agent under test comes from the Helm chart in `helm-templates/authz-agent`, installed with `test/k8s/values.yaml`;
  its policy source, the `authz-policy-admin` stub, from `helm-templates/authz-policy-admin` with
  `test/k8s/policy-admin-values.yaml`.
- The suite runs as the Job of the test stand, a `helm test` hook, built from `test/integration/testify/Dockerfile`.
  Every target is a Service name, so no port has to leave the cluster.
- The step catalog (source of truth) is [test/readme.md](../test/readme.md) plus `test/integration/testify/catalog.go`;
  dedicated validation tests enforce that the two stay in sync.

---

## 2. Prerequisites

| Tool | Why | Check |
| --- | --- | --- |
| **Docker** 23.0 or later, where BuildKit is the default builder | builds the images, writes the test-stand files with `docker build --output`, and runs the kind node | `docker info` |
| **kind** | the cluster | `kind version` |
| **Docker Compose** 2.18 or later | runs the stand of the `docker-e2e-*` targets | `docker compose version` |
| **kubectl** | streams the Job log, restarts Deployments | `kubectl version --client` |
| **helm** 3.19 or later, or 4.x | installs the charts, runs the suite Job | `helm version` |
| **Go 1.24+** (the version `test/integration/testify/go.mod` declares) | the structural tests and `go vet`; the suite itself is compiled inside its image | `go version` |

The targets use no tool feature newer than these versions; `kubectl` and `kind` may be any version that supports the
cluster.

You do **not** need a local OPA binary for the runtime tests (the agent carries the engine). It is only needed for the
Rego contract tests (section 7).

`kind`, `kubectl`, and `helm` install from their release pages or a package manager (Homebrew on macOS). On a
Debian/Ubuntu-family host Docker installs with:

```bash
sudo apt-get update
sudo apt-get install -y docker.io
sudo usermod -aG docker "$USER"   # then start a new login session (or: newgrp docker)
```

Verify the daemon works without sudo:

```bash
docker run --rm hello-world
```

> **GOROOT caveat.** If your shell exports a `GOROOT` that points at a *different* Go toolchain than the `go` on your
> `PATH`, `go test` fails with `[build failed]`. Either unset it for the run (`env -u GOROOT <command>`) or remove the
> stale `export GOROOT=...` from your shell profile. Confirm with `go env GOROOT`.

---

## 3. Resources

The cluster is one kind node. The harness plus the agent need roughly 2 CPUs and 4 GB of memory free for Docker;
Keycloak is the heaviest part. No host port is published. The first run pulls Keycloak into the node, which takes
minutes on a slow network; later runs reuse it.

---

## 4. Building the images

`make e2e-images` builds and loads everything the cluster needs. `make stand-images` builds the same images except the
parity suite and loads none of them; the Docker stand runs them as built:

| Image | Dockerfile |
| --- | --- |
| `local/authz-agent:ci` | `build/authz-agent/Dockerfile`, built with `GO_BUILD_TAGS=paritytest`, which adds the `POST /internal/v1/pull` route the suites call after each upload; the release image has no such route |
| `local/authz-policy-admin:ci` | `build/authz-policy-admin/Dockerfile`, the product image |
| `local/pip-stub:ci` | `test/integration/pipstub/Dockerfile` |
| `local/tenant-manager:ci` | `test/integration/tenantmanager/Dockerfile`, the tenant-manager emulator |
| `local/authz-runtime-suite:ci` | `test/integration/testify/Dockerfile`, the suite compiled with `go test -c -tags integration` |
| `local/authz-parity-suite:ci` | `test/parity/suite/Dockerfile`, used by `make parity` |

The images are built for the host platform and loaded with `kind load`; the node runs the same architecture, so
nothing is emulated. Keycloak is pulled by the node from its registry.

---

## 5. Run (happy path)

From the repository root:

```bash
make e2e
```

Step by step, in the order `make e2e` runs them:

| Target | What it does |
| --- | --- |
| `e2e-cluster` | Creates the kind cluster `authz-e2e` unless it exists |
| `e2e-images` | Builds the images above and loads them into the cluster |
| `e2e-harness` | Generates the realm files (`make test-stand-files`), creates the namespace `authz-e2e` unless it exists and labels it to enforce the restricted Pod Security Standard, then installs the test-stand chart: Keycloak, the stubs, the tenant-manager emulator, and the client-credentials Secret; waits until they are Ready. The suite Job is a `helm test` hook, which `e2e-suite` runs |
| `e2e-install` | `helm upgrade --install` of the stub chart with its dev resource profile and `test/k8s/policy-admin-values.yaml`, then of the agent chart with its dev resource profile and `test/k8s/values.yaml`, each with `--wait` |
| `e2e-suite` | Runs the suite Job with `helm test`, streams its log, and fails if the Job did not complete |

Each step prints a `STEP PASS/FAIL/SKIP <name> <ms>` line. The Job sets `FULL_RUNTIME_SUITE=true`, so the run ends with
the two catalog coverage checks, and it fails on a step that was skipped as well as on one that never ran. Expected:
`--- PASS: TestRuntimeSuite`.

Artifacts:

```bash
make e2e-logs     # every container log on the node and the namespace events, into test/artifacts/kind/
make e2e-down     # delete the cluster
```

### Under Docker, without Kubernetes

The same suite also runs under Docker. `test/docker/compose.yaml` is an override file that Compose merges over the
example of [`deploy/docker`](../deploy/docker/README.md). It replaces the release image with the agent of
`make stand-images`, runs the agent as uid `12345` in group `0` with no entry in `/etc/passwd` to check
[ADR-0101](decisions/20261110-authz-agent-adr-0101-run-in-a-container-runtime-without-kubernetes.md) R4, and adds
Keycloak, the policy source, the PIP stubs, and the tenant-manager emulator. Shared suite variables come from
`test/runtime-suite.env`. CI runs it in the job `Docker end-to-end`.

```bash
make docker-e2e         # stand-images, docker-e2e-up, and docker-e2e-suite, in that order
```

Step by step:

```bash
make stand-images
make docker-e2e-up      # starts the stand afresh and waits until the agent is ready
make docker-e2e-suite   # runs TestRuntimeSuite, prints its log, and keeps it in test/artifacts/docker/suite.log
make docker-e2e-logs    # docker compose ps and the logs of the stand's services, into test/artifacts/docker/
make docker-e2e-down    # removes the containers and their volumes
```

`make docker-e2e-up` creates every container anew, so after a change to a realm file, to either Compose file, to
`deploy/docker/agent.env` or `test/docker/authz`, or to a stand image, rerun it before `make docker-e2e-suite`.
`make docker-e2e-suite` neither starts nor recreates a service of the stand: it runs the suite against the stand as
`make docker-e2e-up` left it, and reads only the `runtime-suite` service and its image anew. The stand publishes no port
on the host: the suite reaches the agent by its service name.

---

## 6. Iterating

- Changed the suite only: `make e2e-images e2e-suite`. The harness and the chart stay; the Job is recreated.
- Changed product code: `make e2e-images e2e-restart e2e-suite`. The images are rebuilt under the same tags, and a
  running Pod keeps the old content until it is restarted; `e2e-restart` restarts every Deployment that runs a local
  image and waits until it is Ready again. Without it the suite tests the previous build.
- Changed values of the agent or authz-policy-admin chart: `make e2e-install e2e-suite`.
- Changed test-stand values (`test/k8s/test-stand-values.yaml`) or shared suite variables (`test/runtime-suite.env`):
  `make e2e-harness e2e-suite` on kind (`e2e-suite` runs the Job as the release last installed it), or
  `make docker-e2e-suite` under Docker (`runtime-suite` reads `test/runtime-suite.env` directly on each run).
- Changed a realm file: `make e2e-harness e2e-suite`. The harness replaces the Keycloak Pod, and a dev-mode Keycloak
  mints new realm keys on every start, so the harness also restarts the agent, whose JWKS bootstrap holds the old keys,
  and waits until it is Ready.
- Another agent URL: `make e2e-suite E2E_BASE_URL=<url>` (`PARITY_AC_BASE_URL` for `parity-suite`) writes the URL into
  the installed test-stand release, together with any realm edit not yet applied, and runs the suite against it. The URL
  stays in the release for later runs until `make e2e-harness` restores the default. The same run clears
  `AGENT_PULL_URL` (`PARITY_AGENT_PULL_URL`), so the suite waits a pull interval after each upload instead of asking
  the local agent to pull; `make e2e-harness` (`make parity-harness`) without the URL restores it too.

- A subset: set `RUNTIME_SUITE_RUN` (a `-test.run` regular expression) on the test-stand release, with
  `FULL_RUNTIME_SUITE` set to `false` so the coverage checks do not fail on a filtered run, then run `make e2e-suite`:

  ```bash
  helm --kube-context kind-authz-e2e -n authz-e2e upgrade authz-test-stand helm-templates/authz-test-stand \
    --reuse-values --set suite.env.RUNTIME_SUITE_RUN='^TestRuntimeSuite$/^TestCheckResource$' --set-string suite.env.FULL_RUNTIME_SUITE=false
  ```

  `make e2e-harness` restores the values of `test/k8s/test-stand-values.yaml` and `test/runtime-suite.env`.

  A subset in which no step ran without skipping fails, with a log line that starts with
  `TestRuntimeSuite checked nothing:` (section 8).
- Poking at the stack from the host, for example with the Postman collection in `test/`:

  ```bash
  kubectl --context kind-authz-e2e -n authz-e2e port-forward svc/authz-agent 8080:8080 8181:8181
  kubectl --context kind-authz-e2e -n authz-e2e port-forward svc/keycloak 5556:8080
  ```

  The environment file `test/authz-agent-runtime.postman_environment.json` targets these ports; set its
  `keycloak_base_url` to `http://localhost:5556/auth/realms/authz-test`.

Structural tests without a cluster (catalog and readme validation, spec lint):

```bash
cd test/integration/testify
go test -v -count=1 ./...    # no -tags integration
```

---

## 7. Related checks

OPA / Rego contract tests, no cluster needed:

```bash
mise install                   # puts the opa version mise.toml pins on PATH
test/scripts/test-opa.sh
```

Chart render check and parity replay:

```bash
test/scripts/test-chart-render.sh
go test -count=1 -tags charttest -run TestChart ./components/authz-agent/
make parity                    # see test/parity/README.md
```

Image CA check: runs the agent image the way the chart runs it and checks that a CA under `/tmp/cert` is trusted
alongside the image's public roots. It needs Docker, `openssl`, `python3`, and the image that `make e2e-images` builds:

```bash
test/scripts/test-image-ca.sh local/authz-agent:ci
```

Image M2M token check: runs the agent image with a projected token file at `/var/run/secrets/tokens/netcracker/token`
and checks that `M2M_AUTH_MODE=k8s` and `M2M_AUTH_MODE=hybrid` send it on the first policy pull. It needs Docker,
`openssl`, and the image that `make e2e-images` builds:

```bash
test/scripts/test-image-m2m-token.sh local/authz-agent:ci
```

The minimum CI gate for compatibility-sensitive changes is listed in [test/readme.md](../test/readme.md).

---

## 8. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `go test` → `[build failed]` | `GOROOT` points at a different toolchain than `go` on `PATH`. Unset it or fix your profile (section 2). |
| `make e2e-cluster` fails | Docker is not running, or your user cannot reach `docker.sock` (section 2). |
| `make e2e-suite` prints `The runtime-suite container did not start within 180 seconds:`, or `make parity-suite` the same for `parity-suite`, and a Pod in `ErrImageNeverPull` | The images are not in the cluster; run `make e2e-images`. On a slow node whose container does start, raise `SUITE_START_SECONDS` (180). |
| The suite log has a line that starts with `TestRuntimeSuite checked nothing:` or `TestParitySuite checked nothing:`, and `make e2e-suite`, `make parity-suite`, `helm test`, or a `docker run` of a suite image fails | No step or case that the `-test.run` pattern selected ran without skipping. The line names the pattern and, where tests skipped, how many and the first of them. Where they skipped, the `--- SKIP` line of each, which the binary prints under `-test.v`, gives its reason: meet the condition it names, such as `M2M_KEYCLOAK_PROFILE=true` for the steps of `TestM2MKeycloak`, or select tests that do not skip. Where none was selected, correct the pattern where the stand sets it. The runtime stand takes it from `suite.env.RUNTIME_SUITE_RUN` on the test-stand release: set it as section 6 shows, or run `make e2e-harness` to restore the full run of `test/k8s/test-stand-values.yaml`. The parity stand takes it from `suite.args` in `test/k8s/parity/test-stand-values.yaml` or, while that file sets none, in `helm-templates/authz-test-stand/values.yaml`, and `make parity-harness` applies it. A stand installed by hand takes it from `suite.args` in its own values file, and a container run by hand from its `-test.run` argument. |
| `make e2e-harness` or `make parity-harness` fails with `exists and cannot be imported into the current release: invalid ownership metadata` | The cluster still holds the harness objects an older `make e2e` or `make parity` created with `kubectl apply`. Run `make e2e-down` once, then rerun `make e2e` or `make parity`. |
| `make e2e-harness` or `make parity-harness` runs out of its 10-minute wait | Check `kubectl -n authz-e2e get pods` (or `-n authz-parity`). A stub or tenant-manager Pod in `ErrImageNeverPull`: the images are not in the cluster, run `make e2e-images`. Keycloak still starting on the first run: the node is still pulling it, rerun the harness target. A Deployment with no Pod at all: the API server refused its Pods, see the `PodSecurity` row below. |
| `helm` prints `would violate PodSecurity "restricted:latest"`, then `make e2e-harness`, `make e2e-install`, `make parity-harness`, or `make parity-install` runs out of its wait, or `make e2e-suite` stops with `The runtime-suite container did not start within 180 seconds:` (`parity-suite` for `make parity-suite`) and lists no Pod. The namespace events (`kubectl -n authz-e2e get events`, or `-n authz-parity`) show `FailedCreate` with `violates PodSecurity "restricted:latest"` | `e2e-harness` and `parity-harness` label their namespace to enforce the restricted Pod Security Standard, and the API server refused a Pod of the test stand or of a chart. The message names each field that breaks the standard, such as `allowPrivilegeEscalation != false`. Set that field in the Pod or container `securityContext` of the chart; do not remove the label. |
| `setup.wait_for_agent` fails after Keycloak restarted outside `make e2e-harness` | Keycloak has new realm keys and the agent holds the old ones: `kubectl --context kind-authz-e2e -n authz-e2e rollout restart deploy/authz-agent` (namespace `authz-parity` for the parity stand). Under Docker, `make docker-e2e-up`, which creates every container anew. |
| The suite fails with `catalog step "<name>" was skipped` | A full run (`FULL_RUNTIME_SUITE=true`) runs every catalog step, and this one skipped because the stand lacks something it reads. The reason after the step's name says what; where the message says no reason was recorded, read the condition that skips the step in its code to find what the stand lacks. The `m2m_keycloak` steps skip when `M2M_KEYCLOAK_PROFILE` is not `true`. Where the missing value is a shared environment variable of the suite, set it in `test/runtime-suite.env` and run `make e2e-harness e2e-suite` on kind or `make docker-e2e-suite` under Docker; for stand-specific settings, edit `suite.env` in `test/k8s/test-stand-values.yaml` or `runtime-suite` in `test/docker/compose.yaml`. |
| `make docker-e2e-suite` fails at `setup.wait_for_keycloak` with `keycloak not ready at http://keycloak:8080/auth/realms/authz-test after 1m0s` | Keycloak of the stand is not running, after `make docker-e2e-down` or a restart of Docker: the target starts no service of the stand. Run `make docker-e2e-up` first. |
| A long suite stops at 10 minutes with `panic: test timed out after 10m0s`, or `make e2e-suite` or `make parity-suite` fails after 15 minutes while the Job still runs | Three limits bound a suite run: `-test.timeout` in `suite.args` (600s), `suite.activeDeadlineSeconds` of the Job (900), and the `helm test` wait, `E2E_SUITE_TIMEOUT` or `PARITY_SUITE_TIMEOUT` (15m). Raise them together, each no lower than the one before: the first two in the stand's values file, which `make e2e-harness` or `make parity-harness` applies, and the third on the suite target, for example `make parity-suite PARITY_SUITE_TIMEOUT=5h30m`. Under Docker, `-test.timeout` is in the `runtime-suite` command of `test/docker/compose.yaml`, and in CI the job `Docker end-to-end` stops at its `timeout-minutes` (30), which also covers the image builds and the start of the stand. |
| Need logs after a run | `make e2e-logs`, then look under `test/artifacts/kind/`. |
| Cluster left behind | `make e2e-down`. |
