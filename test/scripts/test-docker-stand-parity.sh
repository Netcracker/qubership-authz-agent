#!/usr/bin/env bash

# Copyright 2024-2026 Netcracker Technology Corporation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Compares the authz-agent and runtime-suite configuration that the kind
# end-to-end stand renders from helm-templates/authz-agent (test/k8s/values.yaml)
# and helm-templates/authz-test-stand (test/k8s/test-stand-values.yaml plus
# test/runtime-suite.env) against the Docker end-to-end stand rendered from
# deploy/docker/compose.yaml and test/docker/compose.yaml plus
# test/docker/authz/trusted-providers.json.
#
# Fails on any difference in trusted-providers.json, or on any environment
# variable difference outside the explicit allowlists (SIGTERM_EXIT_DELAY for
# authz-agent, RUNTIME_SUITE_RUN for runtime-suite). Run in the chart CI job
# alongside test-chart-render.sh on both Helm 3 and Helm 4.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

for tool in helm docker jq; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "error: ${tool} is not on PATH" >&2
    exit 1
  fi
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

mkdir -p "${work}/decoder/templates"
cat > "${work}/decoder/Chart.yaml" <<'EOF'
apiVersion: v2
name: decoder
version: 0.0.0
EOF
cat > "${work}/decoder/templates/decoded.yaml" <<'EOF'
{{- $docs := list -}}
{{- range regexSplit "(?m)^---$" (.Files.Get "render.yaml") -1 -}}
{{- if trim . -}}{{- $docs = append $docs (fromYaml .) -}}{{- end -}}
{{- end -}}
{{- toJson (dict "docs" $docs) -}}
EOF

# Decode helm template YAML documents into JSON via Helm's built-in fromYaml
# reader (no external YAML parser required).
decode_yaml() {
  local yaml_file="$1"
  local json_file="$2"
  local decoded
  cp "${yaml_file}" "${work}/decoder/render.yaml"
  decoded="$(helm template decoder "${work}/decoder")"
  printf '%s\n' "${decoded##*$'\n'}" > "${json_file}"
  if ! jq -e 'all(.docs[]; has("Error") | not)' "${json_file}" >/dev/null; then
    echo "error: failed to decode ${yaml_file} into JSON:" >&2
    jq '.docs[] | select(has("Error"))' "${json_file}" >&2
    exit 1
  fi
}

# Extract container environment variables from a single-container Kubernetes
# workload (initContainers are not compared) and normalize them to the values
# kubelet passes to the container. Rejects envFrom, valueFrom, missing or
# non-string values, duplicate names, and unescaped $(...) references (which
# kubelet expands).
extract_k8s_env() {
  local chart_json="$1"
  local kind="$2"
  local out_json="$3"

  jq -S --arg kind "${kind}" '
    [.docs[] | select(.kind == $kind)] as $workloads |
    if ($workloads | length) != 1 then
      error("expected 1 \($kind) in rendered chart, got \($workloads | length)")
    else . end |
    ($workloads[0].spec.template.spec.containers // []) as $containers |
    if ($containers | length) != 1 then
      error("expected 1 container in \($kind), got \($containers | length)")
    else . end |
    $containers[0] |
    if ((.envFrom // []) | length) > 0 then
      error("\($kind) container \(.name) uses unsupported envFrom")
    else . end |
    (.env // []) as $env |
    ([$env | group_by(.name)[] | select(length > 1) | .[0].name]) as $dups |
    if ($dups | length) > 0 then
      error("\($kind) container \(.name) defines duplicate env variable(s): \($dups | join(", "))")
    else . end |
    [
      $env[] |
      if has("valueFrom") then
        error("\($kind) env variable \(.name) uses unsupported valueFrom")
      elif (has("value") | not) or (.value | type != "string") then
        error("\($kind) env variable \(.name) must have a string value")
      elif (.value | test("(^|[^$])(\\$\\$)*\\$\\(")) then
        error("\($kind) env variable \(.name) contains an unescaped $(...) reference")
      else
        # Kubelet reduces $$ to $ in EnvVar.Value (expansion.Expand).
        {key: .name, value: (.value | gsub("\\$\\$"; "$"))}
      end
    ] | from_entries
  ' "${chart_json}" > "${out_json}"
}

# Extract a service environment from `docker compose config --format json` as
# the literal container values. Rejects null entries (in Compose, null clears
# any image ENV, while omitting a variable on kind keeps it) and reverses
# Compose config doubling of literal $ to $$.
extract_compose_env() {
  local compose_json="$1"
  local service="$2"
  local out_json="$3"

  jq -S --arg service "${service}" '
    if ((.services // {}) | has($service) | not) then
      error("docker compose config has no service \($service)")
    else . end |
    (.services[$service].environment // {}) |
    if type != "object" then
      error("docker compose service \($service) environment must be an object")
    else . end |
    with_entries(
      if .value == null then
        error("docker compose service \($service) env variable \(.key) is unset (null); set a value or remove the entry")
      else
        .value |= (tostring | gsub("\\$\\$"; "$"))
      end
    )
  ' "${compose_json}" > "${out_json}"
}

compare_env() {
  local label="$1"
  local kind_sources="$2"
  local docker_sources="$3"
  local chart_env="$4"
  local docker_env="$5"
  local allowed_json="$6"
  local env_diff

  if ! jq -e 'type == "object" and length > 0' "${chart_env}" >/dev/null; then
    echo "error: rendered kind ${label} environment is empty" >&2
    exit 1
  fi
  if ! jq -e 'type == "object" and length > 0' "${docker_env}" >/dev/null; then
    echo "error: rendered Docker ${label} environment is empty" >&2
    exit 1
  fi

  env_diff="$(jq -rn \
    --slurpfile chart "${chart_env}" \
    --slurpfile docker "${docker_env}" \
    --argjson allowed "${allowed_json}" \
    '
    ($chart[0]) as $c |
    ($docker[0]) as $d |
    ((($c | keys) + ($d | keys)) | unique)[] |
    . as $k |
    ($c | has($k)) as $hc |
    ($d | has($k)) as $hd |
    (if $hc then $c[$k] else null end) as $cv |
    (if $hd then $d[$k] else null end) as $dv |
    select($cv != $dv) |
    select(($allowed | has($k) and $allowed[$k].chart == $cv and $allowed[$k].docker == $dv) | not) |
    "  \($k): chart=\($cv | tojson) docker=\($dv | tojson)"
    ')"

  if [[ -n "${env_diff}" ]]; then
    echo "FAIL: ${label} environment differs between kind (${kind_sources}) and Docker (${docker_sources}):" >&2
    printf '%s\n' "${env_diff}" >&2
    failures=$((failures + 1))
  fi
}

helm template authz-agent helm-templates/authz-agent \
  -f helm-templates/authz-agent/resource-profiles/dev.yaml \
  -f test/k8s/values.yaml > "${work}/agent-render.yaml"
decode_yaml "${work}/agent-render.yaml" "${work}/agent-chart.json"
extract_k8s_env "${work}/agent-chart.json" "Deployment" "${work}/agent-chart-env.json"

jq -r '.docs[] | select(.kind == "ConfigMap") | .data["trusted-providers.json"] // empty' \
  "${work}/agent-chart.json" | jq -S '.' > "${work}/chart-providers.json"

if [[ ! -s "${work}/chart-providers.json" ]]; then
  echo "error: chart render produced no ConfigMap data[\"trusted-providers.json\"]" >&2
  exit 1
fi

# idp.enabled=false avoids requiring the generated Keycloak realm files from
# `make test-stand-files` when rendering templates/suite.yaml alone.
helm template authz-test-stand helm-templates/authz-test-stand \
  -f test/k8s/test-stand-values.yaml \
  --set-file suite.envFile=test/runtime-suite.env \
  --set idp.enabled=false \
  --show-only templates/suite.yaml > "${work}/suite-render.yaml"
decode_yaml "${work}/suite-render.yaml" "${work}/suite-chart.json"
extract_k8s_env "${work}/suite-chart.json" "Job" "${work}/suite-chart-env.json"

docker compose --profile suite -f deploy/docker/compose.yaml -f test/docker/compose.yaml config --format json \
  > "${work}/compose.json"
extract_compose_env "${work}/compose.json" "authz-agent" "${work}/agent-docker-env.json"
extract_compose_env "${work}/compose.json" "runtime-suite" "${work}/suite-docker-env.json"

jq -S '.' test/docker/authz/trusted-providers.json > "${work}/docker-providers.json"

failures=0

echo "[stand-parity] comparing trusted-providers.json (chart vs test/docker/authz/trusted-providers.json)"
if ! diff -u "${work}/chart-providers.json" "${work}/docker-providers.json"; then
  echo "FAIL: test/docker/authz/trusted-providers.json differs from the chart's generated trusted-providers.json" >&2
  failures=$((failures + 1))
fi

echo "[stand-parity] comparing authz-agent environment (chart vs docker compose config)"
# Intended differences between the kind chart render and the Docker Compose stand:
# - SIGTERM_EXIT_DELAY: deploy/docker/agent.env sets 0 (ADR-0101 R33/R34); the
#   Helm chart leaves it unset so Kubernetes Pods wait the base entrypoint's
#   default 10 seconds during rollouts.
compare_env "authz-agent" \
  "test/k8s/values.yaml" \
  "deploy/docker/agent.env, test/docker/compose.yaml" \
  "${work}/agent-chart-env.json" \
  "${work}/agent-docker-env.json" \
  '{"SIGTERM_EXIT_DELAY": {"chart": null, "docker": "0"}}'

echo "[stand-parity] comparing runtime-suite environment (chart vs docker compose config)"
# Intended differences between the kind suite Job and the Docker runtime-suite service:
# - RUNTIME_SUITE_RUN: kind passes `-test.run $(RUNTIME_SUITE_RUN)` in suite.args
#   so operators can select a subset through Helm values; test/docker/compose.yaml
#   passes `-test.run ^TestRuntimeSuite$` (escaped as `$$` in YAML) directly in
#   runtime-suite's command.
compare_env "runtime-suite" \
  "test/k8s/test-stand-values.yaml, test/runtime-suite.env" \
  "test/docker/compose.yaml, test/runtime-suite.env" \
  "${work}/suite-chart-env.json" \
  "${work}/suite-docker-env.json" \
  '{"RUNTIME_SUITE_RUN": {"chart": "^TestRuntimeSuite$", "docker": null}}'

if [[ "${failures}" -gt 0 ]]; then
  exit 1
fi

echo "[stand-parity] ok: kind and Docker authz-agent and runtime-suite env and trusted-providers.json match"
