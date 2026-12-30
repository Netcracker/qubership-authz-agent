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

# Chart-render assertions for the trusted-provider constructor.
#
# The constructor is the one piece of this feature with no unit test behind it:
# what it produces is a rendered ConfigMap, and the only way to be sure a plain
# `helm install` points the agent at the platform IdP is to render it and look.
set -euo pipefail

# A command that fails outside a check, such as a render assigned to a variable,
# ends the run. Without this line the run ends with no FAIL line and no summary.
trap 'echo "FAIL: line ${LINENO} exited with status $?, so no check after it ran: ${BASH_COMMAND}" >&2' ERR

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHART_DIR="${ROOT_DIR}/helm-templates/authz-agent"
STUB_CHART_DIR="${ROOT_DIR}/helm-templates/authz-policy-admin"

# The sizing comes from the resource profiles: values.yaml has none, and the
# schema of each chart requires CPU_REQUEST, CPU_LIMIT, MEMORY_REQUEST and
# MEMORY_LIMIT. Every render below therefore takes the agent's dev sizing as
# its first values file, which a profile or a --set given after it overrides.
# The profile checks and the refusal of an install without the sizing keys are
# the renders that go without it.
SIZING="$(mktemp)"
sentinel="$(mktemp)"
trap 'rm -f "${SIZING}" "${sentinel}" "${tricky_values:-}"' EXIT
printf 'CPU_REQUEST: 350m\nCPU_LIMIT: 400m\nMEMORY_REQUEST: 364Mi\nMEMORY_LIMIT: 700Mi\n' >"${SIZING}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command not found: $1" >&2
    exit 1
  fi
}

require_cmd helm
require_cmd jq

failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

pass() {
  echo "ok: $*"
}

# Renders the chart and extracts the trusted-providers document as JSON.
providers_json() {
  helm template t "${CHART_DIR}" -f "${SIZING}" "$@" \
    | yq_providers
}

# The rendered ConfigMap embeds the document as a literal block. Pull it out
# without a YAML dependency: the block is the only thing between the
# `trusted-providers.json: |-` marker and the next unindented key.
yq_providers() {
  awk '
    /^  trusted-providers\.json: \|-$/ {capture=1; next}
    capture && /^    / {sub(/^    /, ""); print; next}
    capture {capture=0}
  '
}

# The documents the checks below read, each rendered on its own with
# --show-only, so that a check reads the agent's Deployment and no other. A
# render that fails returns Helm's error as the document, so the check reports
# it instead of ending the script.
hpa_of() { helm template t "${CHART_DIR}" -f "${SIZING}" "$@" --show-only templates/horizontalpodautoscaler.yaml 2>&1 || true; }
deployment_of() { helm template t "${CHART_DIR}" -f "${SIZING}" "$@" --show-only templates/deployment.yaml 2>&1 || true; }
# Decodes all manifests of a chart render through Helm's YAML parser and prints
# {"docs": [...]} on stdout, or returns non-zero with the error on stderr.
decoded_all() {
  local chart="$1"
  shift
  local d out s=0
  d="$(mktemp -d)"
  mkdir "${d}/templates"
  helm template t "${chart}" -f "${SIZING}" "$@" >"${d}/render.yaml" 2>"${d}/err" || s=$?
  if [[ "${s}" -ne 0 ]]; then
    cat "${d}/err" >&2
    rm -rf "${d}"
    return "${s}"
  fi
  printf 'apiVersion: v2\nname: decoder\nversion: 0.0.0\n' >"${d}/Chart.yaml"
  cat >"${d}/templates/decoded.yaml" <<'EOF'
{{- $docs := list }}
{{- range regexSplit "(?m)^---$" (.Files.Get "render.yaml") -1 }}
{{- if trim . }}{{ $docs = append $docs (fromYaml .) }}{{ end }}
{{- end }}
{{- toJson (dict "docs" $docs) }}
EOF
  out="$(helm template d "${d}" 2>"${d}/err")" || s=$?
  if [[ "${s}" -ne 0 ]]; then
    cat "${d}/err" >&2
    rm -rf "${d}"
    return "${s}"
  fi
  rm -rf "${d}"
  out="${out##*$'\n'}"
  if ! jq -e '(.docs | length) > 0 and all(.docs[]; type == "object" and (has("Error") | not))' >/dev/null <<<"${out}"; then
    printf 'YAML decode failed: %s\n' "${out}" >&2
    return 1
  fi
  printf '%s\n' "${out}"
}
# Decodes a chart's rendered Deployment through Helm's YAML parser and prints
# its JSON object on stdout, or returns non-zero with the error on stderr.
decoded_deployment() {
  local chart="$1"
  shift
  local all
  all="$(decoded_all "${chart}" "$@" --show-only templates/deployment.yaml)" || return $?
  jq -c '.docs[0]' <<<"${all}"
}
field() {
  local document="$1"
  local key="$2"
  awk -v key="${key}" '$1 == key {print $2; exit}' <<<"${document}"
}
# The kinds of the objects in a render, sorted and comma-separated, and their
# number.
kinds_of() {
  local render="$1"
  grep -E '^kind: ' <<<"${render}" | sort | paste -sd, - | tr -d ' ' || true
}
object_count() {
  local render="$1"
  grep -c '^kind: ' <<<"${render}" || true
}
# Compares one block of the agent's Deployment, cut out by the named function,
# with a literal, and reports the diff.
expect_block() {
  local block_of="$1"
  local label="$2"
  local expected="$3"
  shift 3
  local got
  got="$("${block_of}" "$@")"
  if [[ "${got}" == "${expected}" ]]; then
    pass "${label}"
  elif [[ -z "${got}" ]]; then
    fail "${label}: no such block in the render: $(head -3 <<<"$(deployment_of "$@")")"
  else
    fail "${label}: $(diff <(echo "${expected}") <(echo "${got}") || true)"
  fi
}

# An install that sets the sizing and nothing else: one replica; the
# autoscaler disabled, with no policy and the target 75% of the 400m limit over
# the 350m request; the chart's part-of label and no session label.
plain_hpa="$(hpa_of)"
plain_summary="replicas=$(field "$(deployment_of)" replicas:) min=$(field "${plain_hpa}" minReplicas:) max=$(field "${plain_hpa}" maxReplicas:) target=$(field "${plain_hpa}" averageUtilization:) disabled=$(grep -c 'selectPolicy: "Disabled"' <<<"${plain_hpa}" || true) policies=$(grep -c 'type: P' <<<"${plain_hpa}" || true)"
if [[ "${plain_summary}" == "replicas=1 min=1 max=9999 target=85 disabled=2 policies=0" ]]; then
  pass "an install with only the sizing renders one replica and a disabled autoscaler (${plain_summary})"
else
  fail "an install with only the sizing renders ${plain_summary}, expected replicas=1 min=1 max=9999 target=85 disabled=2 policies=0"
fi
if [[ "${plain_hpa}" == *'app.kubernetes.io/part-of: "Platform-Core-Security"'* && "${plain_hpa}" != *"sessionId"* ]]; then
  pass "the autoscaler carries the chart's part-of label and no session label by default"
else
  fail "the autoscaler's default labels are off: $(grep -E 'part-of|sessionId' <<<"${plain_hpa}" | tr -d ' ' | paste -sd, - || true)"
fi

labelled="$(hpa_of --set APPLICATION_NAME=billing --set DEPLOYMENT_SESSION_ID=s-42)"
if [[ "${labelled}" == *'app.kubernetes.io/part-of: "billing"'* && "${labelled}" == *'deployment.netcracker.com/sessionId: "s-42"'* ]]; then
  pass "the autoscaler takes part-of from APPLICATION_NAME and the session label from DEPLOYMENT_SESSION_ID"
else
  fail "the autoscaler's labels do not follow APPLICATION_NAME and DEPLOYMENT_SESSION_ID: $(grep -E 'part-of|sessionId' <<<"${labelled}" | tr -d ' ' | paste -sd, - || true)"
fi

# minReplicas falls back to REPLICAS where nothing sets HPA_MIN_REPLICAS.
fallback="$(hpa_of --set HPA_ENABLED=true --set HPA_MAX_REPLICAS=5 --set REPLICAS=3)"
if [[ "$(field "${fallback}" minReplicas:)" == "3" ]]; then
  pass "an enabled autoscaler without HPA_MIN_REPLICAS takes its floor from REPLICAS"
else
  fail "expected minReplicas 3 from REPLICAS, got '$(field "${fallback}" minReplicas:)'"
fi

# Every profile validates against the schema and renders. The profile is
# applied over a memory limit no profile carries, so that a misspelled key,
# which the schema would admit, leaves that limit in the render in place of
# the profile's. REPLICAS reaches the Deployment. The autoscaler is the
# profile's: the bounds; the target, HPA_AVG_CPU_UTILIZATION_TARGET_PERCENT of
# CPU_LIMIT over CPU_REQUEST, so 75 renders as 85 for 400m over 350m and as
# 150 for 15 cores over 7500m, which also covers both spellings to_millicores
# accepts; and the behavior block, which carries the windows and policies of
# dbaas-operator's profiles, Disabled in both directions where the profile
# keeps the autoscaler off.
behavior_on='  behavior:
    scaleUp:
      stabilizationWindowSeconds: 60
      selectPolicy: "Max"
      policies:
        - type: Pods
          value: 1
          periodSeconds: 60
    scaleDown:
      stabilizationWindowSeconds: 300
      selectPolicy: "Max"
      policies:
        - type: Pods
          value: 1
          periodSeconds: 60'
behavior_off="${behavior_on//selectPolicy: \"Max\"/selectPolicy: \"Disabled\"}"
printf 'MEMORY_LIMIT: 1Mi\n' >"${sentinel}"
for row in "dev:700Mi:1:1:9999:85:off" "dev-ha:700Mi:2:2:5:85:on" "prod:13Gi:2:2:5:150:on" "prod-nonha:13Gi:1:1:5:150:on"; do
  IFS=: read -r profile mem_limit replicas floor ceiling target mode <<<"${row}"
  profile_values=(-f "${sentinel}" -f "${CHART_DIR}/resource-profiles/${profile}.yaml")
  if ! rendered="$(helm template t "${CHART_DIR}" "${profile_values[@]}" 2>&1)"; then
    fail "the ${profile} profile does not render: ${rendered}"
    continue
  fi
  if [[ "${rendered}" == *"memory: \"${mem_limit}\""* ]]; then
    pass "the ${profile} profile sizes the agent container (memory limit ${mem_limit})"
  else
    fail "the ${profile} profile does not set the memory limit ${mem_limit}; the render has: $(grep -E '^ +memory: ' <<<"${rendered}" | tr -d ' ' | paste -sd, - || true)"
  fi
  hpa="$(hpa_of "${profile_values[@]}")"
  summary="replicas=$(field "$(deployment_of "${profile_values[@]}")" replicas:) min=$(field "${hpa}" minReplicas:) max=$(field "${hpa}" maxReplicas:) target=$(field "${hpa}" averageUtilization:)"
  if [[ "${summary}" == "replicas=${replicas} min=${floor} max=${ceiling} target=${target}" ]]; then
    pass "the ${profile} profile renders ${summary}"
  else
    fail "the ${profile} profile renders ${summary}, expected replicas=${replicas} min=${floor} max=${ceiling} target=${target}"
  fi
  if [[ "${mode}" == "on" ]]; then
    expected_behavior="${behavior_on}"
  else
    expected_behavior="${behavior_off}"
  fi
  got_behavior="$(sed -n '/^  behavior:/,$p' <<<"${hpa}")"
  if [[ "${got_behavior}" == "${expected_behavior}" ]]; then
    pass "the ${profile} profile renders the scaling behavior with the autoscaler ${mode}"
  else
    fail "the ${profile} profile renders another scaling behavior: $(diff <(echo "${expected_behavior}") <(echo "${got_behavior}") || true)"
  fi
done

# Without a profile, each chart stops at schema validation and names the four
# sizing keys, rather than rendering a Pod with empty resources. Each key is
# matched on its own, since Helm 3 and Helm 4 word the error differently.
for chart in "${CHART_DIR}" "${STUB_CHART_DIR}"; do
  if unsized="$(helm template t "${chart}" 2>&1)"; then
    fail "$(basename "${chart}") must refuse an install without the sizing keys, and it rendered"
    continue
  fi
  unnamed=""
  for key in CPU_REQUEST CPU_LIMIT MEMORY_REQUEST MEMORY_LIMIT; do
    [[ "${unsized}" == *"${key}"* ]] || unnamed="${unnamed} ${key}"
  done
  if [[ -z "${unnamed}" ]]; then
    pass "$(basename "${chart}") refuses an install without the sizing keys and names them"
  else
    fail "$(basename "${chart}") refuses an install without the sizing keys but does not name${unnamed}; got: $(head -3 <<<"${unsized}")"
  fi
done

# Each of the stub's profiles validates against the schema on its own and sizes
# the container, applied over a memory limit no profile carries.
for row in "dev:128Mi" "dev-ha:128Mi" "prod:512Mi" "prod-nonha:512Mi"; do
  IFS=: read -r profile mem_limit <<<"${row}"
  if ! rendered="$(helm template t "${STUB_CHART_DIR}" -f "${sentinel}" -f "${STUB_CHART_DIR}/resource-profiles/${profile}.yaml" 2>&1)"; then
    fail "the stub's ${profile} profile does not render: $(head -3 <<<"${rendered}")"
  elif [[ "${rendered}" == *"memory: \"${mem_limit}\""* ]]; then
    pass "the stub's ${profile} profile sizes its container (memory limit ${mem_limit})"
  else
    fail "the stub's ${profile} profile does not set the memory limit ${mem_limit}; the render has: $(grep -E '^ +memory: ' <<<"${rendered}" | tr -d ' ' | paste -sd, - || true)"
  fi
done

# ── Deployment strategy ──────────────────────────────────────────────────
#
# DEPLOYMENT_STRATEGY_TYPE selects one of the platform's four strategies, and
# unset renders the Kubernetes default of 25% surge and 25% unavailable. The
# whole block is compared, so a rollingUpdate left under Recreate would show.
strategy_of() { deployment_of "$@" | sed -n '/^  strategy:/,/^  selector:/p' | sed '$d'; }

# Renders a chart and returns the value of one environment variable without
# the single or double quotes around it, "" when the chart renders none. The
# empty string is what the absent case has to produce: an unguarded grep ends
# the whole run under `set -e`, and a suite that stops says less than one that
# names the check that failed. A render that fails returns the first lines of
# Helm's error instead, so the check that compares the value reports why.
env_value_of() {
  local chart="$1" name="$2" render
  shift 2
  if ! render="$(helm template t "${chart}" -f "${SIZING}" "$@" 2>&1)"; then
    echo "helm template failed: $(head -3 <<<"${render}" | paste -sd ' ' -)"
    return
  fi
  grep -A1 "name: ${name}$" <<<"${render}" \
    | awk -v q="'" '/value:/ && !seen {
        v = $0
        sub(/^[[:space:]]*value:[[:space:]]*/, "", v)
        first = substr(v, 1, 1)
        if ((first == q || first == "\"") && substr(v, length(v), 1) == first) {
          v = substr(v, 2, length(v) - 2)
        }
        print v
        seen = 1
      }' || true
}

env_value() {
  local name="$1"
  shift
  env_value_of "${CHART_DIR}" "${name}" "$@"
}

# ── Default install: the platform convention, not an empty list ──────────

default_providers="$(providers_json)"

if [[ "$(jq -r '.providers | length' <<<"${default_providers}")" == "4" ]]; then
  pass "a default install generates one provider per platform realm"
else
  fail "expected 4 generated providers, got: ${default_providers}"
fi

if [[ "$(jq -r '.providers[0].issuer' <<<"${default_providers}")" == "http://identity-provider:8080/auth/realms/cloud-common" ]]; then
  pass "the issuer is composed as <IDENTITY_PROVIDER_URL>/auth/realms/<realm>"
else
  fail "unexpected composed issuer: $(jq -c '.providers[0]' <<<"${default_providers}")"
fi

if [[ "$(jq -r '[.providers[] | select(.required == true) | .id] | join(",")' <<<"${default_providers}")" == "cloud-common" ]]; then
  pass "cloud-common alone is required; the other realms may be absent"
else
  fail "expected only cloud-common to be required: ${default_providers}"
fi

# A generated entry that carried audiences would reject every token minted for
# a different client, which is not what "trust this realm" is meant to mean.
if [[ "$(jq -r '[.providers[] | select(has("audiences"))] | length' <<<"${default_providers}")" == "0" ]]; then
  pass "generated entries carry no audiences, so aud is not checked for them"
else
  fail "generated entries must not set audiences: ${default_providers}"
fi

# No entry may carry the removed field — pap-client rejects the file outright.
if [[ "$(jq -r '[.providers[] | select(has("algorithms"))] | length' <<<"${default_providers}")" == "0" ]]; then
  pass "no generated entry carries the removed 'algorithms' field"
else
  fail "'algorithms' was removed from the schema: ${default_providers}"
fi

if [[ "$(env_value AUTHZ_JWKS_BOOTSTRAP_REQUIRED)" == "false" ]]; then
  pass "a generated list forces the permissive bootstrap threshold"
else
  fail "expected AUTHZ_JWKS_BOOTSTRAP_REQUIRED=false for a generated list"
fi

# ── Overridden realm list and base URL ───────────────────────────────────

overridden="$(providers_json \
  --set-json 'AUTHZ_IDP_REALMS=["cloud-common","tenant-a"]' \
  --set IDENTITY_PROVIDER_URL=https://identity-provider:8443)"

expected='https://identity-provider:8443/auth/realms/tenant-a'
if [[ "$(jq -r '.providers[1].issuer' <<<"${overridden}")" == "${expected}" ]]; then
  pass "the realm list and base URL are both overridable"
else
  fail "expected ${expected}, got: ${overridden}"
fi

# A trailing slash on the base URL must not produce a doubled separator.
slashed="$(providers_json \
  --set-json 'AUTHZ_IDP_REALMS=["cloud-common"]' \
  --set IDENTITY_PROVIDER_URL=http://identity-provider:8080/)"

if [[ "$(jq -r '.providers[0].issuer' <<<"${slashed}")" == "http://identity-provider:8080/auth/realms/cloud-common" ]]; then
  pass "a trailing slash on IDENTITY_PROVIDER_URL is absorbed"
else
  fail "trailing slash leaked into the issuer: ${slashed}"
fi
slashed_token_url="$(env_value AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL --set IDENTITY_PROVIDER_URL=http://identity-provider:8080/)"
if [[ "${slashed_token_url}" == "http://identity-provider:8080/auth/realms/cloud-common/protocol/openid-connect/token" ]]; then
  pass "a trailing slash on IDENTITY_PROVIDER_URL is absorbed in the token URL"
else
  fail "trailing slash leaked into AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL: ${slashed_token_url}"
fi

# ── An explicit list wins outright ───────────────────────────────────────

explicit="$(providers_json \
  --set-json 'AUTHZ_TRUSTED_PROVIDERS=[{"id":"kc","jwksUri":"http://kc:8080/certs","audiences":["app"],"required":true}]')"

if [[ "$(jq -r '.providers | length' <<<"${explicit}")" == "1" && "$(jq -r '.providers[0].jwksUri' <<<"${explicit}")" == "http://kc:8080/certs" ]]; then
  pass "an explicit AUTHZ_TRUSTED_PROVIDERS replaces the generated list"
else
  fail "explicit providers were not used verbatim: ${explicit}"
fi

# Probed with `false` rather than the default `true`: values.yaml already
# defaults this to true, so asserting `true` would also pass if the helper
# hard-coded it and proved nothing.
if [[ "$(env_value AUTHZ_JWKS_BOOTSTRAP_REQUIRED \
  --set-json 'AUTHZ_TRUSTED_PROVIDERS=[{"id":"kc","jwksUri":"http://kc:8080/certs"}]' \
  --set AUTHZ_JWKS_BOOTSTRAP_REQUIRED=false)" == "false" ]]; then
  pass "an explicit list keeps the operator's bootstrap threshold"
else
  fail "expected the configured AUTHZ_JWKS_BOOTSTRAP_REQUIRED to survive"
fi

# ── Realm resolution is wired and disable-able ───────────────────────────

if [[ "$(env_value AUTHZ_TENANT_MANAGER_URL)" == "http://tenant-manager:8080" ]]; then
  pass "the agent is pointed at tenant-manager for realm display-name resolution"
else
  fail "expected AUTHZ_TENANT_MANAGER_URL to default to the in-namespace tenant-manager"
fi

# A namespace without tenant-manager must be able to turn resolution off, and an
# empty value is how pap-client is told to skip it entirely.
if [[ -z "$(env_value AUTHZ_TENANT_MANAGER_URL --set AUTHZ_TENANT_MANAGER_URL=)" ]]; then
  pass "realm resolution can be disabled by emptying AUTHZ_TENANT_MANAGER_URL"
else
  fail "expected an empty AUTHZ_TENANT_MANAGER_URL to render empty"
fi

# ── The decision settings reach the container ────────────────────────────

decision_defaults="tenant=$(env_value AUTHZ_DEFAULT_TENANT) timeout=$(env_value AUTHZ_PIP_TIMEOUT)"
if [[ "${decision_defaults}" == "tenant=default timeout=2" ]]; then
  pass "the agent decides in the tenant default and waits 2 seconds for a PIP call unless told otherwise"
else
  fail "the default tenant and PIP timeout render ${decision_defaults}, expected tenant=default timeout=2"
fi
decision_set="tenant=$(env_value AUTHZ_DEFAULT_TENANT --set AUTHZ_DEFAULT_TENANT=acme) timeout=$(env_value AUTHZ_PIP_TIMEOUT --set AUTHZ_PIP_TIMEOUT=5)"
if [[ "${decision_set}" == "tenant=acme timeout=5" ]]; then
  pass "AUTHZ_DEFAULT_TENANT and AUTHZ_PIP_TIMEOUT from the values reach the agent"
else
  fail "AUTHZ_DEFAULT_TENANT=acme and AUTHZ_PIP_TIMEOUT=5 render ${decision_set}, expected tenant=acme timeout=5"
fi
# Helm reads a number in a values file as a float and prints a large one with an
# exponent, which the agent refuses as seconds.
large_numbers="$(for name in AUTHZ_PIP_TIMEOUT AUTHZ_JWKS_HTTP_TIMEOUT \
  AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL AUTHZ_PAP_CLIENT_PULL_INTERVAL; do
  printf '%s=%s ' "${name}" "$(env_value "${name}" --set-json "${name}=1000000")"
done)"
if [[ "${large_numbers}" != *e+* && "$(grep -o '=1000000 ' <<<"${large_numbers}" | wc -l | tr -d ' ')" == 4 ]]; then
  pass "a seven-digit number of seconds renders as digits"
else
  fail "the value 1000000 renders as ${large_numbers}, expected each of them as 1000000"
fi
# Where the schema is skipped, a value that is not a whole number fails the
# render naming the key, instead of becoming 0, which turns the pull or the
# provider reload off.
for name in AUTHZ_PIP_TIMEOUT AUTHZ_JWKS_HTTP_TIMEOUT AUTHZ_JWKS_HTTP_RETRIES \
  AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL AUTHZ_PAP_CLIENT_PULL_INTERVAL; do
  if ! rendered="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set-json "${name}=null" --show-only templates/deployment.yaml 2>&1)"; then
    fail "${name}=null should leave the variable unset, and the render fails: $(head -3 <<<"${rendered}")"
  elif grep -q "name: ${name}$" <<<"${rendered}"; then
    fail "${name}=null should leave the variable unset"
  else
    pass "${name}=null leaves the variable unset"
  fi
  for bad in '"30s"' '1.5'; do
    refused="$(helm template t "${CHART_DIR}" -f "${SIZING}" --skip-schema-validation --set-json "${name}=${bad}" --show-only templates/deployment.yaml 2>&1 || true)"
    if [[ "${refused}" == *"${name} must be a whole number"* ]]; then
      pass "without the schema, ${name}=${bad} fails the render naming the key"
    else
      fail "without the schema, ${name}=${bad} renders $(env_value_of "${CHART_DIR}" "${name}" --skip-schema-validation --set-json "${name}=${bad}"), expected a render error naming ${name}"
    fi
  done
done

# ── Emptying the realm list means no providers, and says so ──────────────

emptied="$(providers_json --set-json 'AUTHZ_IDP_REALMS=[]')"

if [[ "$(jq -r '.providers | length' <<<"${emptied}")" == "0" ]]; then
  pass "an empty AUTHZ_IDP_REALMS generates no providers (documented in values.yaml)"
else
  fail "expected no providers for an empty realm list: ${emptied}"
fi

# ── The schema rejects a half-filled entry ───────────────────────────────

if helm template t "${CHART_DIR}" -f "${SIZING}" \
  --set-json 'AUTHZ_TRUSTED_PROVIDERS=[{"id":"kc","issuer":"http://kc:8080/realms/x","jwksUri":"http://kc:8080/certs"}]' \
  >/dev/null 2>&1; then
  fail "an entry setting both issuer and jwksUri must be rejected by the schema"
else
  pass "an entry setting both issuer and jwksUri is rejected at render time"
fi

if helm template t "${CHART_DIR}" -f "${SIZING}" \
  --set-json 'AUTHZ_TRUSTED_PROVIDERS=[{"id":"kc","issuer":"http://kc:8080/realms/x","algorithms":["RS256"]}]' \
  >/dev/null 2>&1; then
  fail "an entry carrying the removed 'algorithms' field must be rejected"
else
  pass "an entry carrying the removed 'algorithms' field is rejected at render time"
fi

# A realm name becomes a provider id, so it inherits the id character set; and
# two identical realms would collapse into one slot of the published byId map.
if helm template t "${CHART_DIR}" -f "${SIZING}" --set-json 'AUTHZ_IDP_REALMS=["has space"]' >/dev/null 2>&1; then
  fail "a realm name outside the provider-id character set must be rejected"
else
  pass "a realm name outside the provider-id character set is rejected"
fi

if helm template t "${CHART_DIR}" -f "${SIZING}" --set-json 'AUTHZ_IDP_REALMS=["cpq","cpq"]' >/dev/null 2>&1; then
  fail "a duplicated realm must be rejected — it would collapse in the byId index"
else
  pass "a duplicated realm is rejected"
fi

# ── The agent Pod (authz-agent-ADR-0080) ─────────────────────────────────
#
# What the Pod template has to get right is structural and invisible to a unit
# test: how many containers it holds, which settings reach the process, and
# which objects it mounts to read them from.

all_manifests="$(helm template t "${CHART_DIR}" -f "${SIZING}")"

# The agent's own container, matched by name. The five names of the Pod it
# replaced stay in the pattern, so a return of any of them is counted.
agent_containers() {
  local rendered=$1
  echo "${rendered}" | grep -cE "^        - name: [\"']?(authz-agent|envoy|opa|pap-client|collector|token-fetcher)[\"']?$" || true
}

containers=$(agent_containers "${all_manifests}")
if [[ "${containers}" -eq 1 ]]; then
  pass "the agent Pod holds one container"
else
  fail "the agent Pod holds ${containers} containers, expected 1"
fi

# The renders are searched with a shell pattern rather than `grep -q`: this
# script runs under `set -o pipefail`, and a quiet grep exits at its first
# match, which leaves the writing side of the pipe with SIGPIPE and turns a
# found string into a failed pipeline.
# The image is IMAGE_REPOSITORY:TAG on both charts, as on the platform's, each
# defaulting to the repository the release publishes (TAG has no default, so
# the default render ends in a bare colon).
for row in "${CHART_DIR}:ghcr.io/netcracker/qubership-authz-agent" "${STUB_CHART_DIR}:ghcr.io/netcracker/qubership-authz-policy-admin"; do
  chart="${row%%:*}"
  repository="${row#*:}"
  name="$(basename "${chart}")"
  default_image="$(field "$(helm template t "${chart}" -f "${SIZING}" --show-only templates/deployment.yaml 2>&1 || true)" image:)"
  if [[ "${default_image}" == "\"${repository}:\"" ]]; then
    pass "${name}: the image repository defaults to ${repository}"
  else
    fail "${name}: expected the default image \"${repository}:\", got ${default_image}"
  fi
  got_image="$(field "$(helm template t "${chart}" -f "${SIZING}" --set IMAGE_REPOSITORY=reg/img --set TAG=1.2.3 --show-only templates/deployment.yaml 2>&1 || true)" image:)"
  if [[ "${got_image}" == '"reg/img:1.2.3"' ]]; then
    pass "${name}: the image is IMAGE_REPOSITORY:TAG"
  else
    fail "${name}: expected image \"reg/img:1.2.3\", got ${got_image}"
  fi
done

# The M2M identity, which a platform install takes through a projected
# service-account token. The default above does not render it.
k8s_m2m="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set M2M_AUTH_MODE=k8s)"
if [[ "${k8s_m2m}" == *"serviceAccountToken"* && "${k8s_m2m}" != *"client-credentials"* ]]; then
  pass "the agent Pod takes the projected token in M2M_AUTH_MODE k8s"
else
  fail "the agent Pod does not take the projected token in M2M_AUTH_MODE k8s"
fi
if [[ "${k8s_m2m}" != *"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"* ]]; then
  pass "the agent Pod asks no identity provider for a token in M2M_AUTH_MODE k8s"
else
  fail "the agent Pod still sets AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL in M2M_AUTH_MODE k8s"
fi
# The token lands at /var/run/secrets/tokens/netcracker/token, where the
# platform's charts put the netcracker-audience token and the agent reads its
# own token from.
token_summary="path=$(field "${k8s_m2m}" path:) audience=$(field "${k8s_m2m}" audience:) mount=$(field "$(grep -A1 'name: projected-tokens' <<<"${k8s_m2m}" | tail -1)" mountPath:)"
if [[ "${token_summary}" == "path=netcracker/token audience=netcracker mount=/var/run/secrets/tokens" ]]; then
  pass "the projected token is mounted at the platform's path, where the agent reads it"
else
  fail "the projected token renders ${token_summary}, expected path=netcracker/token audience=netcracker mount=/var/run/secrets/tokens"
fi
if [[ "${all_manifests}" == *"client-credentials"* && "${all_manifests}" != *"serviceAccountToken"* ]]; then
  pass "the agent Pod takes the client-credentials Secret in M2M_AUTH_MODE legacy"
else
  fail "the agent Pod does not take the client-credentials Secret in M2M_AUTH_MODE legacy"
fi

# The token endpoint is built from IDENTITY_PROVIDER_URL, so an install that
# names its providers itself still needs that URL unless the kubelet supplies
# the token.
explicit_providers='AUTHZ_TRUSTED_PROVIDERS=[{"id":"p","issuer":"http://idp/auth/realms/p"}]'
no_idp="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set-json "${explicit_providers}" --set IDENTITY_PROVIDER_URL= 2>&1 || true)"
no_idp_k8s="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set-json "${explicit_providers}" --set IDENTITY_PROVIDER_URL= --set M2M_AUTH_MODE=k8s 2>&1 || true)"
if [[ "${no_idp}" == *"IDENTITY_PROVIDER_URL is empty. While M2M_AUTH_MODE is legacy"* && "${no_idp_k8s}" == *"kind: Deployment"* ]]; then
  pass "an empty IDENTITY_PROVIDER_URL stops the render only where the agent fetches its own token"
else
  fail "with AUTHZ_TRUSTED_PROVIDERS set and IDENTITY_PROVIDER_URL empty, the render $(grep -m1 -o 'Error:.*' <<<"${no_idp}" || echo 'succeeds'), and with M2M_AUTH_MODE=k8s it $(grep -m1 -o 'Error:.*' <<<"${no_idp_k8s}" || echo 'succeeds'); expected the first to fail naming IDENTITY_PROVIDER_URL and the second to succeed"
fi

# ADR-0096 R4, R17, R19, R20, R24: additional M2M render assertions (#450).
# hybrid and k8s mount projected-tokens with expirationSeconds 1200, mount no
# client-credentials Secret, and pass no AUTHZ_CLIENT_CREDENTIALS_* env var,
# whether AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is empty or set.
for m2m_token_url in "" "https://idp.example/realms/a/protocol/openid-connect/token"; do
  if [[ -z "${m2m_token_url}" ]]; then
    m2m_token_label="AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL empty"
  else
    m2m_token_label="AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL set"
  fi
  for non_legacy_mode in k8s hybrid; do
    if ! m2m_doc="$(decoded_deployment "${CHART_DIR}" \
      --set "M2M_AUTH_MODE=${non_legacy_mode}" \
      --set "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=${m2m_token_url}" 2>&1)"; then
      fail "M2M_AUTH_MODE=${non_legacy_mode} (${m2m_token_label}) failed render: $(head -3 <<<"${m2m_doc}" | paste -sd ' ' -)"
    elif jq -e --arg mode "${non_legacy_mode}" '
        .spec.template.spec as $pod
        | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
        | (($c.env // []) | map({key: .name, value: .value}) | from_entries) as $env
        | ($env.M2M_AUTH_MODE == $mode)
        and (($env | keys | map(select(startswith("AUTHZ_CLIENT_CREDENTIALS_"))) | length) == 0)
        and ((($pod.volumes // []) | map(select(.name == "client-credentials")) | length) == 0)
        and ((($c.volumeMounts // []) | map(select(.name == "client-credentials")) | length) == 0)
        and ((($pod.volumes // []) | map(select(.name == "projected-tokens") | .projected.sources[]?.serviceAccountToken | select(.path == "netcracker/token" and .audience == "netcracker" and .expirationSeconds == 1200)) | length) == 1)
        and ((($c.volumeMounts // []) | map(select(.name == "projected-tokens" and .mountPath == "/var/run/secrets/tokens" and .readOnly == true)) | length) == 1)
      ' >/dev/null <<<"${m2m_doc}"; then
      pass "M2M_AUTH_MODE=${non_legacy_mode} (${m2m_token_label}) mounts projected-tokens (1200s) and omits client-credentials volume and env"
    else
      got_m2m="$(jq -c '
        .spec.template.spec as $pod
        | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
        | {mode: (($c.env // []) | map(select(.name == "M2M_AUTH_MODE")) | first | .value),
           cc_env: (($c.env // []) | map(select(.name | startswith("AUTHZ_CLIENT_CREDENTIALS_")) | .name)),
           volumes: (($pod.volumes // []) | map(select(.name == "client-credentials" or .name == "projected-tokens"))),
           mounts: (($c.volumeMounts // []) | map(select(.name == "client-credentials" or .name == "projected-tokens")))}
      ' <<<"${m2m_doc}")"
      fail "M2M_AUTH_MODE=${non_legacy_mode} (${m2m_token_label}) rendered ${got_m2m}, expected mode ${non_legacy_mode}, no client-credentials env/volume/mount, and projected-tokens (1200s) mounted read-only at /var/run/secrets/tokens"
    fi
  done
done

# legacy builds AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL from IDENTITY_PROVIDER_URL
# with and without a trailing slash (#310, ADR-0096 R19).
for idp_url in "https://identity-provider.example" "https://identity-provider.example/"; do
  want_token_url="https://identity-provider.example/auth/realms/cloud-common/protocol/openid-connect/token"
  if ! m2m_slash="$(decoded_deployment "${CHART_DIR}" --set "IDENTITY_PROVIDER_URL=${idp_url}" 2>&1)"; then
    fail "M2M_AUTH_MODE=legacy with IDENTITY_PROVIDER_URL=${idp_url} failed render: $(head -3 <<<"${m2m_slash}" | paste -sd ' ' -)"
  else
    got_token_url="$(jq -r '((([.spec.template.spec.containers[] | select(.name == "authz-agent")] | first).env // []) | map(select(.name == "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL")) | first | .value) // "none"' <<<"${m2m_slash}")"
    if [[ "${got_token_url}" == "${want_token_url}" ]]; then
      pass "M2M_AUTH_MODE=legacy builds AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL from IDENTITY_PROVIDER_URL=${idp_url}"
    else
      fail "M2M_AUTH_MODE=legacy with IDENTITY_PROVIDER_URL=${idp_url} rendered AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL='${got_token_url}', expected '${want_token_url}'"
    fi
  fi
done

# legacy passes an explicit AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL unchanged (R19).
want_explicit_url="https://idp.example/realms/a/protocol/openid-connect/token"
if ! m2m_explicit="$(decoded_deployment "${CHART_DIR}" --set "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=${want_explicit_url}" 2>&1)"; then
  fail "M2M_AUTH_MODE=legacy with explicit AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL failed render: $(head -3 <<<"${m2m_explicit}" | paste -sd ' ' -)"
else
  got_explicit_url="$(jq -r '((([.spec.template.spec.containers[] | select(.name == "authz-agent")] | first).env // []) | map(select(.name == "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL")) | first | .value) // "none"' <<<"${m2m_explicit}")"
  if [[ "${got_explicit_url}" == "${want_explicit_url}" ]]; then
    pass "M2M_AUTH_MODE=legacy passes explicit AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL unchanged"
  else
    fail "M2M_AUTH_MODE=legacy rendered AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL='${got_explicit_url}', expected '${want_explicit_url}'"
  fi
fi

# KUBERNETES_M2M_ENABLED is retired and ignored (R17): setting it as a boolean
# or a string succeeds and leaves M2M_AUTH_MODE at legacy.
for k8s_flag in "--set" "--set-string"; do
  if ! m2m_retired="$(decoded_deployment "${CHART_DIR}" "${k8s_flag}" KUBERNETES_M2M_ENABLED=true 2>&1)"; then
    fail "retired KUBERNETES_M2M_ENABLED (${k8s_flag}) failed render: $(head -3 <<<"${m2m_retired}" | paste -sd ' ' -)"
  elif jq -e '
      .spec.template.spec as $pod
      | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
      | (($c.env // []) | map({key: .name, value: .value}) | from_entries) as $env
      | ($env.M2M_AUTH_MODE == "legacy")
      and ((($pod.volumes // []) | map(select(.name == "client-credentials")) | length) == 1)
      and ((($pod.volumes // []) | map(select(.name == "projected-tokens")) | length) == 0)
    ' >/dev/null <<<"${m2m_retired}"; then
    pass "retired KUBERNETES_M2M_ENABLED (${k8s_flag}) is accepted and ignored, keeping M2M_AUTH_MODE=legacy"
  else
    got_m2m="$(jq -c '
      .spec.template.spec as $pod
      | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
      | {mode: (($c.env // []) | map(select(.name == "M2M_AUTH_MODE")) | first | .value),
         volumes: (($pod.volumes // []) | map(.name))}
    ' <<<"${m2m_retired}")"
    fail "retired KUBERNETES_M2M_ENABLED (${k8s_flag}) altered M2M config: got ${got_m2m}, expected mode legacy with client-credentials and no projected-tokens"
  fi
done

# The schema refuses uppercase and empty M2M_AUTH_MODE (R4), and when schema
# validation is skipped authz-agent.m2mAuthMode lowercases M2M_AUTH_MODE=K8S so
# the chart and agent agree.
for bad_mode in K8S ""; do
  if m2m_bad_schema="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set "M2M_AUTH_MODE=${bad_mode}" 2>&1)"; then
    fail "values schema accepted M2M_AUTH_MODE='${bad_mode}' instead of refusing it"
  elif [[ "${m2m_bad_schema}" == *"M2M_AUTH_MODE"* ]]; then
    pass "values schema refuses M2M_AUTH_MODE='${bad_mode}' naming the key"
  else
    fail "values schema refused M2M_AUTH_MODE='${bad_mode}' without naming it: $(head -3 <<<"${m2m_bad_schema}" | paste -sd ' ' -)"
  fi
done
if ! m2m_upper="$(decoded_deployment "${CHART_DIR}" --set M2M_AUTH_MODE=K8S --skip-schema-validation 2>&1)"; then
  fail "authz-agent.m2mAuthMode with M2M_AUTH_MODE=K8S --skip-schema-validation failed render: $(head -3 <<<"${m2m_upper}" | paste -sd ' ' -)"
elif jq -e '
    .spec.template.spec as $pod
    | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
    | (($c.env // []) | map({key: .name, value: .value}) | from_entries) as $env
    | ($env.M2M_AUTH_MODE == "k8s")
    and ((($pod.volumes // []) | map(select(.name == "projected-tokens")) | length) == 1)
  ' >/dev/null <<<"${m2m_upper}"; then
  pass "authz-agent.m2mAuthMode lowercases M2M_AUTH_MODE=K8S when schema validation is skipped"
else
  got_upper="$(jq -c '
    .spec.template.spec as $pod
    | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
    | {mode: (($c.env // []) | map(select(.name == "M2M_AUTH_MODE")) | first | .value),
       volumes: (($pod.volumes // []) | map(.name))}
  ' <<<"${m2m_upper}")"
  fail "authz-agent.m2mAuthMode with M2M_AUTH_MODE=K8S rendered ${got_upper}, expected mode k8s with projected-tokens"
fi

# IDENTITY_PROVIDER_URL may be empty in k8s and hybrid (or in legacy with an
# explicit AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL) when explicit
# AUTHZ_TRUSTED_PROVIDERS are set, while legacy still refuses it when
# AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is empty (R19, R20).
for non_legacy_mode in k8s hybrid; do
  if ! err="$(decoded_deployment "${CHART_DIR}" \
    --set "M2M_AUTH_MODE=${non_legacy_mode}" \
    --set IDENTITY_PROVIDER_URL= \
    --set-json 'AUTHZ_TRUSTED_PROVIDERS=[{"id":"p","issuer":"https://idp.example/realms/a"}]' 2>&1)"; then
    fail "M2M_AUTH_MODE=${non_legacy_mode} rejected empty IDENTITY_PROVIDER_URL with explicit AUTHZ_TRUSTED_PROVIDERS: $(head -3 <<<"${err}" | paste -sd ' ' -)"
  else
    pass "M2M_AUTH_MODE=${non_legacy_mode} renders with empty IDENTITY_PROVIDER_URL when AUTHZ_TRUSTED_PROVIDERS is set"
  fi
done
if ! m2m_legacy_explicit="$(decoded_deployment "${CHART_DIR}" \
  --set M2M_AUTH_MODE=legacy \
  --set IDENTITY_PROVIDER_URL= \
  --set "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=${want_explicit_url}" \
  --set-json 'AUTHZ_TRUSTED_PROVIDERS=[{"id":"p","issuer":"https://idp.example/realms/a"}]' 2>&1)"; then
  fail "M2M_AUTH_MODE=legacy rejected empty IDENTITY_PROVIDER_URL even with explicit AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL and AUTHZ_TRUSTED_PROVIDERS: $(head -3 <<<"${m2m_legacy_explicit}" | paste -sd ' ' -)"
else
  got_legacy_explicit="$(jq -r '((([.spec.template.spec.containers[] | select(.name == "authz-agent")] | first).env // []) | map(select(.name == "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL")) | first | .value) // "none"' <<<"${m2m_legacy_explicit}")"
  if [[ "${got_legacy_explicit}" == "${want_explicit_url}" ]]; then
    pass "M2M_AUTH_MODE=legacy renders with empty IDENTITY_PROVIDER_URL when AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL and AUTHZ_TRUSTED_PROVIDERS are set"
  else
    fail "M2M_AUTH_MODE=legacy with empty IDENTITY_PROVIDER_URL and explicit token URL rendered '${got_legacy_explicit}', expected '${want_explicit_url}'"
  fi
fi
if err="$(helm template t "${CHART_DIR}" -f "${SIZING}" \
  --set M2M_AUTH_MODE=legacy \
  --set IDENTITY_PROVIDER_URL= \
  --set-json 'AUTHZ_TRUSTED_PROVIDERS=[{"id":"p","issuer":"https://idp.example/realms/a"}]' 2>&1)"; then
  fail "M2M_AUTH_MODE=legacy accepted empty IDENTITY_PROVIDER_URL without AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"
elif [[ "${err}" == *"IDENTITY_PROVIDER_URL is empty"* ]]; then
  pass "M2M_AUTH_MODE=legacy refuses empty IDENTITY_PROVIDER_URL without AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"
else
  fail "M2M_AUTH_MODE=legacy with empty IDENTITY_PROVIDER_URL failed with unexpected error: $(head -3 <<<"${err}" | paste -sd ' ' -)"
fi

# Every setting the service reads has to reach it, and the objects it reads
# them from have to be mounted.
for env_name in AUTHZ_PUBLIC_ADDR AUTHZ_HTTP_ADDR \
  AUTHZ_TRUSTED_PROVIDERS_FILE AUTHZ_JWKS_BOOTSTRAP_REQUIRED AUTHZ_PAP_CLIENT_SOURCE_URL \
  AUTHZ_PAP_CLIENT_PULL_INTERVAL AUTHZ_ENTITLEMENTS_URL; do
  if [[ "${all_manifests}" == *"name: ${env_name}"* ]]; then
    pass "the agent Pod sets ${env_name}"
  else
    fail "the agent Pod does not set ${env_name}"
  fi
done

# The chart fixes AUTHZ_HTTP_ADDR and AUTHZ_PUBLIC_ADDR to match its fixed
# container ports, probes, Service, PodMonitor, and mesh routes; setting either
# key in chart values must fail schema validation naming the key (#440).
for fixed_addr_key in AUTHZ_HTTP_ADDR AUTHZ_PUBLIC_ADDR; do
  for val in ":9999" "" "0.0.0.0:8181" "0.0.0.0:8080" "null"; do
    if err="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set "${fixed_addr_key}=${val}" 2>&1)"; then
      fail "the agent chart accepted ${fixed_addr_key}='${val}' instead of refusing it"
    elif grep -qF "invalid propertyName '${fixed_addr_key}'" <<<"${err}"; then
      pass "the agent chart refuses ${fixed_addr_key}='${val}' as an invalid propertyName"
    else
      fail "the agent chart error for ${fixed_addr_key}='${val}' did not report invalid propertyName '${fixed_addr_key}': ${err}"
    fi
  done
done

for volume in "authz-agent-trusted-providers" "authz-agent-client-credentials"; do
  if [[ "${all_manifests}" == *"${volume}"* ]]; then
    pass "the agent Pod mounts ${volume}"
  else
    fail "the agent Pod does not mount ${volume}"
  fi
done

# ADR-0106 R4, R5, R7: with SSL_SECRET set, the agent Pod mounts that Secret
# read-only and non-optional at /tmp/cert with mode 0444, sets
# CERTIFICATE_BUNDLE_<SSL_SECRET>_MD5SUM to CERTIFICATE_BUNDLE_MD5SUM, and sets
# neither SSL_CERT_FILE nor SSL_CERT_DIR. With SSL_SECRET empty, the agent Pod
# mounts a read-only emptyDir at /tmp/cert and sets no CERTIFICATE_BUNDLE_*
# variable.
if ca_doc="$(decoded_deployment "${CHART_DIR}" --set SSL_SECRET=corporate-ca --set CERTIFICATE_BUNDLE_MD5SUM=0123456789abcdef0123456789abcdef 2>&1)"; then
  ca_mount="$(jq -r '
    .spec.template.spec as $pod
    | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
    | ($c.volumeMounts // [] | map(select(.mountPath == "/tmp/cert"))) as $ms
    | ($ms | first) as $m
    | ($pod.volumes // [] | map(select(.name == ($m.name // ""))) | first) as $v
    | "count=\($ms | length) name=\($m.name // "none") type=\(if $v.secret != null then "secret" elif $v.emptyDir != null then "emptyDir" elif $v != null then "other" else "none" end) secret=\($v.secret.secretName // "none") readOnly=\($m.readOnly // false) optional=\($v.secret.optional // false) mode=\($v.secret.defaultMode // 0)"
  ' <<<"${ca_doc}")"
  if [[ "${ca_mount}" == "count=1 name=ssl-secret type=secret secret=corporate-ca readOnly=true optional=false mode=292" ]]; then
    pass "SSL_SECRET mounts the named Secret read-only, non-optional, and mode 0444 at /tmp/cert"
  else
    fail "with SSL_SECRET=corporate-ca, /tmp/cert renders '${ca_mount}', expected 'count=1 name=ssl-secret type=secret secret=corporate-ca readOnly=true optional=false mode=292'"
  fi
  ca_md5="$(jq -r '
    ([.spec.template.spec.containers[] | select(.name == "authz-agent")] | first | .env // [] | map(select(.name == "CERTIFICATE_BUNDLE_corporate-ca_MD5SUM")) | first).value // "none"
  ' <<<"${ca_doc}")"
  if [[ "${ca_md5}" == "0123456789abcdef0123456789abcdef" ]]; then
    pass "SSL_SECRET sets CERTIFICATE_BUNDLE_<SSL_SECRET>_MD5SUM to CERTIFICATE_BUNDLE_MD5SUM"
  else
    fail "with SSL_SECRET=corporate-ca, CERTIFICATE_BUNDLE_corporate-ca_MD5SUM is '${ca_md5}', expected '0123456789abcdef0123456789abcdef'"
  fi
  ca_ssl_env="$(jq -r '
    [.spec.template.spec.containers[] | .env // [] | .[] | select(.name == "SSL_CERT_FILE" or .name == "SSL_CERT_DIR") | .name] | sort | join(",")
  ' <<<"${ca_doc}")"
  if [[ -z "${ca_ssl_env}" ]]; then
    pass "with SSL_SECRET set, authz-agent sets neither SSL_CERT_FILE nor SSL_CERT_DIR"
  else
    fail "with SSL_SECRET set, authz-agent sets '${ca_ssl_env}', expected neither SSL_CERT_FILE nor SSL_CERT_DIR"
  fi
else
  fail "decoding authz-agent Deployment with SSL_SECRET set failed: ${ca_doc}"
fi

# YAML-special characters in SSL_SECRET and CERTIFICATE_BUNDLE_MD5SUM render
# intact without breaking YAML parsing, and a null CERTIFICATE_BUNDLE_MD5SUM
# renders as the empty string rather than YAML null.
special_scalar='a'\''b"c\d: #e'
if special_ca_doc="$(decoded_deployment "${CHART_DIR}" --set-json 'SSL_SECRET="a'\''b\"c\\d: #e"' --set-json 'CERTIFICATE_BUNDLE_MD5SUM="a'\''b\"c\\d: #e"' 2>&1)"; then
  if jq -e --arg want "${special_scalar}" '
    .spec.template.spec as $pod
    | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
    | ($pod.volumes // [] | map(select(.name == "ssl-secret")) | first).secret.secretName == $want
      and (($c.env // [] | map(select(.name == ("CERTIFICATE_BUNDLE_" + $want + "_MD5SUM"))) | first).value == $want)
  ' >/dev/null <<<"${special_ca_doc}"; then
    pass "SSL_SECRET and CERTIFICATE_BUNDLE_MD5SUM survive YAML-special characters intact"
  else
    got_special="$(jq -c '
      .spec.template.spec as $pod
      | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
      | {secretName: ($pod.volumes // [] | map(select(.name == "ssl-secret")) | first).secret.secretName,
         env: ($c.env // [] | map(select(.name | startswith("CERTIFICATE_BUNDLE_"))))}
    ' <<<"${special_ca_doc}")"
    fail "SSL_SECRET and CERTIFICATE_BUNDLE_MD5SUM with YAML-special characters rendered ${got_special}, expected '${special_scalar}'"
  fi
else
  fail "decoding authz-agent Deployment with YAML-special SSL_SECRET/CERTIFICATE_BUNDLE_MD5SUM failed: ${special_ca_doc}"
fi

if null_md5_doc="$(decoded_deployment "${CHART_DIR}" --set SSL_SECRET=corporate-ca --set CERTIFICATE_BUNDLE_MD5SUM=null 2>&1)"; then
  null_md5_got="$(jq -r '
    ([.spec.template.spec.containers[] | select(.name == "authz-agent")] | first | .env // [] | map(select(.name == "CERTIFICATE_BUNDLE_corporate-ca_MD5SUM")) | first) as $e
    | "\($e.value | type)=\($e.value)"
  ' <<<"${null_md5_doc}")"
  if [[ "${null_md5_got}" == "string=" ]]; then
    pass "with CERTIFICATE_BUNDLE_MD5SUM=null, CERTIFICATE_BUNDLE_<SSL_SECRET>_MD5SUM renders as empty string"
  else
    fail "with CERTIFICATE_BUNDLE_MD5SUM=null, CERTIFICATE_BUNDLE_corporate-ca_MD5SUM rendered '${null_md5_got}', expected 'string='"
  fi
else
  fail "decoding authz-agent Deployment with CERTIFICATE_BUNDLE_MD5SUM=null failed: ${null_md5_doc}"
fi

if default_ca_doc="$(decoded_deployment "${CHART_DIR}" 2>&1)"; then
  default_ca_mount="$(jq -r '
    .spec.template.spec as $pod
    | ([$pod.containers[] | select(.name == "authz-agent")] | first) as $c
    | ($c.volumeMounts // [] | map(select(.mountPath == "/tmp/cert"))) as $ms
    | ($ms | first) as $m
    | ($pod.volumes // [] | map(select(.name == ($m.name // ""))) | first) as $v
    | "count=\($ms | length) type=\(if $v.emptyDir != null then "emptyDir" elif $v.secret != null then "secret" elif $v != null then "other" else "none" end) readOnly=\($m.readOnly // false)"
  ' <<<"${default_ca_doc}")"
  if [[ "${default_ca_mount}" == "count=1 type=emptyDir readOnly=true" ]]; then
    pass "with SSL_SECRET empty, authz-agent mounts a read-only emptyDir at /tmp/cert"
  else
    fail "with SSL_SECRET empty, /tmp/cert renders '${default_ca_mount}', expected 'count=1 type=emptyDir readOnly=true'"
  fi
  default_md5_vars="$(jq -r '
    [.spec.template.spec.containers[] | .env // [] | .[] | select(.name | test("^CERTIFICATE_BUNDLE_")) | .name] | sort | join(",")
  ' <<<"${default_ca_doc}")"
  if [[ -z "${default_md5_vars}" ]]; then
    pass "with SSL_SECRET empty, authz-agent sets no CERTIFICATE_BUNDLE_*_MD5SUM variable"
  else
    fail "with SSL_SECRET empty, authz-agent sets '${default_md5_vars}', expected no CERTIFICATE_BUNDLE_* variable"
  fi
else
  fail "decoding default authz-agent Deployment failed: ${default_ca_doc}"
fi

# Every gateway route ends on the public port and reaches it under the path the
# caller sent: a gateway publishes nothing on the internal port.
mesh="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set MESH_ROUTES_ENABLED=true --show-only templates/mesh-routes.yaml 2>&1 || true)"
mesh_endpoints="$(grep -oE 'endpoint: "[^"]*"' <<<"${mesh}" | sort -u | paste -sd, - || true)"
if [[ "${mesh_endpoints}" == 'endpoint: "http://authz-agent:8080"' && "${mesh}" != *"prefixRewrite"* ]]; then
  pass "every mesh route ends on the agent's public port 8080, with no path rewrite"
else
  fail "the mesh routes render the endpoints ${mesh_endpoints}$([[ "${mesh}" == *"prefixRewrite"* ]] && echo ' and a prefixRewrite'), expected endpoint: \"http://authz-agent:8080\" alone and no prefixRewrite"
fi
# The agent serves the check API and no decision route of its
# own, so no gateway registers /access/v1/authorize.
if [[ "${mesh}" != *"/access/v1/authorize"* ]]; then
  pass "no gateway registers /access/v1/authorize"
else
  fail "a gateway registers /access/v1/authorize, which the agent does not serve"
fi

# /health answers once the trusted providers are in order and /ready once every
# tenant has a snapshot too, so a Pod waiting for its policy source is held out
# of the Service instead of being restarted.
if [[ "${all_manifests}" == *"path: /ready"* && "${all_manifests}" == *"path: /health"* ]]; then
  pass "the agent Pod probes /ready for readiness and /health for liveness"
else
  fail "the agent Pod does not separate the readiness and liveness probes"
fi

# The storage limit is what stands between a long-running Pod and a full node.
if [[ "${all_manifests}" == *"ephemeral-storage:"* ]]; then
  pass "the agent Pod declares its ephemeral storage"
else
  fail "the agent Pod leaves its ephemeral storage undeclared"
fi

# subPath breaks ConfigMap and Secret propagation: the kubelet swaps the
# `..data` symlink of a directory mount and never rewrites a subPath'd file,
# so a reload-without-restart stops working the moment one appears.
sp_count=$(echo "${all_manifests}" | grep -cE "^ +subPath:" || true)
if [[ "${sp_count}" -eq 0 ]]; then
  pass "no subPath mounts in the render"
else
  fail "unexpected subPath mounts in the render: found ${sp_count}, expected none"
fi

for absent in "authz-agent-runtime" "authz-agent-policies" "openpolicyagent/opa" "authz-agent-envoy" "authz-agent-pap-client" "authz-agent-collector" "authz-agent-token-fetcher" "authz-policy-admin"; do
  if [[ "${all_manifests}" == *"${absent}"* ]]; then
    fail "the render still carries ${absent}"
  else
    pass "the render has no ${absent}"
  fi
done

# ── Sizing and the resource profiles ─────────────────────────────────────
#
# The agent container is sized by the platform's own keys, so a resource
# profile written for any other platform service fits this chart, and the
# autoscaler comes from the profile alone.

# Probed with values no profile carries: a render that ignored a key and kept
# another value would not pass.
sized="$(helm template t "${CHART_DIR}" -f "${SIZING}" \
  --set CPU_REQUEST=123m --set CPU_LIMIT=456m \
  --set MEMORY_REQUEST=111Mi --set MEMORY_LIMIT=999Mi)"
for pair in 'CPU_REQUEST:cpu: "123m"' 'CPU_LIMIT:cpu: "456m"' 'MEMORY_REQUEST:memory: "111Mi"' 'MEMORY_LIMIT:memory: "999Mi"'; do
  key="${pair%%:*}"
  line="${pair#*:}"
  if [[ "${sized}" == *"${line}"* ]]; then
    pass "${key} reaches the agent container"
  else
    fail "${key} does not reach the agent container: no \"${line}\" in the render"
  fi
done

# The autoscaler is the platform's template, rendered on every install. Turned
# off, it carries selectPolicy Disabled in both directions and the bounds 1 and
# 9999, so it never scales. Turned on, maxReplicas comes from HPA_MAX_REPLICAS,
# which has no default, so a bare HPA_ENABLED=true is refused instead of
# rendered with a field the API server rejects.
hpa_alone="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set HPA_ENABLED=true 2>&1 || true)"
if [[ "${hpa_alone}" == *"HPA_ENABLED=true requires HPA_MAX_REPLICAS"* ]]; then
  pass "HPA_ENABLED without HPA_MAX_REPLICAS is refused at render time"
else
  fail "HPA_ENABLED without HPA_MAX_REPLICAS must be refused, got: $(head -3 <<<"${hpa_alone}")"
fi

# A scaling policy renders whenever its *_VALUE is set, with periodSeconds: 0
# when *_PERIOD_SECONDS is not, and the API server rejects that whether or not
# the autoscaler is enabled.
half_policy="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set HPA_SCALING_UP_PODS_VALUE=1 2>&1 || true)"
if [[ "${half_policy}" == *"HPA_SCALING_UP_PODS_VALUE is set without HPA_SCALING_UP_PODS_PERIOD_SECONDS"* ]]; then
  pass "a scaling policy value without its period is refused at render time"
else
  fail "a scaling policy value without its period must be refused, got: $(head -3 <<<"${half_policy}")"
fi

expect_strategy() { expect_block strategy_of "$@"; }
rolling='  strategy:
    type: RollingUpdate
    rollingUpdate:'
expect_strategy "no DEPLOYMENT_STRATEGY_TYPE gives the 25% rolling update" "${rolling}
      maxSurge: 25%
      maxUnavailable: 25%"
expect_strategy "recreate gives Recreate and no rollingUpdate" '  strategy:
    type: Recreate' --set DEPLOYMENT_STRATEGY_TYPE=recreate
expect_strategy "best_effort_controlled_rollout gives no surge and 80% unavailable" "${rolling}
      maxSurge: 0
      maxUnavailable: 80%" --set DEPLOYMENT_STRATEGY_TYPE=best_effort_controlled_rollout
expect_strategy "ramped_slow_rollout gives one surge Pod and none unavailable" "${rolling}
      maxSurge: 1
      maxUnavailable: 0" --set DEPLOYMENT_STRATEGY_TYPE=ramped_slow_rollout
expect_strategy "custom_rollout without its two values gives the 25% rolling update" "${rolling}
      maxSurge: 25%
      maxUnavailable: 25%" --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout
# The two values are strings in the schema, so a bare number has to be passed
# as one.
expect_strategy "custom_rollout takes DEPLOYMENT_STRATEGY_MAXSURGE and DEPLOYMENT_STRATEGY_MAXUNAVAILABLE" "${rolling}
      maxSurge: 2
      maxUnavailable: 1" --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout \
  --set-string DEPLOYMENT_STRATEGY_MAXSURGE=2 --set-string DEPLOYMENT_STRATEGY_MAXUNAVAILABLE=1
expect_strategy "custom_rollout takes 0%" "${rolling}
      maxSurge: 2
      maxUnavailable: 0%" --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout \
  --set-string DEPLOYMENT_STRATEGY_MAXSURGE=2 --set-string DEPLOYMENT_STRATEGY_MAXUNAVAILABLE=0%
expect_strategy "custom_rollout defaults each size on its own" "${rolling}
      maxSurge: 2
      maxUnavailable: 25%" --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout --set-string DEPLOYMENT_STRATEGY_MAXSURGE=2
expect_strategy "the sizes are read under custom_rollout only" "${rolling}
      maxSurge: 25%
      maxUnavailable: 25%" --set-string DEPLOYMENT_STRATEGY_MAXSURGE=2 --set-string DEPLOYMENT_STRATEGY_MAXUNAVAILABLE=1

# The schema admits the four names and nothing else, the empty string included,
# which is why values.yaml carries no default for the type.
for bad_type in blue_green ""; do
  if helm template t "${CHART_DIR}" -f "${SIZING}" --set "DEPLOYMENT_STRATEGY_TYPE=${bad_type}" >/dev/null 2>&1; then
    fail "DEPLOYMENT_STRATEGY_TYPE '${bad_type}' must be rejected by the schema"
  else
    pass "DEPLOYMENT_STRATEGY_TYPE '${bad_type}' is rejected by the schema"
  fi
done

# ── Pod spread ───────────────────────────────────────────────────────────
#
# One constraint over CLOUD_TOPOLOGY_KEY by default; with CLOUD_TOPOLOGIES, one
# per entry, with maxSkew and whenUnsatisfiable defaulted per entry. The whole
# block is compared; the selector has to name the label the Pod template
# carries, which the SERVICE_NAME checks read back from one render as
# values.
spread_of() { deployment_of "$@" | sed -n '/^      topologySpreadConstraints:/,/^      [a-zA-Z]/p' | sed '$d'; }
expect_spread() { expect_block spread_of "$@"; }
expect_spread "no CLOUD_TOPOLOGIES spreads over CLOUD_TOPOLOGY_KEY with skew 1 and ScheduleAnyway" '      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: "kubernetes.io/hostname"
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              name: "authz-agent"'
expect_spread "CLOUD_TOPOLOGY_KEY sets the default constraint's key" '      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: "topology.kubernetes.io/zone"
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              name: "authz-agent"' --set CLOUD_TOPOLOGY_KEY=topology.kubernetes.io/zone
expect_spread "CLOUD_TOPOLOGIES gives one constraint per entry, defaulting maxSkew and whenUnsatisfiable per entry" '      topologySpreadConstraints:
        - topologyKey: "topology.kubernetes.io/zone"
          maxSkew: 2
          whenUnsatisfiable: "DoNotSchedule"
          labelSelector:
            matchLabels:
              name: "authz-agent"
        - topologyKey: "kubernetes.io/hostname"
          maxSkew: 1
          whenUnsatisfiable: "ScheduleAnyway"
          labelSelector:
            matchLabels:
              name: "authz-agent"' \
  --set-json 'CLOUD_TOPOLOGIES=[{"topologyKey":"topology.kubernetes.io/zone","maxSkew":2,"whenUnsatisfiable":"DoNotSchedule"},{"topologyKey":"kubernetes.io/hostname"}]'

# The Pod template's name label and the spread selector's, read from one
# render as values: both follow SERVICE_NAME, and a DEPLOYMENT_RESOURCE_NAME
# the deployer still passes renames neither. The whole-render check after the
# stub's section covers every other object.
for row in "agent-x:--set SERVICE_NAME=agent-x" "authz-agent:--set DEPLOYMENT_RESOURCE_NAME=authz-agent-v2"; do
  IFS=: read -r want flags <<<"${row}"
  # shellcheck disable=SC2086 # the flags are split on purpose
  doc="$(deployment_of ${flags})"
  label="$(field "$(sed -n '/^  template:/,/^    spec:/p' <<<"${doc}")" name: | tr -d "'\"")"
  selector="$(field "$(sed -n '/^      topologySpreadConstraints:/,/^      [a-zA-Z]/p' <<<"${doc}")" name: | tr -d "'\"")"
  if [[ "${label}" == "${want}" && "${selector}" == "${want}" ]]; then
    pass "the spread selector and the Pod template's name label are both ${want} (${flags})"
  else
    fail "expected the Pod template's name label and the spread selector to be ${want} (${flags}); label '${label}', selector '${selector}'"
  fi
done

if helm template t "${CHART_DIR}" -f "${SIZING}" --set CLOUD_TOPOLOGIES=kubernetes.io/hostname >/dev/null 2>&1; then
  fail "a CLOUD_TOPOLOGIES that is not a list must be rejected by the schema"
else
  pass "a CLOUD_TOPOLOGIES that is not a list is rejected by the schema"
fi

# ── The authz-policy-admin chart ─────────────────────────────────────────
#
# The access-control stub is a chart of its own. It renders the claim, the
# Deployment and the Service under the stub's own name, one Pod under Recreate
# and no autoscaler, takes the platform sizing keys, and registers its upload
# API on the mesh only where MESH_ROUTES_ENABLED.

stub_manifests="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" 2>&1 || true)"
stub_deployment="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --show-only templates/deployment.yaml 2>&1 || true)"
stub_summary="kinds=$(kinds_of "${stub_manifests}") replicas=$(field "${stub_deployment}" replicas:) strategy=$(field "${stub_deployment}" type:) route=$(grep -c 'prefix: /access/v1/simplifiedPolicies' <<<"${stub_manifests}" || true)"
if [[ "${stub_summary}" == "kinds=kind:Deployment,kind:Mesh,kind:PersistentVolumeClaim,kind:Service replicas=1 strategy=Recreate route=1" ]]; then
  pass "the stub chart renders its claim, Deployment, Service and mesh route, one Pod under Recreate (${stub_summary})"
else
  fail "the stub chart renders ${stub_summary}, expected kinds=kind:Deployment,kind:Mesh,kind:PersistentVolumeClaim,kind:Service replicas=1 strategy=Recreate route=1"
fi

for named in 'name: "authz-policy-admin"' 'name: "authz-policy-admin-data"' 'claimName: "authz-policy-admin-data"' 'endpoint: "http://authz-policy-admin:18090"'; do
  if [[ "${stub_manifests}" == *"${named}"* ]]; then
    pass "the stub chart names its objects after its own service name (${named})"
  else
    fail "the stub chart does not render ${named}"
  fi
done


stub_no_mesh_kinds="$(kinds_of "$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set MESH_ROUTES_ENABLED=false 2>&1 || true)")"
if [[ "${stub_no_mesh_kinds}" == "kind:Deployment,kind:PersistentVolumeClaim,kind:Service" ]]; then
  pass "the stub chart drops the mesh route, and only it, with MESH_ROUTES_ENABLED false"
else
  fail "the stub chart renders ${stub_no_mesh_kinds} with MESH_ROUTES_ENABLED false, expected kind:Deployment,kind:PersistentVolumeClaim,kind:Service"
fi

# Probed with values no profile carries, as for the agent.
stub_sized="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set CPU_REQUEST=123m --set CPU_LIMIT=456m --set MEMORY_REQUEST=111Mi --set MEMORY_LIMIT=999Mi \
  --set AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_REQUEST=11Mi --set AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_LIMIT=22Mi 2>&1 || true)"
for line in 'cpu: "123m"' 'cpu: "456m"' 'memory: "111Mi"' 'memory: "999Mi"' 'ephemeral-storage: "11Mi"' 'ephemeral-storage: "22Mi"'; do
  if [[ "${stub_sized}" == *"${line}"* ]]; then
    pass "the stub chart sizes its container from its keys (${line})"
  else
    fail "the stub chart does not render ${line}"
  fi
done

# The stub calls no Kubernetes API, so no token of the default ServiceAccount
# is mounted into it.
if [[ "${stub_deployment}" == *"automountServiceAccountToken: false"* ]]; then
  pass "the stub Pod mounts no service-account token"
else
  fail "the stub Pod must set automountServiceAccountToken: false"
fi

if [[ "${stub_manifests}" != *"storageClassName"* ]]; then
  pass "the stub chart renders no storageClassName while AUTHZ_POLICY_ADMIN_STORAGE_CLASS is empty"
else
  fail "the stub chart renders a storageClassName with AUTHZ_POLICY_ADMIN_STORAGE_CLASS empty: $(grep storageClassName <<<"${stub_manifests}" | tr -d ' ')"
fi
classed="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set AUTHZ_POLICY_ADMIN_STORAGE_CLASS=fast 2>&1 || true)"
if [[ "$(field "${classed}" storageClassName:)" == '"fast"' ]]; then
  pass "the stub chart renders storageClassName from AUTHZ_POLICY_ADMIN_STORAGE_CLASS"
else
  fail "expected storageClassName \"fast\" from AUTHZ_POLICY_ADMIN_STORAGE_CLASS, got '$(field "${classed}" storageClassName:)'"
fi

# ── Platform conventions shared by both charts ───────────────────────────
#
# What config-server, control-plane and dbaas-operator all do, and these two
# charts do the same way: the deployer's session id on every object and never
# on the Pod template, part-of from APPLICATION_NAME, the container named after
# the service, a seccomp profile, and a root file system read-only on
# Kubernetes only. As on dbaas-operator and ratelimit, managed-by comes from
# MANAGED_BY on every object and stays off the Pod template. Without
# DEPLOYMENT_SESSION_ID no object carries a session label.
for chart in "${CHART_DIR}" "${STUB_CHART_DIR}"; do
  name="$(basename "${chart}")"
  with_session="$(helm template t "${chart}" -f "${SIZING}" --set MESH_ROUTES_ENABLED=true --set DEPLOYMENT_SESSION_ID=s-42 2>&1 || true)"
  on_objects=$(grep -c 'deployment.netcracker.com/sessionId: "s-42"' <<<"${with_session}" || true)
  objects=$(object_count "${with_session}")
  in_pod_template=$(sed -n '/^  template:/,/^    spec:/p' <<<"$(helm template t "${chart}" -f "${SIZING}" --set DEPLOYMENT_SESSION_ID=s-42 --show-only templates/deployment.yaml 2>&1 || true)" | grep -c sessionId || true)
  if [[ "${on_objects}" -eq "${objects}" && "${in_pod_template}" -eq 0 ]]; then
    pass "${name}: the session id labels every object (${objects}) and not the Pod template"
  else
    fail "${name}: the session id labels ${on_objects} of ${objects} objects and appears ${in_pod_template} times in the Pod template"
  fi
  if [[ "$(helm template t "${chart}" -f "${SIZING}" 2>&1 || true)" != *"sessionId"* ]]; then
    pass "${name}: no session label without DEPLOYMENT_SESSION_ID"
  else
    fail "${name}: a session label renders with DEPLOYMENT_SESSION_ID empty"
  fi

  managed="$(helm template t "${chart}" -f "${SIZING}" --set MESH_ROUTES_ENABLED=true --set MANAGED_BY=mb-x 2>&1 || true)"
  managed_objects=$(grep -c 'app.kubernetes.io/managed-by: "mb-x"' <<<"${managed}" || true)
  objects=$(object_count "${managed}")
  managed_in_pod_template=$(sed -n '/^  template:/,/^    spec:/p' <<<"$(helm template t "${chart}" -f "${SIZING}" --set MANAGED_BY=mb-x --show-only templates/deployment.yaml 2>&1 || true)" | grep -c 'app.kubernetes.io/managed-by:' || true)
  if [[ "${managed_objects}" -eq "${objects}" && "${managed_in_pod_template}" -eq 0 ]]; then
    pass "${name}: managed-by follows MANAGED_BY on every object (${objects}) and is absent from the Pod template"
  else
    unmanaged="$(awk '/^---/ {if (kind && !found) print kind; kind = ""; found = 0} /^kind: / {kind = $2} /app[.]kubernetes[.]io\/managed-by: .mb-x./ {found = 1} END {if (kind && !found) print kind}' <<<"${managed}" | paste -sd, -)"
    fail "${name}: with MANAGED_BY=mb-x, managed-by is mb-x on ${managed_objects} of ${objects} objects (without it: ${unmanaged:-none}), and the Pod template carries managed-by on ${managed_in_pod_template} lines"
  fi

  deployment="$(helm template t "${chart}" -f "${SIZING}" --set APPLICATION_NAME=billing --set SERVICE_NAME=svc-x --show-only templates/deployment.yaml 2>&1 || true)"
  if [[ "${deployment}" == *'app.kubernetes.io/part-of: "billing"'* && "${deployment}" == *'        - name: "svc-x"'* ]]; then
    pass "${name}: part-of follows APPLICATION_NAME and the container is named after SERVICE_NAME"
  else
    fail "${name}: part-of or the container name does not follow the values: $(grep -E "part-of|^        - name:" <<<"${deployment}" | tr -d ' ' | sort -u | paste -sd, - || true)"
  fi

  default_deployment="$(helm template t "${chart}" -f "${SIZING}" --show-only templates/deployment.yaml 2>&1 || true)"
  # The container's securityContext is the block at ten spaces; the Pod's, at
  # six, is not read.
  container_security="$(sed -n '/^          securityContext:/,/^          [a-z]/p' <<<"${default_deployment}")"
  if [[ "${container_security}" == *"seccompProfile:"* && "${container_security}" == *"type: RuntimeDefault"* ]]; then
    pass "${name}: the container runs under the RuntimeDefault seccomp profile"
  else
    fail "${name}: no RuntimeDefault seccomp profile in the container's securityContext: $(tr -d ' ' <<<"${container_security}" | paste -sd, -)"
  fi

  # The template renders the root file system read-only on Kubernetes, and
  # writable on OpenShift or when the key is false.
  ro_summary="k8s=$(field "${default_deployment}" readOnlyRootFilesystem:) openshift=$(field "$(helm template t "${chart}" -f "${SIZING}" --set PAAS_PLATFORM=OPENSHIFT --show-only templates/deployment.yaml 2>&1 || true)" readOnlyRootFilesystem:) off=$(field "$(helm template t "${chart}" -f "${SIZING}" --set READONLY_CONTAINER_FILE_SYSTEM_ENABLED=false --show-only templates/deployment.yaml 2>&1 || true)" readOnlyRootFilesystem:)"
  if [[ "${ro_summary}" == "k8s=true openshift=false off=false" ]]; then
    pass "${name}: the root file system is read-only on Kubernetes and writable on OpenShift or when turned off"
  else
    fail "${name}: readOnlyRootFilesystem renders ${ro_summary}, expected k8s=true openshift=false off=false"
  fi

  # ADR-0106 R5 and R8: on both KUBERNETES (read-only and writable root) and
  # OPENSHIFT, both charts mount writable emptyDir volumes at every path the
  # qubership-core-base usage guide lists plus /usr/local/share/ca-certificates,
  # mount an empty read-only emptyDir at /tmp/cert by default so /tmp/cert
  # exists inside the /tmp emptyDir when the base entrypoint scans it, and set
  # neither SSL_CERT_FILE nor SSL_CERT_DIR.
  for root in read-only-on-kubernetes writable-when-turned-off writable-on-openshift; do
    case "${root}" in
      read-only-on-kubernetes) root_args=(--set PAAS_PLATFORM=KUBERNETES --set READONLY_CONTAINER_FILE_SYSTEM_ENABLED=true) ;;
      writable-when-turned-off) root_args=(--set PAAS_PLATFORM=KUBERNETES --set READONLY_CONTAINER_FILE_SYSTEM_ENABLED=false) ;;
      writable-on-openshift) root_args=(--set PAAS_PLATFORM=OPENSHIFT) ;;
      *)
        fail "${name}: the root file system ${root} has no render arguments in this case statement"
        continue
        ;;
    esac
    if ! root_doc="$(decoded_deployment "${chart}" "${root_args[@]}" 2>&1)"; then
      fail "${name}: decoding Deployment for ${root} failed: ${root_doc}"
      continue
    fi
    writable_mismatches="$(jq -r --arg cname "${name}" '
      .spec.template.spec as $pod
      | ([$pod.containers[] | select(.name == $cname)] | first) as $c
      | ["/tmp", "/etc/env", "/app/nss", "/app/ncdiag", "/etc/ssl/certs", "/usr/local/share/ca-certificates"]
      | map(. as $p
          | ($c.volumeMounts // [] | map(select(.mountPath == $p))) as $ms
          | ($ms | first) as $m
          | ($pod.volumes // [] | map(select(.name == ($m.name // ""))) | first) as $v
          | (if $v.emptyDir != null then "emptyDir" elif $v.secret != null then "secret" elif $v != null then "other" else "none" end) as $t
          | ($m.readOnly // false) as $ro
          | if (($ms | length) == 1 and $t == "emptyDir" and ($ro == false)) then empty else "\($p)=\($t)(count=\($ms | length),readOnly=\($ro))" end)
      | join(", ")
    ' <<<"${root_doc}")"
    if [[ -z "${writable_mismatches}" ]]; then
      pass "${name}: under ${root}, every R8 writable path is mounted as a writable emptyDir"
    else
      fail "${name}: under ${root}, R8 writable path mounts differ: ${writable_mismatches} (expected one writable emptyDir at each)"
    fi
    cert_mount="$(jq -r --arg cname "${name}" '
      .spec.template.spec as $pod
      | ([$pod.containers[] | select(.name == $cname)] | first) as $c
      | ($c.volumeMounts // [] | map(select(.mountPath == "/tmp/cert"))) as $ms
      | ($ms | first) as $m
      | ($pod.volumes // [] | map(select(.name == ($m.name // ""))) | first) as $v
      | "count=\($ms | length) type=\(if $v.emptyDir != null then "emptyDir" elif $v.secret != null then "secret" elif $v != null then "other" else "none" end) readOnly=\($m.readOnly // false)"
    ' <<<"${root_doc}")"
    if [[ "${cert_mount}" == "count=1 type=emptyDir readOnly=true" ]]; then
      pass "${name}: under ${root}, /tmp/cert is mounted as a read-only emptyDir by default"
    else
      fail "${name}: under ${root}, /tmp/cert renders '${cert_mount}', expected 'count=1 type=emptyDir readOnly=true'"
    fi
    ssl_cert_env="$(jq -r '
      [.spec.template.spec.containers[] | .env // [] | .[] | select(.name == "SSL_CERT_FILE" or .name == "SSL_CERT_DIR") | .name] | sort | join(",")
    ' <<<"${root_doc}")"
    if [[ -z "${ssl_cert_env}" ]]; then
      pass "${name}: under ${root}, no container sets SSL_CERT_FILE or SSL_CERT_DIR"
    else
      fail "${name}: under ${root}, a container sets '${ssl_cert_env}', expected neither SSL_CERT_FILE nor SSL_CERT_DIR"
    fi
  done
done

# A DEPLOYMENT_RESOURCE_NAME the deployer still passes renames no object of
# either chart, the routes and the monitor included. The same search finds a
# renamed SERVICE_NAME, so a silent render cannot pass for the first.
for chart in "${CHART_DIR}" "${STUB_CHART_DIR}"; do
  name="$(basename "${chart}")"
  all_on=(-f "${SIZING}" --set MESH_ROUTES_ENABLED=true --set MONITORING_ENABLED=true)
  by_resource_name="$(helm template t "${chart}" "${all_on[@]}" --set "DEPLOYMENT_RESOURCE_NAME=${name}-renamed" 2>&1 || true)"
  by_service_name="$(helm template t "${chart}" "${all_on[@]}" --set "SERVICE_NAME=${name}-renamed" 2>&1 || true)"
  if [[ "${by_resource_name}" == *"kind: Deployment"* && "${by_resource_name}" != *"${name}-renamed"* && "${by_service_name}" == *"name: \"${name}-renamed\""* ]]; then
    pass "${name}: DEPLOYMENT_RESOURCE_NAME renames no object, and SERVICE_NAME does"
  else
    fail "${name}: with DEPLOYMENT_RESOURCE_NAME=${name}-renamed the render carries: $(grep -n -- "${name}-renamed" <<<"${by_resource_name}" | head -3 | paste -sd'|' - || true); with SERVICE_NAME renamed the Deployment is $(field "${by_service_name}" name:)"
  fi
done

# The labels of each kind of object, as the platform's charts carry them: the
# Deployment the full set and the session id; its Pod template the same set
# without managed-by and the session id; every other object, the Service here,
# only name, part-of, managed-by and the session id. The version is longer than
# the 63-byte label limit and renders whole.
label_block() {
  local render="$1" start="$2" end="$3"
  sed -n "/^${start}labels:\$/,/${end}/p" <<<"${render}" | sed '1d;$d' | grep -vE '^ *#' || true
}
metadata_labels() {
  local render="$1"
  label_block "${render}" '  ' '^spec:'
}
pod_template_labels() {
  local render="$1"
  label_block "${render}" '      ' '^    spec:'
}
expect_labels() {
  local label="$1" expected="$2" got="$3"
  if [[ "${got}" == "${expected}" ]]; then
    pass "${label}"
  else
    fail "${label}: $(diff <(echo "${expected}") <(echo "${got}") || true)"
  fi
}
long_version='0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1'
labelled_args=(-f "${SIZING}" --set NAMESPACE=ns1 --set DEPLOYMENT_SESSION_ID=s-42 --set "ARTIFACT_DESCRIPTOR_VERSION=${long_version}")
agent_deployment="$(helm template t "${CHART_DIR}" "${labelled_args[@]}" --show-only templates/deployment.yaml 2>&1 || true)"
agent_service="$(helm template t "${CHART_DIR}" "${labelled_args[@]}" --show-only templates/service.yaml 2>&1 || true)"
stub_labelled="$(helm template t "${STUB_CHART_DIR}" "${labelled_args[@]}" --show-only templates/deployment.yaml 2>&1 || true)"
stub_service="$(helm template t "${STUB_CHART_DIR}" "${labelled_args[@]}" --show-only templates/service.yaml 2>&1 || true)"
expect_labels "the agent's Deployment carries the full label set and the session id" '    name: "authz-agent"
    app.kubernetes.io/name: "authz-agent"
    app.kubernetes.io/instance: "authz-agent-ns1"
    app.kubernetes.io/version: "0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1"
    app.kubernetes.io/component: '\''backend'\''
    app.kubernetes.io/part-of: "Platform-Core-Security"
    app.kubernetes.io/managed-by: "saasDeployer"
    app.kubernetes.io/technology: '\''go'\''
    deployment.netcracker.com/sessionId: "s-42"' "$(metadata_labels "${agent_deployment}")"
expect_labels "the agent's Pod template carries the full label set without managed-by and the session id" '        name: "authz-agent"
        app.kubernetes.io/name: "authz-agent"
        app.kubernetes.io/instance: "authz-agent-ns1"
        app.kubernetes.io/version: "0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1"
        app.kubernetes.io/component: '\''backend'\''
        app.kubernetes.io/part-of: "Platform-Core-Security"
        app.kubernetes.io/technology: '\''go'\''' "$(pod_template_labels "${agent_deployment}")"
expect_labels "the agent's Service carries only name, part-of, managed-by and the session id" '    app.kubernetes.io/name: "authz-agent"
    app.kubernetes.io/part-of: "Platform-Core-Security"
    app.kubernetes.io/managed-by: "saasDeployer"
    deployment.netcracker.com/sessionId: "s-42"' "$(metadata_labels "${agent_service}")"
expect_labels "the stub's Deployment carries the full label set and the session id" '    name: "authz-policy-admin"
    app.kubernetes.io/name: "authz-policy-admin"
    app.kubernetes.io/instance: "authz-policy-admin-ns1"
    app.kubernetes.io/version: "0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1"
    app.kubernetes.io/component: '\''test-double'\''
    app.kubernetes.io/part-of: "Platform-Core-Security"
    app.kubernetes.io/managed-by: "saasDeployer"
    app.kubernetes.io/technology: '\''go'\''
    deployment.netcracker.com/sessionId: "s-42"' "$(metadata_labels "${stub_labelled}")"
expect_labels "the stub's Pod template carries the full label set without managed-by and the session id" '        name: "authz-policy-admin"
        app.kubernetes.io/name: "authz-policy-admin"
        app.kubernetes.io/instance: "authz-policy-admin-ns1"
        app.kubernetes.io/version: "0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1"
        app.kubernetes.io/component: '\''test-double'\''
        app.kubernetes.io/part-of: "Platform-Core-Security"
        app.kubernetes.io/technology: '\''go'\''' "$(pod_template_labels "${stub_labelled}")"
expect_labels "the stub's Service carries only name, part-of, managed-by and the session id" '    app.kubernetes.io/name: "authz-policy-admin"
    app.kubernetes.io/part-of: "Platform-Core-Security"
    app.kubernetes.io/managed-by: "saasDeployer"
    deployment.netcracker.com/sessionId: "s-42"' "$(metadata_labels "${stub_service}")"

service_ports="$(helm template t "${CHART_DIR}" -f "${SIZING}" --show-only templates/service.yaml 2>&1 | grep -E '^    - name: |^      port: ' | tr -d ' ' | paste -sd, - || true)"
if [[ "${service_ports}" == "-name:web,port:8080,-name:internal,port:8181" ]]; then
  pass "the agent's Service names its ports web (8080) and internal (8181), as the container does"
else
  fail "the agent's Service ports render ${service_ports}, expected -name:web,port:8080,-name:internal,port:8181"
fi

sa_namespace="$(field "$(helm template t "${CHART_DIR}" -f "${SIZING}" --set NAMESPACE=ns-x --show-only templates/configmap.yaml 2>&1 | sed -n '/^kind: ServiceAccount/,$p' || true)" namespace:)"
if [[ "${sa_namespace}" == '"ns-x"' ]]; then
  pass "the agent's ServiceAccount names its namespace from NAMESPACE"
else
  fail "the agent's ServiceAccount renders namespace ${sa_namespace}, expected \"ns-x\""
fi

# ── PodMonitor ───────────────────────────────────────────────────────────
#
# Under MONITORING_ENABLED the agent's metrics are scraped where the service
# serves them: /prometheus on the internal port, from the Pods the Service
# selects.
monitor="$(helm template t "${CHART_DIR}" -f "${SIZING}" --show-only templates/podmonitor.yaml 2>&1 || true)"
monitor_summary="kind=$(field "${monitor}" kind:) operator=$(field "${monitor}" app.kubernetes.io/processed-by-operator:) port=$(field "${monitor}" port:) path=$(field "${monitor}" path:) interval=$(awk '$1 == "-" && $2 == "interval:" {print $3; exit}' <<<"${monitor}") selector=$(field "$(sed -n '/^  selector:/,$p' <<<"${monitor}")" name:) jobLabel=$(field "${monitor}" jobLabel:) k8s-app=$(field "${monitor}" k8s-app:)"
if [[ "${monitor_summary}" == 'kind=PodMonitor operator=victoriametrics-operator port=internal path=/prometheus interval=30s selector="authz-agent" jobLabel= k8s-app=' ]]; then
  pass "MONITORING_ENABLED renders a PodMonitor for the VictoriaMetrics operator on internal /prometheus every 30s for the agent's Pods"
else
  fail "the PodMonitor renders ${monitor_summary}, expected kind=PodMonitor operator=victoriametrics-operator port=internal path=/prometheus interval=30s selector=\"authz-agent\" jobLabel= k8s-app="
fi
if [[ "$(helm template t "${CHART_DIR}" -f "${SIZING}" --set MONITORING_ENABLED=false 2>&1 || true)" != *"kind: PodMonitor"* ]]; then
  pass "MONITORING_ENABLED false renders no PodMonitor"
else
  fail "a PodMonitor renders with MONITORING_ENABLED false"
fi

# ── Log level ────────────────────────────────────────────────────────────
#
# Both services log through the platform logger, which reads the root level
# from LOGGING_LEVEL_ROOT or, where that is unset or empty, from LOG_LEVEL.
# Without this env entry the level could only be changed by editing the
# Deployment. The agent's chart renders the level as LOG_LEVEL, the name the
# agent checks (ADR-0107 R5); the stub's chart renders LOGGING_LEVEL_ROOT.
for chart in "${CHART_DIR}" "${STUB_CHART_DIR}"; do
  name="$(basename "${chart}")"
  variable=LOGGING_LEVEL_ROOT
  if [[ "${chart}" == "${CHART_DIR}" ]]; then
    variable=LOG_LEVEL
  fi
  rendered="$(env_value_of "${chart}" "${variable}")"
  if [[ "${rendered}" == "info" ]]; then
    pass "${name} renders ${variable} info by default"
  else
    fail "${name} renders ${variable} '${rendered}', expected info"
  fi

  raised="$(env_value_of "${chart}" "${variable}" --set LOG_LEVEL=debug)"
  if [[ "${raised}" == "debug" ]]; then
    pass "${name} renders ${variable} from LOG_LEVEL"
  else
    fail "${name} renders ${variable} '${raised}' for LOG_LEVEL=debug, expected debug"
  fi

  # A level the logger does not parse leaves it at info, which reads in
  # production as a level that was set and did nothing; the schema refuses it
  # at install time instead. The agent reads a level without regard to case,
  # and an empty one as info, so its chart accepts both (ADR-0107 R1); the
  # stub's chart refuses the empty level.
  bad_levels=(verbose)
  good_levels=(INFO "")
  if [[ "${chart}" == "${STUB_CHART_DIR}" ]]; then
    bad_levels=(verbose "")
    good_levels=()
  fi
  for bad_level in "${bad_levels[@]}"; do
    if helm template t "${chart}" -f "${SIZING}" --set "LOG_LEVEL=${bad_level}" >/dev/null 2>&1; then
      fail "${name} accepted LOG_LEVEL '${bad_level}', which the logger does not parse"
    else
      pass "${name} refuses LOG_LEVEL '${bad_level}'"
    fi
  done
  for good_level in ${good_levels[@]+"${good_levels[@]}"}; do
    if helm template t "${chart}" -f "${SIZING}" --set "LOG_LEVEL=${good_level}" >/dev/null 2>&1; then
      pass "${name} accepts LOG_LEVEL '${good_level}'"
    else
      fail "${name} refused LOG_LEVEL '${good_level}', which the agent reads"
    fi
  done
done

# The agent's chart sets no variable the platform logger reads other than
# LOG_LEVEL (ADR-0107 R5). The logger reads a variable whose name, lower-cased
# with each underscore read as a dot, is log.level or begins with log.level.
# or logging.level., such as LOGGING_LEVEL_ROOT.
logger_variables="$(helm template t "${CHART_DIR}" -f "${SIZING}" \
  | awk '$1 == "-" && $2 == "name:" {
      name = $3
      gsub(/["\047]/, "", name)
      folded = tolower(name)
      gsub(/_/, ".", folded)
      if (folded == "log.level" || folded ~ /^log\.level\./ || folded ~ /^logging\.level\./) print name
    }' | sort -u | paste -sd ' ' -)"
if [[ "${logger_variables}" == "LOG_LEVEL" ]]; then
  pass "authz-agent sets LOG_LEVEL and no other variable the logger reads"
else
  fail "authz-agent sets the logger variables '${logger_variables}', expected LOG_LEVEL alone"
fi

# ── Test-stand pip-stub resources ────────────────────────────────────────
#
# An instance that sets resources gets exactly that map, an empty one included,
# and an instance that omits the key gets pipStub.resources.
TEST_STAND_CHART_DIR="${ROOT_DIR}/helm-templates/authz-test-stand"
pip_stub_resources_of() {
  helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set-json "pipStub.instances={\"stub\":$1}" \
    --show-only templates/pip-stub.yaml 2>&1 \
    | sed -n '/^          resources:/,/^          [a-zA-Z]/p' | sed -n '2,$p' | sed '/^          [a-zA-Z]/d;/^$/d' || true
}
for row in \
  'resources omitted|{"port":8090}|limits:,ephemeral-storage: 128Mi,memory: 64Mi,requests:,cpu: 50m,ephemeral-storage: 64Mi,memory: 32Mi' \
  'resources set to {}|{"port":8090,"resources":{}}|{}' \
  'only a memory limit set|{"port":8090,"resources":{"limits":{"memory":"256Mi"}}}|limits:,memory: 256Mi'; do
  IFS='|' read -r label instance want <<<"${row}"
  got="$(pip_stub_resources_of "${instance}" | sed 's/^ *//' | paste -sd, -)"
  if [[ "${got}" == "${want}" ]]; then
    pass "a test-stand pip-stub instance with ${label} renders resources ${want}"
  else
    fail "a test-stand pip-stub instance with ${label} renders resources '${got}', expected '${want}'"
  fi
done

# ── Free-text values reach the environment as set ────────────────────────
#
# A string key of either chart that the Deployment passes to the service must
# reach the environment variable exactly as set, or the render must fail
# naming the key. The keys are not listed by hand: every string key without an
# enum is rendered once with a plain marker, and the environment variables
# that then hold the marker are the ones checked. Each is rendered again with
# a value that holds a single quote, a double quote, `: `, ` #`, and a
# backslash, which ends a hand-quoted scalar, starts a comment in a bare one,
# or starts an escape in a double-quoted one.

# Prints `NAME<TAB>value` for every environment variable of a rendered
# Deployment, with the YAML quoting of the value removed.
env_pairs() {
  awk '
    $1 == "-" && $2 == "name:" { name = $3; next }
    name != "" && $1 == "value:" {
      sub(/^[^:]*value: */, ""); printf "%s\t%s\n", name, $0; name = ""; next
    }
    { name = "" }
  ' | while IFS=$'\t' read -r name raw; do
    case "${raw}" in
      \"*) value="$(jq -r . <<<"${raw}" 2>/dev/null || printf 'undecodable %s' "${raw}")" ;;
      \'*) value="${raw:1:${#raw}-2}"; value="${value//\'\'/\'}" ;;
      *) value="${raw}" ;;
    esac
    printf '%s\t%s\n' "${name}" "${value}"
  done
}

tricky_value="o'brien: \"x #y\\z"
tricky_values="$(mktemp)"
for chart in "${CHART_DIR}" "${STUB_CHART_DIR}"; do
  checked=0
  for key in $(jq -r '.properties | to_entries[] | select(.value.type == "string" and .value.enum == null) | .key' "${chart}/values.schema.json"); do
    marker="zqmarker${key//_/}zq"
    targets="$(helm template t "${chart}" -f "${SIZING}" --set-string "${key}=${marker}" --show-only templates/deployment.yaml 2>/dev/null \
      | env_pairs | awk -F'\t' -v m="${marker}" 'index($2, m) {print $1}' | paste -sd' ' - || true)"
    [[ -n "${targets}" ]] || continue
    checked=$((checked + 1))
    # A values file, not --set-string, which reads the backslash as an escape.
    jq -n --arg k "${key}" --arg v "${tricky_value}" '{($k): $v}' >"${tricky_values}"
    render="$(helm template t "${chart}" -f "${SIZING}" -f "${tricky_values}" --show-only templates/deployment.yaml 2>&1 || true)"
    if [[ "${render}" == *"at '/${key}'"* ]]; then
      pass "$(basename "${chart}"): ${key} with a quote, a colon, and a hash is refused by the schema, naming the key"
      continue
    fi
    pairs="$(env_pairs <<<"${render}")"
    for target in ${targets}; do
      got="$(awk -F'\t' -v n="${target}" '$1 == n {print $2; exit}' <<<"${pairs}")"
      if [[ "${got}" == *"${tricky_value}"* ]]; then
        pass "$(basename "${chart}"): ${key} reaches ${target} as set when it holds a quote, a colon, and a hash"
      else
        fail "$(basename "${chart}"): ${key}=${tricky_value} renders ${target} as '${got}'$(grep -m1 -o 'Error:.*' <<<"${render}" | sed 's/^/; /' || true); expected the value to hold it whole"
      fi
    done
  done
  if (( checked == 0 )); then
    fail "$(basename "${chart}"): no string key reaches the environment, so the check above checked nothing"
  fi
done

# -- Test-stand suite.envFile parsing, overrides, and guards ---------------
decoded_suite_env() {
  local d out s=0
  d="$(mktemp -d)"
  mkdir "${d}/templates"
  helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true \
    --show-only templates/suite.yaml "$@" >"${d}/render.yaml" 2>"${d}/err" || s=$?
  if [[ "${s}" -ne 0 ]]; then
    cat "${d}/err" >&2
    rm -rf "${d}"
    return "${s}"
  fi
  printf 'apiVersion: v2\nname: decoder\nversion: 0.0.0\n' >"${d}/Chart.yaml"
  cat >"${d}/templates/decoded.yaml" <<'EOF'
{{- $docs := list }}
{{- range regexSplit "(?m)^---$" (.Files.Get "render.yaml") -1 }}
{{- if trim . }}{{ $docs = append $docs (fromYaml .) }}{{ end }}
{{- end }}
{{- toJson (dict "docs" $docs) }}
EOF
  out="$(helm template d "${d}" 2>"${d}/err")" || s=$?
  if [[ "${s}" -ne 0 ]]; then
    cat "${d}/err" >&2
    rm -rf "${d}"
    return "${s}"
  fi
  rm -rf "${d}"
  if ! printf '%s\n' "${out##*$'\n'}" | jq -e 'all(.docs[]; has("Error") | not)' >/dev/null; then
    printf 'YAML decode failed for suite.yaml\n' >&2
    return 1
  fi
  printf '%s\n' "${out##*$'\n'}" \
    | jq -c '[.docs[] | select(.kind == "Job") | .spec.template.spec.containers[0].env[] | {key: .name, value: .value}] | from_entries'
}

suite_env_fixture="$(mktemp)"
cat >"${suite_env_fixture}" <<'EOF'
# comment line

SHARED=from-file
WITH_EQ=a=b=c
EMPTY_IN_FILE=
SPECIAL=a'b"c\d: #e
KEEP_ON_NULL=from-file
OVERRIDE_ME=old
CLEAR_ME=keep-until-cleared
EOF

if suite_env_json="$(decoded_suite_env \
  --set-file "suite.envFile=${suite_env_fixture}" \
  --set suite.env.OVERRIDE_ME=new \
  --set suite.env.CLEAR_ME= \
  --set suite.env.KEEP_ON_NULL=null \
  --set suite.env.NULL_ONLY=null \
  --set suite.env.ONLY_ENV=extra)" \
  && jq -e '
    .SHARED == "from-file" and
    .WITH_EQ == "a=b=c" and
    .EMPTY_IN_FILE == "" and
    .SPECIAL == "a'\''b\"c\\d: #e" and
    .KEEP_ON_NULL == "from-file" and
    (has("NULL_ONLY") | not) and
    .OVERRIDE_ME == "new" and
    .CLEAR_ME == "" and
    .ONLY_ENV == "extra"
  ' >/dev/null <<<"${suite_env_json}"; then
  pass "test-stand suite.envFile parses dotenv entries, preserves YAML-special values, and honors suite.env overrides"
else
  fail "test-stand suite.envFile decoded env mismatch: ${suite_env_json:-render failed}"
fi

# Negative control: omitting suite.envFile keeps suite.env intact.
if suite_env_only="$(decoded_suite_env --set suite.env.BASE_URL=https://authz-agent.example)" \
  && jq -e '. == {"BASE_URL": "https://authz-agent.example"}' >/dev/null <<<"${suite_env_only}"; then
  pass "test-stand suite renders suite.env intact when suite.envFile is omitted"
else
  fail "test-stand suite without suite.envFile decoded env mismatch: ${suite_env_only:-render failed}"
fi

# Fail guards on malformed suite.envFile lines.
if err="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true \
  --set 'suite.envFile=BADLINE' 2>&1)"; then
  fail "test-stand suite.envFile accepted a line without '=': ${err}"
elif grep -q "has no '='" <<<"${err}"; then
  pass "test-stand suite.envFile refuses a line without '='"
else
  fail "test-stand suite.envFile error for line without '=' lacked expected text: ${err}"
fi

if err="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true \
  --set 'suite.envFile==val' 2>&1)"; then
  fail "test-stand suite.envFile accepted an empty variable name: ${err}"
elif grep -q "has an empty variable name" <<<"${err}"; then
  pass "test-stand suite.envFile refuses an empty variable name"
else
  fail "test-stand suite.envFile error for empty variable name lacked expected text: ${err}"
fi
rm -f "${suite_env_fixture}"

# -- YAML-special quoting (#356, #350), integer rendering, and required stub keys (#350) --
if ! special_agent="$(decoded_all "${CHART_DIR}" \
  --set MESH_ROUTES_ENABLED=true --set MONITORING_ENABLED=true \
  --set-json 'SERVICE_NAME="a'\''b\"c\\d: #e"' \
  --set-json 'NAMESPACE="ns'\''1: #x"' \
  --set-json 'APPLICATION_NAME="app'\''1: #x"' \
  --set-json 'MANAGED_BY="mgr'\''1: #x"' \
  --set-json 'DEPLOYMENT_SESSION_ID="sid'\''1: #x"' \
  --set-json 'DEPLOYMENT_VERSION="v'\''1: #x"' \
  --set-json 'IMAGE_REPOSITORY="reg'\''1/img"' \
  --set-json 'TAG="t'\''1: #x"' \
  --set-json 'CLOUD_TOPOLOGY_KEY="zone'\''1: #x"' 2>&1)"; then
  fail "authz-agent templates failed to render YAML-special values: $(head -5 <<<"${special_agent}")"
else
  agent_mismatches="$(jq -r --arg svc 'a'\''b"c\d: #e' '
    ([.docs[] | select(.kind == "Deployment")][0]) as $dep
    | ([.docs[] | select(.kind == "Service")][0]) as $service
    | ([.docs[] | select(.kind == "ConfigMap")][0]) as $cm
    | ([.docs[] | select(.kind == "ServiceAccount")][0]) as $sa
    | ([.docs[] | select(.kind == "HorizontalPodAutoscaler")][0]) as $hpa
    | ([.docs[] | select(.kind == "PodMonitor")][0]) as $pm
    | [.docs[] | select(.kind == "Mesh")] as $meshes
    | [
        ["Deployment.metadata.name", $dep.metadata.name, $svc],
        ["Deployment.labels.part-of", $dep.metadata.labels["app.kubernetes.io/part-of"], "app'\''1: #x"],
        ["Deployment.labels.managed-by", $dep.metadata.labels["app.kubernetes.io/managed-by"], "mgr'\''1: #x"],
        ["Deployment.labels.sessionId", $dep.metadata.labels["deployment.netcracker.com/sessionId"], "sid'\''1: #x"],
        ["Container.name", $dep.spec.template.spec.containers[0].name, $svc],
        ["Container.image", $dep.spec.template.spec.containers[0].image, "reg'\''1/img:t'\''1: #x"],
        ["topologyKey", $dep.spec.template.spec.topologySpreadConstraints[0].topologyKey, "zone'\''1: #x"],
        ["Service.metadata.name", $service.metadata.name, $svc],
        ["ConfigMap.metadata.name", $cm.metadata.name, ($svc + "-trusted-providers")],
        ["ServiceAccount.metadata.namespace", $sa.metadata.namespace, "ns'\''1: #x"],
        ["HPA.scaleTargetRef.name", $hpa.spec.scaleTargetRef.name, $svc],
        ["PodMonitor.metadata.name", $pm.metadata.name, ($svc + "-pod-monitor")],
        ["Mesh.count", ($meshes | length), 3]
      ] + ($meshes | map(
        ["Mesh(" + .metadata.name + ").version", .spec.virtualServices[0].routeConfiguration.version, "v'\''1: #x"],
        ["Mesh(" + .metadata.name + ").endpoint", .spec.virtualServices[0].routeConfiguration.routes[0].destination.endpoint, ("http://" + $svc + ":8080")]
      ))
    | map(select(.[1] != .[2]) | "\(.[0]): got=\(.[1] | tojson) want=\(.[2] | tojson)")
    | join("; ")
  ' <<<"${special_agent}")"
  if [[ -z "${agent_mismatches}" ]]; then
    pass "authz-agent templates preserve apostrophes and YAML-special characters across all manifests"
  else
    fail "authz-agent YAML-special mismatches: ${agent_mismatches}"
  fi
fi

# CLOUD_TOPOLOGIES loop branch preserves YAML-special characters too.
if ! topo_doc="$(decoded_deployment "${CHART_DIR}" \
  --set-json 'CLOUD_TOPOLOGIES=[{"topologyKey":"zone'\''1: #x","maxSkew":2,"whenUnsatisfiable":"DoNotSchedule"}]' 2>&1)"; then
  fail "authz-agent CLOUD_TOPOLOGIES with YAML-special characters failed render: $(head -3 <<<"${topo_doc}" | paste -sd ' ' -)"
else
  topo_got="$(jq -c '.spec.template.spec.topologySpreadConstraints[0] | {topologyKey, maxSkew, whenUnsatisfiable}' <<<"${topo_doc}")"
  topo_want='{"topologyKey":"zone'\''1: #x","maxSkew":2,"whenUnsatisfiable":"DoNotSchedule"}'
  if [[ "${topo_got}" == "${topo_want}" ]]; then
    pass "authz-agent CLOUD_TOPOLOGIES preserves YAML-special characters and integer maxSkew"
  else
    fail "authz-agent CLOUD_TOPOLOGIES rendered ${topo_got}, expected ${topo_want}"
  fi
fi

# custom_rollout renders canonical non-negative decimal counts (0) as YAML
# integers and percentages (50%) as strings, and defaults empty strings to 25%.
if ! strategy_zero="$(decoded_deployment "${CHART_DIR}" \
  --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout \
  --set-string DEPLOYMENT_STRATEGY_MAXSURGE=0 \
  --set-string DEPLOYMENT_STRATEGY_MAXUNAVAILABLE=50% 2>&1)"; then
  fail "custom_rollout with 0 and 50% failed render: $(head -3 <<<"${strategy_zero}" | paste -sd ' ' -)"
else
  got_sz="$(jq -c '.spec.strategy.rollingUpdate | {maxSurge, maxSurgeType: (.maxSurge | type), maxUnavailable, maxUnavailableType: (.maxUnavailable | type)}' <<<"${strategy_zero}")"
  want_sz='{"maxSurge":0,"maxSurgeType":"number","maxUnavailable":"50%","maxUnavailableType":"string"}'
  if [[ "${got_sz}" == "${want_sz}" ]]; then
    pass "custom_rollout renders 0 as integer and 50% as string"
  else
    fail "custom_rollout with 0 and 50% rendered ${got_sz}, expected ${want_sz}"
  fi
fi

if ! strategy_empty="$(decoded_deployment "${CHART_DIR}" \
  --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout \
  --set-string DEPLOYMENT_STRATEGY_MAXSURGE="" \
  --set-string DEPLOYMENT_STRATEGY_MAXUNAVAILABLE="" 2>&1)"; then
  fail "custom_rollout with empty sizes failed render: $(head -3 <<<"${strategy_empty}" | paste -sd ' ' -)"
else
  got_se="$(jq -c '.spec.strategy.rollingUpdate | {maxSurge, maxUnavailable}' <<<"${strategy_empty}")"
  want_se='{"maxSurge":"25%","maxUnavailable":"25%"}'
  if [[ "${got_se}" == "${want_se}" ]]; then
    pass "custom_rollout defaults empty maxSurge and maxUnavailable strings to 25%"
  else
    fail "custom_rollout with empty sizes rendered ${got_se}, expected ${want_se}"
  fi
fi

# Under custom_rollout, invalid sizes such as leading-zero numbers, signed
# numbers, words, YAML-special text, or newlines must fail fast naming the key,
# while a count >= 2^63 renders verbatim without int64 overflow to 0.
for bad_pair in \
  'DEPLOYMENT_STRATEGY_MAXSURGE="08"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE="010"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE="+2"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE="-1"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE=" 2"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE="0x10"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE="%"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE="25%%"' \
  'DEPLOYMENT_STRATEGY_MAXUNAVAILABLE="025%"' \
  'DEPLOYMENT_STRATEGY_MAXSURGE="abc"' \
  'DEPLOYMENT_STRATEGY_MAXUNAVAILABLE="25'\''%: #x"' \
  'DEPLOYMENT_STRATEGY_MAXUNAVAILABLE="1\n2"'; do
  key="${bad_pair%%=*}"
  if err="$(helm template t "${CHART_DIR}" -f "${SIZING}" \
    --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout \
    --set-json "${bad_pair}" 2>&1)"; then
    fail "custom_rollout accepted invalid ${bad_pair}"
  elif [[ "${err}" == *"${key}"* ]]; then
    pass "custom_rollout refuses invalid ${bad_pair} naming ${key}"
  else
    fail "custom_rollout refused ${bad_pair} without naming ${key}: $(head -3 <<<"${err}" | paste -sd ' ' -)"
  fi
done

if ! large_surge="$(helm template t "${CHART_DIR}" -f "${SIZING}" \
  --set DEPLOYMENT_STRATEGY_TYPE=custom_rollout \
  --set-string DEPLOYMENT_STRATEGY_MAXSURGE=9223372036854775808 \
  --set-string DEPLOYMENT_STRATEGY_MAXUNAVAILABLE=99999999999999999999 \
  --show-only templates/deployment.yaml 2>&1)"; then
  fail "custom_rollout with large counts failed render: $(head -3 <<<"${large_surge}" | paste -sd ' ' -)"
elif [[ "${large_surge}" == *"maxSurge: 9223372036854775808"* && "${large_surge}" == *"maxUnavailable: 99999999999999999999"* ]]; then
  pass "custom_rollout renders counts >= 2^63 verbatim without int64 overflow to 0"
else
  fail "custom_rollout large counts rendered $(grep -E 'maxSurge|maxUnavailable' <<<"${large_surge}" | paste -sd ';' -)"
fi

if ! ignored_surge="$(decoded_deployment "${CHART_DIR}" --set-string DEPLOYMENT_STRATEGY_MAXSURGE=abc 2>&1)"; then
  fail "default rollout strategy rejected DEPLOYMENT_STRATEGY_MAXSURGE=abc: $(head -3 <<<"${ignored_surge}" | paste -sd ' ' -)"
elif [[ "$(jq -r '.spec.strategy.rollingUpdate.maxSurge' <<<"${ignored_surge}")" == "25%" ]]; then
  pass "without custom_rollout, DEPLOYMENT_STRATEGY_MAXSURGE=abc is ignored and maxSurge stays 25%"
else
  fail "without custom_rollout, DEPLOYMENT_STRATEGY_MAXSURGE=abc rendered $(jq -c '.spec.strategy.rollingUpdate' <<<"${ignored_surge}")"
fi

# CLOUD_TOPOLOGIES[*].maxSkew renders via toJson: 1000000 prints in decimal
# digits, while non-integer inputs (true, 2.5, "abc") stay as written for the
# API server to reject instead of being coerced by int into 1, 2, or 0.
max_skew_values="$(mktemp)"
cat > "${max_skew_values}" <<'EOF'
CLOUD_TOPOLOGIES:
  - topologyKey: topology.kubernetes.io/zone
    maxSkew: 1000000
  - topologyKey: kubernetes.io/hostname
    maxSkew: true
  - topologyKey: rack
    maxSkew: 2.5
  - topologyKey: region
    maxSkew: "abc"
EOF
if ! skew_dep="$(decoded_deployment "${CHART_DIR}" -f "${max_skew_values}" 2>&1)"; then
  rm -f "${max_skew_values}"
  fail "CLOUD_TOPOLOGIES maxSkew test failed render: $(head -3 <<<"${skew_dep}" | paste -sd ' ' -)"
else
  skew_raw="$(helm template t "${CHART_DIR}" -f "${SIZING}" -f "${max_skew_values}" --show-only templates/deployment.yaml)"
  rm -f "${max_skew_values}"
  skew_json="$(jq -c '[.spec.template.spec.topologySpreadConstraints[].maxSkew]' <<<"${skew_dep}")"
  if [[ "${skew_raw}" == *"maxSkew: 1000000"* && "${skew_json}" == '[1000000,true,2.5,"abc"]' ]]; then
    pass "CLOUD_TOPOLOGIES maxSkew renders 1000000 in decimal digits and preserves non-integers without int coercion"
  else
    fail "CLOUD_TOPOLOGIES maxSkew rendered ${skew_json} (raw: $(grep maxSkew <<<"${skew_raw}" | paste -sd ';' -))"
  fi
fi

# Enabled HPA with neither HPA_MIN_REPLICAS nor REPLICAS set omits minReplicas
# (so Kubernetes defaults to 1) instead of rendering 0, and integers >= 1000000
# render in decimal digits rather than scientific notation.
if ! hpa_bounds="$(decoded_all "${CHART_DIR}" --show-only templates/horizontalpodautoscaler.yaml \
  --set HPA_ENABLED=true \
  --set-json 'HPA_MAX_REPLICAS=5' \
  --set-json 'HPA_SCALING_UP_STABILIZATION_WINDOW_SECONDS=1000000' 2>&1)"; then
  fail "HPA with unset minReplicas and 1000000 window failed render: $(head -3 <<<"${hpa_bounds}" | paste -sd ' ' -)"
else
  hpa_raw="$(helm template t "${CHART_DIR}" -f "${SIZING}" --show-only templates/horizontalpodautoscaler.yaml \
    --set HPA_ENABLED=true --set-json 'HPA_MAX_REPLICAS=5' --set-json 'HPA_SCALING_UP_STABILIZATION_WINDOW_SECONDS=1000000')"
  got_hpa="$(jq -c '.docs[0].spec | {hasMin: has("minReplicas"), maxReplicas, window: .behavior.scaleUp.stabilizationWindowSeconds}' <<<"${hpa_bounds}")"
  want_hpa='{"hasMin":false,"maxReplicas":5,"window":1000000}'
  if [[ "${got_hpa}" == "${want_hpa}" && "${hpa_raw}" == *"stabilizationWindowSeconds: 1000000"* ]]; then
    pass "enabled HPA omits unset minReplicas and renders 1000000 in decimal digits"
  else
    fail "HPA bounds rendered ${got_hpa} (raw window: $(grep stabilizationWindowSeconds <<<"${hpa_raw}" | head -1 | tr -d ' ')), expected ${want_hpa}"
  fi
fi

if ! special_stub="$(decoded_all "${STUB_CHART_DIR}" \
  --set MESH_ROUTES_ENABLED=true \
  --set-json 'SERVICE_NAME="stub'\''1: #x"' \
  --set-json 'AUTHZ_POLICY_ADMIN_DATA_DIR="/var/lib/o'\''k\"c\\d: #e"' \
  --set-json 'AUTHZ_POLICY_ADMIN_STORAGE_CLASS="sc'\''1: #x"' 2>&1)"; then
  fail "authz-policy-admin templates failed to render YAML-special values: $(head -5 <<<"${special_stub}")"
else
  stub_mismatches="$(jq -r --arg dir '/var/lib/o'\''k"c\d: #e' '
    ([.docs[] | select(.kind == "Deployment")][0]) as $dep
    | ([.docs[] | select(.kind == "PersistentVolumeClaim")][0]) as $pvc
    | ([.docs[] | select(.kind == "Mesh")][0]) as $mesh
    | ($dep.spec.template.spec.containers[0]) as $c
    | [
        ["env.AUTHZ_POLICY_ADMIN_DATA_DIR", (($c.env | map(select(.name == "AUTHZ_POLICY_ADMIN_DATA_DIR")) | first).value), $dir],
        ["volumeMount.data.mountPath", (($c.volumeMounts | map(select(.name == "data")) | first).mountPath), $dir],
        ["PVC.metadata.name", $pvc.metadata.name, "stub'\''1: #x-data"],
        ["PVC.spec.storageClassName", $pvc.spec.storageClassName, "sc'\''1: #x"],
        ["Mesh.endpoint", $mesh.spec.virtualServices[0].routeConfiguration.routes[0].destination.endpoint, "http://stub'\''1: #x:18090"]
      ]
    | map(select(.[1] != .[2]) | "\(.[0]): got=\(.[1] | tojson) want=\(.[2] | tojson)")
    | join("; ")
  ' <<<"${special_stub}")"
  if [[ -z "${stub_mismatches}" ]]; then
    pass "authz-policy-admin templates preserve apostrophes and YAML-special characters in data dir, names, and routes"
  else
    fail "authz-policy-admin YAML-special mismatches: ${stub_mismatches}"
  fi
fi

# A newline in SERVICE_NAME must not break YAML comments in authz-policy-admin.
if ! nl_stub="$(decoded_all "${STUB_CHART_DIR}" --set-json 'SERVICE_NAME="svc\ninjected: true"' 2>&1)"; then
  fail "authz-policy-admin failed to render SERVICE_NAME with a newline: $(head -3 <<<"${nl_stub}" | paste -sd ' ' -)"
else
  pass "authz-policy-admin renders SERVICE_NAME with a newline without breaking YAML comments"
fi

# Required authz-policy-admin keys must fail schema validation when removed with
# null or given a value of the wrong JSON type (#350), while false remains valid
# for AUTHZ_POLICY_ADMIN_STORAGE_RETAIN.
for required_key in \
  AUTHZ_POLICY_ADMIN_DATA_DIR \
  AUTHZ_POLICY_ADMIN_STORAGE_SIZE \
  AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_REQUEST \
  AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_LIMIT \
  AUTHZ_POLICY_ADMIN_STORAGE_RETAIN; do
  if err="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set "${required_key}=null" 2>&1)"; then
    fail "authz-policy-admin accepted ${required_key}=null instead of refusing it"
  elif [[ "${err}" == *"${required_key}"* ]]; then
    pass "authz-policy-admin refuses ${required_key}=null and names it"
  else
    fail "authz-policy-admin refused ${required_key}=null without naming it: $(head -3 <<<"${err}" | paste -sd ' ' -)"
  fi
done

for empty_key in \
  AUTHZ_POLICY_ADMIN_DATA_DIR \
  AUTHZ_POLICY_ADMIN_STORAGE_SIZE \
  AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_REQUEST \
  AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_LIMIT; do
  if err="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set-string "${empty_key}=" 2>&1)"; then
    fail "authz-policy-admin accepted empty ${empty_key} instead of refusing it"
  elif [[ "${err}" == *"${empty_key}"* ]]; then
    pass "authz-policy-admin refuses empty ${empty_key} and names it"
  else
    fail "authz-policy-admin refused empty ${empty_key} without naming it: $(head -3 <<<"${err}" | paste -sd ' ' -)"
  fi
done

if ! int_ephem="$(decoded_all "${STUB_CHART_DIR}" \
  --set-json 'AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_REQUEST=1024' \
  --set-json 'AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_LIMIT=2048' 2>&1)"; then
  fail "authz-policy-admin rejected integer ephemeral storage values: $(head -3 <<<"${int_ephem}" | paste -sd ' ' -)"
else
  got_ephem="$(jq -c '([.docs[] | select(.kind == "Deployment")][0].spec.template.spec.containers[0].resources) | {req: .requests["ephemeral-storage"], lim: .limits["ephemeral-storage"]}' <<<"${int_ephem}")"
  if [[ "${got_ephem}" == '{"req":"1024","lim":"2048"}' ]]; then
    pass "authz-policy-admin accepts integer ephemeral storage values under minLength schema and renders them as strings"
  else
    fail "authz-policy-admin integer ephemeral storage rendered ${got_ephem}, expected {\"req\":\"1024\",\"lim\":\"2048\"}"
  fi
fi

for bad_type_pair in \
  'AUTHZ_POLICY_ADMIN_DATA_DIR=123' \
  'AUTHZ_POLICY_ADMIN_STORAGE_SIZE=123' \
  'AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_REQUEST=true' \
  'AUTHZ_POLICY_ADMIN_EPHEMERAL_STORAGE_LIMIT=true' \
  'AUTHZ_POLICY_ADMIN_STORAGE_RETAIN="true"'; do
  key="${bad_type_pair%%=*}"
  if err="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set-json "${bad_type_pair}" 2>&1)"; then
    fail "authz-policy-admin accepted wrong JSON type ${bad_type_pair}"
  elif [[ "${err}" == *"${key}"* ]]; then
    pass "authz-policy-admin refuses wrong JSON type ${bad_type_pair} naming ${key}"
  else
    fail "authz-policy-admin refused ${bad_type_pair} without naming ${key}: $(head -3 <<<"${err}" | paste -sd ' ' -)"
  fi
done

if ! no_retain="$(decoded_all "${STUB_CHART_DIR}" --set AUTHZ_POLICY_ADMIN_STORAGE_RETAIN=false --show-only templates/persistentvolumeclaim.yaml 2>&1)"; then
  fail "authz-policy-admin refused AUTHZ_POLICY_ADMIN_STORAGE_RETAIN=false: $(head -3 <<<"${no_retain}" | paste -sd ' ' -)"
else
  got_policy="$(jq -r '.docs[0].metadata.annotations["helm.sh/resource-policy"] // "absent"' <<<"${no_retain}")"
  if [[ "${got_policy}" == "absent" ]]; then
    pass "authz-policy-admin accepts AUTHZ_POLICY_ADMIN_STORAGE_RETAIN=false and omits helm.sh/resource-policy"
  else
    fail "authz-policy-admin with AUTHZ_POLICY_ADMIN_STORAGE_RETAIN=false rendered helm.sh/resource-policy='${got_policy}', expected absent"
  fi
fi

echo
if (( failures > 0 )); then
  echo "chart render checks: ${failures} failure(s)"
  exit 1
fi

echo "chart render checks: all passed"
