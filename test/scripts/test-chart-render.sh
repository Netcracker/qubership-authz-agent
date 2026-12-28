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

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHART_DIR="${ROOT_DIR}/helm-templates/authz-agent"
STUB_CHART_DIR="${ROOT_DIR}/helm-templates/authz-policy-admin"

# The sizing comes from the resource profiles: values.yaml has none, and the
# schema of each chart requires CPU_REQUEST, CPU_LIMIT, MEMORY_REQUEST and
# MEMORY_LIMIT. Every render below therefore takes the agent's dev sizing as
# its first values file, which a profile or a --set given after it overrides.
# The profile checks and the refusal of an install without the sizing keys are
# the renders that go without it. The file also carries the DBaaS address that
# the authz-policy-admin chart needs to render its database, and that the
# agent's chart does not read.
DBAAS_ADDRESS='http://dbaas-aggregator.dbaas-ns:8080'
SIZING="$(mktemp)"
sentinel="$(mktemp)"
trap 'rm -f "${SIZING}" "${sentinel}"' EXIT
printf 'CPU_REQUEST: 350m\nCPU_LIMIT: 400m\nMEMORY_REQUEST: 364Mi\nMEMORY_LIMIT: 700Mi\nAPI_DBAAS_ADDRESS: %s\n' "${DBAAS_ADDRESS}" >"${SIZING}"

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
plain_summary="replicas=$(field "$(deployment_of)" replicas:) min=$(field "${plain_hpa}" minReplicas:) max=$(field "${plain_hpa}" maxReplicas:) target=$(field "${plain_hpa}" averageUtilization:) disabled=$(grep -c 'selectPolicy: Disabled' <<<"${plain_hpa}" || true) policies=$(grep -c 'type: P' <<<"${plain_hpa}" || true)"
if [[ "${plain_summary}" == "replicas=1 min=1 max=9999 target=85 disabled=2 policies=0" ]]; then
  pass "an install with only the sizing renders one replica and a disabled autoscaler (${plain_summary})"
else
  fail "an install with only the sizing renders ${plain_summary}, expected replicas=1 min=1 max=9999 target=85 disabled=2 policies=0"
fi
if [[ "${plain_hpa}" == *"app.kubernetes.io/part-of: 'Platform-Core-Security'"* && "${plain_hpa}" != *"sessionId"* ]]; then
  pass "the autoscaler carries the chart's part-of label and no session label by default"
else
  fail "the autoscaler's default labels are off: $(grep -E 'part-of|sessionId' <<<"${plain_hpa}" | tr -d ' ' | paste -sd, - || true)"
fi

labelled="$(hpa_of --set APPLICATION_NAME=billing --set DEPLOYMENT_SESSION_ID=s-42)"
if [[ "${labelled}" == *"app.kubernetes.io/part-of: 'billing'"* && "${labelled}" == *"deployment.netcracker.com/sessionId: 's-42'"* ]]; then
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
      selectPolicy: Max
      policies:
        - type: Pods
          value: 1
          periodSeconds: 60
    scaleDown:
      stabilizationWindowSeconds: 300
      selectPolicy: Max
      policies:
        - type: Pods
          value: 1
          periodSeconds: 60'
behavior_off="${behavior_on//selectPolicy: Max/selectPolicy: Disabled}"
printf 'MEMORY_LIMIT: 1Mi\n' >"${sentinel}"
for row in "dev:700Mi:1:1:9999:85:off" "dev-ha:700Mi:2:2:5:85:on" "prod:13Gi:2:2:5:150:on" "prod-nonha:13Gi:1:1:5:150:on"; do
  IFS=: read -r profile mem_limit replicas floor ceiling target mode <<<"${row}"
  profile_values=(-f "${sentinel}" -f "${CHART_DIR}/resource-profiles/${profile}.yaml")
  if ! rendered="$(helm template t "${CHART_DIR}" "${profile_values[@]}" 2>&1)"; then
    fail "the ${profile} profile does not render: ${rendered}"
    continue
  fi
  if [[ "${rendered}" == *"memory: '${mem_limit}'"* || "${rendered}" == *"memory: \"${mem_limit}\""* ]]; then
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

# Each of the stub's profiles validates against the schema on its own, sizes
# the container, applied over a memory limit no profile carries, and sets the
# number of Pods: two in the HA profiles. The autoscaler is the profile's, with
# the agent's bounds, windows, and policies: off in dev, on in the others. The
# target is 75% of CPU_LIMIT over CPU_REQUEST, so 150 for 100m over 50m and
# 375 for 500m over 100m.
for row in "dev:128Mi:1:1:9999:150:off" "dev-ha:128Mi:2:2:5:150:on" "prod:512Mi:2:2:5:375:on" "prod-nonha:512Mi:1:1:5:375:on"; do
  IFS=: read -r profile mem_limit replicas floor ceiling target mode <<<"${row}"
  stub_profile_values=(-f "${sentinel}" -f "${STUB_CHART_DIR}/resource-profiles/${profile}.yaml" --set "API_DBAAS_ADDRESS=${DBAAS_ADDRESS}")
  if ! rendered="$(helm template t "${STUB_CHART_DIR}" "${stub_profile_values[@]}" 2>&1)"; then
    fail "the stub's ${profile} profile does not render: $(head -3 <<<"${rendered}")"
    continue
  fi
  if [[ "${rendered}" == *"memory: '${mem_limit}'"* || "${rendered}" == *"memory: \"${mem_limit}\""* ]]; then
    pass "the stub's ${profile} profile sizes its container (memory limit ${mem_limit})"
  else
    fail "the stub's ${profile} profile does not set the memory limit ${mem_limit}; the render has: $(grep -E '^ +memory: ' <<<"${rendered}" | tr -d ' ' | paste -sd, - || true)"
  fi
  if [[ "$(field "${rendered}" replicas:)" == "${replicas}" ]]; then
    pass "the stub's ${profile} profile runs ${replicas} Pods"
  else
    fail "the stub's ${profile} profile renders replicas $(field "${rendered}" replicas:), expected ${replicas}"
  fi
  hpa="$(helm template t "${STUB_CHART_DIR}" "${stub_profile_values[@]}" --show-only templates/horizontalpodautoscaler.yaml 2>&1 || true)"
  summary="min=$(field "${hpa}" minReplicas:) max=$(field "${hpa}" maxReplicas:) target=$(field "${hpa}" averageUtilization:)"
  if [[ "${summary}" == "min=${floor} max=${ceiling} target=${target}" ]]; then
    pass "the stub's ${profile} profile renders the autoscaler ${summary}"
  else
    fail "the stub's ${profile} profile renders the autoscaler ${summary}, expected min=${floor} max=${ceiling} target=${target}"
  fi
  if [[ "${mode}" == "on" ]]; then
    expected_behavior="${behavior_on}"
  else
    expected_behavior="${behavior_off}"
  fi
  got_behavior="$(sed -n '/^  behavior:/,$p' <<<"${hpa}")"
  if [[ "${got_behavior}" == "${expected_behavior}" ]]; then
    pass "the stub's ${profile} profile renders the scaling behavior with the autoscaler ${mode}"
  else
    fail "the stub's ${profile} profile renders another scaling behavior: $(diff <(echo "${expected_behavior}") <(echo "${got_behavior}") || true)"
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
  echo "${rendered}" | grep -cE "^        - name: '?(authz-agent|envoy|opa|pap-client|collector|token-fetcher)'?$" || true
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
  if [[ "${default_image}" == "'${repository}:'" || "${default_image}" == "\"${repository}:\"" ]]; then
    pass "${name}: the image repository defaults to ${repository}"
  else
    fail "${name}: expected the default image '${repository}:', got ${default_image}"
  fi
  got_image="$(field "$(helm template t "${chart}" -f "${SIZING}" --set IMAGE_REPOSITORY=reg/img --set TAG=1.2.3 --show-only templates/deployment.yaml 2>&1 || true)" image:)"
  if [[ "${got_image}" == "'reg/img:1.2.3'" || "${got_image}" == "\"reg/img:1.2.3\"" ]]; then
    pass "${name}: the image is IMAGE_REPOSITORY:TAG"
  else
    fail "${name}: expected image 'reg/img:1.2.3', got ${got_image}"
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

for volume in "authz-agent-trusted-providers" "authz-agent-client-credentials"; do
  if [[ "${all_manifests}" == *"${volume}"* ]]; then
    pass "the agent Pod mounts ${volume}"
  else
    fail "the agent Pod does not mount ${volume}"
  fi
done

# Every gateway route ends on the public port and reaches it under the path the
# caller sent: a gateway publishes nothing on the internal port.
mesh="$(helm template t "${CHART_DIR}" -f "${SIZING}" --set MESH_ROUTES_ENABLED=true --show-only templates/mesh-routes.yaml 2>&1 || true)"
mesh_endpoints="$(grep -oE "endpoint: '[^']*'" <<<"${mesh}" | sort -u | paste -sd, - || true)"
if [[ "${mesh_endpoints}" == "endpoint: 'http://authz-agent:8080'" && "${mesh}" != *"prefixRewrite"* ]]; then
  pass "every mesh route ends on the agent's public port 8080, with no path rewrite"
else
  fail "the mesh routes render the endpoints ${mesh_endpoints}$([[ "${mesh}" == *"prefixRewrite"* ]] && echo ' and a prefixRewrite'), expected endpoint: 'http://authz-agent:8080' alone and no prefixRewrite"
fi
# The agent serves the check API and no decision route of its
# own, so no gateway registers /access/v1/authorize.
if [[ "${mesh}" != *"/access/v1/authorize"* ]]; then
  pass "no gateway registers /access/v1/authorize"
else
  fail "a gateway registers /access/v1/authorize, which the agent does not serve"
fi

# /health answers once the trusted providers are in order and /ready once the
# policies have loaded too, so a Pod waiting for its policy source is held out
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
for pair in "CPU_REQUEST:cpu: '123m'" "CPU_LIMIT:cpu: '456m'" "MEMORY_REQUEST:memory: '111Mi'" "MEMORY_LIMIT:memory: '999Mi'"; do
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

# A scaling policy renders whenever its *_VALUE is set, with periodSeconds
# empty when *_PERIOD_SECONDS is not, and the API server rejects that whether
# or not the autoscaler is enabled.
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
          topologyKey: kubernetes.io/hostname
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              name: "authz-agent"'
expect_spread "CLOUD_TOPOLOGY_KEY sets the default constraint's key" '      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: topology.kubernetes.io/zone
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              name: "authz-agent"' --set CLOUD_TOPOLOGY_KEY=topology.kubernetes.io/zone
expect_spread "CLOUD_TOPOLOGIES gives one constraint per entry, defaulting maxSkew and whenUnsatisfiable per entry" '      topologySpreadConstraints:
        - topologyKey: topology.kubernetes.io/zone
          maxSkew: 2
          whenUnsatisfiable: DoNotSchedule
          labelSelector:
            matchLabels:
              name: "authz-agent"
        - topologyKey: kubernetes.io/hostname
          maxSkew: 1
          whenUnsatisfiable: ScheduleAnyway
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
# authz-policy-admin is a chart of its own. It renders the Deployment and the
# Service under the stub's own name, the DBaaS objects of its database,
# REPLICAS Pods under RollingUpdate, and the platform's autoscaler, takes the
# platform sizing keys, and registers its upload API on the mesh only where
# MESH_ROUTES_ENABLED.

stub_manifests="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" 2>&1 || true)"
stub_deployment="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --show-only templates/deployment.yaml 2>&1 || true)"
stub_summary="kinds=$(kinds_of "${stub_manifests}") replicas=$(field "${stub_deployment}" replicas:) strategy=$(field "${stub_deployment}" type:) route=$(grep -c 'prefix: /access/v1/simplifiedPolicies' <<<"${stub_manifests}" || true)"
stub_expected="kinds=kind:ConfigMap,kind:DatabaseSecretClaim,kind:Deployment,kind:HorizontalPodAutoscaler,kind:InternalDatabase,kind:Mesh,kind:Service,kind:ServiceAccount replicas=1 strategy=RollingUpdate route=1"
if [[ "${stub_summary}" == "${stub_expected}" ]]; then
  pass "the stub chart renders its database, providers ConfigMap, ServiceAccount, Deployment, autoscaler, Service and mesh route, one Pod under RollingUpdate (${stub_summary})"
else
  fail "the stub chart renders ${stub_summary}, expected ${stub_expected}"
fi
# REPLICAS 0 stops the stub. Without REPLICAS it runs one Pod, which the
# stub_summary check of the default render covers.
for row in "3:3" "0:0"; do
  IFS=: read -r value replicas <<<"${row}"
  got="$(field "$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set "REPLICAS=${value}" --show-only templates/deployment.yaml 2>&1 || true)" replicas:)"
  if [[ "${got}" == "${replicas}" ]]; then
    pass "the stub chart renders replicas ${replicas} for REPLICAS=${value}"
  else
    fail "the stub chart renders replicas '${got}' for REPLICAS=${value}, expected ${replicas}"
  fi
done

for named in "name: [\"']authz-policy-admin[\"']" "name: [\"']authz-policy-admin-providers[\"']" "name: [\"']authz-policy-admin-postgresql-service-db[\"']" "name: [\"']authz-policy-admin-postgresql-service-default-claim[\"']" "secretName: [\"']authz-policy-admin-postgresql-service-default-credentials[\"']" "endpoint: [\"']http://authz-policy-admin:18090[\"']"; do
  if grep -qE "${named}" <<<"${stub_manifests}"; then
    pass "the stub chart names its objects after its own service name (${named})"
  else
    fail "the stub chart does not render ${named}"
  fi
done


stub_no_mesh_kinds="$(kinds_of "$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set MESH_ROUTES_ENABLED=false 2>&1 || true)")"
if [[ "${stub_no_mesh_kinds}" == "kind:ConfigMap,kind:DatabaseSecretClaim,kind:Deployment,kind:HorizontalPodAutoscaler,kind:InternalDatabase,kind:Service,kind:ServiceAccount" ]]; then
  pass "the stub chart drops the mesh route, and only it, with MESH_ROUTES_ENABLED false"
else
  fail "the stub chart renders ${stub_no_mesh_kinds} with MESH_ROUTES_ENABLED false, expected kind:ConfigMap,kind:DatabaseSecretClaim,kind:Deployment,kind:HorizontalPodAutoscaler,kind:InternalDatabase,kind:Service,kind:ServiceAccount"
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

# The stub's autoscaler is the agent's template with the stub's names. With
# only the sizing it is disabled: bounds 1 and 9999, selectPolicy Disabled in
# both directions, no policy, the scale-up window 0 and the scale-down window
# 300, and the target 75% of the 400m limit over the 350m request.
stub_hpa_of() { helm template t "${STUB_CHART_DIR}" -f "${SIZING}" "$@" --show-only templates/horizontalpodautoscaler.yaml 2>&1 || true; }
# The two stabilization windows of an autoscaler, scale-up first.
windows_of() {
  local hpa="$1"
  grep 'stabilizationWindowSeconds:' <<<"${hpa}" | awk '{print $2}' | paste -sd/ - || true
}
stub_plain_hpa="$(stub_hpa_of)"
stub_plain="min=$(field "${stub_plain_hpa}" minReplicas:) max=$(field "${stub_plain_hpa}" maxReplicas:) target=$(field "${stub_plain_hpa}" averageUtilization:) windows=$(windows_of "${stub_plain_hpa}") disabled=$(grep -c 'selectPolicy: Disabled' <<<"${stub_plain_hpa}" || true) policies=$(grep -c 'type: P' <<<"${stub_plain_hpa}" || true)"
if [[ "${stub_plain}" == "min=1 max=9999 target=85 windows=0/300 disabled=2 policies=0" ]]; then
  pass "the stub chart with only the sizing renders a disabled autoscaler (${stub_plain})"
else
  fail "the stub chart with only the sizing renders the autoscaler ${stub_plain}, expected min=1 max=9999 target=85 windows=0/300 disabled=2 policies=0"
fi
if [[ "${stub_plain_hpa}" == *"name: 'authz-policy-admin'"*"app.kubernetes.io/part-of: 'Platform-Core-Security'"*"kind: Deployment"*"name: 'authz-policy-admin'"* && "${stub_plain_hpa}" != *"sessionId"* ]]; then
  pass "the stub's autoscaler is named after the stub, carries the chart's part-of label and no session label, and scales the stub's Deployment"
else
  fail "the stub's autoscaler names or labels are off: $(grep -E "name:|part-of|sessionId|kind: Deployment" <<<"${stub_plain_hpa}" | tr -d ' ' | paste -sd, - || true)"
fi
stub_labelled="$(stub_hpa_of --set APPLICATION_NAME=billing --set DEPLOYMENT_SESSION_ID=s-42)"
if [[ "${stub_labelled}" == *"app.kubernetes.io/part-of: 'billing'"* && "${stub_labelled}" == *"deployment.netcracker.com/sessionId: 's-42'"* ]]; then
  pass "the stub's autoscaler takes part-of from APPLICATION_NAME and the session label from DEPLOYMENT_SESSION_ID"
else
  fail "the stub's autoscaler labels do not follow APPLICATION_NAME and DEPLOYMENT_SESSION_ID: $(grep -E 'part-of|sessionId' <<<"${stub_labelled}" | tr -d ' ' | paste -sd, - || true)"
fi

# minReplicas is HPA_MIN_REPLICAS and falls back to REPLICAS where nothing
# sets it, and an explicit scale-down window of 0 renders 0, not the 300 that
# applies when the key is absent.
stub_enabled_hpa="$(stub_hpa_of --set HPA_ENABLED=true --set HPA_MAX_REPLICAS=5 --set REPLICAS=3 --set HPA_SCALING_DOWN_STABILIZATION_WINDOW_SECONDS=0)"
stub_enabled="min=$(field "${stub_enabled_hpa}" minReplicas:) max=$(field "${stub_enabled_hpa}" maxReplicas:) windows=$(windows_of "${stub_enabled_hpa}")"
if [[ "${stub_enabled}" == "min=3 max=5 windows=0/0" ]]; then
  pass "an enabled stub autoscaler without HPA_MIN_REPLICAS takes its floor from REPLICAS, and a scale-down window of 0 renders 0"
else
  fail "the enabled stub autoscaler renders ${stub_enabled}, expected min=3 max=5 windows=0/0"
fi
got="$(field "$(stub_hpa_of --set HPA_ENABLED=true --set HPA_MAX_REPLICAS=5 --set REPLICAS=3 --set HPA_MIN_REPLICAS=4)" minReplicas:)"
if [[ "${got}" == "4" ]]; then
  pass "an enabled stub autoscaler takes its floor from HPA_MIN_REPLICAS over REPLICAS"
else
  fail "the enabled stub autoscaler renders minReplicas '${got}' for HPA_MIN_REPLICAS 4 and REPLICAS 3, expected 4"
fi

# The target is a share of CPU_LIMIT converted into a share of CPU_REQUEST,
# with both written in cores or in millicores: 75 of 1 core over 350m is 214,
# whether the core count is a string, as a profile writes "1", or a number;
# 75 of 400m over 0.5 cores is 60, and over .5 cores, the same quantity
# without its leading zero, also 60.
for row in "--set-string CPU_LIMIT=1:214" "--set CPU_LIMIT=1:214" "--set-string CPU_REQUEST=0.5:60" "--set-string CPU_REQUEST=.5:60"; do
  IFS=: read -r flag target <<<"${row}"
  read -r -a cpu_flags <<<"${flag}"
  got="$(field "$(stub_hpa_of "${cpu_flags[@]}")" averageUtilization:)"
  if [[ "${got}" == "${target}" ]]; then
    pass "the stub's autoscaler converts the target for ${flag} (${target})"
  else
    fail "the stub's autoscaler renders the target '${got}' for ${flag}, expected ${target}"
  fi
done

# A CPU request of 0 is valid for the Pod, so the stub renders it with the
# autoscaler off, and the target then renders unconverted, as 75. With the
# autoscaler on, the target has no request to be a share of, and the render
# stops. The full chart is rendered, so the check also shows that the refusal
# comes before any other template reads the values. 0, 0m, and 0.0 are the
# forms of 0 that the conversion reads.
for request in "--set CPU_REQUEST=0" "--set-string CPU_REQUEST=0m" "--set-string CPU_REQUEST=0.0"; do
  read -r -a request_flags <<<"${request}"
  got="$(field "$(stub_hpa_of "${request_flags[@]}")" averageUtilization:)"
  if [[ "${got}" == "75" ]]; then
    pass "the stub chart renders ${request#--set* } with the autoscaler off and the target 75"
  else
    fail "the stub chart renders the target '${got}' for ${request#--set* } with the autoscaler off, expected 75"
  fi
  if zero_on="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" "${request_flags[@]}" --set HPA_ENABLED=true --set HPA_MAX_REPLICAS=5 2>&1)"; then
    fail "the stub chart must refuse ${request#--set* } with HPA_ENABLED=true, and it rendered"
  elif [[ "${zero_on}" == *"HPA_ENABLED=true requires CPU_REQUEST above 0"* ]]; then
    pass "the stub chart refuses ${request#--set* } with HPA_ENABLED=true"
  else
    fail "the stub chart refuses ${request#--set* } with HPA_ENABLED=true for another reason: $(head -3 <<<"${zero_on}")"
  fi
done

# The conversion reads only cores and millicores, and a quantity in another
# unit would convert to 0. Such a value stops the render, with the autoscaler
# off, and the message names the key and the value.
for pair in "CPU_REQUEST:100000u" "CPU_LIMIT:500000u"; do
  key="${pair%%:*}"
  value="${pair#*:}"
  if other_unit="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set-string "${key}=${value}" 2>&1)"; then
    fail "the stub chart must refuse ${key}=${value}, and it rendered"
  elif [[ "${other_unit}" == *"${key} is ${value}: the HorizontalPodAutoscaler reads CPU only in cores"* ]]; then
    pass "the stub chart refuses ${key}=${value} and names the units it reads"
  else
    fail "the stub chart refuses ${key}=${value} for another reason: $(head -3 <<<"${other_unit}")"
  fi
done

# The agent's two refusals hold for the stub too: maxReplicas has no default,
# so a bare HPA_ENABLED=true is refused, and a policy value without its period
# is refused with the autoscaler off.
for row in "HPA_ENABLED=true:HPA_ENABLED=true requires HPA_MAX_REPLICAS" "HPA_SCALING_DOWN_PERCENT_VALUE=10:HPA_SCALING_DOWN_PERCENT_VALUE is set without HPA_SCALING_DOWN_PERCENT_PERIOD_SECONDS"; do
  setting="${row%%:*}"
  message="${row#*:}"
  if refused="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set "${setting}" 2>&1)"; then
    fail "the stub chart must refuse ${setting} alone, and it rendered"
  elif [[ "${refused}" == *"${message}"* ]]; then
    pass "the stub chart refuses ${setting} alone"
  else
    fail "the stub chart refuses ${setting} alone for another reason: $(head -3 <<<"${refused}")"
  fi
done

# The stub's schema entries for REPLICAS and the HPA_* keys are copies of the
# agent's, so that the platform deployer reads the same entry in both charts.
schema_diff="$(jq -n --slurpfile agent "${CHART_DIR}/values.schema.json" --slurpfile stub "${STUB_CHART_DIR}/values.schema.json" '
  [$agent[0].properties | keys[] | select(startswith("HPA_") or . == "REPLICAS")] as $keys
  | [$keys[] | select($agent[0].properties[.] != $stub[0].properties[.])] + (if ($keys | length) == 17 then [] else ["\($keys | length) keys in the agent"] end)
  | join(",")' -r)"
if [[ -z "${schema_diff}" ]]; then
  pass "the stub's schema entries for REPLICAS and the 16 HPA_* keys equal the agent's"
else
  fail "the stub's schema entries differ from the agent's: ${schema_diff}"
fi

# The platform logger reads LOGGING_LEVEL_ROOT before LOG_LEVEL. If the chart
# set LOGGING_LEVEL_ROOT, the stub would log at that level and ignore the
# LOG_LEVEL it checks at start.
if [[ "${stub_deployment}" != *"LOGGING_LEVEL_ROOT"* ]]; then
  pass "the stub chart renders no LOGGING_LEVEL_ROOT"
else
  fail "the stub chart renders LOGGING_LEVEL_ROOT, which overrides the LOG_LEVEL it passes"
fi

# The probes go to the internal port: /health answers while the process
# serves, and /ready once it can take requests.
stub_probes="$(grep -A3 -E '^ +(startup|readiness|liveness)Probe:' <<<"${stub_deployment}" | grep -E 'Probe:|path:|port:' | tr -d " '\"" | paste -sd ' ' -)"
if [[ "${stub_probes}" == "startupProbe: path:/health port:internal readinessProbe: path:/ready port:internal livenessProbe: path:/health port:internal" ]]; then
  pass "the stub Pod probes /health for startup and liveness and /ready for readiness on its internal port"
else
  fail "the stub Pod probes render ${stub_probes}, expected startup and liveness on /health and readiness on /ready, all on port internal"
fi
if [[ "${stub_deployment}" == *"name: internal"*"containerPort: 8181"* ]]; then
  pass "the stub container names its port 8181 internal"
else
  fail "the stub container does not declare containerPort 8181 named internal"
fi
# The public port cannot take 8181 as well; the stub refuses it at start, and
# the schema refuses it at install. Helm's error names the key and the failed
# "not" keyword of its schema, not the value.
if same_port="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set AUTHZ_POLICY_ADMIN_PORT=8181 2>&1)"; then
  fail "the stub chart must refuse AUTHZ_POLICY_ADMIN_PORT 8181, the internal port, and it rendered"
elif [[ "${same_port}" == *"AUTHZ_POLICY_ADMIN_PORT"*"not"* ]]; then
  pass "the stub chart refuses AUTHZ_POLICY_ADMIN_PORT 8181, the internal port"
else
  fail "the stub chart refuses AUTHZ_POLICY_ADMIN_PORT 8181 for another reason than its not-8181 rule: $(head -3 <<<"${same_port}")"
fi

# Kubernetes passes the address of the Service authz-policy-admin as
# AUTHZ_POLICY_ADMIN_PORT=tcp://..., which the stub refuses at start.
if [[ "${stub_deployment}" == *"enableServiceLinks: false"* ]]; then
  pass "the stub Pod gets no Service variables"
else
  fail "the stub Pod must set enableServiceLinks: false"
fi

# The stub calls no Kubernetes API, so no token of the default ServiceAccount
# is mounted into it.
if [[ "${stub_deployment}" == *"automountServiceAccountToken: false"* ]]; then
  pass "the stub Pod mounts no service-account token"
else
  fail "the stub Pod must set automountServiceAccountToken: false"
fi

# ── The default tenant of authz-policy-admin (authz-agent-ADR-0111 R5) ───
#
# The chart passes AUTHZ_DEFAULT_TENANT as it is set, empty by default, and the
# stub then takes the tenant named default; null leaves the variable out. The
# schema refuses at install a name that the stub would refuse at start for a
# control character or for more than 128 characters. A name of at most 128
# characters and more than 128 bytes, such as 65 Cyrillic letters, passes the
# schema and stops the stub at start: a schema counts characters, not bytes.

# The number of entries named AUTHZ_DEFAULT_TENANT in the env of the stub's
# Deployment rendered with the values files and flags given, or Helm's error
# where the render fails, so that a refused render never counts as none.
stub_tenant_entries() {
  local rendered
  if ! rendered="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" "$@" \
    --show-only templates/deployment.yaml 2>&1)"; then
    echo "Helm refused the render: $(head -3 <<<"${rendered}" | paste -sd ' ' -)"
    return
  fi
  grep -c -- '- name: AUTHZ_DEFAULT_TENANT$' <<<"${rendered}" || true
}
tenant_values="$(mktemp)"
entries="$(stub_tenant_entries)"
if [[ "${entries}" == "1" && "$(env_value_of "${STUB_CHART_DIR}" AUTHZ_DEFAULT_TENANT)" == "" ]]; then
  pass "the stub chart passes AUTHZ_DEFAULT_TENANT empty by default"
else
  fail "by default the stub chart must render one AUTHZ_DEFAULT_TENANT entry, empty; entries: ${entries}, value: '$(env_value_of "${STUB_CHART_DIR}" AUTHZ_DEFAULT_TENANT)'"
fi
# The second name is the Cyrillic word for tenant, written as its UTF-8 bytes.
# With AUTHZ_TENANT_MANAGER_URL empty, UTF-8 names up to 128 bytes pass; when
# AUTHZ_TENANT_MANAGER_URL is non-empty, non-ASCII names are refused at render.
for name in acme "$(printf '\321\202\320\265\320\275\320\260\320\275\321\202')" "$(printf 'a%.0s' {1..128})"; do
  got="$(env_value_of "${STUB_CHART_DIR}" AUTHZ_DEFAULT_TENANT --set AUTHZ_TENANT_MANAGER_URL= --set-string "AUTHZ_DEFAULT_TENANT=${name}")"
  if [[ "${got}" == "${name}" ]]; then
    pass "the stub chart passes AUTHZ_DEFAULT_TENANT=${name:0:16} as it is set with translation disabled"
  else
    fail "the stub chart renders AUTHZ_DEFAULT_TENANT=${name:0:16} as '${got}' with translation disabled"
  fi
done
if cyrillic_tm="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set-string "AUTHZ_DEFAULT_TENANT=$(printf '\321\202\320\265\320\275\320\260\320\275\321\202')" 2>&1)"; then
  fail "the stub chart must refuse Cyrillic AUTHZ_DEFAULT_TENANT when AUTHZ_TENANT_MANAGER_URL is non-empty"
elif [[ "${cyrillic_tm}" == *"AUTHZ_DEFAULT_TENANT"* ]]; then
  pass "the stub chart refuses Cyrillic AUTHZ_DEFAULT_TENANT when AUTHZ_TENANT_MANAGER_URL is non-empty"
else
  fail "the stub chart refused Cyrillic AUTHZ_DEFAULT_TENANT for another reason: $(head -3 <<<"${cyrillic_tm}")"
fi
printf 'AUTHZ_DEFAULT_TENANT: null\n' >"${tenant_values}"
entries="$(stub_tenant_entries -f "${tenant_values}")"
if [[ "${entries}" == "0" ]]; then
  pass "the stub chart leaves AUTHZ_DEFAULT_TENANT out when it is null"
else
  fail "with AUTHZ_DEFAULT_TENANT null the stub chart must render no entry for it, or the stub would take the string null as the tenant; entries: ${entries}"
fi
# Each row: a YAML value of AUTHZ_DEFAULT_TENANT, a label, and the part of
# Helm's error that names the failed keyword of the schema.
while IFS='|' read -r value label keyword; do
  printf 'AUTHZ_DEFAULT_TENANT: %s\n' "${value}" >"${tenant_values}"
  if refused="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" -f "${tenant_values}" 2>&1)"; then
    fail "the stub chart must refuse AUTHZ_DEFAULT_TENANT ${label}, and it rendered"
  elif [[ "${refused}" == *"/AUTHZ_DEFAULT_TENANT'"*"${keyword}"* ]]; then
    pass "the stub chart refuses AUTHZ_DEFAULT_TENANT ${label}"
  else
    fail "the stub chart refuses AUTHZ_DEFAULT_TENANT ${label} for another reason: $(head -3 <<<"${refused}")"
  fi
done <<EOF
"ac\nme"|with a line break|does not match pattern
"ac\u0085me"|with the control character U+0085|does not match pattern
5|that is a number|string
"$(printf 'a%.0s' {1..129})"|of 129 characters|maxLength
EOF
rm -f "${tenant_values}"

# ── The database of authz-policy-admin (authz-agent-ADR-0109 R2, R3) ─────
#
# The stub keeps its state in the PostgreSQL database that the DBaaS client
# finds through a Secret mounted under /etc/secrets/dbaas-secrets: by default
# the Secret the chart's DatabaseSecretClaim asks the DBaaS Operator for, or an
# existing one that AUTHZ_POLICY_ADMIN_DATABASE_SECRET names, in which case no
# DBaaS object renders. No volume claim renders in either case.

# The section of a render between the line that matches $2 and the next line
# indented no deeper than it.
block_of() {
  local render="$1" start="$2"
  awk -v start="${start}" '
    found && match($0, /^ */) && RLENGTH <= depth && $0 !~ /^ *$/ {exit}
    found {print}
    !found && $0 ~ start {found = 1; match($0, /^ */); depth = RLENGTH; print}
  ' <<<"${render}"
}
# The Secret and the file mode of the volume named database, its mount, and
# the two MICROSERVICE_ variables of a Deployment, joined into one
# comma-separated line without spaces and quotes. A part the render lacks, or
# a render that failed, gives a shorter line rather than
# ending the run.
database_wiring_of() {
  local deployment="$1"
  {
    block_of "${deployment}" '^        - name: database$' | grep -E 'secretName:|defaultMode:' || true
    block_of "${deployment}" '^            - name: database$' | grep -E 'mountPath:|readOnly:' || true
    block_of "${deployment}" '^            - name: MICROSERVICE_NAME$' | grep 'value:' || true
    block_of "${deployment}" '^            - name: MICROSERVICE_NAMESPACE$' | grep 'fieldPath:' || true
  } | tr -d " '\"" | paste -sd, -
}

# The claim asks for the Secret the Pod mounts, with mode 0444 (292), since the
# Pod sets no fsGroup and the files belong to root. Both DBaaS objects carry
# the classifier the DBaaS client looks the Secret up by: the service name in
# MICROSERVICE_NAME, and the namespace of the release, which is the Pod's, in
# MICROSERVICE_NAMESPACE. Each object goes to the DBaaS Operator in the
# namespace of API_DBAAS_ADDRESS.
dbaas_render="$(helm template t "${STUB_CHART_DIR}" -n ns1 -f "${SIZING}" --set SERVICE_NAME=svc-x 2>&1 || true)"
dbaas_wiring="$(database_wiring_of "$(helm template t "${STUB_CHART_DIR}" -n ns1 -f "${SIZING}" --set SERVICE_NAME=svc-x --show-only templates/deployment.yaml 2>&1 || true)")"
expected_wiring="secretName:svc-x-postgresql-service-default-credentials,defaultMode:292,mountPath:/etc/secrets/dbaas-secrets/svc-x-postgresql-service-default-credentials,readOnly:true,value:svc-x,fieldPath:metadata.namespace"
if [[ "${dbaas_wiring}" == "${expected_wiring}" ]]; then
  pass "the stub Pod mounts the claimed Secret readable by all under /etc/secrets/dbaas-secrets and names its service and namespace to the DBaaS client"
else
  fail "the stub Pod renders ${dbaas_wiring}, expected ${expected_wiring}"
fi
for kind in InternalDatabase DatabaseSecretClaim; do
  object="$(awk -v kind="kind: ${kind}" '/^---/ {if (keep) exit; buf = ""; next} {buf = buf $0 "\n"} $0 == kind {keep = 1} END {if (keep) printf "%s", buf}' <<<"${dbaas_render}")"
  spec="$(grep -E '^ +(operatorNamespace|microserviceName|namespace|scope|type|userRole|secretName):|^  name:|app.kubernetes.io/name:' <<<"${object}" | tr -d " '\"" | paste -sd, - || true)"
  case "${kind}" in
    InternalDatabase) expected="name:svc-x-postgresql-service-db,app.kubernetes.io/name:svc-x,operatorNamespace:dbaas-ns,microserviceName:svc-x,namespace:ns1,scope:service,type:postgresql" ;;
    DatabaseSecretClaim) expected="name:svc-x-postgresql-service-default-claim,app.kubernetes.io/name:svc-x,operatorNamespace:dbaas-ns,microserviceName:svc-x,namespace:ns1,scope:service,type:postgresql,secretName:svc-x-postgresql-service-default-credentials" ;;
    *)
      fail "the DBaaS check has no expected spec for ${kind}"
      continue
      ;;
  esac
  if [[ "${spec}" == "${expected}" ]]; then
    pass "the stub's ${kind} asks the DBaaS Operator of API_DBAAS_ADDRESS for the service database of the release"
  else
    fail "the stub's ${kind} renders ${spec}, expected ${expected}"
  fi
done

# With an existing Secret named, the Pod mounts it and no DBaaS object
# renders, whether the deployer passes a DBaaS address, as it does on the
# platform, or none.
expected_existing="secretName:pg-x,defaultMode:292,mountPath:/etc/secrets/dbaas-secrets/pg-x,readOnly:true,value:authz-policy-admin,fieldPath:metadata.namespace"
for address in kept cleared; do
  address_value="${DBAAS_ADDRESS}"
  [[ "${address}" == cleared ]] && address_value=""
  existing="$(helm template t "${STUB_CHART_DIR}" -n ns1 -f "${SIZING}" --set "API_DBAAS_ADDRESS=${address_value}" --set AUTHZ_POLICY_ADMIN_DATABASE_SECRET=pg-x 2>&1 || true)"
  if [[ "${address}" == kept ]]; then existing_kept="${existing}"; else existing_cleared="${existing}"; fi
  existing_wiring="$(database_wiring_of "$(helm template t "${STUB_CHART_DIR}" -n ns1 -f "${SIZING}" --set "API_DBAAS_ADDRESS=${address_value}" --set AUTHZ_POLICY_ADMIN_DATABASE_SECRET=pg-x --show-only templates/deployment.yaml 2>&1 || true)")"
  if [[ "$(kinds_of "${existing}")" == "kind:ConfigMap,kind:Deployment,kind:HorizontalPodAutoscaler,kind:Mesh,kind:Service,kind:ServiceAccount" && "${existing_wiring}" == "${expected_existing}" ]]; then
    pass "with AUTHZ_POLICY_ADMIN_DATABASE_SECRET the stub mounts that Secret readable by all and renders no DBaaS object (DBaaS address ${address})"
  else
    fail "with AUTHZ_POLICY_ADMIN_DATABASE_SECRET=pg-x and the DBaaS address ${address} the stub renders kinds '$(kinds_of "${existing}")' and '${existing_wiring}', expected kind:ConfigMap,kind:Deployment,kind:HorizontalPodAutoscaler,kind:Mesh,kind:Service,kind:ServiceAccount and ${expected_existing}; the render begins: $(head -2 <<<"${existing}" | paste -sd ' ' -)"
  fi
done

# With neither, the render stops and names both ways to give the stub its
# database, rather than installing a Pod that waits for a Secret nobody writes.
if no_database="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set API_DBAAS_ADDRESS= 2>&1)"; then
  fail "the stub chart must refuse an install with neither API_DBAAS_ADDRESS nor AUTHZ_POLICY_ADMIN_DATABASE_SECRET, and it rendered"
elif [[ "${no_database}" == *"API_DBAAS_ADDRESS is empty and AUTHZ_POLICY_ADMIN_DATABASE_SECRET is not set"* ]]; then
  pass "the stub chart refuses an install without a database and names both values that give it one"
else
  fail "the stub chart refuses an install without a database for another reason: $(head -3 <<<"${no_database}")"
fi

# An address whose host names no namespace stops the render too, rather than
# sending the DBaaS objects to an operator in a namespace the chart guessed.
if no_namespace="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set API_DBAAS_ADDRESS=http://dbaas-aggregator:8080 2>&1)"; then
  fail "the stub chart must refuse an API_DBAAS_ADDRESS whose host names no namespace, and it rendered"
elif [[ "${no_namespace}" == *"names no namespace"* ]]; then
  pass "the stub chart refuses an API_DBAAS_ADDRESS whose host names no namespace"
else
  fail "the stub chart refuses http://dbaas-aggregator:8080 for another reason: $(head -3 <<<"${no_namespace}")"
fi

# The store is the database: no volume claim, storage class, or data
# directory renders, with either source of the Secret.
for render_name in default kept cleared; do
  render="${stub_manifests}"
  [[ "${render_name}" == kept ]] && render="${existing_kept}"
  [[ "${render_name}" == cleared ]] && render="${existing_cleared}"
  leftovers="$(grep -E 'PersistentVolumeClaim|persistentVolumeClaim|storageClassName|AUTHZ_POLICY_ADMIN_DATA_DIR' <<<"${render}" | tr -d ' ' | paste -sd, - || true)"
  if [[ -z "${leftovers}" ]]; then
    pass "the stub chart renders no volume claim and no data directory (render: ${render_name})"
  else
    fail "the stub chart renders ${leftovers} (render: ${render_name})"
  fi
done

# ── Authentication, providers, CA trust, and M2M wiring (ADR-0111) ───────
if [[ "${stub_deployment}" == *'serviceAccountName: "authz-policy-admin"'* && "${stub_deployment}" == *'checksum/providers:'* ]]; then
  pass "authz-policy-admin Deployment sets serviceAccountName and checksum/providers annotation"
else
  fail "authz-policy-admin Deployment missing serviceAccountName or checksum/providers annotation"
fi
checksum_default="$(field "${stub_deployment}" 'checksum/providers:')"
checksum_override="$(field "$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set AUTHZ_PROVIDERS_KUBERNETES_ISSUER=https://custom.issuer --show-only templates/deployment.yaml 2>&1 || true)" 'checksum/providers:')"
if [[ -n "${checksum_default}" && "${checksum_default}" != "${checksum_override}" ]]; then
  pass "checksum/providers changes when a provider value changes"
else
  fail "checksum/providers did not change (${checksum_default} vs ${checksum_override})"
fi

# /tmp/cert with kube-root-ca.crt renders on both KUBERNETES and OPENSHIFT;
# SSL_SECRET adds a required secret source and CERTIFICATE_BUNDLE_<SSL_SECRET>_MD5SUM.
for plat in KUBERNETES OPENSHIFT; do
  ca_dep="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set PAAS_PLATFORM="${plat}" --set SSL_SECRET=defaultsslcertificate --set CERTIFICATE_BUNDLE_MD5SUM=abc123 --show-only templates/deployment.yaml 2>&1 || true)"
  if [[ "${ca_dep}" == *'CERTIFICATE_BUNDLE_defaultsslcertificate_MD5SUM'* && "${ca_dep}" == *'value: "abc123"'* ]] && awk '
    function check_mount() {
      if (in_mount && mp == "/tmp/cert" && mname == "ca-certificates" && mro) mount_ok=1
      in_mount=0; mname=""; mp=""; mro=0
    }
    /^      volumes:/ { check_mount(); in_vm=0; section="vols"; next }
    /^      containers:/ { check_mount(); in_vm=0; section="cont"; next }
    section=="vols" && /^        - name: / {
      vname=$3; gsub(/"/, "", vname)
      in_ca = (vname == "ca-certificates")
      src_idx=0; in_secret=0; in_cm=0
      next
    }
    section=="vols" && in_ca && /^            defaultMode: 292$/ {
      ca_mode_ok=1; next
    }
    section=="vols" && in_ca && /^              - secret:/ {
      src_idx++; sec_idx=src_idx; in_secret=1; in_cm=0; next
    }
    section=="vols" && in_ca && /^              - configMap:/ {
      src_idx++; cm_idx=src_idx; in_cm=1; in_secret=0; next
    }
    section=="vols" && in_ca && in_secret && /^                  name: / {
      val=$2; gsub(/"/, "", val)
      if (val == "defaultsslcertificate") sec_name_ok=1
      next
    }
    section=="vols" && in_ca && in_secret && /^                  optional: true$/ {
      sec_opt_true=1; next
    }
    section=="vols" && in_ca && in_cm && /^                  name: / {
      val=$2; gsub(/"/, "", val)
      if (val == "kube-root-ca.crt") cm_name_ok=1
      next
    }
    section=="vols" && in_ca && in_cm && /^                  optional: true$/ {
      cm_opt_true=1; next
    }
    section=="vols" && in_ca && in_cm && /^                    - key: ca\.crt$/ { cm_key_ok=1; next }
    section=="vols" && in_ca && in_cm && /^                      path: kube-root-ca\.crt$/ { cm_path_ok=1; next }
    section=="cont" && /^          volumeMounts:/ { check_mount(); in_vm=1; next }
    section=="cont" && in_vm && !/^            / { check_mount(); in_vm=0; next }
    section=="cont" && in_vm && /^            - name: / { check_mount(); in_mount=1; mname=$3; gsub(/"/, "", mname); next }
    section=="cont" && in_mount && /^              readOnly: true$/ { mro=1; next }
    section=="cont" && in_mount && /^              mountPath: / { mp=$2; gsub(/"/, "", mp); next }
    END {
      check_mount()
      ok = (mount_ok && ca_mode_ok && sec_name_ok && !sec_opt_true && cm_name_ok && !cm_opt_true && cm_key_ok && cm_path_ok && sec_idx == 1 && cm_idx == 2)
      exit (ok ? 0 : 1)
    }
  ' <<<"${ca_dep}"; then
    pass "authz-policy-admin mounts /tmp/cert with SSL_SECRET and kube-root-ca.crt on ${plat}"
  else
    fail "authz-policy-admin CA trust mount or env missing on ${plat}"
  fi
done
for wpath in /tmp /etc/env /app/nss /app/ncdiag /etc/ssl/certs /usr/local/share/ca-certificates; do
  if awk -v target="${wpath}" '
    function check_mount() {
      if (in_mount && mp == target && !mro && emptydir[mname]) found=1
      in_mount=0; mname=""; mp=""; mro=0
    }
    /^      volumes:/ { check_mount(); in_vm=0; section="vols"; next }
    /^      containers:/ { check_mount(); in_vm=0; section="cont"; next }
    section=="vols" && /^        - name: / { vname=$3; gsub(/"/, "", vname); next }
    section=="vols" && /^          emptyDir:/ { emptydir[vname]=1; next }
    section=="cont" && /^          volumeMounts:/ { check_mount(); in_vm=1; next }
    section=="cont" && in_vm && !/^            / { check_mount(); in_vm=0; next }
    section=="cont" && in_vm && /^            - name: / { check_mount(); in_mount=1; mname=$3; gsub(/"/, "", mname); next }
    section=="cont" && in_mount && /^              readOnly: true$/ { mro=1; next }
    section=="cont" && in_mount && /^              mountPath: / { mp=$2; gsub(/"/, "", mp); next }
    END { check_mount(); exit (found ? 0 : 1) }
  ' <<<"${stub_deployment}"; then
    pass "authz-policy-admin mounts writable emptyDir at ${wpath}"
  else
    fail "authz-policy-admin missing writable emptyDir mount at ${wpath}"
  fi
done

# Conditional M2M mounts and env vars.
tm_disabled_dep="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set AUTHZ_TENANT_MANAGER_URL= --show-only templates/deployment.yaml 2>&1 || true)"
if [[ "${tm_disabled_dep}" != *"M2M_AUTH_MODE"* && "${tm_disabled_dep}" != *"client-credentials"* && "${tm_disabled_dep}" != *"netcracker/token"* ]]; then
  pass "with AUTHZ_TENANT_MANAGER_URL empty, authz-policy-admin omits M2M_AUTH_MODE and outbound M2M mounts"
else
  fail "with AUTHZ_TENANT_MANAGER_URL empty, authz-policy-admin still rendered M2M_AUTH_MODE or outbound M2M mounts"
fi
tm_k8s_dep="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set M2M_AUTH_MODE=k8s --show-only templates/deployment.yaml 2>&1 || true)"
if [[ "${tm_k8s_dep}" == *'path: netcracker/token'* && "${tm_k8s_dep}" == *'path: apiserver/token'* && "${tm_k8s_dep}" != *"client-credentials"* ]]; then
  pass "with M2M_AUTH_MODE=k8s, authz-policy-admin projects both apiserver/token and netcracker/token and omits client-credentials"
else
  fail "with M2M_AUTH_MODE=k8s, authz-policy-admin projected token mounts are off"
fi
roles_dep="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --set AUTHZ_TENANT_ADMIN_ROLE=ROLE_CUSTOM_ADMIN --set-json 'AUTHZ_POLICY_MANAGER_ROLES="ROLE_PM1,ROLE_PM2"' --show-only templates/deployment.yaml 2>&1 || true)"
if [[ "${roles_dep}" == *'value: "ROLE_CUSTOM_ADMIN"'* && "${roles_dep}" == *'value: "ROLE_PM1,ROLE_PM2"'* ]]; then
  pass "authz-policy-admin passes AUTHZ_TENANT_ADMIN_ROLE and AUTHZ_POLICY_MANAGER_ROLES"
else
  fail "authz-policy-admin did not render configured access role env vars"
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
  on_objects=$(grep -cE "deployment\.netcracker\.com/sessionId: [\"']s-42[\"']" <<<"${with_session}" || true)
  objects=$(object_count "${with_session}")
  in_pod_template=$(sed -n '/^  template:/,/^    spec:/p' <<<"$(helm template t "${chart}" -f "${SIZING}" --set DEPLOYMENT_SESSION_ID=s-42 --show-only templates/deployment.yaml 2>&1 || true)" | grep -c sessionId || true)
  if [[ "${on_objects}" -eq "${objects}" && "${in_pod_template}" -eq 0 ]]; then
    pass "${name}: the session id labels every object (${objects}) and not the Pod template"
  else
    fail "${name}: the session id labels ${on_objects} of ${objects} objects and appears ${in_pod_template} times in the Pod template"
  fi
  if [[ "${name}" == "authz-policy-admin" ]]; then
    chk_a="$(helm template t "${chart}" -f "${SIZING}" --set DEPLOYMENT_SESSION_ID=s-1 --set MANAGED_BY=mb-1 --show-only templates/deployment.yaml 2>&1 | grep 'checksum/providers:' || true)"
    chk_b="$(helm template t "${chart}" -f "${SIZING}" --set DEPLOYMENT_SESSION_ID=s-2 --set MANAGED_BY=mb-2 --show-only templates/deployment.yaml 2>&1 | grep 'checksum/providers:' || true)"
    chk_c="$(helm template t "${chart}" -f "${SIZING}" --set DEPLOYMENT_SESSION_ID=s-1 --set MANAGED_BY=mb-1 --set AUTHZ_PROVIDERS_KUBERNETES_ISSUER=https://other.cluster.local --show-only templates/deployment.yaml 2>&1 | grep 'checksum/providers:' || true)"
    if [[ -n "${chk_a}" && "${chk_a}" == "${chk_b}" && "${chk_a}" != "${chk_c}" ]]; then
      pass "${name}: checksum/providers ignores deployment metadata and changes on provider updates"
    else
      fail "${name}: checksum/providers metadata invariance failed (a=${chk_a}, b=${chk_b}, c=${chk_c})"
    fi
  fi
  if [[ "$(helm template t "${chart}" -f "${SIZING}" 2>&1 || true)" != *"sessionId"* ]]; then
    pass "${name}: no session label without DEPLOYMENT_SESSION_ID"
  else
    fail "${name}: a session label renders with DEPLOYMENT_SESSION_ID empty"
  fi

  managed="$(helm template t "${chart}" -f "${SIZING}" --set MESH_ROUTES_ENABLED=true --set MANAGED_BY=mb-x 2>&1 || true)"
  managed_objects=$(grep -cE "app\.kubernetes\.io/managed-by: [\"']mb-x[\"']" <<<"${managed}" || true)
  objects=$(object_count "${managed}")
  managed_in_pod_template=$(sed -n '/^  template:/,/^    spec:/p' <<<"$(helm template t "${chart}" -f "${SIZING}" --set MANAGED_BY=mb-x --show-only templates/deployment.yaml 2>&1 || true)" | grep -c 'app.kubernetes.io/managed-by:' || true)
  if [[ "${managed_objects}" -eq "${objects}" && "${managed_in_pod_template}" -eq 0 ]]; then
    pass "${name}: managed-by follows MANAGED_BY on every object (${objects}) and is absent from the Pod template"
  else
    unmanaged="$(awk '/^---/ {if (kind && !found) print kind; kind = ""; found = 0} /^kind: / {kind = $2} /app[.]kubernetes[.]io\/managed-by: .mb-x./ {found = 1} END {if (kind && !found) print kind}' <<<"${managed}" | paste -sd, -)"
    fail "${name}: with MANAGED_BY=mb-x, managed-by is mb-x on ${managed_objects} of ${objects} objects (without it: ${unmanaged:-none}), and the Pod template carries managed-by on ${managed_in_pod_template} lines"
  fi

  deployment="$(helm template t "${chart}" -f "${SIZING}" --set APPLICATION_NAME=billing --set SERVICE_NAME=svc-x --show-only templates/deployment.yaml 2>&1 || true)"
  if grep -qE "app\.kubernetes\.io/part-of: [\"']billing[\"']" <<<"${deployment}" && grep -qE "^        - name: [\"']svc-x[\"']" <<<"${deployment}"; then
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
done

# A DEPLOYMENT_RESOURCE_NAME the deployer still passes renames no object of
# either chart, the routes and the monitor included. The same search finds a
# renamed SERVICE_NAME, so a silent render cannot pass for the first.
for chart in "${CHART_DIR}" "${STUB_CHART_DIR}"; do
  name="$(basename "${chart}")"
  all_on=(-f "${SIZING}" --set MESH_ROUTES_ENABLED=true --set MONITORING_ENABLED=true)
  by_resource_name="$(helm template t "${chart}" "${all_on[@]}" --set "DEPLOYMENT_RESOURCE_NAME=${name}-renamed" 2>&1 || true)"
  by_service_name="$(helm template t "${chart}" "${all_on[@]}" --set "SERVICE_NAME=${name}-renamed" 2>&1 || true)"
  if [[ "${by_resource_name}" == *"kind: Deployment"* && "${by_resource_name}" != *"${name}-renamed"* ]] && grep -qE "name: [\"']${name}-renamed[\"']" <<<"${by_service_name}"; then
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
expect_labels "the agent's Deployment carries the full label set and the session id" "    name: 'authz-agent'
    app.kubernetes.io/name: 'authz-agent'
    app.kubernetes.io/instance: 'authz-agent-ns1'
    app.kubernetes.io/version: '0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1'
    app.kubernetes.io/component: 'backend'
    app.kubernetes.io/part-of: 'Platform-Core-Security'
    app.kubernetes.io/managed-by: 'saasDeployer'
    app.kubernetes.io/technology: 'go'
    deployment.netcracker.com/sessionId: 's-42'" "$(metadata_labels "${agent_deployment}")"
expect_labels "the agent's Pod template carries the full label set without managed-by and the session id" "        name: 'authz-agent'
        app.kubernetes.io/name: 'authz-agent'
        app.kubernetes.io/instance: 'authz-agent-ns1'
        app.kubernetes.io/version: '0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1'
        app.kubernetes.io/component: 'backend'
        app.kubernetes.io/part-of: 'Platform-Core-Security'
        app.kubernetes.io/technology: 'go'" "$(pod_template_labels "${agent_deployment}")"
expect_labels "the agent's Service carries only name, part-of, managed-by and the session id" "    app.kubernetes.io/name: 'authz-agent'
    app.kubernetes.io/part-of: 'Platform-Core-Security'
    app.kubernetes.io/managed-by: 'saasDeployer'
    deployment.netcracker.com/sessionId: 's-42'" "$(metadata_labels "${agent_service}")"
expect_labels "the stub's Deployment carries the full label set and the session id" '    name: "authz-policy-admin"
    app.kubernetes.io/name: "authz-policy-admin"
    app.kubernetes.io/instance: "authz-policy-admin-ns1"
    app.kubernetes.io/version: "0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1"
    app.kubernetes.io/component: "policy-admin"
    app.kubernetes.io/part-of: "Platform-Core-Security"
    app.kubernetes.io/managed-by: "saasDeployer"
    app.kubernetes.io/technology: "go"
    deployment.netcracker.com/sessionId: "s-42"' "$(metadata_labels "${stub_labelled}")"
expect_labels "the stub's Pod template carries the full label set without managed-by and the session id" '        name: "authz-policy-admin"
        app.kubernetes.io/name: "authz-policy-admin"
        app.kubernetes.io/instance: "authz-policy-admin-ns1"
        app.kubernetes.io/version: "0.0.0-feature-a-branch-name-long-enough-to-run-past-the-label-limit-20261013.120000-1"
        app.kubernetes.io/component: "policy-admin"
        app.kubernetes.io/part-of: "Platform-Core-Security"
        app.kubernetes.io/technology: "go"' "$(pod_template_labels "${stub_labelled}")"
expect_labels "the stub's Service carries only name, part-of, managed-by and the session id" "    app.kubernetes.io/name: 'authz-policy-admin'
    app.kubernetes.io/part-of: 'Platform-Core-Security'
    app.kubernetes.io/managed-by: 'saasDeployer'
    deployment.netcracker.com/sessionId: 's-42'" "$(metadata_labels "${stub_service}")"

service_ports="$(helm template t "${CHART_DIR}" -f "${SIZING}" --show-only templates/service.yaml 2>&1 | grep -E '^    - name: |^      port: ' | tr -d ' ' | paste -sd, - || true)"
if [[ "${service_ports}" == "-name:web,port:8080,-name:internal,port:8181" ]]; then
  pass "the agent's Service names its ports web (8080) and internal (8181), as the container does"
else
  fail "the agent's Service ports render ${service_ports}, expected -name:web,port:8080,-name:internal,port:8181"
fi

sa_namespace="$(field "$(helm template t "${CHART_DIR}" -f "${SIZING}" --set NAMESPACE=ns-x --show-only templates/configmap.yaml 2>&1 | sed -n '/^kind: ServiceAccount/,$p' || true)" namespace:)"
if [[ "${sa_namespace}" == "'ns-x'" ]]; then
  pass "the agent's ServiceAccount names its namespace from NAMESPACE"
else
  fail "the agent's ServiceAccount renders namespace ${sa_namespace}, expected 'ns-x'"
fi

# ── PodMonitor ───────────────────────────────────────────────────────────
#
# Under MONITORING_ENABLED the agent's metrics are scraped where the service
# serves them: /prometheus on the internal port, from the Pods the Service
# selects.
monitor="$(helm template t "${CHART_DIR}" -f "${SIZING}" --show-only templates/podmonitor.yaml 2>&1 || true)"
monitor_summary="kind=$(field "${monitor}" kind:) operator=$(field "${monitor}" app.kubernetes.io/processed-by-operator:) port=$(field "${monitor}" port:) path=$(field "${monitor}" path:) interval=$(awk '$1 == "-" && $2 == "interval:" {print $3; exit}' <<<"${monitor}") selector=$(field "$(sed -n '/^  selector:/,$p' <<<"${monitor}")" name:) jobLabel=$(field "${monitor}" jobLabel:) k8s-app=$(field "${monitor}" k8s-app:)"
if [[ "${monitor_summary}" == "kind=PodMonitor operator=victoriametrics-operator port=internal path=/prometheus interval=30s selector='authz-agent' jobLabel= k8s-app=" ]]; then
  pass "MONITORING_ENABLED renders a PodMonitor for the VictoriaMetrics operator on internal /prometheus every 30s for the agent's Pods"
else
  fail "the PodMonitor renders ${monitor_summary}, expected kind=PodMonitor operator=victoriametrics-operator port=internal path=/prometheus interval=30s selector='authz-agent' jobLabel= k8s-app="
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
# Deployment. Both charts render the level as LOG_LEVEL, the name each service
# checks at start (ADR-0107 R5 for the agent, and start-time validation in
# authz-policy-admin).
for chart in "${CHART_DIR}" "${STUB_CHART_DIR}"; do
  name="$(basename "${chart}")"
  variable=LOG_LEVEL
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

# -- Test-stand policy-admin metrics Service and suite projectedTokens ----
stub_service_ports="$(helm template t "${STUB_CHART_DIR}" -f "${SIZING}" --show-only templates/service.yaml 2>&1 \
  | awk '
    /^  ports:[ \t]*\[/ { print "FLOW_STYLE_UNSUPPORTED"; exit }
    /^  ports:[ \t]*$/ { in_ports=1; next }
    in_ports && /^[^ ]/ { in_ports=0 }
    in_ports && /^  [a-zA-Z]/ { in_ports=0 }
    in_ports && /^  +- / {
      if (count > 0) print name "|" port "|" target
      count++; name=""; port=""; target=""
      sub(/^  +- /, "")
      if ($0 ~ /^\{/) { print "FLOW_STYLE_UNSUPPORTED"; exit }
      idx = index($0, ":")
      if (idx > 0) {
        k = substr($0, 1, idx-1); v = substr($0, idx+1)
        gsub(/^[ \t"'\'']+|[ \t"'\'']+$/, "", v)
        if (k == "name") name = v
        else if (k == "port") port = v
        else if (k == "targetPort") target = v
      }
      next
    }
    in_ports && /^    +[a-zA-Z]/ {
      sub(/^ +/, "")
      idx = index($0, ":")
      if (idx > 0) {
        k = substr($0, 1, idx-1); v = substr($0, idx+1)
        gsub(/^[ \t"'\'']+|[ \t"'\'']+$/, "", v)
        if (k == "name") name = v
        else if (k == "port") port = v
        else if (k == "targetPort") target = v
      }
      next
    }
    END { if (count > 0) print name "|" port "|" target }
  ' | paste -sd, - || true)"
if [[ "${stub_service_ports}" == "web|18090|18090" ]]; then
  pass "authz-policy-admin production Service exposes only web port 18090 -> targetPort 18090 (never 8181/internal)"
else
  fail "authz-policy-admin production Service ports render '${stub_service_ports}', expected 'web|18090|18090'"
fi

metrics_default="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test 2>&1)"
if [[ "${metrics_default}" != *"authz-policy-admin-metrics"* ]]; then
  pass "test-stand policyAdminMetrics renders nothing when disabled by default"
else
  fail "test-stand policyAdminMetrics rendered a Service when disabled by default"
fi

metrics_null="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set policyAdminMetrics=null 2>&1)"
if [[ "${metrics_null}" != *"authz-policy-admin-metrics"* ]]; then
  pass "test-stand policyAdminMetrics handles reused values with null/absent policyAdminMetrics"
else
  fail "test-stand policyAdminMetrics rendered a Service when policyAdminMetrics=null"
fi

metrics_enabled_null="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set policyAdminMetrics.enabled=null 2>&1)"
if [[ "${metrics_enabled_null}" != *"authz-policy-admin-metrics"* ]]; then
  pass "test-stand policyAdminMetrics treats null policyAdminMetrics.enabled as disabled"
else
  fail "test-stand policyAdminMetrics rendered a Service when policyAdminMetrics.enabled=null"
fi

for bad_bool in false true; do
  if err_out="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set-string "policyAdminMetrics.enabled=${bad_bool}" 2>&1)"; then
    fail "test-stand policyAdminMetrics must refuse string '${bad_bool}' for policyAdminMetrics.enabled"
  elif [[ "${err_out}" == *"policyAdminMetrics.enabled must be a boolean"* ]]; then
    pass "test-stand policyAdminMetrics refuses non-boolean string '${bad_bool}' for policyAdminMetrics.enabled"
  else
    fail "test-stand policyAdminMetrics failed for unexpected reason on '${bad_bool}': ${err_out}"
  fi
done

if err_out="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set policyAdminMetrics=true 2>&1)"; then
  fail "test-stand policyAdminMetrics must refuse non-map policyAdminMetrics"
elif [[ "${err_out}" == *"policyAdminMetrics must be a map"* ]]; then
  pass "test-stand policyAdminMetrics refuses non-map policyAdminMetrics"
else
  fail "test-stand policyAdminMetrics failed for unexpected reason on non-map: ${err_out}"
fi

extract_metrics_service_fields() {
  awk '
    /^kind: / { print "kind=" substr($0, 7); next }
    /^metadata:/ { sec="metadata"; subsec=""; next }
    /^spec:/ { sec="spec"; subsec=""; next }
    /^[^ #]/ { sec=""; subsec=""; next }
    sec=="metadata" && /^  name: / { print "metadata.name=" substr($0, 9); next }
    sec=="metadata" && /^  labels:/ { subsec="labels"; next }
    sec=="metadata" && /^  [^ ]/ { subsec=""; next }
    sec=="metadata" && subsec=="labels" && /^    app: / { print "metadata.labels.app=" substr($0, 10); next }
    sec=="metadata" && subsec=="labels" && /^    app\.kubernetes\.io\/name: / { print "metadata.labels.app.kubernetes.io/name=" substr($0, 29); next }
    sec=="spec" && /^  type: / { print "spec.type=" substr($0, 9); next }
    sec=="spec" && /^  clusterIP: / { print "spec.clusterIP=" substr($0, 14); next }
    sec=="spec" && /^  selector:/ { subsec="selector"; next }
    sec=="spec" && /^  ports:/ { subsec="ports"; next }
    sec=="spec" && /^  [^ ]/ { subsec=""; next }
    sec=="spec" && subsec=="selector" && /^    name: / { print "spec.selector.name=" substr($0, 11); next }
    sec=="spec" && subsec=="ports" && /^      port: / { print "spec.ports.port=" substr($0, 13); next }
    sec=="spec" && subsec=="ports" && /^      targetPort: / { print "spec.ports.targetPort=" substr($0, 19); next }
  ' <<<"$1"
}

assert_metrics_service_fields() {
  local label="$1"
  local rendered="$2"
  shift 2
  local fields
  fields="$(extract_metrics_service_fields "${rendered}")"
  local want
  for want in "$@"; do
    if ! grep -Fxq "${want}" <<<"${fields}"; then
      fail "${label} missing exact field '${want}'; extracted: ${fields}"
      return
    fi
  done
  pass "${label}"
}

metrics_enabled="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set policyAdminMetrics.enabled=true \
  --show-only templates/policy-admin-metrics.yaml 2>&1)"
assert_metrics_service_fields \
  "test-stand policyAdminMetrics renders headless ClusterIP Service targeting authz-policy-admin internal port 8181" \
  "${metrics_enabled}" \
  'kind=Service' \
  'metadata.name="authz-policy-admin-metrics"' \
  'metadata.labels.app="authz-policy-admin-metrics"' \
  'metadata.labels.app.kubernetes.io/name="authz-policy-admin-metrics"' \
  'spec.type=ClusterIP' \
  'spec.clusterIP=None' \
  'spec.selector.name="authz-policy-admin"' \
  'spec.ports.port=8181' \
  'spec.ports.targetPort=internal'

metrics_reused_defaults="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test \
  --set-json 'policyAdminMetrics={"enabled":true,"name":null,"targetName":null}' \
  --show-only templates/policy-admin-metrics.yaml 2>&1)"
assert_metrics_service_fields \
  "test-stand policyAdminMetrics supplies default name and targetName when absent/null under reused values" \
  "${metrics_reused_defaults}" \
  'kind=Service' \
  'metadata.name="authz-policy-admin-metrics"' \
  'spec.selector.name="authz-policy-admin"'

metrics_custom="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test \
  --set policyAdminMetrics.enabled=true --set policyAdminMetrics.name=custom-metrics \
  --set policyAdminMetrics.targetName=custom-pap \
  --show-only templates/policy-admin-metrics.yaml 2>&1)"
assert_metrics_service_fields \
  "test-stand policyAdminMetrics applies custom name and targetName overrides" \
  "${metrics_custom}" \
  'metadata.name="custom-metrics"' \
  'metadata.labels.app="custom-metrics"' \
  'metadata.labels.app.kubernetes.io/name="custom-metrics"' \
  'spec.selector.name="custom-pap"'

metrics_bool_name="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test \
  --set policyAdminMetrics.enabled=true --set-string policyAdminMetrics.name=true \
  --show-only templates/policy-admin-metrics.yaml 2>&1)"
assert_metrics_service_fields \
  "test-stand policyAdminMetrics quotes boolean-like name in Service metadata.name and labels" \
  "${metrics_bool_name}" \
  'metadata.name="true"' \
  'metadata.labels.app="true"' \
  'metadata.labels.app.kubernetes.io/name="true"'

metrics_name_63="$(printf '%63s' '' | tr ' ' a)"
metrics_name_64="$(printf '%64s' '' | tr ' ' a)"
metrics_target_63="A_1.$(printf '%58s' '' | tr ' ' b)z"
metrics_target_64="A_1.$(printf '%59s' '' | tr ' ' b)z"

metrics_boundary_min="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test \
  --set policyAdminMetrics.enabled=true --set policyAdminMetrics.name=a \
  --set-string policyAdminMetrics.targetName=1 \
  --show-only templates/policy-admin-metrics.yaml 2>&1)"
assert_metrics_service_fields \
  "test-stand policyAdminMetrics accepts 1-char RFC 1035 name and 1-char label targetName" \
  "${metrics_boundary_min}" \
  'metadata.name="a"' \
  'spec.selector.name="1"'

metrics_boundary_max="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test \
  --set policyAdminMetrics.enabled=true --set "policyAdminMetrics.name=${metrics_name_63}" \
  --set "policyAdminMetrics.targetName=${metrics_target_63}" \
  --show-only templates/policy-admin-metrics.yaml 2>&1)"
assert_metrics_service_fields \
  "test-stand policyAdminMetrics accepts 63-char RFC 1035 name and 63-char mixed-case/underscore/dot targetName" \
  "${metrics_boundary_max}" \
  "metadata.name=\"${metrics_name_63}\"" \
  "spec.selector.name=\"${metrics_target_63}\""

for bad_metrics_field in \
  'empty name|{"enabled":true,"name":""}|policyAdminMetrics.name must be a non-empty string' \
  'non-string name|{"enabled":true,"name":123}|policyAdminMetrics.name must be a non-empty string' \
  'uppercase/underscore name|{"enabled":true,"name":"Bad_Name"}|policyAdminMetrics.name must be a valid Kubernetes RFC 1035 DNS label' \
  'leading-digit name|{"enabled":true,"name":"1abc"}|policyAdminMetrics.name must be a valid Kubernetes RFC 1035 DNS label' \
  'trailing-hyphen name|{"enabled":true,"name":"bad-"}|policyAdminMetrics.name must be a valid Kubernetes RFC 1035 DNS label' \
  "64-char name|{\"enabled\":true,\"name\":\"${metrics_name_64}\"}|policyAdminMetrics.name must be a valid Kubernetes RFC 1035 DNS label" \
  'newline name|{"enabled":true,"name":"good\n"}|policyAdminMetrics.name must be a valid Kubernetes RFC 1035 DNS label' \
  'empty targetName|{"enabled":true,"targetName":""}|policyAdminMetrics.targetName must be a non-empty string' \
  'non-string targetName|{"enabled":true,"targetName":123}|policyAdminMetrics.targetName must be a non-empty string' \
  'space targetName|{"enabled":true,"targetName":"bad target"}|policyAdminMetrics.targetName must be a valid Kubernetes label value' \
  'leading-hyphen targetName|{"enabled":true,"targetName":"-bad"}|policyAdminMetrics.targetName must be a valid Kubernetes label value' \
  'trailing-hyphen targetName|{"enabled":true,"targetName":"bad-"}|policyAdminMetrics.targetName must be a valid Kubernetes label value' \
  "64-char targetName|{\"enabled\":true,\"targetName\":\"${metrics_target_64}\"}|policyAdminMetrics.targetName must be a valid Kubernetes label value" \
  'newline targetName|{"enabled":true,"targetName":"good\n"}|policyAdminMetrics.targetName must be a valid Kubernetes label value'; do
  IFS='|' read -r label payload want_err <<<"${bad_metrics_field}"
  if err_out="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set-json "policyAdminMetrics=${payload}" 2>&1)"; then
    fail "test-stand policyAdminMetrics must refuse ${label}"
  elif [[ "${err_out}" == *"${want_err}"* ]]; then
    pass "test-stand policyAdminMetrics refuses ${label}"
  else
    fail "test-stand policyAdminMetrics failed for unexpected reason on ${label}: ${err_out}"
  fi
done

suite_no_tokens="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true \
  --set suite.serviceAccount=true --show-only templates/suite.yaml 2>&1)"
if [[ "${suite_no_tokens}" != *"projected-tokens"* ]]; then
  pass "test-stand suite omits projected-tokens volume when projectedTokens is empty"
else
  fail "test-stand suite rendered projected-tokens volume when projectedTokens is empty"
fi

suite_null_tokens="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true \
  --set suite.serviceAccount=null --set suite.projectedTokens=null --show-only templates/suite.yaml 2>&1)"
if [[ "${suite_null_tokens}" != *"kind: ServiceAccount"* && "${suite_null_tokens}" != *"projected-tokens"* ]]; then
  pass "test-stand suite treats null serviceAccount and null projectedTokens as disabled/empty"
else
  fail "test-stand suite rendered ServiceAccount or projected-tokens for null values"
fi

if suite_all_null_tokens="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true \
  --set suite.serviceAccount=false --set-json 'suite.projectedTokens={"dropped":null}' \
  --show-only templates/suite.yaml 2>&1)" && \
  [[ "${suite_all_null_tokens}" != *"kind: ServiceAccount"* && "${suite_all_null_tokens}" != *"serviceAccountName:"* && \
  "${suite_all_null_tokens}" != *"projected-tokens"* && "${suite_all_null_tokens}" != *"dropped"* ]]; then
  pass "test-stand suite treats an all-null projectedTokens map as empty when suite.serviceAccount=false"
else
  fail "test-stand suite failed or emitted ServiceAccount/projected-tokens for all-null projectedTokens: ${suite_all_null_tokens:-}"
fi

if suite_layered_all_null="$(helm template t "${TEST_STAND_CHART_DIR}" -f "${ROOT_DIR}/test/k8s/test-stand-values.yaml" \
  --set idp.enabled=false --set suite.serviceAccount=false \
  --set-json 'suite.projectedTokens={"netcracker/token":null,"wrong-aud/token":null}' \
  --show-only templates/suite.yaml 2>&1)" && \
  [[ "${suite_layered_all_null}" == *"kind: Job"* && "${suite_layered_all_null}" != *"kind: ServiceAccount"* && \
  "${suite_layered_all_null}" != *"serviceAccountName:"* && "${suite_layered_all_null}" != *"projected-tokens"* ]]; then
  pass "test-stand suite accepts layered override nulling out all projectedTokens from test-stand-values.yaml with serviceAccount=false"
else
  fail "test-stand suite failed on layered all-null projectedTokens override: ${suite_layered_all_null:-}"
fi

if err_out="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true --set suite.serviceAccount=false \
  --set-json 'suite.projectedTokens={"netcracker/token":{"audience":"netcracker","expirationSeconds":1200}}' 2>&1)"; then
  fail "test-stand suite must fail render when projectedTokens is set without suite.serviceAccount=true"
elif [[ "${err_out}" == *"suite.projectedTokens requires suite.serviceAccount=true"* ]]; then
  pass "test-stand suite refuses projectedTokens when suite.serviceAccount=false"
else
  fail "test-stand suite failed for unexpected reason on serviceAccount=false: ${err_out}"
fi

for bad_sa in false true; do
  if err_out="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true --set-string "suite.serviceAccount=${bad_sa}" 2>&1)"; then
    fail "test-stand suite must refuse string '${bad_sa}' for suite.serviceAccount without projectedTokens"
  elif [[ "${err_out}" == *"suite.serviceAccount must be a boolean"* ]]; then
    pass "test-stand suite refuses non-boolean string '${bad_sa}' for suite.serviceAccount without projectedTokens"
  else
    fail "test-stand suite failed for unexpected reason on suite.serviceAccount='${bad_sa}': ${err_out}"
  fi
done

if err_out="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true --set-string suite.serviceAccount=false \
  --set-json 'suite.projectedTokens={"netcracker/token":{"audience":"netcracker"}}' 2>&1)"; then
  fail "test-stand suite must refuse string 'false' for suite.serviceAccount with projectedTokens"
elif [[ "${err_out}" == *"suite.serviceAccount must be a boolean"* ]]; then
  pass "test-stand suite refuses non-boolean string 'false' for suite.serviceAccount with projectedTokens"
else
  fail "test-stand suite failed for unexpected reason on suite.serviceAccount='false' with projectedTokens: ${err_out}"
fi

for bad_proj in \
  'non-map list|[{"audience":"netcracker"}]|must be a map of relative token paths' \
  'absolute path|{"/netcracker/token":{"audience":"netcracker"}}|must be a safe relative path' \
  'trailing slash path|{"netcracker/":{"audience":"netcracker"}}|must be a safe relative path' \
  'disallowed char in path|{"netcracker/bad path":{"audience":"netcracker"}}|must be a safe relative path' \
  'dot segment|{"./token":{"audience":"netcracker"}}|must not contain empty' \
  'nested dot segment|{"a/./token":{"audience":"netcracker"}}|must not contain empty' \
  'parent traversal|{"../token":{"audience":"netcracker"}}|must not contain empty' \
  'nested traversal|{"a/../token":{"audience":"netcracker"}}|must not contain empty' \
  'reserved ..data prefix|{"..data/token":{"audience":"netcracker"}}|must not contain empty' \
  'nested ..-prefixed segment|{"a/..hidden/token":{"audience":"netcracker"}}|must not contain empty' \
  'file/directory prefix conflict|{"netcracker":{},"netcracker/token":{"audience":"netcracker"}}|conflicts with a nested token path' \
  'empty segment|{"a//token":{"audience":"netcracker"}}|must not contain empty' \
  'unknown spec key|{"netcracker/token":{"audience":"netcracker","extra":true}}|has unsupported key' \
  'scalar projection spec|{"netcracker/token":false}|must be a map with optional audience and expirationSeconds' \
  'list projection spec|{"netcracker/token":["netcracker"]}|must be a map with optional audience and expirationSeconds' \
  'non-string audience|{"netcracker/token":{"audience":123}}|audience must be a string' \
  'string expirationSeconds|{"netcracker/token":{"expirationSeconds":"1200"}}|expirationSeconds must be an integer in [600, 4294967296]' \
  'fractional expirationSeconds|{"netcracker/token":{"expirationSeconds":1200.5}}|expirationSeconds must be an integer in [600, 4294967296]' \
  'below-minimum expirationSeconds (599)|{"netcracker/token":{"expirationSeconds":599}}|expirationSeconds must be an integer in [600, 4294967296]' \
  'above-maximum expirationSeconds (4294967297)|{"netcracker/token":{"expirationSeconds":4294967297}}|expirationSeconds must be an integer in [600, 4294967296]' \
  '256-byte path|{"'"$(printf '%256s' '' | tr ' ' a)"'":{}}|exceeds maximum path length of 255 bytes' \
  '17-segment path|{"a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q":{}}|exceeds maximum depth of 16 path segments'; do
  IFS='|' read -r label payload want_err <<<"${bad_proj}"
  if err_out="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true --set suite.serviceAccount=true \
    --set-json "suite.projectedTokens=${payload}" 2>&1)"; then
    fail "test-stand suite must refuse projectedTokens with ${label}"
  elif [[ "${err_out}" == *"${want_err}"* ]]; then
    pass "test-stand suite refuses projectedTokens with ${label}"
  else
    fail "test-stand suite failed for unexpected reason on ${label}: ${err_out}"
  fi
done

path_255="$(printf '%255s' '' | tr ' ' a)"
path_16_segs="a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p"
if suite_bounds="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true --set suite.serviceAccount=true \
  --set-json "suite.projectedTokens={\"${path_255}\":{\"expirationSeconds\":600},\"${path_16_segs}\":{\"expirationSeconds\":4294967296}}" \
  --show-only templates/suite.yaml 2>&1)" && \
  [[ "${suite_bounds}" == *"path: \"${path_255}\""* && "${suite_bounds}" == *"expirationSeconds: 600"* && \
  "${suite_bounds}" == *"path: \"${path_16_segs}\""* && "${suite_bounds}" == *"expirationSeconds: 4294967296"* ]]; then
  pass "test-stand suite accepts projectedTokens at 255-byte, 16-segment, and [600, 4294967296] expirationSeconds boundaries"
else
  fail "test-stand suite rejected valid projectedTokens boundary values: ${suite_bounds:-}"
fi

runtime_suite_yaml="$(helm template t "${TEST_STAND_CHART_DIR}" -f "${ROOT_DIR}/test/k8s/test-stand-values.yaml" \
  --set idp.enabled=false --show-only templates/suite.yaml 2>&1)"
runtime_suite_env="$(awk '
  /^            - name: / { n=$3; next }
  /^              value: / && n != "" { print n "=" $2; n=""; next }
' <<<"${runtime_suite_yaml}")"
runtime_env_ok=true
for want_env in \
  'AUTHZ_POLICY_ADMIN_METRICS_URL="http://authz-policy-admin-metrics:8181"' \
  'KC_M2M_READONLY_CLIENT_ID="test-m2m-readonly-client"' \
  'KC_M2M_READONLY_CLIENT_SECRET="test-m2m-readonly-secret"' \
  'POLICY_ADMIN_K8S_TOKEN_FILE="/var/run/secrets/tokens/netcracker/token"' \
  'POLICY_ADMIN_K8S_WRONG_AUD_TOKEN_FILE="/var/run/secrets/tokens/wrong-aud/token"'; do
  if ! grep -Fxq "${want_env}" <<<"${runtime_suite_env}"; then
    fail "test/k8s/test-stand-values.yaml suite Job missing expected env ${want_env}"
    runtime_env_ok=false
  fi
done
runtime_suite_tokens="$(awk '
  /^              - serviceAccountToken:/ { in_tok=1; path=""; aud=""; ttl="" ; next }
  in_tok && /^                  path:/ { path=$2; next }
  in_tok && /^                  audience:/ { aud=$2; next }
  in_tok && /^                  expirationSeconds:/ { ttl=$2; print path "|" aud "|" ttl; in_tok=0; next }
' <<<"${runtime_suite_yaml}" | paste -sd, -)"
if [[ "${runtime_env_ok}" == true && "${runtime_suite_tokens}" == '"netcracker/token"|"netcracker"|1200,"wrong-aud/token"|"other"|1200' ]]; then
  pass "test/k8s/test-stand-values.yaml wires all 5 policy-admin env vars and both projected tokens on runtime-suite"
elif [[ "${runtime_env_ok}" == true ]]; then
  fail "test/k8s/test-stand-values.yaml projected tokens rendered '${runtime_suite_tokens}', expected netcracker/token and wrong-aud/token"
fi

suite_tokens="$(helm template t "${TEST_STAND_CHART_DIR}" --set TAG=test --set suite.enabled=true --set suite.serviceAccount=true \
  --set-json 'suite.projectedTokens={"default-aud/token":{},"netcracker/token":{"audience":"netcracker"},"shared/t1":{"audience":"a1"},"shared/t2":{"audience":"a2"},"wrong-aud/token":{"audience":"other","expirationSeconds":900},"dropped":null}' \
  --show-only templates/suite.yaml 2>&1)"
projected_triples="$(awk '
  /^              - serviceAccountToken:/ { in_tok=1; path=""; aud=""; ttl="" ; next }
  in_tok && /^                  path:/ { path=$2; next }
  in_tok && /^                  audience:/ { aud=$2; next }
  in_tok && /^                  expirationSeconds:/ { ttl=$2; print path "|" aud "|" ttl; in_tok=0; next }
' <<<"${suite_tokens}" | paste -sd, -)"
if [[ "${suite_tokens}" == *"mountPath: /var/run/secrets/tokens"* && "${suite_tokens}" == *"readOnly: true"* && \
  "${suite_tokens}" == *"defaultMode: 292"* && "${suite_tokens}" != *"dropped"* && \
  "${projected_triples}" == '"default-aud/token"||1200,"netcracker/token"|"netcracker"|1200,"shared/t1"|"a1"|1200,"shared/t2"|"a2"|1200,"wrong-aud/token"|"other"|900' ]]; then
  pass "test-stand suite mounts non-null projectedTokens read-only with omitted audience, sibling files, default 1200, and explicit 900 expirationSeconds"
else
  fail "test-stand suite projectedTokens render did not match expected triples (${projected_triples}): ${suite_tokens}"
fi

echo
if (( failures > 0 )); then
  echo "chart render checks: ${failures} failure(s)"
  exit 1
fi

echo "chart render checks: all passed"
