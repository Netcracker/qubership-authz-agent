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

# Checks that authz-policy-admin keeps its policies in its database rather than
# in its Pod, against the release `make e2e-install` installed:
#
#   1. It stores the domain STORAGE_CHECK and reads back the domain and the
#      two v3 answers, /access/v3/config/policySets and /access/v3/config/pips.
#   2. It restarts the Deployment and waits until every Pod that answered step
#      1 is gone; the new Pod answers the three requests as step 1 read them.
#   3. It scales the Deployment to two replicas; each Pod answers the three
#      requests as step 1 read them.
#   4. It empties the domain, so no suite that runs later on the stand pulls
#      the check's policy, and scales back to the replica count it found. On
#      the way out of a failed check it does both as far as it can.
#
# KUBECTL is the kubectl command with the context and the namespace of the
# release, as the Makefile passes it.
set -euo pipefail

if ! command -v curl >/dev/null 2>&1; then
  echo "error: the storage check needs curl on the host" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "error: the storage check needs jq on the host" >&2
  exit 1
fi

read -r -a kubectl <<<"${KUBECTL:-kubectl}"
name=authz-policy-admin
port=18090
domain=STORAGE_CHECK
domain_path="/access/v1/simplifiedPolicies/domainPolicies/${domain}"
# A component and a resource type that no suite uses.
body='[{"component":"authz-policy-admin-storage-check","resourceType":"STORAGE_CHECK","operation":"READ","roles":["ROLE_STORAGE_CHECK"]}]'
# The v3 answers carry the canonical SHA-256 hash of their distributed content
# and the time of the last write that changed it, so a Pod that reads the same
# database answers them byte for byte as the Pod that stored the domain.
sets_path=/access/v3/config/policySets
pips_path=/access/v3/config/pips

forward_pids=()
forward_port=
kc_forward_port=
auth_token=
replicas_found=
written=
scaled=
cleanup() {
  local pid
  if [[ -n "${written}" && -n "${forward_port}" && -n "${auth_token}" ]]; then
    curl -fsS --max-time 5 -X PUT \
      -H "Authorization: Bearer ${auth_token}" \
      -H 'Content-Type: application/json' \
      --data '[]' \
      "http://127.0.0.1:${forward_port}${domain_path}" >/dev/null 2>&1 || true
  fi
  for pid in ${forward_pids[@]+"${forward_pids[@]}"}; do
    kill "${pid}" 2>/dev/null || true
  done
  if [[ -n "${scaled}" ]]; then
    "${kubectl[@]}" scale "deploy/${name}" --replicas="${replicas_found}" >/dev/null || true
  fi
}
trap cleanup EXIT

fail() {
  echo "error: $*" >&2
  exit 1
}

# forward starts kubectl port-forward to target port $2 (default $port) of
# target $1 on a free local port, and stores that local port into the variable
# named by $3 (default forward_port).
forward() {
  local target="$1" target_port="${2:-${port}}" out_var="${3:-forward_port}" log pid local_port
  log="$(mktemp)"
  "${kubectl[@]}" port-forward "${target}" ":${target_port}" >"${log}" 2>&1 &
  pid=$!
  forward_pids+=("${pid}")
  for _ in $(seq 1 100); do
    local_port="$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "${log}" | head -n 1)"
    if [[ -n "${local_port}" ]]; then
      printf -v "${out_var}" '%s' "${local_port}"
      return 0
    fi
    kill -0 "${pid}" 2>/dev/null || break
    sleep 0.2
  done
  cat "${log}" >&2
  fail "kubectl port-forward ${target} :${target_port} printed no local port within 20 seconds"
}

fetch_m2m_token() {
  local resp token
  resp="$(curl -fsS --max-time 10 -X POST \
    "http://127.0.0.1:${kc_forward_port}/auth/realms/cloud-common/protocol/openid-connect/token" \
    -d 'grant_type=client_credentials' \
    -d 'client_id=test-app-client' \
    -d 'client_secret=test-app-secret')" || fail "failed to fetch cloud-common M2M token from keycloak"
  token="$(jq -r '.access_token // empty' <<<"${resp}")"
  if [[ -z "${token}" ]]; then
    fail "keycloak token response contained no access_token"
  fi
  auth_token="${token}"
}

# request sends the method $2 to the path $3 on the forwarded port, with the
# JSON body $4 when given, and prints the body of the answer. It fails, naming
# the Pod or the moment $1, when the answer is not 2xx or none comes within 10
# seconds.
request() {
  local who="$1" method="$2" path="$3" body="${4-}" args out status
  args=(-sS --max-time 10 -X "${method}" -H "Authorization: Bearer ${auth_token}" -w '\n%{http_code}')
  if [[ $# -ge 4 ]]; then
    args+=(-H 'Content-Type: application/json' --data "${body}")
  fi
  if ! out="$(curl "${args[@]}" "http://127.0.0.1:${forward_port}${path}" 2>&1)"; then
    fail "${who}: ${method} ${path} got no answer: ${out}"
  fi
  status="${out##*$'\n'}"
  out="${out%$'\n'*}"
  if [[ "${status}" != 2?? ]]; then
    fail "${who}: ${method} ${path} answered ${status} with
${out}"
  fi
  printf '%s' "${out}"
}

# same fails unless the body of GET $2 on the forwarded port is $3, naming the
# Pod or the moment $1.
same() {
  local who="$1" path="$2" want="$3" got
  got="$(request "${who}" GET "${path}")"
  if [[ "${got}" != "${want}" ]]; then
    fail "${who} answers GET ${path} with
${got}
where the Pod that stored it answered
${want}"
  fi
}

# live_pods prints the names of the Pods of the Deployment that are not being
# deleted.
live_pods() {
  "${kubectl[@]}" get pods -l "name=${name}" -o go-template=\
'{{range .items}}{{if not .metadata.deletionTimestamp}}{{.metadata.name}}{{"\n"}}{{end}}{{end}}'
}

replicas_found="$("${kubectl[@]}" get "deploy/${name}" -o jsonpath='{.spec.replicas}')"

forward "svc/keycloak" 8080 kc_forward_port
fetch_m2m_token

forward "deploy/${name}"
written=1
request "before the restart, the Deployment" PUT "${domain_path}" "${body}" >/dev/null
domain_stored="$(request "before the restart, the Deployment" GET "${domain_path}")"
sets_stored="$(request "before the restart, the Deployment" GET "${sets_path}")"
pips_stored="$(request "before the restart, the Deployment" GET "${pips_path}")"
echo "stored ${domain}: ${domain_stored}"

pods_before="$("${kubectl[@]}" get pods -l "name=${name}" -o jsonpath='{.items[*].metadata.name}')"
"${kubectl[@]}" rollout restart "deploy/${name}"
"${kubectl[@]}" rollout status "deploy/${name}" --timeout=3m
for pod in ${pods_before}; do
  "${kubectl[@]}" wait --for=delete "pod/${pod}" --timeout=2m
done
forward "deploy/${name}"
same "after the restart, the Deployment" "${domain_path}" "${domain_stored}"
same "after the restart, the Deployment" "${sets_path}" "${sets_stored}"
same "after the restart, the Deployment" "${pips_path}" "${pips_stored}"
echo "ok: ${pods_before} gone, and the Pods that replaced them answer as before"

scaled=1
"${kubectl[@]}" scale "deploy/${name}" --replicas=2
"${kubectl[@]}" rollout status "deploy/${name}" --timeout=3m
pods="$(live_pods)"
if [[ "$(wc -w <<<"${pods}")" -ne 2 ]]; then
  fail "two replicas of ${name} are Ready, and the Pods not being deleted are: ${pods//$'\n'/ }"
fi
for pod in ${pods}; do
  forward "pod/${pod}"
  same "${pod}" "${domain_path}" "${domain_stored}"
  same "${pod}" "${sets_path}" "${sets_stored}"
  same "${pod}" "${pips_path}" "${pips_stored}"
done
echo "ok: each of ${pods//$'\n'/ } answers as the Pod that stored ${domain}"

# Through the forward to the Pod the loop checked last, before the scale-down
# may remove it.
request "${pod}" PUT "${domain_path}" '[]' >/dev/null
written=

"${kubectl[@]}" scale "deploy/${name}" --replicas="${replicas_found}"
"${kubectl[@]}" rollout status "deploy/${name}" --timeout=3m
scaled=
echo "policy-admin storage checks: all passed"
