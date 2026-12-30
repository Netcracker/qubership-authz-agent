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

# Runs the agent image under the chart's container restrictions and checks the
# Authorization header that the first policy pull sends when the projected
# token file is mounted at /var/run/secrets/tokens/netcracker/token:
#
#   - M2M_AUTH_MODE=k8s sends the token from the mounted file.
#   - M2M_AUTH_MODE=hybrid with the token file present sends the token from the
#     mounted file, does not call the client-credentials token endpoint, and
#     logs its startup choice.
#   - M2M_AUTH_MODE=hybrid without the token file falls back to the
#     client-credentials token endpoint and sends its token (showing that the
#     mock token endpoint works and the check distinguishes the two tokens).
#
# Usage: test/scripts/test-image-m2m-token.sh [image]   (default: local/authz-agent:ci)
# Needs docker and openssl. No external network access is required after the
# images are present locally.

set -euo pipefail

IMAGE="${1:-local/authz-agent:ci}"
NGINX_IMAGE="nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
WAIT_SECONDS=60

K8S_TOKEN="k8s-projected-token-451"
HYBRID_TOKEN="hybrid-projected-token-451"
CLIENT_CREDS_TOKEN="client-credentials-token-451"

require_cmd() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "error: required command not found: ${cmd}" >&2
    exit 1
  fi
}

require_cmd docker
require_cmd openssl

failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

pass() {
  echo "ok: $*"
}

work="$(mktemp -d)"
network="image-m2m-$$"
containers=()
cleanup() {
  if [[ "${#containers[@]}" -gt 0 ]]; then
    docker rm -f -v "${containers[@]}" >/dev/null 2>&1 || true
  fi
  docker network rm "${network}" >/dev/null 2>&1 || true
  rm -rf "${work}"
}
trap cleanup EXIT

# Lay out each token directory the way kubelet mounts a projected volume
# (a symlink through ..data into a timestamped directory).
write_projected_token() {
  local dir="$1" token="$2"
  mkdir -p "${dir}/..2026_01_01_00_00_00.000000001"
  printf '%s\n' "${token}" >"${dir}/..2026_01_01_00_00_00.000000001/token"
  ln -s ..2026_01_01_00_00_00.000000001 "${dir}/..data"
  ln -s ..data/token "${dir}/token"
}

mkdir -p "${work}/nginx" "${work}/tls" "${work}/ca" "${work}/secret"
write_projected_token "${work}/tokens-k8s" "${K8S_TOKEN}"
write_projected_token "${work}/tokens-hybrid" "${HYBRID_TOKEN}"
printf 'test-client-id' >"${work}/secret/username"
printf 'test-client-secret' >"${work}/secret/password"

# Ephemeral test CA and server certificate for the mock policy source and token
# endpoint so the check sends bearer tokens over TLS only.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${work}/ca.key" -out "${work}/ca/ca.crt" -days 1 \
  -subj "/CN=authz-agent image-m2m test CA" 2>/dev/null
cp "${work}/ca/ca.crt" "${work}/tls/ca.crt"
openssl req -newkey rsa:2048 -nodes -keyout "${work}/tls/tls.key" -out "${work}/tls/tls.csr" \
  -subj "/CN=mock-k8s" 2>/dev/null
printf 'subjectAltName=DNS:mock-k8s,DNS:mock-hybrid-file,DNS:mock-hybrid-fallback,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' \
  >"${work}/tls.ext"
openssl x509 -req -in "${work}/tls/tls.csr" -CA "${work}/ca/ca.crt" -CAkey "${work}/ca.key" -CAcreateserial \
  -out "${work}/tls/tls.crt" -days 1 -extfile "${work}/tls.ext" 2>/dev/null

# Mock HTTPS server acting as both policy source and client-credentials token
# endpoint. Network aliases distinguish the three test cases in the access log.
cat >"${work}/nginx/default.conf" <<EOF
log_format authz_capture 'CAPTURE|\$http_host|\$request_method \$uri|\$http_authorization';

server {
  listen 8443 ssl;
  ssl_certificate /etc/nginx/tls/tls.crt;
  ssl_certificate_key /etc/nginx/tls/tls.key;
  access_log /dev/stdout authz_capture;
  error_log /dev/stderr warn;

  location = /healthz {
    access_log off;
    return 200 'ok';
  }

  location = /access/v3/config/policySets {
    default_type application/json;
    return 200 '{"policySets":[]}';
  }

  location = /access/v3/config/pips {
    default_type application/json;
    return 200 '{"pips":[]}';
  }

  location = /token {
    default_type application/json;
    return 200 '{"access_token":"${CLIENT_CREDS_TOKEN}","expires_in":300}';
  }
}
EOF

chmod -R a+rX "${work}"

docker network create "${network}" >/dev/null
mock="$(docker run -d --name "mock-${network}" --network "${network}" \
  --network-alias mock-k8s \
  --network-alias mock-hybrid-file \
  --network-alias mock-hybrid-fallback \
  -v "${work}/nginx/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "${work}/tls:/etc/nginx/tls:ro" \
  "${NGINX_IMAGE}")"
containers+=("${mock}")

deadline=$((SECONDS + WAIT_SECONDS))
until docker exec "${mock}" curl --cacert /etc/nginx/tls/ca.crt -fsS -o /dev/null https://localhost:8443/healthz 2>/dev/null; do
  if ((SECONDS >= deadline)); then
    echo "error: mock server did not answer https://localhost:8443/healthz within ${WAIT_SECONDS}s:" >&2
    docker logs "${mock}" 2>&1 | tail -20 >&2
    exit 1
  fi
  sleep 1
done

running() {
  local container="$1"
  [[ "$(docker inspect --format '{{.State.Running}}' "${container}" 2>/dev/null)" == true ]]
}

# wait_for_first_pull <host_alias> <agent_container>: waits until the mock
# logs the first GET /access/v3/config/policySets for <host_alias>:8443 and
# prints the captured Authorization header value (which is '-' when no
# Authorization header was sent).
wait_for_first_pull() {
  local host="$1" container="$2" deadline=$((SECONDS + WAIT_SECONDS)) mock_logs line
  while ((SECONDS < deadline)); do
    mock_logs="$(docker logs "${mock}" 2>&1 || true)"
    line="$(grep -m1 "^CAPTURE|${host}:8443|GET /access/v3/config/policySets|" <<<"${mock_logs}" || true)"
    if [[ -n "${line}" ]]; then
      printf '%s\n' "${line#CAPTURE|"${host}":8443|GET /access/v3/config/policySets|}"
      return 0
    fi
    running "${container}" || return 1
    sleep 1
  done
  return 1
}

run_agent() {
  local label="$1" host="$2" mode="$3"
  shift 3
  docker run -d --name "agent-${label}-${network}" --network "${network}" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 1000770000:1000770000 \
    --tmpfs /tmp:mode=1777 \
    --tmpfs /etc/env:mode=1777 \
    --tmpfs /app/nss:mode=1777 \
    --tmpfs /app/ncdiag:mode=1777 \
    --tmpfs /etc/ssl/certs:mode=1777 \
    --tmpfs /usr/local/share/ca-certificates:mode=1777 \
    -v "${work}/ca:/tmp/cert:ro" \
    -e AUTHZ_TRUSTED_PROVIDERS_FILE= \
    -e "AUTHZ_PAP_CLIENT_SOURCE_URL=https://${host}:8443" \
    -e AUTHZ_PAP_CLIENT_PULL_INTERVAL=1 \
    -e "M2M_AUTH_MODE=${mode}" \
    -e SIGTERM_EXIT_DELAY=0 \
    "$@" "${IMAGE}"
}

# M2M_AUTH_MODE=k8s with projected token file mounted.
k8s_agent="$(run_agent k8s mock-k8s k8s \
  -v "${work}/tokens-k8s:/var/run/secrets/tokens/netcracker:ro")"
containers+=("${k8s_agent}")
if got="$(wait_for_first_pull mock-k8s "${k8s_agent}")"; then
  if [[ "${got}" == "Bearer ${K8S_TOKEN}" ]]; then
    pass "M2M_AUTH_MODE=k8s sends Authorization: Bearer <mounted token> on the first policy pull"
  else
    fail "M2M_AUTH_MODE=k8s sent Authorization='${got}', want 'Bearer ${K8S_TOKEN}'"
    docker logs "${k8s_agent}" 2>&1 | tail -40 >&2
  fi
else
  fail "M2M_AUTH_MODE=k8s did not reach GET /access/v3/config/policySets within ${WAIT_SECONDS}s"
  docker logs "${k8s_agent}" 2>&1 | tail -40 >&2
fi
docker rm -f -v "${k8s_agent}" >/dev/null 2>&1 || true

# M2M_AUTH_MODE=hybrid with projected token file mounted AND client
# credentials configured: must prefer the token file and skip /token.
hybrid_file_agent="$(run_agent hybrid-file mock-hybrid-file hybrid \
  -v "${work}/tokens-hybrid:/var/run/secrets/tokens/netcracker:ro" \
  -v "${work}/secret:/etc/secret:ro" \
  -e AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=https://mock-hybrid-file:8443/token \
  -e AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE=/etc/secret/username \
  -e AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE=/etc/secret/password)"
containers+=("${hybrid_file_agent}")
if got="$(wait_for_first_pull mock-hybrid-file "${hybrid_file_agent}")"; then
  token_calls="$(docker logs "${mock}" 2>&1 | grep -c '^CAPTURE|mock-hybrid-file:8443|POST /token|' || true)"
  hybrid_logs="$(docker logs "${hybrid_file_agent}" 2>&1)"
  want_log="M2M_AUTH_MODE is hybrid and a file is present at /var/run/secrets/tokens/netcracker/token, so the agent sends the token in that file"
  log_matched=false
  if [[ "${hybrid_logs}" == *"${want_log}"* ]]; then
    log_matched=true
  fi
  if [[ "${got}" == "Bearer ${HYBRID_TOKEN}" && "${token_calls}" -eq 0 && "${log_matched}" == true ]]; then
    pass "M2M_AUTH_MODE=hybrid with mounted token file sends the mounted token, skips /token, and logs its choice"
  else
    fail "M2M_AUTH_MODE=hybrid with mounted token file: Authorization='${got}' (want 'Bearer ${HYBRID_TOKEN}'), /token calls=${token_calls} (want 0), startup log matched=${log_matched} (want '${want_log}')"
    printf '%s\n' "${hybrid_logs}" | tail -40 >&2
  fi
else
  fail "M2M_AUTH_MODE=hybrid with mounted token file did not reach GET /access/v3/config/policySets within ${WAIT_SECONDS}s"
  docker logs "${hybrid_file_agent}" 2>&1 | tail -40 >&2
fi
docker rm -f -v "${hybrid_file_agent}" >/dev/null 2>&1 || true

# M2M_AUTH_MODE=hybrid without the token file: must fall back to the
# client-credentials endpoint (proves /token works and the check distinguishes
# the client-credentials token from the mounted file token).
hybrid_fallback_agent="$(run_agent hybrid-fallback mock-hybrid-fallback hybrid \
  -v "${work}/secret:/etc/secret:ro" \
  -e AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=https://mock-hybrid-fallback:8443/token \
  -e AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE=/etc/secret/username \
  -e AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE=/etc/secret/password)"
containers+=("${hybrid_fallback_agent}")
if got="$(wait_for_first_pull mock-hybrid-fallback "${hybrid_fallback_agent}")"; then
  token_calls="$(docker logs "${mock}" 2>&1 | grep -c '^CAPTURE|mock-hybrid-fallback:8443|POST /token|' || true)"
  if [[ "${got}" == "Bearer ${CLIENT_CREDS_TOKEN}" && "${token_calls}" -ge 1 ]]; then
    pass "M2M_AUTH_MODE=hybrid without mounted token file falls back to the client-credentials token"
  else
    fail "M2M_AUTH_MODE=hybrid without mounted token file: Authorization='${got}' (want 'Bearer ${CLIENT_CREDS_TOKEN}'), /token calls=${token_calls} (want >=1)"
    docker logs "${hybrid_fallback_agent}" 2>&1 | tail -40 >&2
  fi
else
  fail "M2M_AUTH_MODE=hybrid without mounted token file did not reach GET /access/v3/config/policySets within ${WAIT_SECONDS}s"
  docker logs "${hybrid_fallback_agent}" 2>&1 | tail -40 >&2
fi
docker rm -f -v "${hybrid_fallback_agent}" >/dev/null 2>&1 || true

if [[ "${failures}" -gt 0 ]]; then
  echo "image M2M token checks: ${failures} failed" >&2
  exit 1
fi
echo "image M2M token checks: all passed"
