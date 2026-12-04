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

# Runs the agent image under the chart's restrictions and checks which CAs it
# trusts (ADR-0106 R6): the CA bundle of the image and the PEM certificates in
# the files directly in /tmp/cert, as they are when the container starts. The
# runs use a read-only root file system, drop all capabilities, and take a uid
# and a gid other than the image's.
#
# The agent gets two required trusted providers: private-ca, a JWKS server whose
# certificate a test CA signed, and public-ca, a public JWKS endpoint. The test
# CA sits in /tmp/cert in the layout of a Secret volume, under a key with no
# file name suffix. Four runs:
#
#   - The image as built loads both providers, /health answers 200, and the
#     agent is process 1 of its container, with no entrypoint script before it.
#   - With SSL_CERT_DIR set to the empty string, private-ca fails: the run of
#     the image as built passes because the image points Go at /tmp/cert.
#   - Restarted after the CA is removed from /tmp/cert, private-ca fails:
#     nothing keeps a CA in the container across a restart.
#   - With the bundle in the image's /etc/ssl/certs volume emptied, public-ca
#     still loads: the agent reads the copy of the bundle outside the volumes.
#
# Then neither the image's uid nor a uid in the root group can write that copy.
#
# Usage: test/scripts/test-image-ca.sh [image]   (default: local/authz-agent:ci)
# Needs docker, openssl, and python3, and network access to
# https://www.googleapis.com.

set -euo pipefail

IMAGE="${1:-local/authz-agent:ci}"
NGINX_IMAGE="nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
PUBLIC_JWKS_URI="https://www.googleapis.com/oauth2/v3/certs"
WAIT_SECONDS=60

require_cmd() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "error: required command not found: ${cmd}" >&2
    exit 1
  fi
}

require_cmd docker
require_cmd openssl
require_cmd python3

failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

pass() {
  echo "ok: $*"
}

work="$(mktemp -d)"
network="image-ca-$$"
containers=()
cleanup() {
  if [[ "${#containers[@]}" -gt 0 ]]; then
    docker rm -f -v "${containers[@]}" >/dev/null 2>&1 || true
  fi
  docker network rm "${network}" >/dev/null 2>&1 || true
  rm -rf "${work}"
}
trap cleanup EXIT

# A test CA, and a certificate for the JWKS server, whose name on the docker
# network is jwks.
mkdir -p "${work}/tls" "${work}/authz"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${work}/ca.key" -out "${work}/ca.crt" -days 1 \
  -subj "/CN=authz-agent image-ca test CA" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "${work}/tls/tls.key" -out "${work}/tls.csr" -subj "/CN=jwks" 2>/dev/null
printf 'subjectAltName=DNS:jwks\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >"${work}/tls.ext"
openssl x509 -req -in "${work}/tls.csr" -CA "${work}/ca.crt" -CAkey "${work}/ca.key" -CAcreateserial \
  -out "${work}/tls/tls.crt" -days 1 -extfile "${work}/tls.ext" 2>/dev/null

# A JWKS with the public key of a separate RSA signing key.
openssl genrsa -out "${work}/signing.key" 2048 2>/dev/null
openssl rsa -in "${work}/signing.key" -noout -modulus | cut -d= -f2 | python3 -I -c '
import base64, json, sys
n = bytes.fromhex(sys.stdin.read().strip())
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
print(json.dumps({"keys": [{"kty": "RSA", "kid": "image-ca", "use": "sig", "alg": "RS256",
                            "n": b64(n), "e": b64((65537).to_bytes(3, "big"))}]}))
' >"${work}/tls/jwks.json"

cat >"${work}/tls/default.conf" <<'EOF'
server {
  listen 8443 ssl;
  ssl_certificate /etc/nginx/tls/tls.crt;
  ssl_certificate_key /etc/nginx/tls/tls.key;
  location = /jwks.json { root /etc/nginx/tls; default_type application/json; }
}
EOF

cat >"${work}/authz/trusted-providers.json" <<EOF
{"providers": [
  {"id": "private-ca", "jwksUri": "https://jwks:8443/jwks.json", "required": true},
  {"id": "public-ca", "jwksUri": "${PUBLIC_JWKS_URI}", "required": true}
]}
EOF

# secret_dir <dir>: writes the test CA into <dir> in the layout of a Secret
# volume: the key corporate-ca is a link through ..data into a timestamped
# directory, as the kubelet writes it.
secret_dir() {
  local dir="$1"
  mkdir -p "${dir}/..2026_01_01_00_00_00.000000001"
  cp "${work}/ca.crt" "${dir}/..2026_01_01_00_00_00.000000001/corporate-ca"
  ln -s ..2026_01_01_00_00_00.000000001 "${dir}/..data"
  ln -s ..data/corporate-ca "${dir}/corporate-ca"
}
secret_dir "${work}/cert"
secret_dir "${work}/cert-restart"
chmod -R a+rX "${work}"

docker network create "${network}" >/dev/null
jwks="$(docker run -d --name "jwks-${network}" --network "${network}" --network-alias jwks \
  -v "${work}/tls:/etc/nginx/tls:ro" -v "${work}/tls/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  "${NGINX_IMAGE}")"
containers+=("${jwks}")

# The agent loads its keys once at start, so the JWKS server has to answer
# before the first agent starts.
deadline=$((SECONDS + WAIT_SECONDS))
until docker exec "${jwks}" curl -sk -o /dev/null https://localhost:8443/jwks.json 2>/dev/null; do
  if ((SECONDS >= deadline)); then
    echo "error: the JWKS server did not answer https://localhost:8443/jwks.json within ${WAIT_SECONDS}s:" >&2
    docker logs "${jwks}" 2>&1 | tail -20 >&2
    exit 1
  fi
  sleep 1
done

# run_agent <label> <cert dir> [docker run options...]: starts the agent under
# the chart's restrictions, with <cert dir> mounted at /tmp/cert, and prints
# the container id.
run_agent() {
  local label="$1" cert="$2"
  shift 2
  docker run -d --name "agent-${label}-${network}" --network "${network}" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 1000770000:1000770000 \
    -v "${cert}:/tmp/cert:ro" -v "${work}/authz:/etc/authz:ro" \
    -e AUTHZ_TRUSTED_PROVIDERS_FILE=/etc/authz/trusted-providers.json \
    "$@" "${IMAGE}"
}

# running <container>: succeeds while the container runs.
running() {
  local container="$1"
  [[ "$(docker inspect --format '{{.State.Running}}' "${container}" 2>/dev/null)" == true ]]
}

# bootstrap_line <container> [n]: waits until the agent has logged the outcome
# of its bootstrap n times (once per start, 1 by default) and prints the nth
# line, or prints nothing once the container has stopped or after
# WAIT_SECONDS.
bootstrap_line() {
  local container="$1" n="${2:-1}" deadline=$((SECONDS + WAIT_SECONDS)) line
  while ((SECONDS < deadline)); do
    line="$(docker logs "${container}" 2>&1 | grep -o 'trusted providers: [0-9]* of [0-9]* providers bootstrapped' | sed -n "${n}p" || true)"
    if [[ -n "${line}" ]]; then
      echo "${line}"
      return
    fi
    running "${container}" || return 0
    sleep 1
  done
}

# failed_providers <container>: prints the ids of the providers whose fetch the
# agent logged as failed, separated by spaces.
failed_providers() {
  local container="$1"
  docker logs "${container}" 2>&1 | grep 'trusted providers: ' | grep -o "for provider '[^']*'" |
    sed "s/^for provider '\\(.*\\)'\$/\\1/" | sort -u | tr '\n' ' ' | sed 's/ $//' || true
}

# health <container>: prints the status /health answers, polling until the
# listener answers at all, or prints none once the container has stopped or
# after WAIT_SECONDS.
health() {
  local container="$1" deadline=$((SECONDS + WAIT_SECONDS)) status
  while ((SECONDS < deadline)); do
    status="$(docker exec "${container}" curl -s -m 2 -o /dev/null -w '%{http_code}' localhost:8181/health 2>/dev/null || true)"
    if [[ -n "${status}" && "${status}" != 000 ]]; then
      echo "${status}"
      return
    fi
    running "${container}" || break
    sleep 1
  done
  echo none
}

BOTH="trusted providers: 2 of 2 providers bootstrapped"
ONE="trusted providers: 1 of 2 providers bootstrapped"

# The image as built.
agent="$(run_agent image "${work}/cert")"
containers+=("${agent}")
line="$(bootstrap_line "${agent}")"
status="$(health "${agent}")"
if [[ "${line}" == "${BOTH}" && "${status}" == 200 ]]; then
  pass "${IMAGE} trusts the CA in /tmp/cert and the public CAs of its image"
else
  fail "${IMAGE} logged '${line:-no bootstrap line within ${WAIT_SECONDS}s}' and /health answered ${status}, expected 2 of 2 providers and 200. The log below names the provider that failed: 'private-ca' means the CA in /tmp/cert was not trusted, 'public-ca' that the CA bundle of the image was not or ${PUBLIC_JWKS_URI} is unreachable. The image should set SSL_CERT_DIR=/tmp/cert and SSL_CERT_FILE on its bundle; check with docker inspect --format '{{.Config.Env}}' ${IMAGE}:"
  docker logs "${agent}" 2>&1 | tail -40 >&2
fi
comm="$(docker exec "${agent}" cat /proc/1/comm 2>/dev/null || true)"
if [[ "${comm}" == authz-agent ]]; then
  pass "the agent is process 1 of its container"
else
  fail "process 1 of the container is '${comm:-unknown}', expected authz-agent. The image should have the agent binary as its ENTRYPOINT, with no entrypoint script of the base image before it; check with docker inspect --format '{{json .Config.Entrypoint}}' ${IMAGE}"
fi

# The same run with SSL_CERT_DIR set to the empty string, which Go reads as
# unset, so it looks for certificates in its default directories only.
no_dir="$(run_agent no-cert-dir "${work}/cert" -e SSL_CERT_DIR=)"
containers+=("${no_dir}")
line="$(bootstrap_line "${no_dir}")"
failed="$(failed_providers "${no_dir}")"
if [[ "${line}" == "${ONE}" && "${failed}" == private-ca ]]; then
  pass "with SSL_CERT_DIR empty, the CA in /tmp/cert is not trusted"
else
  fail "with -e SSL_CERT_DIR= the agent logged '${line:-no bootstrap line within ${WAIT_SECONDS}s}' and failed providers '${failed}', expected 1 of 2 and private-ca. The run of the image as built then does not show that the CA in /tmp/cert is trusted because the image sets SSL_CERT_DIR:"
  docker logs "${no_dir}" 2>&1 | tail -40 >&2
fi

# A restart after the CA is removed from /tmp/cert, as the kubelet removes a
# key that leaves the Secret.
restarted="$(run_agent restart "${work}/cert-restart")"
containers+=("${restarted}")
before="$(bootstrap_line "${restarted}")"
rm "${work}/cert-restart/corporate-ca"
docker restart -t 10 "${restarted}" >/dev/null
line="$(bootstrap_line "${restarted}" 2)"
failed="$(failed_providers "${restarted}")"
if [[ "${before}" == "${BOTH}" && "${line}" == "${ONE}" && "${failed}" == private-ca ]]; then
  pass "a CA removed from /tmp/cert is no longer trusted after a restart"
else
  fail "the agent logged '${before:-nothing}' before the CA was removed from /tmp/cert and '${line:-nothing}' after the restart, with failed providers '${failed}', expected 2 of 2, then 1 of 2 and private-ca. A restart should trust only what /tmp/cert holds at the new start; a copy of the CA kept in a volume of the container survives the restart:"
  docker logs "${restarted}" 2>&1 | tail -40 >&2
fi

# A run on the volumes of a container that emptied the bundle in the image's
# /etc/ssl/certs volume. The bundle the agent reads is a copy outside the
# volumes, so public-ca still loads.
emptied="$(docker run -d --name "emptied-${network}" --user 0 --entrypoint /bin/sh "${IMAGE}" \
  -c ': >/etc/ssl/certs/ca-certificates.crt')"
containers+=("${emptied}")
docker wait "${emptied}" >/dev/null
volume="$(run_agent volume "${work}/cert" --volumes-from "${emptied}")"
containers+=("${volume}")
line="$(bootstrap_line "${volume}")"
if [[ "${line}" == "${BOTH}" ]]; then
  pass "an emptied bundle in the /etc/ssl/certs volume does not change what the agent trusts"
else
  fail "on the volumes of a container that emptied /etc/ssl/certs/ca-certificates.crt the agent logged '${line:-no bootstrap line within ${WAIT_SECONDS}s}', expected 2 of 2. The agent should read the bundle that SSL_CERT_FILE names outside the image's volumes; check with docker inspect --format '{{.Config.Env}}' ${IMAGE}:"
  docker logs "${volume}" 2>&1 | tail -40 >&2
fi

# The copy of the bundle that SSL_CERT_FILE names, written to by the image's uid
# and by a uid in the root group, as OpenShift assigns one. The root file
# system is writable here, so only the owner and the mode of the file stop the
# write. The write runs in a subshell, because a failed redirection of the
# special built-in : ends the shell itself.
for user in 10001:10001 1000770000:0; do
  # shellcheck disable=SC2016 # expanded by the container's shell
  if docker run --rm --user "${user}" --entrypoint /bin/sh "${IMAGE}" \
    -c '[ -n "${SSL_CERT_FILE}" ] && [ -r "${SSL_CERT_FILE}" ] && ! (: >>"${SSL_CERT_FILE}") 2>/dev/null'; then
    pass "uid ${user%%:*} reads the bundle that SSL_CERT_FILE names and cannot write it"
  else
    fail "as ${user}, the bundle that SSL_CERT_FILE names is missing, unreadable, or writable. The image should set SSL_CERT_FILE to a copy of the bundle that root owns, mode 0444; check with docker run --rm --entrypoint /bin/sh ${IMAGE} -c 'ls -l \"\$SSL_CERT_FILE\"'"
  fi
done

if [[ "${failures}" -gt 0 ]]; then
  echo "image CA checks: ${failures} failed" >&2
  exit 1
fi
echo "image CA checks: all passed"
