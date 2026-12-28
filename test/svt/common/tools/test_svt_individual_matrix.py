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

import http.server
import json
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import svt_individual_matrix as sim  # noqa: E402


class _RecordingServer:
    def __init__(self, token_status: int = 200, token_body: dict | None = None):
        self.token_status = token_status
        self.token_body = token_body if token_body is not None else {"access_token": "svt-m2m-jwt"}
        self.requests: list[dict] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                parent.requests.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "content_type": self.headers.get("Content-Type", ""),
                        "form": urllib.parse.parse_qs(raw),
                    }
                )
                body = json.dumps(parent.token_body).encode("utf-8")
                self.send_response(parent.token_status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                parent.requests.append(
                    {
                        "method": "PUT",
                        "path": self.path,
                        "authorization": self.headers.get("Authorization", ""),
                        "content_type": self.headers.get("Content-Type", ""),
                        "body": raw,
                    }
                )
                status = 201 if "/domainPIPs/" in self.path else 200
                self.send_response(status)
                self.end_headers()

            def log_message(self, format, *args):  # noqa: A002
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)


class TestSVTM2MSeeding(unittest.TestCase):
    def test_fetch_svt_m2m_token_and_seed_send_form_grant_and_bearer_header(self) -> None:
        srv = _RecordingServer()
        self.addCleanup(srv.close)
        orig_kc = sim.SVT_KC_PORT
        orig_pa = sim.SVT_AUTHZ_POLICY_ADMIN_PORT
        orig_dom = sim.SVT_AUTHZ_POLICY_ADMIN_DOMAIN
        sim.SVT_KC_PORT = srv.port
        sim.SVT_AUTHZ_POLICY_ADMIN_PORT = srv.port
        sim.SVT_AUTHZ_POLICY_ADMIN_DOMAIN = "SVT"
        self.addCleanup(setattr, sim, "SVT_KC_PORT", orig_kc)
        self.addCleanup(setattr, sim, "SVT_AUTHZ_POLICY_ADMIN_PORT", orig_pa)
        self.addCleanup(setattr, sim, "SVT_AUTHZ_POLICY_ADMIN_DOMAIN", orig_dom)

        token = sim.fetch_svt_m2m_token()
        self.assertEqual(token, "svt-m2m-jwt")
        self.assertEqual(len(srv.requests), 1)
        req = srv.requests[0]
        self.assertEqual(req["path"], "/realms/svt-test/protocol/openid-connect/token")
        self.assertEqual(
            req["form"],
            {
                "grant_type": ["client_credentials"],
                "client_id": ["svt-m2m"],
                "client_secret": ["svt-m2m-secret"],
            },
        )

        with tempfile.TemporaryDirectory() as tmp:
            payload_path = pathlib.Path(tmp) / "seed.json"
            payload_path.write_bytes(b"[]")
            for kind in ("domainPolicies", "domainPIPs"):
                with self.subTest(kind=kind):
                    sim.seed_via_authz_policy_admin(kind, payload_path)
                    put_req = srv.requests[-1]
                    self.assertEqual(put_req["method"], "PUT")
                    self.assertEqual(put_req["path"], f"/access/v1/simplifiedPolicies/{kind}/SVT")
                    self.assertEqual(put_req["authorization"], "Bearer svt-m2m-jwt")
                    self.assertEqual(put_req["content_type"], "application/json")
                    self.assertEqual(put_req["body"], b"[]")

    def test_fetch_svt_m2m_token_raises_on_non_200(self) -> None:
        srv = _RecordingServer(token_status=401, token_body={"error": "invalid_client"})
        self.addCleanup(srv.close)
        orig_kc = sim.SVT_KC_PORT
        sim.SVT_KC_PORT = srv.port
        self.addCleanup(setattr, sim, "SVT_KC_PORT", orig_kc)

        with self.assertRaises(RuntimeError):
            sim.fetch_svt_m2m_token()


if __name__ == "__main__":
    unittest.main()
