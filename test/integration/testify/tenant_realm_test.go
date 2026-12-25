// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build integration

package runtimetest

// TestTenantRealm checks tenant realms, which Keycloak names by an identifier.
// The agent loads the keys of a realm when a token of it arrives, and does not
// ask tenant-manager about the realm: the tenant-manager emulator knows the
// tenant of the first realm, default, and not that of the second, unregistered.
func (s *RuntimeSuite) TestTenantRealm() {
	for _, tc := range []struct{ step, realm string }{
		{"tenant_realm.resolved_realm_token_accepted", s.cfg.KcTenantBaseURL},
		{"tenant_realm.unregistered_realm_token_accepted", s.cfg.KcUnregisteredTenantBaseURL},
	} {
		s.Step(tc.step, func() {
			token, err := GetKeycloakToken(tc.realm, s.cfg.KcClientID, s.cfg.KcClientSecret,
				s.cfg.KcTokenScope, s.cfg.KcAdminUser, s.cfg.KcPassword, s.currentRequestID())
			s.Require().NoError(err, "token from %s", tc.realm)

			code, b := s.post("/access/v1/check/resource", incomingTokenHeader(token),
				map[string]interface{}{"type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}})
			s.Require().Equal(200, code, "body: %s", string(b))
			s.Assert().Equal("true", bodyStr(b))
		})
	}
}
