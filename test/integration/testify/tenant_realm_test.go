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

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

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

// TestAbsentRealm sends a token whose iss names a realm that Keycloak does not
// have. The token is well formed and current, so the agent refuses it for its
// key alone.
func (s *RuntimeSuite) TestAbsentRealm() {
	token := s.tokenOfAbsentRealm()
	order := map[string]interface{}{"type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}}

	s.Step("tenant_realm.absent_realm_authorization.401", func() {
		s.postRefusedWith401("/access/v1/check/resource", incomingTokenHeader(token), order, challengeInvalidToken)
	})

	s.Step("tenant_realm.absent_realm_incoming_token.deny", func() {
		h := incomingTokenHeader(s.validAdminToken)
		h["Incoming-Token"] = "Bearer " + token
		code, b := s.post("/access/v1/check/resource", h, order)
		s.Require().Equal(200, code, "body: %s", string(b))
		s.Assert().Equal("false", bodyStr(b), "admin in Authorization may read ORDER and must not replace the refused subject")
	})
}

// tokenOfAbsentRealm returns a token of an administrator, signed RS256 with a
// key of its own, whose iss is the issuer of the suite's realm with another
// realm name.
func (s *RuntimeSuite) tokenOfAbsentRealm() string {
	s.T().Helper()
	realms := s.cfg.KcBaseURL[:strings.LastIndex(s.cfg.KcBaseURL, "/")+1]
	now := time.Now().Unix()
	encode := func(v map[string]interface{}) string {
		b, err := json.Marshal(v)
		s.Require().NoError(err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signed := encode(map[string]interface{}{"alg": "RS256", "typ": "JWT", "kid": "key-of-absent-realm"}) + "." +
		encode(map[string]interface{}{
			"iss": realms + "absent-realm", "sub": "u1", "preferred_username": "admin",
			"iat": now, "exp": now + 600,
			"realm_access": map[string]interface{}{"roles": []string{"ROLE_ADMINISTRATOR"}},
		})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	s.Require().NoError(err)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	s.Require().NoError(err)
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}
