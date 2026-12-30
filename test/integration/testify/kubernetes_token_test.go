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
	"os"
	"strings"
)

// TestKubernetesToken sends the service account token of the suite's Pod, which
// the API server signed, as the token of the caller. A service account has no
// roles, and ORDER needs one.
func (s *RuntimeSuite) TestKubernetesToken() {
	if s.cfg.KubernetesTokenFile == "" {
		s.T().Skip("KUBERNETES_TOKEN_FILE is empty: the stand has no Kubernetes API server that signs tokens")
	}
	raw, err := os.ReadFile(s.cfg.KubernetesTokenFile)
	s.Require().NoError(err, "the service account token of the suite (suite.tokenAudience of the test-stand chart)")
	service := strings.TrimSpace(string(raw))

	for _, tc := range []struct{ step, incoming, want string }{
		{"kubernetes_token.caller_asks_for_a_user", "Bearer " + s.validAdminToken, "true"},
		{"kubernetes_token.caller_asks_for_itself.deny", "", "false"},
	} {
		s.Step(tc.step, func() {
			h := incomingTokenHeader(service)
			if tc.incoming != "" {
				h["Incoming-Token"] = tc.incoming
			}
			code, b := s.post("/access/v1/check/resource", h,
				map[string]interface{}{"type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}})
			s.Require().Equal(200, code, "body: %s", string(b))
			s.Assert().Equal(tc.want, bodyStr(b))
		})
	}
}
