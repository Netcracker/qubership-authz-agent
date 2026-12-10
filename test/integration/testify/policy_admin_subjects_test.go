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

import "net/http"

// Names of the domain, the resource type, and the operations that
// TestPolicyAdminSubjects writes. No other test of the suite uses them.
const (
	subjectsDomain       = "E2E_Q3"
	subjectsResource     = "E2E_Q3"
	subjectsM2MOperation = "M2M_ONLY"
	subjectsSvcOperation = "SERVICE_ACCOUNT_ONLY"
)

// TestPolicyAdminSubjects checks that a policy that names its subject by
// allowM2MAccess or by serviceAccounts, written through authz-policy-admin,
// lets in the token that holds the matching role and no other: ROLE_M2M for
// allowM2MAccess and ROLE_svc-e2e for the service account svc-e2e. The
// accounts m2m-e2e and svc-e2e of the authz-test realm each hold one of the
// two roles.
func (s *RuntimeSuite) TestPolicyAdminSubjects() {
	var m2mToken, svcToken string

	s.Step("policy_admin_subjects.token_acquire", func() {
		var err error
		m2mToken, err = GetKeycloakToken(s.cfg.KcBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, "m2m-e2e", s.cfg.KcPassword, s.currentRequestID())
		s.Require().NoError(err, "token of m2m-e2e")
		svcToken, err = GetKeycloakToken(s.cfg.KcBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, "svc-e2e", s.cfg.KcPassword, s.currentRequestID())
		s.Require().NoError(err, "token of svc-e2e")
	})

	s.Step("policy_admin_subjects.upload", func() {
		policies := `[
			{"component":"E2E_Q3","resourceType":"` + subjectsResource + `","operation":"` + subjectsM2MOperation + `","allowM2MAccess":true},
			{"component":"E2E_Q3","resourceType":"` + subjectsResource + `","operation":"` + subjectsSvcOperation + `","serviceAccounts":["svc-e2e"]}
		]`
		s.Require().NoError(UploadPoliciesToDomain(s.cfg.ACStubURL, subjectsDomain, []byte(policies), s.currentRequestID()))
		s.waitForACPull()
	})

	for _, c := range []struct {
		step, operation string
		token           *string
		want            string
	}{
		{"policy_admin_subjects.m2m_allowed", subjectsM2MOperation, &m2mToken, "true"},
		{"policy_admin_subjects.m2m_denied_the_service_account_operation", subjectsSvcOperation, &m2mToken, "false"},
		{"policy_admin_subjects.service_account_allowed", subjectsSvcOperation, &svcToken, "true"},
		{"policy_admin_subjects.service_account_denied_the_m2m_operation", subjectsM2MOperation, &svcToken, "false"},
	} {
		s.Step(c.step, func() {
			body := map[string]interface{}{"type": subjectsResource, "operation": c.operation, "resource": map[string]interface{}{}}
			code, b := s.post("/access/v1/check/resource?tenant_id=default", incomingTokenHeader(*c.token), body)
			s.Require().Equal(http.StatusOK, code, "body: %s", string(b))
			s.Assert().Equal(c.want, bodyStr(b), "check/resource %s %s", subjectsResource, c.operation)
		})
	}

	// The step runs after a failed step too, so no later test of the suite
	// pulls the policies of the domain.
	s.Step("policy_admin_subjects.empty_domain", func() {
		s.Require().NoError(UploadPoliciesToDomain(s.cfg.ACStubURL, subjectsDomain, []byte(`[]`), s.currentRequestID()))
		s.waitForACPull()
	})
}
