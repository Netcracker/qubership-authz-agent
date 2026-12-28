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
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// verifierLeeway matches internal/token/verify.DefaultLeeway (ADR-0091 R44)
// without importing the root Go module from the standalone testify module.
const verifierLeeway = 30 * time.Second

const (
	accessTestDomain       = "E2E_ACCESS"
	accessTestOtherDomain  = "E2E_ACCESS_OTHER"
	accessNonDefaultTenant = "0d9e8f7a-6b5c-4d3e-2f1a-0b9c8d7e6f5a"
)

// accessDistributionRoutes is the closed set of all seven ADR-0111 R8
// distribution routes registered by Server.PublicRoutes.
var accessDistributionRoutes = []string{
	"/access/v3/config/policySets",
	"/access/v4/config/policySets",
	"/access/v3/config/pips",
	"/access/v3/config/obligations",
	"/access/v3/config/polling",
	"/access/v1/config/export/all/active",
	"/access/v1/pip/export/all",
}

func accessPolicyBody(domain, resourceType string) []byte {
	return []byte(fmt.Sprintf(
		`[{"component":%q,"resourceType":%q,"operation":"WRITE_PROBE","roles":["ROLE_ADMINISTRATOR"]}]`,
		domain, resourceType,
	))
}

// TestPolicyAdminAccess exercises live ADR-0111 authentication, tenant-selector
// enforcement, caller-class authorization, HEAD parity, and ADR-0095 refusal
// metrics on authz-policy-admin against live Keycloak realms, tenant-manager,
// and projected Kubernetes ServiceAccount tokens.
func (s *RuntimeSuite) TestPolicyAdminAccess() {
	runTag := fmt.Sprintf("R%d", time.Now().UnixNano())
	cleanup := newProbeCleanupTracker()

	var (
		beforeSnap            MetricsSnapshot
		expectedRefusals      = map[string]float64{}
		defaultTenantAdminTok string
		otherTenantAdminTok   string
		claimlessAdminTok     string
		nonAdminUserTok       string
		readonlyM2MTok        string
		policyManagerM2MTok   string
		k8sPolicyManagerTok   string
		k8sWrongAudTok        string
	)

	doPAP := func(method, path string, headers map[string]string, body any) (int, []byte, http.Header) {
		s.T().Helper()
		hdr := s.headersWithRequestID(headers)
		code, respBody, _, respHdr, err := DoHTTPFullNoRedirect(method, s.cfg.ACStubURL+path, hdr, body)
		s.Require().NoError(err, "%s %s", method, path)
		return code, respBody, respHdr
	}

	scrapeMetrics := func() MetricsSnapshot {
		s.T().Helper()
		snap, err := ScrapeAggregatedPrometheusMetrics(
			s.cfg.PolicyAdminMetricsURL+"/prometheus", nil, nil, s.headersWithRequestID(nil))
		s.Require().NoError(err, "scrape aggregated metrics from %s/prometheus", s.cfg.PolicyAdminMetricsURL)
		return snap
	}

	assertRefusalShape := func(method, path string, code int, body []byte, hdr http.Header, wantCode int, wantWWWAuth string) {
		s.T().Helper()
		s.Assert().Equal(wantCode, code, "%s %s status (body=%q)", method, path, string(body))
		s.Assert().Empty(body, "%s %s refusal body must be empty", method, path)
		s.Assert().Empty(hdr.Get("Content-Type"), "%s %s refusal must omit Content-Type", method, path)
		s.Assert().NotEmpty(hdr.Get("X-Request-Id"), "%s %s refusal must include X-Request-Id", method, path)
		if wantWWWAuth != "" {
			s.Assert().Equal(wantWWWAuth, hdr.Get("WWW-Authenticate"), "%s %s WWW-Authenticate", method, path)
		} else {
			s.Assert().Empty(hdr.Get("WWW-Authenticate"), "%s %s WWW-Authenticate", method, path)
		}
	}

	assertExactRefusalDelta := func(method, path string, before, after MetricsSnapshot, wantReason string) {
		s.T().Helper()
		err := CompareMetricsSnapshots(before, after, map[string]float64{wantReason: 1})
		s.Assert().NoError(err, "%s %s refusal metric delta", method, path)
		expectedRefusals[wantReason]++
	}

	expectRefusal := func(method, path string, headers map[string]string, body any, wantCode int, wantWWWAuth, wantReason string) {
		s.T().Helper()
		before := scrapeMetrics()
		code, respBody, respHdr := doPAP(method, path, headers, body)
		assertRefusalShape(method, path, code, respBody, respHdr, wantCode, wantWWWAuth)
		after := scrapeMetrics()
		assertExactRefusalDelta(method, path, before, after, wantReason)
	}

	expectRawHeadRefusal := func(path string, headers map[string]string, wantCode int, wantWWWAuth, wantReason string) {
		s.T().Helper()
		before := scrapeMetrics()
		code, respHdr, wireBody, err := DoRawHTTP(http.MethodHead, s.cfg.ACStubURL+path, s.headersWithRequestID(headers))
		s.Require().NoError(err, "raw HEAD %s", path)
		assertRefusalShape(http.MethodHead, path, code, wireBody, respHdr, wantCode, wantWWWAuth)
		s.Assert().Empty(respHdr.Values("Content-Length"), "HEAD %s refusal must omit Content-Length", path)
		after := scrapeMetrics()
		assertExactRefusalDelta(http.MethodHead, path, before, after, wantReason)
	}

	assertDistributedTenant := func(token, resourceType, wantTenant string) {
		s.T().Helper()
		code, body, _ := doPAP(http.MethodGet, "/access/v3/config/policySets", map[string]string{"Authorization": "Bearer " + token}, nil)
		s.Require().Equal(http.StatusOK, code, "GET /access/v3/config/policySets body=%q", string(body))
		tenants, err := DistributedPolicySetTenants(body, resourceType)
		s.Require().NoError(err, "parse distributed policySets for %s", resourceType)
		s.Assert().Equal([]string{wantTenant}, tenants, "distributed tenantId for %s", resourceType)
	}

	clearProbeDomain := func(token, requestPath, readbackToken, readbackPath, marker string, target probeTarget) {
		s.T().Helper()
		code, body, _ := doPAP(http.MethodPut, requestPath, incomingTokenHeader(token), []byte(`[]`))
		s.Assert().Equal(http.StatusOK, code, "cleanup PUT %s body=%q", requestPath, string(body))
		if code != http.StatusOK {
			return
		}
		readCode, readBody, _ := doPAP(http.MethodGet, readbackPath, map[string]string{"Authorization": "Bearer " + readbackToken}, nil)
		s.Assert().Equal(http.StatusOK, readCode, "cleanup readback GET %s body=%q", readbackPath, string(readBody))
		s.Assert().NotContains(string(readBody), marker, "cleanup readback GET %s must not still contain %s", readbackPath, marker)
		s.Assert().NotContains(string(readBody), runTag, "cleanup readback GET %s must not still contain run tag %s", readbackPath, runTag)
		cleanup.ClearInline(target, code, readCode, readBody, marker, runTag)
	}

	// Run setup at parent-test level via SetupStep so any prerequisite failure
	// aborts the entire TestPolicyAdminAccess before any write executes, and
	// filtered single-step runs still obtain tokens and cleanup credentials.
	s.SetupStep("policy_admin_access.setup_tokens_and_baseline", func() error {
		var err error
		policyManagerM2MTok, _, err = GetKeycloakClientCredentialsToken(
			s.cfg.KcCloudCommonTokenURL, s.cfg.KcM2MClientID, s.cfg.KcM2MClientSecret, s.currentRequestID())
		if err != nil {
			return fmt.Errorf("acquire policy-manager M2M token: %w", err)
		}
		if err := VerifyKeycloakFixtureClaims("policy-manager M2M", policyManagerM2MTok,
			[]string{"ROLE_M2M", "ROLE_POLICY_MANAGER"}, "", false); err != nil {
			return err
		}

		readonlyM2MTok, _, err = GetKeycloakClientCredentialsToken(
			s.cfg.KcCloudCommonTokenURL, s.cfg.KcM2MReadonlyClientID, s.cfg.KcM2MReadonlyClientSecret, s.currentRequestID())
		if err != nil {
			return fmt.Errorf("acquire readonly M2M token: %w", err)
		}
		if err := VerifyKeycloakFixtureClaims("readonly M2M", readonlyM2MTok,
			[]string{"ROLE_M2M"}, "", false); err != nil {
			return err
		}

		defaultTenantAdminTok, err = GetKeycloakToken(
			s.cfg.KcTenantBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, "tenant-admin", s.cfg.KcPassword, s.currentRequestID())
		if err != nil {
			return fmt.Errorf("acquire default-tenant tenant-admin token: %w", err)
		}
		if err := VerifyKeycloakFixtureClaims("default-tenant admin", defaultTenantAdminTok,
			[]string{"ROLE_TENANT-ADMIN"}, s.cfg.ExpectedDefaultTenant, true); err != nil {
			return err
		}

		otherTenantAdminTok, err = GetKeycloakToken(
			s.cfg.KcUnregisteredTenantBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, "tenant-admin", s.cfg.KcPassword, s.currentRequestID())
		if err != nil {
			return fmt.Errorf("acquire non-default-tenant tenant-admin token: %w", err)
		}
		if err := VerifyKeycloakFixtureClaims("non-default-tenant admin", otherTenantAdminTok,
			[]string{"ROLE_TENANT-ADMIN"}, accessNonDefaultTenant, true); err != nil {
			return err
		}

		claimlessAdminTok, err = GetKeycloakToken(
			s.cfg.KcTenantBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, "tenant-admin-no-claim", s.cfg.KcPassword, s.currentRequestID())
		if err != nil {
			return fmt.Errorf("acquire claimless tenant-admin token: %w", err)
		}
		if err := VerifyKeycloakFixtureClaims("tenant-admin-no-claim", claimlessAdminTok,
			[]string{"ROLE_TENANT-ADMIN"}, "", false); err != nil {
			return err
		}

		nonAdminUserTok, err = GetKeycloakToken(
			s.cfg.KcTenantBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, "tenant-user", s.cfg.KcPassword, s.currentRequestID())
		if err != nil {
			return fmt.Errorf("acquire non-admin tenant user token: %w", err)
		}
		if err := VerifyKeycloakFixtureClaims("tenant-user", nonAdminUserTok,
			[]string{"ROLE_ADMINISTRATOR"}, s.cfg.ExpectedDefaultTenant, true); err != nil {
			return err
		}

		rawK8sTok, err := os.ReadFile(s.cfg.PolicyAdminK8sTokenFile)
		if err != nil {
			return fmt.Errorf("read projected netcracker SA token %s: %w", s.cfg.PolicyAdminK8sTokenFile, err)
		}
		k8sPolicyManagerTok = strings.TrimSpace(string(rawK8sTok))
		if k8sPolicyManagerTok == "" {
			return fmt.Errorf("projected netcracker SA token %s is empty", s.cfg.PolicyAdminK8sTokenFile)
		}

		rawWrongAudTok, err := os.ReadFile(s.cfg.PolicyAdminK8sWrongAudTokenFile)
		if err != nil {
			return fmt.Errorf("read projected wrong-audience SA token %s: %w", s.cfg.PolicyAdminK8sWrongAudTokenFile, err)
		}
		k8sWrongAudTok = strings.TrimSpace(string(rawWrongAudTok))
		if k8sWrongAudTok == "" {
			return fmt.Errorf("projected wrong-audience SA token %s is empty", s.cfg.PolicyAdminK8sWrongAudTokenFile)
		}
		if err := VerifyProjectedK8sTokenPair(k8sPolicyManagerTok, k8sWrongAudTok, "runtime-suite"); err != nil {
			return err
		}

		beforeSnap, err = ScrapeAggregatedPrometheusMetrics(
			s.cfg.PolicyAdminMetricsURL+"/prometheus", nil, nil, s.headersWithRequestID(nil))
		if err != nil {
			return fmt.Errorf("scrape baseline metrics: %w", err)
		}
		return nil
	})

	// Capture the subtest *testing.T before testify/suite restores the parent T
	// when TestPolicyAdminAccess returns, so fallback cleanup failures fail this
	// test directly. Only targets marked dirty by an allowed write are flushed.
	cleanupT := s.T()
	cleanupT.Cleanup(func() {
		hdr := map[string]string{
			"Authorization": "Bearer " + policyManagerM2MTok,
			"Content-Type":  "application/json",
		}
		for _, err := range cleanup.Flush(func(path string) (int, error) {
			code, _, _, _, reqErr := DoHTTPFullNoRedirect(http.MethodPut, s.cfg.ACStubURL+path, hdr, []byte(`[]`))
			return code, reqErr
		}) {
			cleanupT.Errorf("%v", err)
		}
	})

	s.Step("policy_admin_access.missing_token.401", func() {
		expectRefusal(http.MethodGet, "/access/v1/technical/defaultTenant", nil, nil,
			http.StatusUnauthorized, "Bearer", "TOKEN_MISSING")
	})

	s.Step("policy_admin_access.bad_scheme.401", func() {
		expectRefusal(http.MethodGet, "/access/v1/technical/defaultTenant",
			map[string]string{"Authorization": "Basic dXNlcjpwYXNz"}, nil,
			http.StatusUnauthorized, "Bearer", "TOKEN_SCHEME_INVALID")
	})

	s.Step("policy_admin_access.expired_token.401", func() {
		claims, err := DecodeJWTPayload(s.expiredAdminToken)
		s.Require().NoError(err, "decode expired admin JWT")
		expNum, ok := claims["exp"].(json.Number)
		s.Require().True(ok, "expired admin JWT exp claim must be a JSON number, got %T", claims["exp"])
		expSec, err := expNum.Int64()
		s.Require().NoError(err, "parse expired admin JWT exp")

		// Wait past exp + verifierLeeway so verify.Verify refuses with TOKEN_EXPIRED
		// even when this test runs standalone without earlier suite steps, failing
		// fast if a broken realm fixture produces a wait beyond the test deadline.
		waitUntil := time.Unix(expSec, 0).Add(verifierLeeway + 2*time.Second)
		deadline, hasDeadline := s.T().Deadline()
		remaining, err := BoundedTokenExpiryWait(time.Now(), waitUntil, deadline, hasDeadline)
		s.Require().NoError(err, "expired admin token wait exceeds test deadline")
		if remaining > 0 {
			time.Sleep(remaining)
		}

		expectRefusal(http.MethodGet, "/access/v1/technical/defaultTenant",
			map[string]string{"Authorization": "Bearer " + s.expiredAdminToken}, nil,
			http.StatusUnauthorized, `Bearer error="invalid_token"`, "TOKEN_EXPIRED")
	})

	s.Step("policy_admin_access.k8s_wrong_audience.401", func() {
		expectRefusal(http.MethodGet, "/access/v1/technical/defaultTenant",
			map[string]string{"Authorization": "Bearer " + k8sWrongAudTok}, nil,
			http.StatusUnauthorized, `Bearer error="invalid_token"`, "TOKEN_AUDIENCE_INVALID")
	})

	s.Step("policy_admin_access.default_tenant_admin.own_write_and_distribution", func() {
		marker := "E2E_ACCESS_DEF_ADMIN_" + runTag
		hdr := incomingTokenHeader(defaultTenantAdminTok)
		otherAuth := map[string]string{"Authorization": "Bearer " + otherTenantAdminTok}
		domainPath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain
		target := probeTarget{Domain: accessTestDomain}

		cleanup.MarkDirty(target)
		code, body, _ := doPAP(http.MethodPut, domainPath, hdr, accessPolicyBody(accessTestDomain, marker))
		s.Require().Equal(http.StatusOK, code, "PUT %s body=%q", domainPath, string(body))

		code, body, _ = doPAP(http.MethodGet, domainPath, hdr, nil)
		s.Assert().Equal(http.StatusOK, code, "GET %s body=%q", domainPath, string(body))
		s.Assert().Contains(string(body), marker, "GET %s must return written policy", domainPath)

		code, otherBody, _ := doPAP(http.MethodGet, domainPath, otherAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "other-tenant GET %s body=%q", domainPath, string(otherBody))
		s.Assert().NotContains(string(otherBody), marker, "non-default tenant must not see default-tenant policy")

		for _, route := range accessDistributionRoutes {
			code, distBody, _ := doPAP(http.MethodGet, route, map[string]string{"Authorization": "Bearer " + defaultTenantAdminTok}, nil)
			s.Assert().Equal(http.StatusOK, code, "GET %s as default-tenant admin body=%q", route, string(distBody))
			if route == "/access/v3/config/policySets" {
				tenants, err := DistributedPolicySetTenants(distBody, marker)
				s.Require().NoError(err, "parse distributed policySets")
				s.Assert().Equal([]string{s.cfg.ExpectedDefaultTenant}, tenants, "distributed tenantId for %s", marker)
			}
		}

		clearProbeDomain(defaultTenantAdminTok, domainPath, readonlyM2MTok, domainPath, marker, target)
	})

	s.Step("policy_admin_access.default_tenant_admin.other_tenant_mismatch.403", func() {
		qPath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain + "?tenant_id=" + accessNonDefaultTenant
		expectRefusal(http.MethodGet, qPath,
			map[string]string{"Authorization": "Bearer " + defaultTenantAdminTok}, nil,
			http.StatusForbidden, "", "CALLER_TENANT_MISMATCH")

		hPath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain
		expectRefusal(http.MethodGet, hPath,
			map[string]string{
				"Authorization": "Bearer " + defaultTenantAdminTok,
				"Tenant":        accessNonDefaultTenant,
			}, nil,
			http.StatusForbidden, "", "CALLER_TENANT_MISMATCH")
	})

	s.Step("policy_admin_access.non_default_tenant_admin.own_write_and_distribution_refused", func() {
		marker := "E2E_ACCESS_NONDEF_ADMIN_" + runTag
		hdr := incomingTokenHeader(otherTenantAdminTok)
		defAuth := map[string]string{"Authorization": "Bearer " + defaultTenantAdminTok}
		domainPath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestOtherDomain
		target := probeTarget{Domain: accessTestOtherDomain, TenantID: accessNonDefaultTenant}

		cleanup.MarkDirty(target)
		code, body, _ := doPAP(http.MethodPut, domainPath, hdr, accessPolicyBody(accessTestOtherDomain, marker))
		s.Require().Equal(http.StatusOK, code, "PUT %s as non-default tenant admin body=%q", domainPath, string(body))

		code, body, _ = doPAP(http.MethodGet, domainPath, hdr, nil)
		s.Assert().Equal(http.StatusOK, code, "GET %s as non-default tenant admin body=%q", domainPath, string(body))
		s.Assert().Contains(string(body), marker, "GET %s must return written policy", domainPath)

		code, defBody, _ := doPAP(http.MethodGet, domainPath, defAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "default-tenant GET %s body=%q", domainPath, string(defBody))
		s.Assert().NotContains(string(defBody), marker, "default tenant must not see non-default-tenant policy")

		assertDistributedTenant(readonlyM2MTok, marker, accessNonDefaultTenant)

		otherAuth := map[string]string{"Authorization": "Bearer " + otherTenantAdminTok}
		for _, route := range accessDistributionRoutes {
			expectRefusal(http.MethodGet, route, otherAuth, nil,
				http.StatusForbidden, "", "CALLER_NOT_ALLOWED")
		}

		clearProbeDomain(otherTenantAdminTok, domainPath, readonlyM2MTok, domainPath+"?tenant_id="+accessNonDefaultTenant, marker, target)
	})

	s.Step("policy_admin_access.tenant_admin_without_claim.403", func() {
		authHdr := map[string]string{"Authorization": "Bearer " + claimlessAdminTok}
		for _, path := range []string{
			"/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain,
			"/access/v3/config/policySets",
		} {
			expectRefusal(http.MethodGet, path, authHdr, nil,
				http.StatusForbidden, "", "CALLER_NOT_ALLOWED")
		}
	})

	s.Step("policy_admin_access.user_without_tenant_admin_role.403", func() {
		authHdr := map[string]string{"Authorization": "Bearer " + nonAdminUserTok}
		for _, path := range []string{
			"/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain,
			"/access/v3/config/policySets",
		} {
			expectRefusal(http.MethodGet, path, authHdr, nil,
				http.StatusForbidden, "", "CALLER_NOT_ALLOWED")
		}
	})

	s.Step("policy_admin_access.m2m_readonly.reads_allowed_writes_refused", func() {
		sentinelMarker := "E2E_ACCESS_RO_SENTINEL_" + runTag
		deniedMarker := "E2E_ACCESS_RO_DENIED_" + runTag
		authHdr := map[string]string{"Authorization": "Bearer " + readonlyM2MTok}
		defAuth := map[string]string{"Authorization": "Bearer " + defaultTenantAdminTok}
		target := probeTarget{Domain: accessTestDomain}

		code, body, _ := doPAP(http.MethodGet, "/access/v3/config/policySets", authHdr, nil)
		s.Assert().Equal(http.StatusOK, code, "readonly M2M GET policySets body=%q", string(body))

		code, body, _ = doPAP(http.MethodGet, "/access/v1/simplifiedPolicies/domainPolicies/"+ACStubDomain, authHdr, nil)
		s.Assert().Equal(http.StatusOK, code, "readonly M2M GET domainPolicies body=%q", string(body))

		code, body, _ = doPAP(http.MethodGet, "/access/v1/technical/defaultTenant", authHdr, nil)
		s.Assert().Equal(http.StatusOK, code, "readonly M2M GET defaultTenant body=%q", string(body))
		s.Assert().Equal(s.cfg.ExpectedDefaultTenant, string(body), "GET defaultTenant value")

		writePath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain
		cleanup.MarkDirty(target)
		code, body, _ = doPAP(http.MethodPut, writePath, incomingTokenHeader(defaultTenantAdminTok),
			accessPolicyBody(accessTestDomain, sentinelMarker))
		s.Require().Equal(http.StatusOK, code, "seed sentinel PUT %s body=%q", writePath, string(body))

		code, beforeBody, _ := doPAP(http.MethodGet, writePath, defAuth, nil)
		s.Require().Equal(http.StatusOK, code, "pre-PUT GET %s body=%q", writePath, string(beforeBody))
		s.Require().Contains(string(beforeBody), sentinelMarker, "pre-PUT domain must contain sentinel")
		s.Require().NotContains(string(beforeBody), deniedMarker, "pre-PUT domain must not contain denied marker")

		expectRefusal(http.MethodPut, writePath, incomingTokenHeader(readonlyM2MTok),
			accessPolicyBody(accessTestDomain, deniedMarker),
			http.StatusForbidden, "", "CALLER_NOT_ALLOWED")

		code, afterBody, _ := doPAP(http.MethodGet, writePath, defAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "post-PUT GET %s body=%q", writePath, string(afterBody))
		s.Assert().Equal(string(beforeBody), string(afterBody), "refused M2M PUT must leave nonempty sentinel unchanged")
		s.Assert().Contains(string(afterBody), sentinelMarker, "refused M2M PUT must not clear existing sentinel")
		s.Assert().NotContains(string(afterBody), deniedMarker, "refused M2M PUT must not persist denied marker")

		clearProbeDomain(defaultTenantAdminTok, writePath, readonlyM2MTok, writePath, sentinelMarker, target)
	})

	s.Step("policy_admin_access.m2m_policy_manager.default_and_explicit_tenant_writes", func() {
		defMarker := "E2E_ACCESS_M2M_DEF_" + runTag
		otherMarker := "E2E_ACCESS_M2M_OTHER_" + runTag
		hdr := incomingTokenHeader(policyManagerM2MTok)
		defAuth := map[string]string{"Authorization": "Bearer " + defaultTenantAdminTok}
		otherAuth := map[string]string{"Authorization": "Bearer " + otherTenantAdminTok}
		defPath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain
		otherDomainPath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestOtherDomain
		explicitPath := otherDomainPath + "?tenant_id=" + accessNonDefaultTenant
		defTarget := probeTarget{Domain: accessTestDomain}
		otherTarget := probeTarget{Domain: accessTestOtherDomain, TenantID: accessNonDefaultTenant}

		cleanup.MarkDirty(defTarget)
		code, body, _ := doPAP(http.MethodPut, defPath, hdr, accessPolicyBody(accessTestDomain, defMarker))
		s.Require().Equal(http.StatusOK, code, "M2M PM PUT default tenant body=%q", string(body))
		code, body, _ = doPAP(http.MethodGet, defPath, defAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "default admin GET %s body=%q", defPath, string(body))
		s.Assert().Contains(string(body), defMarker, "default tenant admin must see M2M default-tenant write")
		code, otherBody, _ := doPAP(http.MethodGet, defPath, otherAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "other admin GET %s body=%q", defPath, string(otherBody))
		s.Assert().NotContains(string(otherBody), defMarker, "non-default tenant must not see M2M default-tenant write")
		assertDistributedTenant(policyManagerM2MTok, defMarker, s.cfg.ExpectedDefaultTenant)

		cleanup.MarkDirty(otherTarget)
		code, body, _ = doPAP(http.MethodPut, explicitPath, hdr, accessPolicyBody(accessTestOtherDomain, otherMarker))
		s.Require().Equal(http.StatusOK, code, "M2M PM PUT explicit tenant body=%q", string(body))
		code, body, _ = doPAP(http.MethodGet, otherDomainPath, otherAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "other admin GET %s body=%q", otherDomainPath, string(body))
		s.Assert().Contains(string(body), otherMarker, "non-default tenant admin must see M2M explicit-tenant write")
		code, defBody, _ := doPAP(http.MethodGet, otherDomainPath, defAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "default admin GET %s body=%q", otherDomainPath, string(defBody))
		s.Assert().NotContains(string(defBody), otherMarker, "default tenant must not see M2M explicit-tenant write")
		assertDistributedTenant(policyManagerM2MTok, otherMarker, accessNonDefaultTenant)

		clearProbeDomain(policyManagerM2MTok, defPath, defaultTenantAdminTok, defPath, defMarker, defTarget)
		clearProbeDomain(policyManagerM2MTok, explicitPath, otherTenantAdminTok, otherDomainPath, otherMarker, otherTarget)
	})

	s.Step("policy_admin_access.k8s_sa_policy_manager.distribution_and_write", func() {
		marker := "E2E_ACCESS_K8S_DEF_" + runTag
		hdr := incomingTokenHeader(k8sPolicyManagerTok)
		defAuth := map[string]string{"Authorization": "Bearer " + defaultTenantAdminTok}
		otherAuth := map[string]string{"Authorization": "Bearer " + otherTenantAdminTok}
		domainPath := "/access/v1/simplifiedPolicies/domainPolicies/" + accessTestDomain
		target := probeTarget{Domain: accessTestDomain}

		code, body, _ := doPAP(http.MethodGet, "/access/v3/config/policySets", map[string]string{"Authorization": "Bearer " + k8sPolicyManagerTok}, nil)
		s.Assert().Equal(http.StatusOK, code, "K8s SA GET policySets body=%q", string(body))

		cleanup.MarkDirty(target)
		code, body, _ = doPAP(http.MethodPut, domainPath, hdr, accessPolicyBody(accessTestDomain, marker))
		s.Require().Equal(http.StatusOK, code, "K8s SA PUT domainPolicies body=%q", string(body))

		code, body, _ = doPAP(http.MethodGet, domainPath, defAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "default admin GET domainPolicies body=%q", string(body))
		s.Assert().Contains(string(body), marker, "default tenant admin must see K8s SA write")
		code, otherBody, _ := doPAP(http.MethodGet, domainPath, otherAuth, nil)
		s.Assert().Equal(http.StatusOK, code, "other admin GET domainPolicies body=%q", string(otherBody))
		s.Assert().NotContains(string(otherBody), marker, "non-default tenant must not see K8s SA default-tenant write")
		assertDistributedTenant(k8sPolicyManagerTok, marker, s.cfg.ExpectedDefaultTenant)

		clearProbeDomain(k8sPolicyManagerTok, domainPath, defaultTenantAdminTok, domainPath, marker, target)
	})

	s.Step("policy_admin_access.api_version_and_head_parity", func() {
		// Unauthenticated GET and raw-wire HEAD /api-version.
		getCode, getBody, getHdr := doPAP(http.MethodGet, "/api-version", nil, nil)
		s.Assert().Equal(http.StatusOK, getCode, "unauthenticated GET /api-version body=%q", string(getBody))
		s.Assert().NotEmpty(getBody, "GET /api-version must return JSON body")

		headCode, headHdr, headWire, err := DoRawHTTP(http.MethodHead, s.cfg.ACStubURL+"/api-version", s.headersWithRequestID(nil))
		s.Require().NoError(err, "raw HEAD /api-version")
		s.Assert().Equal(getCode, headCode, "HEAD /api-version status must match GET")
		s.Assert().Equal(getHdr.Get("Content-Type"), headHdr.Get("Content-Type"), "HEAD /api-version Content-Type")
		s.Assert().Equal(getHdr.Get("Content-Length"), headHdr.Get("Content-Length"), "HEAD /api-version Content-Length")
		s.Assert().Empty(headWire, "HEAD /api-version must transmit zero wire bytes")

		// Authenticated GET and raw-wire HEAD on a distribution route.
		distPath := "/access/v3/config/policySets"
		roAuth := map[string]string{"Authorization": "Bearer " + readonlyM2MTok}
		getCode, getBody, getHdr = doPAP(http.MethodGet, distPath, roAuth, nil)
		s.Assert().Equal(http.StatusOK, getCode, "authenticated GET policySets body=%q", string(getBody))
		s.Assert().NotEmpty(getBody, "authenticated GET policySets must return body")

		headCode, headHdr, headWire, err = DoRawHTTP(http.MethodHead, s.cfg.ACStubURL+distPath, s.headersWithRequestID(roAuth))
		s.Require().NoError(err, "raw authenticated HEAD %s", distPath)
		s.Assert().Equal(getCode, headCode, "authenticated HEAD policySets status must match GET")
		s.Assert().Equal(getHdr.Get("Content-Type"), headHdr.Get("Content-Type"), "authenticated HEAD policySets Content-Type")
		s.Assert().Equal(getHdr.Get("Content-Length"), headHdr.Get("Content-Length"), "authenticated HEAD policySets Content-Length")
		s.Assert().Empty(headWire, "authenticated HEAD policySets must transmit zero wire bytes")

		// Refused 401 GET vs raw-wire HEAD parity.
		expectRefusal(http.MethodGet, distPath, nil, nil, http.StatusUnauthorized, "Bearer", "TOKEN_MISSING")
		expectRawHeadRefusal(distPath, nil, http.StatusUnauthorized, "Bearer", "TOKEN_MISSING")

		// Refused 403 GET vs raw-wire HEAD parity.
		otherAuth := map[string]string{"Authorization": "Bearer " + otherTenantAdminTok}
		expectRefusal(http.MethodGet, distPath, otherAuth, nil, http.StatusForbidden, "", "CALLER_NOT_ALLOWED")
		expectRawHeadRefusal(distPath, otherAuth, http.StatusForbidden, "", "CALLER_NOT_ALLOWED")
	})

	s.Step("policy_admin_access.refusal_metrics_recorded", func() {
		afterSnap := scrapeMetrics()
		s.Require().NotEmpty(afterSnap.Ready, "expected at least one authz-policy-admin replica")
		for ip, readyVal := range afterSnap.Ready {
			s.Assert().Equal(float64(1), readyVal, "replica %s authz_policy_admin_default_tenant_ready", ip)
		}

		if os.Getenv("FULL_RUNTIME_SUITE") == "true" {
			for _, reason := range []string{
				"TOKEN_MISSING",
				"TOKEN_SCHEME_INVALID",
				"TOKEN_EXPIRED",
				"TOKEN_AUDIENCE_INVALID",
				"CALLER_TENANT_MISMATCH",
				"CALLER_NOT_ALLOWED",
			} {
				s.Assert().Greater(expectedRefusals[reason], float64(0), "expected at least one refusal for %s in full suite run", reason)
			}
		}

		s.Assert().NoError(CompareMetricsSnapshots(beforeSnap, afterSnap, expectedRefusals),
			"final aggregated refusal metric deltas")
	})
}
