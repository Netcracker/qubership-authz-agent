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

package runtimetest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func pullRouteAnswering(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/internal/v1/pull"
}

func TestRequestAgentPull_ReportsALoadOn204(t *testing.T) {
	loaded, err := RequestAgentPull(pullRouteAnswering(t, http.StatusNoContent, ""))

	if !loaded || err != nil {
		t.Errorf("RequestAgentPull() = %v, %v; want true, nil", loaded, err)
	}
}

// waitForACPull sleeps for the pull interval when RequestAgentPull reports
// neither a load nor an error.
func TestRequestAgentPull_ReportsNothingWithoutAPullRoute(t *testing.T) {
	for _, tc := range []struct {
		name string
		url  string
	}{
		{"404 from a build without the paritytest tag", pullRouteAnswering(t, http.StatusNotFound, "")},
		{"AGENT_PULL_URL empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loaded, err := RequestAgentPull(tc.url)

			if loaded || err != nil {
				t.Errorf("RequestAgentPull(%q) = %v, %v; want false, nil", tc.url, loaded, err)
			}
		})
	}
}

func TestRequestAgentPull_ReportsAFailedLoadWithTheAgentsAnswer(t *testing.T) {
	loaded, err := RequestAgentPull(pullRouteAnswering(t, http.StatusBadGateway, `{"error":"fetch policySets: HTTP 500"}`))

	if loaded || err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "fetch policySets: HTTP 500") {
		t.Errorf("RequestAgentPull() = %v, %v; want false and an error with the agent's status and body", loaded, err)
	}
}

func TestRequestAgentPull_ReportsAnUnreachableAgent(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()

	if loaded, err := RequestAgentPull(url); loaded || err == nil {
		t.Errorf("RequestAgentPull(%q) = %v, %v with the server closed; want false and an error", url, loaded, err)
	}
}

func TestWaitForACStub_DeadlinePropagationAndDiagnostics(t *testing.T) {
	t.Run("healthy_token_and_200_readiness", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-ok","expires_in":300}`))
		}))
		defer tokenSrv.Close()

		var gotAuth string
		papSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		defer papSrv.Close()

		t.Setenv("KC_CLOUD_COMMON_TOKEN_URL", tokenSrv.URL)
		t.Setenv("KC_M2M_CLIENT_ID", "cid-1")
		t.Setenv("KC_M2M_CLIENT_SECRET", "sec-1")

		if err := WaitForACStub(papSrv.URL, time.Second, "req-ok"); err != nil {
			t.Fatalf("WaitForACStub = %v, want nil", err)
		}
		if gotAuth != "Bearer tok-ok" {
			t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer tok-ok")
		}
	})

	t.Run("stalled_token_endpoint_bounded_and_isolated", func(t *testing.T) {
		var tokenHits atomic.Int64
		release := make(chan struct{})
		stalledToken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenHits.Add(1)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer stalledToken.Close()
		defer close(release)

		papSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer papSrv.Close()

		t.Setenv("KC_CLOUD_COMMON_TOKEN_URL", stalledToken.URL)
		t.Setenv("KC_M2M_CLIENT_ID", "cid-1")
		t.Setenv("KC_M2M_CLIENT_SECRET", "sec-1")

		start := time.Now()
		err := WaitForACStub(papSrv.URL, 150*time.Millisecond, "req-stall-tok")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("WaitForACStub = nil on stalled token endpoint, want error")
		}
		if tokenHits.Load() < 1 {
			t.Errorf("stalled token endpoint hits = %d, want >= 1 (cache leaked across token URLs)", tokenHits.Load())
		}
		if elapsed >= 450*time.Millisecond {
			t.Errorf("WaitForACStub took %v for 150ms timeout, want prompt cancellation without sleep or 10s HTTP overshoot", elapsed)
		}
		if !strings.Contains(err.Error(), "acquire M2M token") || !strings.Contains(err.Error(), "context deadline exceeded") {
			t.Errorf("WaitForACStub error = %q, want acquire M2M token + context deadline exceeded", err.Error())
		}
	})

	t.Run("failing_token_endpoint_bounded_and_surfaces_500", func(t *testing.T) {
		failToken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("idp-down"))
		}))
		defer failToken.Close()

		papSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer papSrv.Close()

		t.Setenv("KC_CLOUD_COMMON_TOKEN_URL", failToken.URL)
		t.Setenv("KC_M2M_CLIENT_ID", "cid-1")
		t.Setenv("KC_M2M_CLIENT_SECRET", "sec-1")

		start := time.Now()
		err := WaitForACStub(papSrv.URL, 150*time.Millisecond, "req-fail-tok")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("WaitForACStub = nil on 500 token endpoint, want error")
		}
		if elapsed >= 450*time.Millisecond {
			t.Errorf("WaitForACStub took %v for 150ms timeout, want prompt return without 500ms sleep overshoot", elapsed)
		}
		if !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "idp-down") {
			t.Errorf("WaitForACStub error = %q, want 500 and idp-down", err.Error())
		}
	})

	t.Run("non_200_readiness_bounded_and_surfaces_status", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-ready-503","expires_in":300}`))
		}))
		defer tokenSrv.Close()

		papSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer papSrv.Close()

		t.Setenv("KC_CLOUD_COMMON_TOKEN_URL", tokenSrv.URL)
		t.Setenv("KC_M2M_CLIENT_ID", "cid-ready")
		t.Setenv("KC_M2M_CLIENT_SECRET", "sec-ready")

		start := time.Now()
		err := WaitForACStub(papSrv.URL, 150*time.Millisecond, "req-pap-503")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("WaitForACStub = nil on 503 readiness, want error")
		}
		if elapsed >= 450*time.Millisecond {
			t.Errorf("WaitForACStub took %v for 150ms timeout, want prompt return without trailing 500ms sleep overshoot", elapsed)
		}
		if !strings.Contains(err.Error(), "HTTP 503") {
			t.Errorf("WaitForACStub error = %q, want HTTP 503", err.Error())
		}
	})

	t.Run("stalled_readiness_endpoint_bounded_and_surfaces_error", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-ready-stall","expires_in":300}`))
		}))
		defer tokenSrv.Close()

		release := make(chan struct{})
		papSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer papSrv.Close()
		defer close(release)

		t.Setenv("KC_CLOUD_COMMON_TOKEN_URL", tokenSrv.URL)
		t.Setenv("KC_M2M_CLIENT_ID", "cid-stall-pap")
		t.Setenv("KC_M2M_CLIENT_SECRET", "sec-stall-pap")

		start := time.Now()
		err := WaitForACStub(papSrv.URL, 150*time.Millisecond, "req-pap-stall")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("WaitForACStub = nil on stalled readiness endpoint, want error")
		}
		if elapsed >= 450*time.Millisecond {
			t.Errorf("WaitForACStub took %v for 150ms timeout, want prompt return bounded by ctx rather than 2s client timeout", elapsed)
		}
		if !strings.Contains(err.Error(), "context deadline exceeded") {
			t.Errorf("WaitForACStub error = %q, want context deadline exceeded", err.Error())
		}
	})
}

func TestPolicyAdminTokenCache_ReuseRenewalAndShortLifetime(t *testing.T) {
	t.Run("long_ttl_reuse_refresh_and_credential_isolation", func(t *testing.T) {
		var calls atomic.Int64
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			_ = r.ParseForm()
			tok := fmt.Sprintf("tok-%d-%s-%s", n, r.FormValue("client_id"), r.FormValue("client_secret"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": tok,
				"expires_in":   300,
			})
		}))
		defer tokenSrv.Close()

		now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		cache := &tokenCache{now: func() time.Time { return now }}
		cfg := RuntimeConfig{
			KcCloudCommonTokenURL: tokenSrv.URL,
			KcM2MClientID:         "client-a",
			KcM2MClientSecret:     "secret-1",
		}

		tok1, err := cache.token(context.Background(), cfg, "r1")
		if err != nil {
			t.Fatalf("first token: %v", err)
		}
		if tok1 != "tok-1-client-a-secret-1" {
			t.Fatalf("first token = %q, want tok-1-client-a-secret-1", tok1)
		}

		// Reuse before ttl - 1m (240s).
		now = now.Add(239 * time.Second)
		tok2, err := cache.token(context.Background(), cfg, "r2")
		if err != nil {
			t.Fatalf("second token: %v", err)
		}
		if tok2 != tok1 || calls.Load() != 1 {
			t.Errorf("reuse before margin: tok=%q calls=%d, want %q / 1", tok2, calls.Load(), tok1)
		}

		// Refresh at ttl - 1m (240s).
		now = now.Add(time.Second)
		tok3, err := cache.token(context.Background(), cfg, "r3")
		if err != nil {
			t.Fatalf("third token: %v", err)
		}
		if tok3 != "tok-2-client-a-secret-1" || calls.Load() != 2 {
			t.Errorf("refresh at margin: tok=%q calls=%d, want tok-2-client-a-secret-1 / 2", tok3, calls.Load())
		}

		// Different clientID on same tokenURL must not reuse cached token.
		cfgOtherID := cfg
		cfgOtherID.KcM2MClientID = "client-b"
		tok4, err := cache.token(context.Background(), cfgOtherID, "r4")
		if err != nil {
			t.Fatalf("clientID change token: %v", err)
		}
		if tok4 != "tok-3-client-b-secret-1" || calls.Load() != 3 {
			t.Errorf("clientID change: tok=%q calls=%d, want tok-3-client-b-secret-1 / 3", tok4, calls.Load())
		}

		// Different clientSecret on same tokenURL and clientID must not reuse cached token.
		cfgOtherSecret := cfgOtherID
		cfgOtherSecret.KcM2MClientSecret = "secret-2"
		tok5, err := cache.token(context.Background(), cfgOtherSecret, "r5")
		if err != nil {
			t.Fatalf("clientSecret change token: %v", err)
		}
		if tok5 != "tok-4-client-b-secret-2" || calls.Load() != 4 {
			t.Errorf("clientSecret change: tok=%q calls=%d, want tok-4-client-b-secret-2 / 4", tok5, calls.Load())
		}
	})

	t.Run("short_ttl_uses_half_lifetime_margin", func(t *testing.T) {
		var calls atomic.Int64
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": fmt.Sprintf("short-%d", n),
				"expires_in":   30,
			})
		}))
		defer tokenSrv.Close()

		now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		cache := &tokenCache{now: func() time.Time { return now }}
		cfg := RuntimeConfig{
			KcCloudCommonTokenURL: tokenSrv.URL,
			KcM2MClientID:         "short-cid",
			KcM2MClientSecret:     "short-sec",
		}

		tok1, err := cache.token(context.Background(), cfg, "s1")
		if err != nil {
			t.Fatalf("first short token: %v", err)
		}
		if tok1 != "short-1" {
			t.Fatalf("first short token = %q, want short-1", tok1)
		}

		// Reuse at 14s (< ttl/2 = 15s).
		now = now.Add(14 * time.Second)
		tok2, err := cache.token(context.Background(), cfg, "s2")
		if err != nil {
			t.Fatalf("second short token: %v", err)
		}
		if tok2 != "short-1" || calls.Load() != 1 {
			t.Errorf("short reuse at 14s: tok=%q calls=%d, want short-1 / 1", tok2, calls.Load())
		}

		// Refresh at 15s (== ttl/2).
		now = now.Add(time.Second)
		tok3, err := cache.token(context.Background(), cfg, "s3")
		if err != nil {
			t.Fatalf("third short token: %v", err)
		}
		if tok3 != "short-2" || calls.Load() != 2 {
			t.Errorf("short refresh at 15s: tok=%q calls=%d, want short-2 / 2", tok3, calls.Load())
		}
	})
}

func TestDecodeJWTPayload(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

	t.Run("valid_payload_preserves_exp_and_tenant_id", func(t *testing.T) {
		tok := enc(`{"alg":"RS256"}`) + "." + enc(`{"exp":1893456000,"tenant-id":"6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b"}`) + ".sig"
		claims, err := DecodeJWTPayload(tok)
		if err != nil {
			t.Fatalf("DecodeJWTPayload() = %v, want nil", err)
		}
		if got, ok := claims["tenant-id"].(string); !ok || got != "6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b" {
			t.Errorf("tenant-id = %#v, want UUID string", claims["tenant-id"])
		}
		num, ok := claims["exp"].(json.Number)
		if !ok {
			t.Fatalf("exp = %T, want json.Number", claims["exp"])
		}
		exp, err := num.Int64()
		if err != nil || exp != 1893456000 {
			t.Errorf("exp = %d, %v; want 1893456000, nil", exp, err)
		}
	})

	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"too_few_segments", "a.b"},
		{"invalid_base64", "a.!!!.c"},
		{"invalid_json", enc(`{}`) + "." + enc(`{not-json`) + ".sig"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if claims, err := DecodeJWTPayload(tc.tok); err == nil {
				t.Errorf("DecodeJWTPayload(%q) = %v, nil; want error", tc.tok, claims)
			}
		})
	}
}

func TestParsePrometheusHelpers(t *testing.T) {
	sample := strings.Join([]string{
		`# HELP authz_policy_admin_refusals_total Total refusals.`,
		`# TYPE authz_policy_admin_refusals_total counter`,
		`authz_policy_admin_refusals_total{reason_code="TOKEN_MISSING"} 3`,
		`authz_policy_admin_refusals_total{reason_code="CALLER_NOT_ALLOWED"} 5 1700000000000`,
		`authz_policy_admin_refusals_total{reason_code="BAD_NUM"} nope`,
		`# authz_policy_admin_default_tenant_ready 99`,
		`authz_policy_admin_default_tenant_ready_extra 9`,
		`authz_policy_admin_default_tenant_ready 1`,
	}, "\n")

	counts := ParsePrometheusRefusalCounts(sample)
	if counts["TOKEN_MISSING"] != 3 {
		t.Errorf("TOKEN_MISSING = %v, want 3", counts["TOKEN_MISSING"])
	}
	if counts["CALLER_NOT_ALLOWED"] != 5 {
		t.Errorf("CALLER_NOT_ALLOWED = %v, want 5", counts["CALLER_NOT_ALLOWED"])
	}
	if _, ok := counts["BAD_NUM"]; ok {
		t.Errorf("BAD_NUM unexpectedly parsed into %v", counts)
	}
	if val, ok := ParsePrometheusGauge(sample, "authz_policy_admin_default_tenant_ready"); !ok || val != 1 {
		t.Errorf("ParsePrometheusGauge(ready) = %v, %v; want 1, true", val, ok)
	}
	tabSample := "authz_policy_admin_default_tenant_ready\t1\n"
	if val, ok := ParsePrometheusGauge(tabSample, "authz_policy_admin_default_tenant_ready"); !ok || val != 1 {
		t.Errorf("ParsePrometheusGauge(tab) = %v, %v; want 1, true", val, ok)
	}
	if val, ok := ParsePrometheusGauge(sample, "missing_metric"); ok {
		t.Errorf("ParsePrometheusGauge(missing) = %v, true; want 0, false", val)
	}
}

func TestJWTRealmRoles(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	tok := enc(`{"alg":"RS256"}`) + "." + enc(`{"realm_access":{"roles":["ROLE_TENANT-ADMIN","ROLE_M2M"]}}`) + ".sig"
	claims, err := DecodeJWTPayload(tok)
	if err != nil {
		t.Fatalf("DecodeJWTPayload: %v", err)
	}
	got := JWTRealmRoles(claims)
	want := []string{"ROLE_TENANT-ADMIN", "ROLE_M2M"}
	if !slices.Equal(got, want) {
		t.Errorf("JWTRealmRoles = %v, want %v", got, want)
	}
	if empty := JWTRealmRoles(map[string]any{}); empty != nil {
		t.Errorf("JWTRealmRoles(empty) = %v, want nil", empty)
	}
	if badObj := JWTRealmRoles(map[string]any{"realm_access": "not-a-map"}); badObj != nil {
		t.Errorf("JWTRealmRoles(malformed realm_access) = %v, want nil", badObj)
	}
	if badRoles := JWTRealmRoles(map[string]any{"realm_access": map[string]any{"roles": "ROLE_M2M"}}); badRoles != nil {
		t.Errorf("JWTRealmRoles(non-slice roles) = %v, want nil", badRoles)
	}
	if mixed := JWTRealmRoles(map[string]any{"realm_access": map[string]any{"roles": []any{"ROLE_M2M", 42}}}); mixed != nil {
		t.Errorf("JWTRealmRoles(mixed roles) = %v, want nil for malformed array", mixed)
	}
}

func TestFilterAppRoles(t *testing.T) {
	got := FilterAppRoles([]string{"offline_access", "ROLE_POLICY_MANAGER", "uma_authorization", "default-roles-cloud-common", "ROLE_M2M", "ROLE_M2M"})
	want := []string{"ROLE_M2M", "ROLE_POLICY_MANAGER"}
	if !slices.Equal(got, want) {
		t.Errorf("FilterAppRoles = %v, want %v", got, want)
	}
	if empty := FilterAppRoles([]string{"offline_access", "uma_authorization"}); len(empty) != 0 {
		t.Errorf("FilterAppRoles(builtins only) = %v, want empty", empty)
	}
}

func TestVerifyKeycloakFixtureClaims(t *testing.T) {
	makeJWT := func(payload string) string {
		enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		return enc(`{"alg":"RS256"}`) + "." + enc(payload) + ".sig"
	}

	t.Run("valid_with_keycloak_builtins", func(t *testing.T) {
		tok := makeJWT(`{"tenant-id":"t-1","realm_access":{"roles":["offline_access","ROLE_TENANT-ADMIN","uma_authorization"]}}`)
		if err := VerifyKeycloakFixtureClaims("admin", tok, []string{"ROLE_TENANT-ADMIN"}, "t-1", true); err != nil {
			t.Errorf("valid fixture = %v, want nil", err)
		}
	})

	t.Run("rejects_unexpected_extra_app_role", func(t *testing.T) {
		tok := makeJWT(`{"realm_access":{"roles":["ROLE_M2M","ROLE_POLICY_MANAGER"]}}`)
		if err := VerifyKeycloakFixtureClaims("ro-m2m", tok, []string{"ROLE_M2M"}, "", false); err == nil {
			t.Error("extra ROLE_POLICY_MANAGER = nil, want error")
		}
	})

	t.Run("rejects_missing_required_role", func(t *testing.T) {
		tok := makeJWT(`{"tenant-id":"t-1","realm_access":{"roles":["offline_access"]}}`)
		if err := VerifyKeycloakFixtureClaims("user", tok, []string{"ROLE_ADMINISTRATOR"}, "t-1", true); err == nil {
			t.Error("missing ROLE_ADMINISTRATOR = nil, want error")
		}
	})

	t.Run("rejects_malformed_realm_access", func(t *testing.T) {
		tok := makeJWT(`{"tenant-id":"t-1","realm_access":{"roles":["ROLE_ADMINISTRATOR",42]}}`)
		if err := VerifyKeycloakFixtureClaims("user", tok, []string{"ROLE_ADMINISTRATOR"}, "t-1", true); err == nil {
			t.Error("malformed roles = nil, want error")
		}
	})

	t.Run("rejects_wrong_or_missing_tenant_id", func(t *testing.T) {
		wrongTok := makeJWT(`{"tenant-id":"t-other","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`)
		if err := VerifyKeycloakFixtureClaims("admin", wrongTok, []string{"ROLE_TENANT-ADMIN"}, "t-1", true); err == nil {
			t.Error("wrong tenant-id = nil, want error")
		}
		missingTok := makeJWT(`{"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`)
		if err := VerifyKeycloakFixtureClaims("admin", missingTok, []string{"ROLE_TENANT-ADMIN"}, "t-1", true); err == nil {
			t.Error("missing tenant-id = nil, want error")
		}
	})

	t.Run("rejects_unexpected_tenant_id_on_claimless_or_m2m", func(t *testing.T) {
		tok := makeJWT(`{"tenant-id":"t-1","realm_access":{"roles":["ROLE_M2M"]}}`)
		if err := VerifyKeycloakFixtureClaims("m2m", tok, []string{"ROLE_M2M"}, "", false); err == nil {
			t.Error("unexpected tenant-id = nil, want error")
		}
	})
}

func TestVerifyProjectedK8sTokenClaims(t *testing.T) {
	makeJWT := func(payload string) string {
		enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		return enc(`{"alg":"RS256"}`) + "." + enc(payload) + ".sig"
	}

	t.Run("valid_array_and_string_aud", func(t *testing.T) {
		arrTok := makeJWT(`{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`)
		ns, err := VerifyProjectedK8sTokenClaims("netcracker", arrTok, "netcracker", "runtime-suite")
		if err != nil || ns != "authz-e2e" {
			t.Errorf("valid array aud = (%q, %v), want (\"authz-e2e\", nil)", ns, err)
		}
		strTok := makeJWT(`{"aud":"other","sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`)
		ns, err = VerifyProjectedK8sTokenClaims("other", strTok, "other", "runtime-suite")
		if err != nil || ns != "authz-e2e" {
			t.Errorf("valid string aud = (%q, %v), want (\"authz-e2e\", nil)", ns, err)
		}
	})

	for _, tc := range []struct {
		name    string
		payload string
		wantErr string
	}{
		{"wrong_aud", `{"aud":["https://kubernetes.default.svc.cluster.local"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`, "projected JWT aud"},
		{"missing_aud", `{"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`, "projected JWT aud"},
		{"non_string_aud_elem", `{"aud":["netcracker",123],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`, "non-string element"},
		{"wrong_sub_account", `{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:other-sa","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`, "projected JWT sub"},
		{"empty_sub_namespace", `{"aud":["netcracker"],"sub":"system:serviceaccount::runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`, "projected JWT sub"},
		{"missing_k8s_claim", `{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite"}`, "missing kubernetes.io claim"},
		{"missing_k8s_namespace", `{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"serviceaccount":{"name":"runtime-suite"}}}`, "kubernetes.io.namespace"},
		{"mismatched_k8s_namespace", `{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"other-ns","serviceaccount":{"name":"runtime-suite"}}}`, "kubernetes.io.namespace"},
		{"missing_k8s_sa", `{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e"}}`, "missing kubernetes.io.serviceaccount"},
		{"missing_k8s_sa_name", `{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{}}}`, "kubernetes.io.serviceaccount.name"},
		{"mismatched_k8s_sa_name", `{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"other-sa"}}}`, "kubernetes.io.serviceaccount.name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns, err := VerifyProjectedK8sTokenClaims(tc.name, makeJWT(tc.payload), "netcracker", "runtime-suite")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s = (%q, %v), want error containing %q", tc.name, ns, err, tc.wantErr)
			}
		})
	}

	t.Run("pair_namespace_consistency", func(t *testing.T) {
		goodNC := makeJWT(`{"aud":["netcracker"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`)
		goodOther := makeJWT(`{"aud":["other"],"sub":"system:serviceaccount:authz-e2e:runtime-suite","kubernetes.io":{"namespace":"authz-e2e","serviceaccount":{"name":"runtime-suite"}}}`)
		otherNS := makeJWT(`{"aud":["other"],"sub":"system:serviceaccount:other-ns:runtime-suite","kubernetes.io":{"namespace":"other-ns","serviceaccount":{"name":"runtime-suite"}}}`)

		if err := VerifyProjectedK8sTokenPair(goodNC, goodOther, "runtime-suite"); err != nil {
			t.Errorf("matching pair = %v, want nil", err)
		}
		if err := VerifyProjectedK8sTokenPair(goodNC, otherNS, "runtime-suite"); err == nil || !strings.Contains(err.Error(), "namespaces differ") {
			t.Errorf("mismatched namespace pair = %v, want namespaces differ error", err)
		}
	})
}

func TestDoHTTPFullNoRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Run("returns_200_response_verbatim", func(t *testing.T) {
		code, body, _, _, err := DoHTTPFullNoRedirect(http.MethodGet, srv.URL+"/ok", nil, nil)
		if err != nil {
			t.Fatalf("DoHTTPFullNoRedirect(GET /ok): %v", err)
		}
		if code != http.StatusOK || string(body) != `{"ok":true}` {
			t.Errorf("GET /ok = %d %q, want 200 {\"ok\":true}", code, string(body))
		}
	})

	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run(method+"_does_not_follow_302", func(t *testing.T) {
			code, _, _, hdr, err := DoHTTPFullNoRedirect(method, srv.URL+"/redirect", nil, nil)
			if err != nil {
				t.Fatalf("DoHTTPFullNoRedirect(%s): %v", method, err)
			}
			if code != http.StatusFound {
				t.Errorf("%s status = %d, want 302", method, code)
			}
			if hdr.Get("Location") != "/ok" {
				t.Errorf("%s Location = %q, want /ok", method, hdr.Get("Location"))
			}
		})
	}
}

func TestCompareRefusalDeltas(t *testing.T) {
	t.Run("exact_match", func(t *testing.T) {
		before := map[string]float64{"TOKEN_MISSING": 2, "CALLER_NOT_ALLOWED": 5}
		after := map[string]float64{"TOKEN_MISSING": 3, "CALLER_NOT_ALLOWED": 5}
		if err := CompareRefusalDeltas(before, after, map[string]float64{"TOKEN_MISSING": 1}); err != nil {
			t.Errorf("CompareRefusalDeltas(exact) = %v, want nil", err)
		}
	})

	t.Run("detects_disappeared_series", func(t *testing.T) {
		before := map[string]float64{"TOKEN_MISSING": 2, "CALLER_NOT_ALLOWED": 5}
		after := map[string]float64{"TOKEN_MISSING": 3}
		err := CompareRefusalDeltas(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "CALLER_NOT_ALLOWED") || !strings.Contains(err.Error(), "disappeared") {
			t.Errorf("CompareRefusalDeltas(disappeared) = %v, want disappeared CALLER_NOT_ALLOWED error", err)
		}
	})

	t.Run("detects_counter_reset", func(t *testing.T) {
		before := map[string]float64{"TOKEN_MISSING": 5}
		after := map[string]float64{"TOKEN_MISSING": 2}
		err := CompareRefusalDeltas(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "decreased/reset") {
			t.Errorf("CompareRefusalDeltas(reset) = %v, want decreased/reset error", err)
		}
	})

	t.Run("detects_unexpected_new_reason", func(t *testing.T) {
		before := map[string]float64{"TOKEN_MISSING": 1}
		after := map[string]float64{"TOKEN_MISSING": 2, "TOKEN_EXPIRED": 1}
		err := CompareRefusalDeltas(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "TOKEN_EXPIRED") {
			t.Errorf("CompareRefusalDeltas(unexpected) = %v, want TOKEN_EXPIRED error", err)
		}
	})

	t.Run("detects_missing_expected_increment", func(t *testing.T) {
		before := map[string]float64{"TOKEN_MISSING": 1}
		after := map[string]float64{"TOKEN_MISSING": 1}
		err := CompareRefusalDeltas(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "TOKEN_MISSING") {
			t.Errorf("CompareRefusalDeltas(missing) = %v, want TOKEN_MISSING delta error", err)
		}
	})
}

func TestProbeCleanupTracker(t *testing.T) {
	t.Run("readonly_run_flushes_zero_puts", func(t *testing.T) {
		tr := newProbeCleanupTracker()
		var called []string
		errs := tr.Flush(func(path string) (int, error) {
			called = append(called, path)
			return http.StatusOK, nil
		})
		if len(called) != 0 || len(errs) != 0 {
			t.Errorf("empty Flush called=%v errs=%v, want none", called, errs)
		}
	})

	t.Run("inline_clear_requires_200_and_verified_readback_without_markers", func(t *testing.T) {
		tr := newProbeCleanupTracker()
		defCleared := probeTarget{Domain: "E2E_ACCESS_CLEARED"}
		defPending := probeTarget{Domain: "E2E_ACCESS"}
		putFailed := probeTarget{Domain: "E2E_ACCESS_PUT_FAIL", TenantID: "0d9e8f7a-6b5c-4d3e-2f1a-0b9c8d7e6f5a"}
		readbackFailed := probeTarget{Domain: "E2E_ACCESS_READ_FAIL"}
		markerStillPresent := probeTarget{Domain: "E2E_ACCESS_STALE"}

		tr.MarkDirty(defCleared)
		if !tr.ClearInline(defCleared, http.StatusOK, http.StatusOK, []byte(`[]`), "M_CLEAR", "R1") {
			t.Error("ClearInline(200, 200, clean body) = false, want true")
		}

		tr.MarkDirty(defPending)

		tr.MarkDirty(putFailed)
		if tr.ClearInline(putFailed, http.StatusInternalServerError, http.StatusOK, []byte(`[]`), "M_PUT") {
			t.Error("ClearInline(500, 200, clean body) = true, want false")
		}

		tr.MarkDirty(readbackFailed)
		if tr.ClearInline(readbackFailed, http.StatusOK, http.StatusInternalServerError, nil, "M_READ") {
			t.Error("ClearInline(200, 500, nil) = true, want false")
		}

		tr.MarkDirty(markerStillPresent)
		if tr.ClearInline(markerStillPresent, http.StatusOK, http.StatusOK, []byte(`[{"resourceType":"M_STALE_R1"}]`), "M_STALE_R1", "R1") {
			t.Error("ClearInline(200, 200, body still containing marker) = true, want false")
		}

		var called []string
		errs := tr.Flush(func(path string) (int, error) {
			called = append(called, path)
			return http.StatusOK, nil
		})
		if len(errs) != 0 {
			t.Fatalf("Flush errs = %v, want none", errs)
		}
		wantPaths := []string{
			"/access/v1/simplifiedPolicies/domainPolicies/E2E_ACCESS",
			"/access/v1/simplifiedPolicies/domainPolicies/E2E_ACCESS_PUT_FAIL?tenant_id=0d9e8f7a-6b5c-4d3e-2f1a-0b9c8d7e6f5a",
			"/access/v1/simplifiedPolicies/domainPolicies/E2E_ACCESS_READ_FAIL",
			"/access/v1/simplifiedPolicies/domainPolicies/E2E_ACCESS_STALE",
		}
		if !slices.Equal(called, wantPaths) {
			t.Errorf("Flush paths = %v, want %v", called, wantPaths)
		}
		if len(tr.Pending()) != 0 {
			t.Errorf("Pending after successful Flush = %v, want empty", tr.Pending())
		}
	})

	t.Run("fallback_reports_transport_and_status_errors", func(t *testing.T) {
		tr := newProbeCleanupTracker()
		tr.MarkDirty(probeTarget{Domain: "D1"})
		tr.MarkDirty(probeTarget{Domain: "D2", TenantID: "t2"})
		errs := tr.Flush(func(path string) (int, error) {
			if strings.Contains(path, "D1") {
				return 0, fmt.Errorf("dial failed")
			}
			return http.StatusServiceUnavailable, nil
		})
		if len(errs) != 2 {
			t.Fatalf("Flush errs = %v, want 2 errors", errs)
		}
		if !strings.Contains(errs[0].Error(), "dial failed") || !strings.Contains(errs[1].Error(), "HTTP 503") {
			t.Errorf("Flush errs = %v, want dial failed and HTTP 503", errs)
		}
		if len(tr.Pending()) != 2 {
			t.Errorf("Pending after failed Flush = %v, want 2 retained", tr.Pending())
		}
	})
}

func TestLoadConfig_PolicyAdminAccessSettings(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		for _, k := range []string{
			"KC_M2M_READONLY_CLIENT_ID",
			"KC_M2M_READONLY_CLIENT_SECRET",
			"AUTHZ_POLICY_ADMIN_METRICS_URL",
			"POLICY_ADMIN_K8S_TOKEN_FILE",
			"POLICY_ADMIN_K8S_WRONG_AUD_TOKEN_FILE",
		} {
			t.Setenv(k, "")
		}
		cfg := LoadConfig()
		if cfg.KcM2MReadonlyClientID != "test-m2m-readonly-client" {
			t.Errorf("KcM2MReadonlyClientID = %q, want test-m2m-readonly-client", cfg.KcM2MReadonlyClientID)
		}
		if cfg.KcM2MReadonlyClientSecret != "test-m2m-readonly-secret" {
			t.Errorf("KcM2MReadonlyClientSecret = %q, want test-m2m-readonly-secret", cfg.KcM2MReadonlyClientSecret)
		}
		if cfg.PolicyAdminMetricsURL != "http://authz-policy-admin-metrics:8181" {
			t.Errorf("PolicyAdminMetricsURL = %q, want http://authz-policy-admin-metrics:8181", cfg.PolicyAdminMetricsURL)
		}
		if cfg.PolicyAdminK8sTokenFile != "/var/run/secrets/tokens/netcracker/token" {
			t.Errorf("PolicyAdminK8sTokenFile = %q, want /var/run/secrets/tokens/netcracker/token", cfg.PolicyAdminK8sTokenFile)
		}
		if cfg.PolicyAdminK8sWrongAudTokenFile != "/var/run/secrets/tokens/wrong-aud/token" {
			t.Errorf("PolicyAdminK8sWrongAudTokenFile = %q, want /var/run/secrets/tokens/wrong-aud/token", cfg.PolicyAdminK8sWrongAudTokenFile)
		}
	})

	t.Run("overrides", func(t *testing.T) {
		t.Setenv("KC_M2M_READONLY_CLIENT_ID", "custom-ro-id")
		t.Setenv("KC_M2M_READONLY_CLIENT_SECRET", "custom-ro-secret")
		t.Setenv("AUTHZ_POLICY_ADMIN_METRICS_URL", "http://custom-metrics:9999")
		t.Setenv("POLICY_ADMIN_K8S_TOKEN_FILE", "/tmp/custom-k8s-token")
		t.Setenv("POLICY_ADMIN_K8S_WRONG_AUD_TOKEN_FILE", "/tmp/custom-wrong-aud-token")

		cfg := LoadConfig()
		if cfg.KcM2MReadonlyClientID != "custom-ro-id" {
			t.Errorf("KcM2MReadonlyClientID = %q, want custom-ro-id", cfg.KcM2MReadonlyClientID)
		}
		if cfg.KcM2MReadonlyClientSecret != "custom-ro-secret" {
			t.Errorf("KcM2MReadonlyClientSecret = %q, want custom-ro-secret", cfg.KcM2MReadonlyClientSecret)
		}
		if cfg.PolicyAdminMetricsURL != "http://custom-metrics:9999" {
			t.Errorf("PolicyAdminMetricsURL = %q, want http://custom-metrics:9999", cfg.PolicyAdminMetricsURL)
		}
		if cfg.PolicyAdminK8sTokenFile != "/tmp/custom-k8s-token" {
			t.Errorf("PolicyAdminK8sTokenFile = %q, want /tmp/custom-k8s-token", cfg.PolicyAdminK8sTokenFile)
		}
		if cfg.PolicyAdminK8sWrongAudTokenFile != "/tmp/custom-wrong-aud-token" {
			t.Errorf("PolicyAdminK8sWrongAudTokenFile = %q, want /tmp/custom-wrong-aud-token", cfg.PolicyAdminK8sWrongAudTokenFile)
		}
	})
}

func TestDistributedPolicySetTenants(t *testing.T) {
	body := []byte(`{"policySets":[
		{"target":"resourceType == 'E2E_A'","tenantId":"tenant-1"},
		{"target":"resourceType == 'E2E_B'","tenantId":"tenant-2"},
		{"target":"resourceType == 'E2E_A'","tenantId":"tenant-3"}
	]}`)
	got, err := DistributedPolicySetTenants(body, "E2E_A")
	if err != nil {
		t.Fatalf("DistributedPolicySetTenants: %v", err)
	}
	if !slices.Equal(got, []string{"tenant-1", "tenant-3"}) {
		t.Errorf("DistributedPolicySetTenants(E2E_A) = %v, want [tenant-1 tenant-3]", got)
	}
	gotB, err := DistributedPolicySetTenants(body, "E2E_B")
	if err != nil {
		t.Fatalf("DistributedPolicySetTenants(E2E_B): %v", err)
	}
	if !slices.Equal(gotB, []string{"tenant-2"}) {
		t.Errorf("DistributedPolicySetTenants(E2E_B) = %v, want [tenant-2]", gotB)
	}
	gotMissing, err := DistributedPolicySetTenants(body, "E2E_MISSING")
	if err != nil {
		t.Fatalf("DistributedPolicySetTenants(E2E_MISSING): %v", err)
	}
	if len(gotMissing) != 0 {
		t.Errorf("DistributedPolicySetTenants(E2E_MISSING) = %v, want empty", gotMissing)
	}
	if _, err := DistributedPolicySetTenants([]byte(`{bad`), "E2E_A"); err == nil {
		t.Error("DistributedPolicySetTenants(malformed) = nil, want error")
	}
}

func TestDoRawHTTP(t *testing.T) {
	t.Run("clean_get_and_head", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "11")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		}))
		defer srv.Close()

		getCode, getHdr, getWire, err := DoRawHTTP(http.MethodGet, srv.URL+"/api-version", map[string]string{"X-Request-Id": "raw-get-1"})
		if err != nil {
			t.Fatalf("DoRawHTTP(GET): %v", err)
		}
		if getCode != http.StatusOK || getHdr.Get("Content-Type") != "application/json" || string(getWire) != `{"ok":true}` {
			t.Errorf("GET = %d %q %q, want 200 application/json {\"ok\":true}", getCode, getHdr.Get("Content-Type"), string(getWire))
		}

		code, hdr, wireBody, err := DoRawHTTP(http.MethodHead, srv.URL+"/api-version", map[string]string{"X-Request-Id": "raw-head-1"})
		if err != nil {
			t.Fatalf("DoRawHTTP(HEAD): %v", err)
		}
		if code != http.StatusOK {
			t.Errorf("HEAD status = %d, want 200", code)
		}
		if hdr.Get("Content-Length") != "11" {
			t.Errorf("HEAD Content-Length = %q, want 11", hdr.Get("Content-Length"))
		}
		if len(wireBody) != 0 {
			t.Errorf("HEAD wire body = %q, want empty", string(wireBody))
		}
	})

	t.Run("detects_illegal_wire_body_on_head", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 1024)
			_, _ = conn.Read(buf)
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nLEAKED!")
		}()

		code, _, wireBody, err := DoRawHTTP(http.MethodHead, "http://"+ln.Addr().String()+"/leak", nil)
		if err != nil {
			t.Fatalf("DoRawHTTP(HEAD leak): %v", err)
		}
		if code != http.StatusOK {
			t.Errorf("status = %d, want 200", code)
		}
		if string(wireBody) != "LEAKED!" {
			t.Errorf("wireBody = %q, want %q", string(wireBody), "LEAKED!")
		}
	})

	t.Run("rejects_non_http_scheme", func(t *testing.T) {
		if _, _, _, err := DoRawHTTP(http.MethodHead, "https://example.com/api-version", nil); err == nil {
			t.Error("DoRawHTTP(https) = nil, want error")
		}
	})

	t.Run("enforces_response_size_limit_boundary", func(t *testing.T) {
		const rawReply = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD"
		serveOnce := func(t *testing.T) string {
			t.Helper()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 1024)
				_, _ = conn.Read(buf)
				_, _ = io.WriteString(conn, rawReply)
			}()
			return "http://" + ln.Addr().String() + "/sized"
		}

		// Exact limit succeeds.
		code, _, body, err := doRawHTTPWithLimit(http.MethodGet, serveOnce(t), nil, int64(len(rawReply)))
		if err != nil {
			t.Fatalf("exact-limit doRawHTTPWithLimit: %v", err)
		}
		if code != http.StatusOK || string(body) != "ABCD" {
			t.Errorf("exact-limit = %d %q, want 200 ABCD", code, string(body))
		}

		// Limit minus one byte fails explicitly instead of truncating.
		if _, _, _, err := doRawHTTPWithLimit(http.MethodGet, serveOnce(t), nil, int64(len(rawReply)-1)); err == nil || !strings.Contains(err.Error(), "exceeded") {
			t.Errorf("over-limit doRawHTTPWithLimit err = %v, want exceeded limit error", err)
		}
	})
}

func TestScrapeAggregatedPrometheusMetrics(t *testing.T) {
	var hits1, hits2, srv2Start atomic.Int64
	srv2Start.Store(1700000200)
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits1.Add(1)
		_, _ = io.WriteString(w, "authz_policy_admin_refusals_total{reason_code=\"TOKEN_MISSING\"} 1\nauthz_policy_admin_default_tenant_ready 1\nprocess_start_time_seconds 1700000100\n")
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits2.Add(1)
		_, _ = fmt.Fprintf(w, "authz_policy_admin_refusals_total{reason_code=\"TOKEN_MISSING\"} 2\nauthz_policy_admin_refusals_total{reason_code=\"CALLER_NOT_ALLOWED\"} 4\nauthz_policy_admin_default_tenant_ready 1\nprocess_start_time_seconds %d\n", srv2Start.Load())
	}))
	defer srv2.Close()

	routes := map[string]string{
		"10.0.0.1:8181":  srv1.Listener.Addr().String(),
		"10.0.0.2:8181":  srv2.Listener.Addr().String(),
		"10.0.0.1:80":    srv1.Listener.Addr().String(),
		"[fd00::1]:8181": srv1.Listener.Addr().String(),
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				target, ok := routes[addr]
				if !ok {
					return nil, fmt.Errorf("unexpected dial target %s", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, network, target)
			},
		},
	}

	t.Run("aggregates_across_two_replicas", func(t *testing.T) {
		hits1.Store(0)
		hits2.Store(0)
		srv2Start.Store(1700000200)
		lookup := func(string) ([]string, error) { return []string{"10.0.0.2", "10.0.0.1"}, nil }
		snap, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, client, nil)
		if err != nil {
			t.Fatalf("ScrapeAggregatedPrometheusMetrics: %v", err)
		}
		if snap.Totals["TOKEN_MISSING"] != 3 || snap.Totals["CALLER_NOT_ALLOWED"] != 4 {
			t.Errorf("Totals = %v, want TOKEN_MISSING=3 CALLER_NOT_ALLOWED=4", snap.Totals)
		}
		if snap.Replicas["10.0.0.1"]["TOKEN_MISSING"] != 1 || snap.Replicas["10.0.0.2"]["TOKEN_MISSING"] != 2 {
			t.Errorf("Replicas = %v, want 10.0.0.1=1 and 10.0.0.2=2", snap.Replicas)
		}
		if snap.Ready["10.0.0.1"] != 1 || snap.Ready["10.0.0.2"] != 1 {
			t.Errorf("Ready = %v, want both 1", snap.Ready)
		}
		if len(snap.ProcessStart) != 2 || snap.ProcessStart["10.0.0.1"] != 1700000100 || snap.ProcessStart["10.0.0.2"] != 1700000200 {
			t.Errorf("ProcessStart = %v, want 10.0.0.1=1700000100 and 10.0.0.2=1700000200", snap.ProcessStart)
		}
	})

	t.Run("detects_second_replica_restart_across_scrapes", func(t *testing.T) {
		srv2Start.Store(1700000200)
		defer srv2Start.Store(1700000200)
		lookup := func(string) ([]string, error) { return []string{"10.0.0.1", "10.0.0.2"}, nil }
		before, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, client, nil)
		if err != nil {
			t.Fatalf("first scrape: %v", err)
		}
		srv2Start.Store(1700000999)
		after, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, client, nil)
		if err != nil {
			t.Fatalf("second scrape: %v", err)
		}
		if after.ProcessStart["10.0.0.1"] != 1700000100 || after.ProcessStart["10.0.0.2"] != 1700000999 {
			t.Errorf("after.ProcessStart = %v, want 10.0.0.1=1700000100 and 10.0.0.2=1700000999", after.ProcessStart)
		}
		err = CompareMetricsSnapshots(before, after, nil)
		if err == nil || !strings.Contains(err.Error(), "restarted") || !strings.Contains(err.Error(), "10.0.0.2") {
			t.Errorf("CompareMetricsSnapshots(restarted replica 2) = %v, want restart error naming 10.0.0.2", err)
		}
	})

	t.Run("deduplicates_dual_stack_and_duplicate_ips", func(t *testing.T) {
		hits1.Store(0)
		lookup := func(string) ([]string, error) { return []string{"10.0.0.1", "fd00::1", "10.0.0.1"}, nil }
		snap, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, client, nil)
		if err != nil {
			t.Fatalf("ScrapeAggregatedPrometheusMetrics(dual-stack): %v", err)
		}
		if hits1.Load() != 1 {
			t.Errorf("replica 1 hits = %d, want 1", hits1.Load())
		}
		if snap.Totals["TOKEN_MISSING"] != 1 || snap.Ready["10.0.0.1"] != 1 || len(snap.Replicas) != 1 ||
			len(snap.ProcessStart) != 1 || snap.ProcessStart["10.0.0.1"] != 1700000100 {
			t.Errorf("dual-stack snap=%+v, want 1 replica TOKEN_MISSING=1 ready=1 processStart=1700000100", snap)
		}
	})

	t.Run("scrapes_ipv6_only_replicas_with_dedup", func(t *testing.T) {
		hits1.Store(0)
		lookup := func(string) ([]string, error) { return []string{"fd00::1", "fd00::0001"}, nil }
		snap, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, client, nil)
		if err != nil {
			t.Fatalf("ScrapeAggregatedPrometheusMetrics(ipv6-only): %v", err)
		}
		if hits1.Load() != 1 {
			t.Errorf("ipv6 replica hits = %d, want 1", hits1.Load())
		}
		if len(snap.Replicas) != 1 || snap.Replicas["fd00::1"]["TOKEN_MISSING"] != 1 ||
			snap.Ready["fd00::1"] != 1 || snap.ProcessStart["fd00::1"] != 1700000100 ||
			snap.Totals["TOKEN_MISSING"] != 1 {
			t.Errorf("ipv6-only snap=%+v, want 1 replica fd00::1 TOKEN_MISSING=1 ready=1 processStart=1700000100", snap)
		}
	})

	t.Run("bypasses_http_proxy_for_replica_targeting", func(t *testing.T) {
		var proxyHits atomic.Int64
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyHits.Add(1)
			_, _ = io.WriteString(w, "authz_policy_admin_refusals_total{reason_code=\"TOKEN_MISSING\"} 99\nauthz_policy_admin_default_tenant_ready 1\nprocess_start_time_seconds 1700000999\n")
		}))
		defer proxySrv.Close()

		proxyURL, err := url.Parse(proxySrv.URL)
		if err != nil {
			t.Fatalf("parse proxy URL: %v", err)
		}
		proxyRoutes := map[string]string{
			"10.0.0.1:8181": srv1.Listener.Addr().String(),
			"10.0.0.2:8181": srv2.Listener.Addr().String(),
			proxyURL.Host:   proxySrv.Listener.Addr().String(),
		}
		newProxyTransport := func() *http.Transport {
			return &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					target, ok := proxyRoutes[addr]
					if !ok {
						return nil, fmt.Errorf("unexpected dial target %s", addr)
					}
					return (&net.Dialer{}).DialContext(ctx, network, target)
				},
			}
		}

		origDefault := http.DefaultTransport
		defaultProxyTr := newProxyTransport()
		http.DefaultTransport = defaultProxyTr
		defer func() {
			http.DefaultTransport = origDefault
			defaultProxyTr.CloseIdleConnections()
		}()

		lookup := func(string) ([]string, error) { return []string{"10.0.0.1", "10.0.0.2"}, nil }
		assertDirectTwoReplicas := func(t *testing.T, snap MetricsSnapshot) {
			t.Helper()
			if proxyHits.Load() != 0 {
				t.Errorf("proxy hits = %d, want 0", proxyHits.Load())
			}
			if hits1.Load() != 1 || hits2.Load() != 1 {
				t.Errorf("replica hits = (%d, %d), want (1, 1)", hits1.Load(), hits2.Load())
			}
			if snap.Totals["TOKEN_MISSING"] != 3 || snap.ProcessStart["10.0.0.1"] != 1700000100 || snap.ProcessStart["10.0.0.2"] != 1700000200 {
				t.Errorf("snap = %+v, want Totals.TOKEN_MISSING=3 and distinct ProcessStart", snap)
			}
		}

		t.Run("nil_client", func(t *testing.T) {
			hits1.Store(0)
			hits2.Store(0)
			proxyHits.Store(0)
			snap, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, nil, nil)
			if err != nil {
				t.Fatalf("nil client proxy bypass: %v", err)
			}
			assertDirectTwoReplicas(t, snap)
		})

		t.Run("nil_transport_client", func(t *testing.T) {
			hits1.Store(0)
			hits2.Store(0)
			proxyHits.Store(0)
			nilTrClient := &http.Client{Timeout: 5 * time.Second}
			snap, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, nilTrClient, nil)
			if err != nil {
				t.Fatalf("nil-transport client proxy bypass: %v", err)
			}
			assertDirectTwoReplicas(t, snap)
			if nilTrClient.Transport != nil {
				t.Errorf("caller nilTrClient.Transport was mutated to %T, want nil", nilTrClient.Transport)
			}
		})

		t.Run("injected_proxy_transport", func(t *testing.T) {
			hits1.Store(0)
			hits2.Store(0)
			proxyHits.Store(0)
			injectedTr := newProxyTransport()
			defer injectedTr.CloseIdleConnections()
			injectedClient := &http.Client{Timeout: 5 * time.Second, Transport: injectedTr}
			snap, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, injectedClient, nil)
			if err != nil {
				t.Fatalf("injected proxy transport bypass: %v", err)
			}
			assertDirectTwoReplicas(t, snap)
			if injectedTr.Proxy == nil {
				t.Errorf("caller injectedTr.Proxy was mutated to nil")
			}
		})
	})

	t.Run("rejects_redirects_without_mutating_client", func(t *testing.T) {
		hits2.Store(0)
		var tlsHits atomic.Int64
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tlsHits.Add(1)
			_, _ = io.WriteString(w, "authz_policy_admin_default_tenant_ready 1\nprocess_start_time_seconds 1700000300\n")
		}))
		defer tlsSrv.Close()

		redir302Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv2.URL+"/prometheus", http.StatusFound)
		}))
		defer redir302Srv.Close()

		redir307Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, tlsSrv.URL+"/prometheus", http.StatusTemporaryRedirect)
		}))
		defer redir307Srv.Close()

		lookupLoopback := func(string) ([]string, error) { return []string{"127.0.0.1"}, nil }

		// Default nil client must reject 302 to a valid replica endpoint.
		if _, err := ScrapeAggregatedPrometheusMetrics(redir302Srv.URL+"/prometheus", lookupLoopback, nil, nil); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
			t.Errorf("nil client 302 redirect err = %v, want HTTP 302 error", err)
		}
		if hits2.Load() != 0 {
			t.Errorf("srv2 hits after 302 with nil client = %d, want 0", hits2.Load())
		}

		// Injected client must also reject 302 without mutating its CheckRedirect.
		origCalled := false
		injected := &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				origCalled = true
				return nil
			},
		}
		if _, err := ScrapeAggregatedPrometheusMetrics(redir302Srv.URL+"/prometheus", lookupLoopback, injected, nil); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
			t.Errorf("injected client 302 redirect err = %v, want HTTP 302 error", err)
		}
		if hits2.Load() != 0 {
			t.Errorf("srv2 hits after 302 with injected client = %d, want 0", hits2.Load())
		}
		if origCalled {
			t.Errorf("caller CheckRedirect was invoked during metrics scrape; want no-redirect override")
		}
		if injected.CheckRedirect == nil {
			t.Fatal("injected.CheckRedirect became nil")
		}
		if err := injected.CheckRedirect(nil, nil); err != nil || !origCalled {
			t.Errorf("injected.CheckRedirect was mutated: err=%v origCalled=%v", err, origCalled)
		}

		// HTTP -> HTTPS 307 redirect must fail without contacting the TLS server.
		if _, err := ScrapeAggregatedPrometheusMetrics(redir307Srv.URL+"/prometheus", lookupLoopback, nil, nil); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
			t.Errorf("307 redirect to HTTPS err = %v, want HTTP 307 error", err)
		}
		if tlsHits.Load() != 0 {
			t.Errorf("TLS server hits after 307 redirect = %d, want 0", tlsHits.Load())
		}
	})

	t.Run("portless_http_url_defaults_to_80", func(t *testing.T) {
		lookup := func(string) ([]string, error) { return []string{"10.0.0.1"}, nil }
		snap, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics", lookup, client, nil)
		if err != nil {
			t.Fatalf("ScrapeAggregatedPrometheusMetrics(portless): %v", err)
		}
		if snap.Totals["TOKEN_MISSING"] != 1 {
			t.Errorf("Totals = %v, want TOKEN_MISSING=1", snap.Totals)
		}
	})

	t.Run("rejects_https_scheme", func(t *testing.T) {
		lookup := func(string) ([]string, error) { return []string{"10.0.0.1"}, nil }
		if _, err := ScrapeAggregatedPrometheusMetrics("https://authz-policy-admin-metrics:8181/prometheus", lookup, client, nil); err == nil {
			t.Error("https metrics URL = nil, want error")
		}
	})

	t.Run("zero_resolved_ips_errors", func(t *testing.T) {
		lookup := func(string) ([]string, error) { return nil, nil }
		if _, err := ScrapeAggregatedPrometheusMetrics("http://authz-policy-admin-metrics:8181/prometheus", lookup, client, nil); err == nil {
			t.Error("zero IPs = nil, want error")
		}
	})

	t.Run("missing_required_gauges_invalid_start_and_non_200_error", func(t *testing.T) {
		noReadySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "authz_policy_admin_refusals_total{reason_code=\"TOKEN_MISSING\"} 1\nprocess_start_time_seconds 1700000100\n")
		}))
		defer noReadySrv.Close()
		noStartSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "authz_policy_admin_refusals_total{reason_code=\"TOKEN_MISSING\"} 1\nauthz_policy_admin_default_tenant_ready 1\n")
		}))
		defer noStartSrv.Close()
		zeroStartSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "authz_policy_admin_default_tenant_ready 1\nprocess_start_time_seconds 0\n")
		}))
		defer zeroStartSrv.Close()
		nanStartSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "authz_policy_admin_default_tenant_ready 1\nprocess_start_time_seconds NaN\n")
		}))
		defer nanStartSrv.Close()
		errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer errSrv.Close()

		lookup := func(string) ([]string, error) { return []string{"127.0.0.1"}, nil }
		if _, err := ScrapeAggregatedPrometheusMetrics(noReadySrv.URL+"/prometheus", lookup, nil, nil); err == nil || !strings.Contains(err.Error(), "missing authz_policy_admin_default_tenant_ready") {
			t.Errorf("missing readiness gauge err = %v, want missing readiness error", err)
		}
		if _, err := ScrapeAggregatedPrometheusMetrics(noStartSrv.URL+"/prometheus", lookup, nil, nil); err == nil || !strings.Contains(err.Error(), "missing process_start_time_seconds") {
			t.Errorf("missing process_start_time_seconds err = %v, want missing process_start_time_seconds error", err)
		}
		if _, err := ScrapeAggregatedPrometheusMetrics(zeroStartSrv.URL+"/prometheus", lookup, nil, nil); err == nil || !strings.Contains(err.Error(), "invalid process_start_time_seconds") {
			t.Errorf("zero process_start_time_seconds err = %v, want invalid process_start_time_seconds error", err)
		}
		if _, err := ScrapeAggregatedPrometheusMetrics(nanStartSrv.URL+"/prometheus", lookup, nil, nil); err == nil || !strings.Contains(err.Error(), "invalid process_start_time_seconds") {
			t.Errorf("NaN process_start_time_seconds err = %v, want invalid process_start_time_seconds error", err)
		}
		if _, err := ScrapeAggregatedPrometheusMetrics(errSrv.URL+"/prometheus", lookup, nil, nil); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Errorf("500 response err = %v, want HTTP 500 error", err)
		}
	})
}

func TestCompareMetricsSnapshots(t *testing.T) {
	t.Run("valid_two_replica_increment", func(t *testing.T) {
		before := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.1": {"TOKEN_MISSING": 1},
				"10.0.0.2": {"TOKEN_MISSING": 2},
			},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 3},
		}
		after := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.1": {"TOKEN_MISSING": 1},
				"10.0.0.2": {"TOKEN_MISSING": 3},
			},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 4},
		}
		if err := CompareMetricsSnapshots(before, after, map[string]float64{"TOKEN_MISSING": 1}); err != nil {
			t.Errorf("valid increment = %v, want nil", err)
		}
	})

	t.Run("rejects_disappeared_series_on_stable_replica_when_total_matches", func(t *testing.T) {
		before := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.1": {"TOKEN_MISSING": 1},
				"10.0.0.2": {"TOKEN_MISSING": 2},
			},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 3},
		}
		after := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.1": {},
				"10.0.0.2": {"TOKEN_MISSING": 4},
			},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 4},
		}
		err := CompareMetricsSnapshots(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "10.0.0.1") || !strings.Contains(err.Error(), "TOKEN_MISSING") || !strings.Contains(err.Error(), "disappeared") {
			t.Errorf("disappeared series err = %v, want error naming 10.0.0.1, TOKEN_MISSING, and disappeared", err)
		}
	})

	t.Run("rejects_disappeared_replica_masking_double_increment", func(t *testing.T) {
		before := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.1": {"TOKEN_MISSING": 1},
				"10.0.0.2": {"TOKEN_MISSING": 2},
			},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 3},
		}
		after := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.2": {"TOKEN_MISSING": 4},
			},
			ProcessStart: map[string]float64{"10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 4},
		}
		err := CompareMetricsSnapshots(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "replica set changed") {
			t.Errorf("disappeared replica err = %v, want replica set changed", err)
		}
	})

	t.Run("rejects_per_replica_reset_masking_double_increment", func(t *testing.T) {
		before := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.1": {"TOKEN_MISSING": 1},
				"10.0.0.2": {"TOKEN_MISSING": 2},
			},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 3},
		}
		after := MetricsSnapshot{
			Replicas: map[string]map[string]float64{
				"10.0.0.1": {"TOKEN_MISSING": 0},
				"10.0.0.2": {"TOKEN_MISSING": 4},
			},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 4},
		}
		err := CompareMetricsSnapshots(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "decreased/reset") {
			t.Errorf("per-replica reset err = %v, want decreased/reset", err)
		}
	})

	t.Run("rejects_same_ip_process_restart_with_nondecreasing_counters", func(t *testing.T) {
		before := MetricsSnapshot{
			Replicas:     map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 1}},
			ProcessStart: map[string]float64{"10.0.0.1": 1000},
			Totals:       map[string]float64{"TOKEN_MISSING": 1},
		}
		after := MetricsSnapshot{
			Replicas:     map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 2}},
			ProcessStart: map[string]float64{"10.0.0.1": 1050},
			Totals:       map[string]float64{"TOKEN_MISSING": 2},
		}
		err := CompareMetricsSnapshots(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "restarted between scrapes") {
			t.Errorf("same-IP restart err = %v, want restarted between scrapes", err)
		}
	})

	t.Run("rejects_missing_and_invalid_process_start_time", func(t *testing.T) {
		beforeMissing := MetricsSnapshot{
			Replicas: map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 1}},
			Totals:   map[string]float64{"TOKEN_MISSING": 1},
		}
		afterMissing := MetricsSnapshot{
			Replicas: map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 2}},
			Totals:   map[string]float64{"TOKEN_MISSING": 2},
		}
		if err := CompareMetricsSnapshots(beforeMissing, afterMissing, map[string]float64{"TOKEN_MISSING": 1}); err == nil || !strings.Contains(err.Error(), "missing process_start_time_seconds") {
			t.Errorf("missing ProcessStart err = %v, want missing process_start_time_seconds", err)
		}

		for _, badVal := range []float64{0, -1, math.NaN(), math.Inf(1)} {
			beforeBad := MetricsSnapshot{
				Replicas:     map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 1}},
				ProcessStart: map[string]float64{"10.0.0.1": badVal},
				Totals:       map[string]float64{"TOKEN_MISSING": 1},
			}
			afterBad := MetricsSnapshot{
				Replicas:     map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 2}},
				ProcessStart: map[string]float64{"10.0.0.1": badVal},
				Totals:       map[string]float64{"TOKEN_MISSING": 2},
			}
			if err := CompareMetricsSnapshots(beforeBad, afterBad, map[string]float64{"TOKEN_MISSING": 1}); err == nil || !strings.Contains(err.Error(), "invalid process_start_time_seconds") {
				t.Errorf("invalid ProcessStart(%v) err = %v, want invalid process_start_time_seconds", badVal, err)
			}
		}
	})

	t.Run("rejects_added_replica", func(t *testing.T) {
		before := MetricsSnapshot{
			Replicas:     map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 1}},
			ProcessStart: map[string]float64{"10.0.0.1": 1000},
			Totals:       map[string]float64{"TOKEN_MISSING": 1},
		}
		after := MetricsSnapshot{
			Replicas:     map[string]map[string]float64{"10.0.0.1": {"TOKEN_MISSING": 2}, "10.0.0.2": {}},
			ProcessStart: map[string]float64{"10.0.0.1": 1000, "10.0.0.2": 2000},
			Totals:       map[string]float64{"TOKEN_MISSING": 2},
		}
		err := CompareMetricsSnapshots(before, after, map[string]float64{"TOKEN_MISSING": 1})
		if err == nil || !strings.Contains(err.Error(), "replica set changed") {
			t.Errorf("added replica err = %v, want replica set changed", err)
		}
	})
}

func TestBoundedTokenExpiryWait(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	t.Run("already_expired_returns_zero_even_with_tight_deadline", func(t *testing.T) {
		wait, err := BoundedTokenExpiryWait(now, now.Add(-1*time.Second), now.Add(1*time.Second), true)
		if err != nil || wait != 0 {
			t.Errorf("already expired = (%v, %v), want (0, nil)", wait, err)
		}
		wait, err = BoundedTokenExpiryWait(now, now, now, true)
		if err != nil || wait != 0 {
			t.Errorf("exact now = (%v, %v), want (0, nil)", wait, err)
		}
	})

	t.Run("reachable_deadline_returns_wait", func(t *testing.T) {
		waitUntil := now.Add(10 * time.Second)
		// Exact safety-margin boundary: waitUntil + 5s == deadline.
		wait, err := BoundedTokenExpiryWait(now, waitUntil, waitUntil.Add(expiryWaitDeadlineMargin), true)
		if err != nil || wait != 10*time.Second {
			t.Errorf("boundary reachable = (%v, %v), want (10s, nil)", wait, err)
		}
		// Plenty of headroom.
		wait, err = BoundedTokenExpiryWait(now, waitUntil, now.Add(600*time.Second), true)
		if err != nil || wait != 10*time.Second {
			t.Errorf("headroom reachable = (%v, %v), want (10s, nil)", wait, err)
		}
	})

	t.Run("unreachable_deadline_fails_fast", func(t *testing.T) {
		waitUntil := now.Add(10 * time.Second)
		// Just inside safety margin: waitUntil + 4s < waitUntil + 5s.
		if _, err := BoundedTokenExpiryWait(now, waitUntil, waitUntil.Add(expiryWaitDeadlineMargin-time.Second), true); err == nil ||
			!strings.Contains(err.Error(), "access.token.lifespan") || !strings.Contains(err.Error(), "deadline") {
			t.Errorf("tight margin err = %v, want access.token.lifespan + deadline error", err)
		}
		// Lost 5s override: 1800s token lifespan vs 600s suite timeout.
		if _, err := BoundedTokenExpiryWait(now, now.Add(1800*time.Second), now.Add(600*time.Second), true); err == nil ||
			!strings.Contains(err.Error(), "access.token.lifespan") || !strings.Contains(err.Error(), "deadline") {
			t.Errorf("1800s vs 600s err = %v, want access.token.lifespan + deadline error", err)
		}
	})

	t.Run("no_deadline_returns_wait", func(t *testing.T) {
		waitUntil := now.Add(12 * time.Second)
		wait, err := BoundedTokenExpiryWait(now, waitUntil, time.Time{}, false)
		if err != nil || wait != 12*time.Second {
			t.Errorf("no deadline = (%v, %v), want (12s, nil)", wait, err)
		}
	})
}
