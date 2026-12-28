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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
