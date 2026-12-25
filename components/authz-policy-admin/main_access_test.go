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

package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/server"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/tokentest"
)

// openDatabase succeeds across every supported M2M_AUTH_MODE (including k8s
// and uppercase variants) with API_DBAAS_ADDRESS unset and no token/credential
// files when AUTHZ_TENANT_MANAGER_URL is empty, and rejects unsupported values
// such as bogus (ADR-0109 R2, ADR-0111 R5).
func TestOpenDatabase_SucceedsAcrossM2MAuthModesWithoutAPIDbaasAddress(t *testing.T) {
	for _, mode := range []string{"", "legacy", "hybrid", "k8s", "K8S", "HYBRID"} {
		t.Run("accept/"+mode, func(t *testing.T) {
			t.Setenv("MICROSERVICE_NAME", "authz-policy-admin")
			t.Setenv("MICROSERVICE_NAMESPACE", "authz-test")
			t.Setenv("M2M_AUTH_MODE", mode)
			t.Setenv("API_DBAAS_ADDRESS", "")
			loadConfig()
			if _, err := openDatabase(); err != nil {
				t.Errorf("openDatabase() with M2M_AUTH_MODE=%q = %v, want nil", mode, err)
			}
		})
	}
	t.Run("reject/bogus", func(t *testing.T) {
		t.Setenv("MICROSERVICE_NAME", "authz-policy-admin")
		t.Setenv("MICROSERVICE_NAMESPACE", "authz-test")
		t.Setenv("M2M_AUTH_MODE", "bogus")
		t.Setenv("API_DBAAS_ADDRESS", "")
		loadConfig()
		_, err := openDatabase()
		if err == nil || !strings.Contains(err.Error(), `M2M_AUTH_MODE has unsupported value "bogus"`) {
			t.Errorf("openDatabase() with M2M_AUTH_MODE=bogus = %v, want unsupported M2M_AUTH_MODE error", err)
		}
	})
}

// /ready names every unmet condition (database migrations, public listener,
// single provider IDs, readiness realms, and default tenant), latches ready
// once all clear, stays ready even if a required source later loses keys
// (ADR-0091 R20), and reports stopping during shutdown.
func TestReadinessTracker_ReportsUnmetConditionsAndLatchesOneWay(t *testing.T) {
	records(t)
	var serveKeys atomic.Bool
	client := testHTTPClient(t)
	var jwksBody []byte
	{
		resp, err := client.Get(getMainTestAuth().issuer.URL() + "/jwks")
		if err != nil {
			t.Fatalf("fetch tokentest jwks: %v", err)
		}
		jwksBody, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	jwksSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !serveKeys.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	t.Cleanup(jwksSrv.Close)

	origTransport := http.DefaultTransport
	http.DefaultTransport = jwksSrv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	cfg := keys.Config{
		Providers: []keys.Provider{
			{
				ID:              "identity-provider",
				Type:            keys.Realms,
				IssuerTemplate:  "http://idp/realms/{realm}",
				JWKSURI:         jwksSrv.URL + "/realms/{realm}/jwks",
				ReadinessRealms: []string{"cloud-common"},
				Audience:        keys.Audience{Mode: keys.Ignore},
			},
			{
				ID:      "kubernetes",
				Type:    keys.Single,
				Issuer:  "https://kubernetes.default.svc.cluster.local",
				JWKSURI: jwksSrv.URL + "/k8s/jwks",
			},
		},
	}
	keysSet, err := keys.New(cfg, keys.Options{Log: discardDiagLog{}})
	if err != nil {
		t.Fatalf("keys.New() = %v", err)
	}

	var dtKey atomic.Pointer[string]
	dynTenant := dynamicTenant{key: &dtKey}
	reg := prometheus.NewRegistry()
	readyGauge, _, err := registerDefaultTenantMetrics(reg)
	if err != nil {
		t.Fatalf("registerDefaultTenantMetrics() = %v", err)
	}

	tracker := &readinessTracker{
		keysSet:       keysSet,
		defaultTenant: dynTenant,
		readyGauge:    readyGauge,
	}

	st := tracker.status()
	if st.Ready {
		t.Fatalf("initial status Ready = true, want false")
	}
	for _, want := range []string{"database migrations", "public listener", "kubernetes", "cloud-common", "default tenant"} {
		if !slices.Contains(st.Unmet, want) {
			t.Errorf("initial Unmet = %q, want %q included", st.Unmet, want)
		}
	}

	tracker.dbMigrated.Store(true)
	tracker.publicListening.Store(true)
	resolved := "tenant-uuid-1"
	dtKey.Store(&resolved)

	st = tracker.status()
	if st.Ready {
		t.Fatalf("status before keys load Ready = true, want false (unmet=%q)", st.Unmet)
	}
	if !slices.Contains(st.Unmet, "kubernetes") || !slices.Contains(st.Unmet, "cloud-common") {
		t.Errorf("Unmet before keys load = %q, want kubernetes and cloud-common", st.Unmet)
	}

	serveKeys.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		keysSet.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(5 * time.Second)
	for !tracker.status().Ready {
		if time.Now().After(deadline) {
			t.Fatalf("tracker did not become ready within 5s (unmet=%q)", tracker.status().Unmet)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Simulate later failure (empty default tenant): one-way latch keeps Ready=true.
	empty := ""
	dtKey.Store(&empty)
	if !tracker.status().Ready {
		t.Error("tracker regressed to Ready=false after latching ready")
	}

	// Shutdown immediately flips /ready to stopping.
	tracker.shuttingDown.Store(true)
	st = tracker.status()
	if st.Ready || !st.Stopping {
		t.Errorf("status on shutdown = %+v, want Ready=false Stopping=true", st)
	}
}

type dynamicTenant struct {
	key *atomic.Pointer[string]
}

func (d dynamicTenant) ID() string {
	if p := d.key.Load(); p != nil {
		return *p
	}
	return ""
}

// Assembled production subprocess startup test covering both M2M_AUTH_MODE=legacy
// and M2M_AUTH_MODE=k8s through runWithSignals against a mock tenant-manager that
// rejects requests missing the exact expected Authorization: Bearer <token>:
//   - verifies production m2m.New + NewTenantManagerTransport + tenant.NewDefault wiring
//   - pre-readiness /ready lists "default tenant" and default_tenant_ready == 0
//   - pre-readiness R1 -> R3 -> R8 -> R5 ordering and ADR-0095 refusal headers
//   - /prometheus exposes default_tenant_ready, default_tenant_translation_failures_total,
//     and authz_policy_admin_refusals_total labels
//   - once tenant-manager accepts the expected outbound token, /ready latches
//     200, default_tenant_ready == 1, GET /access/v1/technical/defaultTenant
//     returns the translated UUID, and SIGTERM exits cleanly with status 0.
func TestStart_AssembledOutboundTokenAndPreReadinessOrdering(t *testing.T) {
	const wantTenantUUID = "6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b"

	for _, mode := range []string{"legacy", "k8s"} {
		t.Run("mode="+mode, func(t *testing.T) {
			var (
				allowTranslate atomic.Bool
				seenAuth       atomic.Value
				tokenSrvCalls  atomic.Int32
			)
			expectedToken := "k8s-projected-outbound-token"
			fileToken := expectedToken
			var tokenSrv *httptest.Server
			if mode == "legacy" {
				expectedToken = "legacy-client-credentials-token"
				fileToken = "k8s-projected-token-must-not-be-used-in-legacy"
				tokenSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					tokenSrvCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"access_token":"`+expectedToken+`","expires_in":300}`)
				}))
				t.Cleanup(tokenSrv.Close)
			}

			tmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				auth := r.Header.Get("Authorization")
				seenAuth.Store(auth)
				if auth != "Bearer "+expectedToken {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if !allowTranslate.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, wantTenantUUID)
			}))
			t.Cleanup(tmSrv.Close)

			dir := t.TempDir()
			tokenFile := filepath.Join(dir, "netcracker-token")
			idFile := filepath.Join(dir, "username")
			secretFile := filepath.Join(dir, "password")
			if err := os.WriteFile(tokenFile, []byte(fileToken+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(idFile, []byte("client-id"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(secretFile, []byte("client-secret"), 0o600); err != nil {
				t.Fatal(err)
			}

			cfg := pgtest.Database(t)
			publicAddr := freeAddress(t)
			_, publicPort, err := net.SplitHostPort(publicAddr)
			if err != nil {
				t.Fatalf("SplitHostPort(%q): %v", publicAddr, err)
			}
			internalAddr := freeAddress(t)

			extraEnv := []string{
				"POLICY_ADMIN_TEST_TOKEN_FILE=" + tokenFile,
				"AUTHZ_TENANT_MANAGER_URL=" + tmSrv.URL,
				"AUTHZ_DEFAULT_TENANT=default",
				"M2M_AUTH_MODE=" + mode,
			}
			if mode == "legacy" {
				extraEnv = append(extraEnv,
					"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL="+tokenSrv.URL,
					"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
					"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
				)
			}
			child := startSignalChildWithLevel(t, cfg.ConnString(), publicPort, internalAddr, "", "info", extraEnv...)

			internalURL := "http://" + internalAddr
			publicURL := "http://" + publicAddr

			// Wait until tenant-manager receives the exact expected Bearer token
			// from production runWithSignals AND /ready reports unmet=["default tenant"].
			deadline := time.Now().Add(15 * time.Second)
			client := testHTTPClient(t)
			var readyDoc struct {
				Status string   `json:"status"`
				Unmet  []string `json:"unmet"`
			}
			for {
				if time.Now().After(deadline) {
					child.stopAndJoin()
					t.Fatalf("child did not reach expected pre-readiness state within 15s (seenAuth=%v, ready=%+v)\nstdout:\n%s\nstderr:\n%s",
						seenAuth.Load(), readyDoc, child.stdout.String(), child.stderr.String())
				}
				gotAuth, _ := seenAuth.Load().(string)
				if gotAuth == "Bearer "+expectedToken {
					resp, gerr := client.Get(internalURL + "/ready")
					if gerr == nil {
						raw, _ := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						if resp.StatusCode == http.StatusServiceUnavailable && json.Unmarshal(raw, &readyDoc) == nil &&
							readyDoc.Status == "starting" && slices.Equal(readyDoc.Unmet, []string{"default tenant"}) {
							break
						}
					}
				}
				time.Sleep(25 * time.Millisecond)
			}

			issuer := getMainTestAuth().issuer
			signToken := func(extra map[string]any) string {
				c := issuer.Claims()
				c["iat"] = time.Now().Add(-time.Minute).Unix()
				c["exp"] = time.Now().Add(time.Hour).Unix()
				for k, v := range extra {
					c[k] = v
				}
				return issuer.Sign(c)
			}
			pmTok := signToken(map[string]any{"realm_access": map[string]any{"roles": []string{"ROLE_M2M", testPolicyManagerRole}}})
			readonlyTok := signToken(map[string]any{"realm_access": map[string]any{"roles": []string{"ROLE_M2M"}}})

			// Pre-readiness ordering R1 -> R3 -> R8 -> R5:
			// 1. Missing token -> 401 TOKEN_MISSING (R1 before R5).
			req, _ := http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant", nil)
			r1, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET defaultTenant without token: %v", err)
			}
			b1, _ := io.ReadAll(r1.Body)
			_ = r1.Body.Close()
			if r1.StatusCode != http.StatusUnauthorized || len(b1) != 0 || r1.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("R1 before R5 = %d %q WWW-Authenticate=%q, want 401 empty Bearer", r1.StatusCode, b1, r1.Header.Get("WWW-Authenticate"))
			}

			// 2. Conflicting query selector -> 400 FORMAT_INVALID (R3 before R5).
			req, _ = http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant?tenant_id=a&tenant_id=b", nil)
			req.Header.Set("Authorization", "Bearer "+pmTok)
			r3, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET defaultTenant conflicting selector: %v", err)
			}
			b3, _ := io.ReadAll(r3.Body)
			_ = r3.Body.Close()
			if r3.StatusCode != http.StatusBadRequest || !strings.Contains(string(b3), "FORMAT_INVALID") {
				t.Errorf("R3 before R5 = %d %s, want 400 FORMAT_INVALID", r3.StatusCode, b3)
			}

			// 3. Readonly M2M on ClassAdmin write without selector -> 403 CALLER_NOT_ALLOWED (R8 before R5).
			req, _ = http.NewRequest(http.MethodPut, publicURL+"/access/v1/simplifiedPolicies/domainPolicies/d1", strings.NewReader(`[]`))
			req.Header.Set("Authorization", "Bearer "+readonlyTok)
			req.Header.Set("Content-Type", "application/json")
			r8, err := client.Do(req)
			if err != nil {
				t.Fatalf("PUT domainPolicies readonly M2M: %v", err)
			}
			b8, _ := io.ReadAll(r8.Body)
			_ = r8.Body.Close()
			if r8.StatusCode != http.StatusForbidden || len(b8) != 0 {
				t.Errorf("R8 before R5 = %d %q, want 403 empty", r8.StatusCode, b8)
			}

			// 4. Allowed caller needing default tenant -> 503 DEFAULT_TENANT_NOT_TRANSLATED (R5).
			req, _ = http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant", nil)
			req.Header.Set("Authorization", "Bearer "+pmTok)
			r5, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET defaultTenant pre-readiness: %v", err)
			}
			b5, _ := io.ReadAll(r5.Body)
			_ = r5.Body.Close()
			if r5.StatusCode != http.StatusServiceUnavailable || len(b5) != 0 || r5.Header.Get("Retry-After") != "60" || r5.Header.Get("X-Request-Id") == "" {
				t.Errorf("R5 refusal = %d %q Retry-After=%q X-Request-Id=%q, want 503 empty Retry-After=60",
					r5.StatusCode, b5, r5.Header.Get("Retry-After"), r5.Header.Get("X-Request-Id"))
			}

			// Scrape /prometheus before translation.
			promBefore := scrapePrometheus(t, internalURL+"/prometheus")
			if got := parsePrometheusMetric(t, promBefore, "authz_policy_admin_default_tenant_ready"); got != 0 {
				t.Errorf("default_tenant_ready before translation = %v, want 0", got)
			}
			if got := parsePrometheusMetric(t, promBefore, "authz_policy_admin_default_tenant_translation_failures_total"); got < 1 {
				t.Errorf("default_tenant_translation_failures_total before translation = %v, want >= 1", got)
			}
			for _, wantMetric := range []string{
				`authz_policy_admin_refusals_total{reason_code="TOKEN_MISSING"} 1`,
				`authz_policy_admin_refusals_total{reason_code="CALLER_NOT_ALLOWED"} 1`,
				`authz_policy_admin_refusals_total{reason_code="DEFAULT_TENANT_NOT_TRANSLATED"} 1`,
			} {
				if !strings.Contains(promBefore, wantMetric) {
					t.Errorf("/prometheus before translation missing %q:\n%s", wantMetric, promBefore)
				}
			}

			if mode == "legacy" && tokenSrvCalls.Load() < 1 {
				t.Errorf("legacy tokenSrvCalls = %d, want >= 1", tokenSrvCalls.Load())
			}

			// Enable tenant-manager translation and wait for /ready == 200.
			allowTranslate.Store(true)
			if got, err := getWithin(internalURL+"/ready", 15*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
				child.stopAndJoin()
				t.Fatalf("GET /ready after translation enabled = %d, %v, want 200\nstdout:\n%s\nstderr:\n%s",
					got, err, child.stdout.String(), child.stderr.String())
			}
			promAfter := scrapePrometheus(t, internalURL+"/prometheus")
			if got := parsePrometheusMetric(t, promAfter, "authz_policy_admin_default_tenant_ready"); got != 1 {
				t.Errorf("default_tenant_ready after translation = %v, want 1", got)
			}

			req, _ = http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant", nil)
			req.Header.Set("Authorization", "Bearer "+pmTok)
			okResp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET defaultTenant after translation: %v", err)
			}
			okBody, _ := io.ReadAll(okResp.Body)
			_ = okResp.Body.Close()
			if okResp.StatusCode != http.StatusOK || string(okBody) != wantTenantUUID {
				t.Errorf("GET defaultTenant = %d %q, want 200 %q", okResp.StatusCode, okBody, wantTenantUUID)
			}

			// Send SIGTERM and assert clean exit status 0 within timeout.
			if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("signal SIGTERM: %v", err)
			}
			select {
			case <-child.waitDone:
				if *child.waitErr != nil {
					t.Errorf("child exited with %v after SIGTERM, want exit 0\nstdout:\n%s\nstderr:\n%s",
						*child.waitErr, child.stdout.String(), child.stderr.String())
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("child did not exit within 15s after SIGTERM")
			}
		})
	}
}

// Verifies that under LOG_LEVEL=fatal, production runWithSignals still emits
// every mandatory auth diagnostic (hybrid M2M selection, m2m.Source watch,
// JWKS load failure, projected-token issuer mismatch, default-tenant retry),
// refusal/audit/CEF logs, and /prometheus refusal reason-code metrics.
func TestStart_FatalLogLevelEmitsMandatoryDiagnosticsAndRefusalMetrics(t *testing.T) {
	issuer := tokentest.NewIssuer()
	t.Cleanup(issuer.Close)

	client := testHTTPClient(t)
	var jwksBody []byte
	{
		resp, err := client.Get(issuer.URL() + "/jwks")
		if err != nil {
			t.Fatalf("fetch tokentest jwks: %v", err)
		}
		jwksBody, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	// Serve a valid JWKS for cloud-common and 503 for broken so the process
	// exercises both a live verified caller and failed JWKS diagnostics plus
	// TOKEN_KEYS_UNAVAILABLE refusals.
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/cloud-common/jwks" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksBody)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(idpSrv.Close)

	var tmCalls atomic.Int32
	tmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tmCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(tmSrv.Close)

	dir := t.TempDir()
	// Outbound projected token file (makes M2M_AUTH_MODE=hybrid select file mode).
	m2mTokenFile := filepath.Join(dir, "netcracker-token")
	if err := os.WriteFile(m2mTokenFile, []byte("hybrid-projected-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// API-server projected token with mismatched iss so keys.New logs the
	// projected-token issuer mismatch diagnostic at startup.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://other.cluster.local"}`))
	k8sTokenFile := filepath.Join(dir, "apiserver-token")
	if err := os.WriteFile(k8sTokenFile, []byte(hdr+"."+pay+".c2ln\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	providersDir := filepath.Join(dir, "providers")
	if err := os.MkdirAll(providersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	providersDoc := map[string]any{
		"providers": map[string]any{
			"identity-provider": map[string]any{
				"type":            "realms",
				"issuerTemplate":  idpSrv.URL + "/realms/{realm}",
				"jwksUri":         idpSrv.URL + "/realms/{realm}/jwks",
				"audience":        map[string]any{"mode": "ignore"},
				"readinessRealms": []string{"cloud-common", "broken"},
			},
			"kubernetes": map[string]any{
				"type":                "single",
				"issuer":              "https://kubernetes.default.svc.cluster.local",
				"jwksUri":             "https://kubernetes.default.svc/openid/v1/jwks",
				"jwksBearerTokenFile": k8sTokenFile,
			},
		},
	}
	rawProviders, err := json.Marshal(providersDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(providersDir, "providers.json"), rawProviders, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := pgtest.Database(t)
	publicAddr := freeAddress(t)
	_, publicPort, err := net.SplitHostPort(publicAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", publicAddr, err)
	}
	internalAddr := freeAddress(t)

	child := startSignalChildWithLevel(
		t,
		cfg.ConnString(),
		publicPort,
		internalAddr,
		"",
		"fatal",
		"POLICY_ADMIN_TEST_PROVIDERS_DIR="+providersDir,
		"POLICY_ADMIN_TEST_TOKEN_FILE="+m2mTokenFile,
		"POLICY_ADMIN_TEST_M2M_WATCH_INTERVAL=50ms",
		"AUTHZ_TENANT_MANAGER_URL="+tmSrv.URL,
		"AUTHZ_DEFAULT_TENANT=default",
		"M2M_AUTH_MODE=hybrid",
	)

	internalURL := "http://" + internalAddr
	publicURL := "http://" + publicAddr

	// Wait until the public listener is up, cloud-common keys loaded (so
	// "cloud-common" is no longer in /ready unmet), and tenant-manager saw a call.
	deadline := time.Now().Add(15 * time.Second)
	for {
		if time.Now().After(deadline) {
			child.stopAndJoin()
			t.Fatalf("child did not finish startup probes within 15s (tmCalls=%d)\nstdout:\n%s\nstderr:\n%s",
				tmCalls.Load(), child.stdout.String(), child.stderr.String())
		}
		resp, gerr := client.Get(internalURL + "/ready")
		if gerr == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			var readyDoc struct {
				Status string   `json:"status"`
				Unmet  []string `json:"unmet"`
			}
			if resp.StatusCode == http.StatusServiceUnavailable &&
				json.Unmarshal(raw, &readyDoc) == nil &&
				!slices.Contains(readyDoc.Unmet, "public listener") &&
				!slices.Contains(readyDoc.Unmet, "cloud-common") &&
				slices.Contains(readyDoc.Unmet, "broken") &&
				tmCalls.Load() >= 1 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	signForRealm := func(realm string, roles []string) string {
		c := issuer.Claims()
		c["iss"] = idpSrv.URL + "/realms/" + realm
		c["iat"] = time.Now().Add(-time.Minute).Unix()
		c["exp"] = time.Now().Add(time.Hour).Unix()
		c["realm_access"] = map[string]any{"roles": roles}
		return issuer.Sign(c)
	}
	pmTok := signForRealm("cloud-common", []string{"ROLE_M2M", testPolicyManagerRole})
	roTok := signForRealm("cloud-common", []string{"ROLE_M2M"})
	brokenTok := signForRealm("broken", []string{"ROLE_M2M", testPolicyManagerRole})

	// 1. TOKEN_MISSING (401)
	r1, err := client.Get(publicURL + "/access/v1/technical/defaultTenant")
	if err != nil {
		t.Fatalf("GET defaultTenant (missing token): %v", err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusUnauthorized {
		t.Errorf("TOKEN_MISSING status = %d, want 401", r1.StatusCode)
	}

	// 2. CALLER_NOT_ALLOWED (403)
	req, _ := http.NewRequest(http.MethodPut, publicURL+"/access/v1/simplifiedPolicies/domainPolicies/d1", strings.NewReader(`[]`))
	req.Header.Set("Authorization", "Bearer "+roTok)
	req.Header.Set("Content-Type", "application/json")
	r2, err := client.Do(req)
	if err != nil {
		t.Fatalf("PUT domainPolicies (readonly M2M): %v", err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Errorf("CALLER_NOT_ALLOWED status = %d, want 403", r2.StatusCode)
	}

	// 3. TOKEN_KEYS_UNAVAILABLE (503)
	req, _ = http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant", nil)
	req.Header.Set("Authorization", "Bearer "+brokenTok)
	r3, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET defaultTenant (broken realm): %v", err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("TOKEN_KEYS_UNAVAILABLE status = %d, want 503", r3.StatusCode)
	}

	// 4. DEFAULT_TENANT_NOT_TRANSLATED (503)
	req, _ = http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant", nil)
	req.Header.Set("Authorization", "Bearer "+pmTok)
	r4, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET defaultTenant (untranslated default): %v", err)
	}
	_ = r4.Body.Close()
	if r4.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("DEFAULT_TENANT_NOT_TRANSLATED status = %d, want 503", r4.StatusCode)
	}

	// Scrape /prometheus and verify refusal reason-code labels and default-tenant metrics.
	prom := scrapePrometheus(t, internalURL+"/prometheus")
	for _, wantMetric := range []string{
		`authz_policy_admin_refusals_total{reason_code="TOKEN_MISSING"} 1`,
		`authz_policy_admin_refusals_total{reason_code="CALLER_NOT_ALLOWED"} 1`,
		`authz_policy_admin_refusals_total{reason_code="TOKEN_KEYS_UNAVAILABLE"} 1`,
		`authz_policy_admin_refusals_total{reason_code="DEFAULT_TENANT_NOT_TRANSLATED"} 1`,
	} {
		if !strings.Contains(prom, wantMetric) {
			t.Errorf("/prometheus missing %q:\n%s", wantMetric, prom)
		}
	}
	if got := parsePrometheusMetric(t, prom, "authz_policy_admin_default_tenant_ready"); got != 0 {
		t.Errorf("default_tenant_ready = %v, want 0", got)
	}
	if got := parsePrometheusMetric(t, prom, "authz_policy_admin_default_tenant_translation_failures_total"); got < 1 {
		t.Errorf("default_tenant_translation_failures_total = %v, want >= 1", got)
	}

	// Truncate the projected token file after startup selection so m2m.Source.Run
	// emits the ADR-0096 R22 reread warning under LOG_LEVEL=fatal, and wait
	// deterministically for the warning to appear before sending SIGTERM.
	if err := os.WriteFile(m2mTokenFile, []byte(""), 0o600); err != nil {
		t.Fatalf("truncate %s: %v", m2mTokenFile, err)
	}
	wantRereadWarn := "m2m token: cannot use " + m2mTokenFile
	warnDeadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(child.stdout.String()+"\n"+child.stderr.String(), wantRereadWarn) {
		if time.Now().After(warnDeadline) {
			child.stopAndJoin()
			t.Fatalf("did not observe %q within 5s under LOG_LEVEL=fatal\nstdout:\n%s\nstderr:\n%s",
				wantRereadWarn, child.stdout.String(), child.stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Stop child cleanly so stdout/stderr buffers flush before inspection.
	if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}
	select {
	case <-child.waitDone:
		if *child.waitErr != nil {
			t.Errorf("child exited with %v after SIGTERM, want exit 0", *child.waitErr)
		}
	case <-time.After(15 * time.Second):
		child.stopAndJoin()
		t.Fatalf("child did not exit within 15s after SIGTERM")
	}

	combined := child.stdout.String() + "\n" + child.stderr.String()
	for _, wantLog := range []string{
		"[class=authz-policy-admin.auth]",
		"hybrid",
		"m2m token: reading " + m2mTokenFile,
		wantRereadWarn,
		"https://other.cluster.local",
		"/realms/broken/jwks: HTTP 503",
		"default tenant:",
		"[class=authz-policy-admin.refusal]",
		"[class=authz-policy-admin.audit]",
		"[class=authz-policy-admin.cef]",
	} {
		if !strings.Contains(combined, wantLog) {
			t.Errorf("captured output under LOG_LEVEL=fatal missing %q:\n%s", wantLog, combined)
		}
	}
}

// Verifies that production runWithSignals wires namespaces.New(...).Admit into
// verify.New so Kubernetes ServiceAccount tokens from the own namespace and
// from an admitted topology namespace succeed while tokens from an unrelated
// namespace fail with 401 TOKEN_NAMESPACE_NOT_ALLOWED.
func TestStart_KubernetesNamespaceAdmissionThroughProductionWiring(t *testing.T) {
	issuer := tokentest.NewIssuer()
	t.Cleanup(issuer.Close)

	client := testHTTPClient(t)
	var jwksBody []byte
	{
		resp, err := client.Get(issuer.URL() + "/jwks")
		if err != nil {
			t.Fatalf("fetch tokentest jwks: %v", err)
		}
		jwksBody, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(jwksBody)
	}))
	t.Cleanup(tlsSrv.Close)

	dir := t.TempDir()
	cert, err := x509.ParseCertificate(tlsSrv.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	topoFile := filepath.Join(dir, "topology.json")
	if err := os.WriteFile(topoFile, []byte(`{"composite":{"baseline":{"origin":"admitted-ns","peer":"peer-ns"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	providersDir := filepath.Join(dir, "providers")
	if err := os.MkdirAll(providersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	providersDoc := map[string]any{
		"providers": map[string]any{
			"kubernetes": map[string]any{
				"type":    "single",
				"issuer":  "https://kubernetes.default.svc.cluster.local",
				"jwksUri": tlsSrv.URL + "/openid/v1/jwks",
			},
		},
	}
	rawProviders, err := json.Marshal(providersDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(providersDir, "providers.json"), rawProviders, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := pgtest.Database(t)
	publicAddr := freeAddress(t)
	_, publicPort, err := net.SplitHostPort(publicAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", publicAddr, err)
	}
	internalAddr := freeAddress(t)

	child := startSignalChildWithLevel(
		t,
		cfg.ConnString(),
		publicPort,
		internalAddr,
		"",
		"info",
		"POLICY_ADMIN_TEST_CA_FILE="+caFile,
		"POLICY_ADMIN_TEST_PROVIDERS_DIR="+providersDir,
		"POLICY_ADMIN_TEST_TOPOLOGY_FILE="+topoFile,
		"POLICY_ADMIN_TEST_TOPOLOGY_REFRESH_INTERVAL=50ms",
		"MICROSERVICE_NAMESPACE=own-ns",
		"AUTHZ_POLICY_MANAGER_ROLES=ROLE_svc-pm",
		"AUTHZ_DEFAULT_TENANT=default",
	)

	internalURL := "http://" + internalAddr
	publicURL := "http://" + publicAddr

	if got, err := getWithin(internalURL+"/ready", 15*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		child.stopAndJoin()
		t.Fatalf("GET /ready = %d, %v, want 200\nstdout:\n%s\nstderr:\n%s",
			got, err, child.stdout.String(), child.stderr.String())
	}

	signK8s := func(ns string) string {
		c := issuer.Claims()
		c["iss"] = "https://kubernetes.default.svc.cluster.local"
		c["aud"] = []string{"netcracker"}
		c["sub"] = "system:serviceaccount:" + ns + ":svc-pm"
		c["iat"] = time.Now().Add(-time.Minute).Unix()
		c["exp"] = time.Now().Add(time.Hour).Unix()
		c["kubernetes.io"] = map[string]any{
			"namespace":      ns,
			"serviceaccount": map[string]any{"name": "svc-pm"},
		}
		return issuer.Sign(c)
	}

	for _, tc := range []struct {
		name       string
		ns         string
		wantStatus int
	}{
		{"own_namespace_admitted", "own-ns", http.StatusOK},
		{"topology_namespace_admitted", "admitted-ns", http.StatusOK},
		{"foreign_namespace_refused", "foreign-ns", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant", nil)
			req.Header.Set("Authorization", "Bearer "+signK8s(tc.ns))
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET defaultTenant (%s): %v", tc.ns, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Errorf("GET defaultTenant (%s) = %d %q, want %d", tc.ns, resp.StatusCode, body, tc.wantStatus)
			}
			if tc.wantStatus == http.StatusUnauthorized {
				if len(body) != 0 || resp.Header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
					t.Errorf("foreign namespace refusal body=%q WWW-Authenticate=%q, want empty body with Bearer error=\"invalid_token\"",
						body, resp.Header.Get("WWW-Authenticate"))
				}
			}
		})
	}

	prom := scrapePrometheus(t, internalURL+"/prometheus")
	if want := `authz_policy_admin_refusals_total{reason_code="TOKEN_NAMESPACE_NOT_ALLOWED"} 1`; !strings.Contains(prom, want) {
		t.Errorf("/prometheus missing %q:\n%s", want, prom)
	}

	// Atomically swap the topology file after startup to prove allowlist.Run(bgCtx)
	// refreshes admitted namespaces live (ADR-0094 R21-R23): admitted-ns is revoked,
	// new-admitted-ns becomes admitted, and own-ns stays admitted.
	topoTmp := filepath.Join(dir, "topology.json.tmp")
	if err := os.WriteFile(topoTmp, []byte(`{"composite":{"baseline":{"origin":"new-admitted-ns","peer":"peer-ns"}}}`), 0o600); err != nil {
		t.Fatalf("write updated topology: %v", err)
	}
	if err := os.Rename(topoTmp, topoFile); err != nil {
		t.Fatalf("rename updated topology: %v", err)
	}

	doK8sReq := func(ns string) (int, string, string) {
		req, _ := http.NewRequest(http.MethodGet, publicURL+"/access/v1/technical/defaultTenant", nil)
		req.Header.Set("Authorization", "Bearer "+signK8s(ns))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET defaultTenant (%s): %v", ns, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("WWW-Authenticate"), string(body)
	}

	swapDeadline := time.Now().Add(5 * time.Second)
	for {
		code, wwwAuth, body := doK8sReq("admitted-ns")
		if code == http.StatusUnauthorized && body == "" && wwwAuth == `Bearer error="invalid_token"` {
			break
		}
		if time.Now().After(swapDeadline) {
			child.stopAndJoin()
			t.Fatalf("admitted-ns was not revoked after topology reload: last (%d, WWW-Authenticate=%q, body=%q)\nstdout:\n%s\nstderr:\n%s",
				code, wwwAuth, body, child.stdout.String(), child.stderr.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	if code, _, body := doK8sReq("new-admitted-ns"); code != http.StatusOK {
		t.Errorf("GET defaultTenant (new-admitted-ns) after reload = %d %q, want 200", code, body)
	}
	if code, _, body := doK8sReq("own-ns"); code != http.StatusOK {
		t.Errorf("GET defaultTenant (own-ns) after reload = %d %q, want 200", code, body)
	}

	if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}
	select {
	case <-child.waitDone:
		if *child.waitErr != nil {
			t.Errorf("child exited with %v after SIGTERM, want exit 0", *child.waitErr)
		}
	case <-time.After(15 * time.Second):
		child.stopAndJoin()
		t.Fatalf("child did not exit within 15s after SIGTERM")
	}
}

// Verifies production runWithSignals passes AUTHZ_TENANT_ADMIN_ROLE into
// access.New: a user token carrying the configured non-default role succeeds,
// while a user token carrying only the default ROLE_TENANT-ADMIN is refused
// with 403 CALLER_NOT_ALLOWED.
func TestStart_ConfiguredTenantAdminRoleThroughProductionWiring(t *testing.T) {
	issuer := tokentest.NewIssuer()
	t.Cleanup(issuer.Close)

	client := testHTTPClient(t)
	var jwksBody []byte
	{
		resp, err := client.Get(issuer.URL() + "/jwks")
		if err != nil {
			t.Fatalf("fetch tokentest jwks: %v", err)
		}
		jwksBody, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(jwksBody)
	}))
	t.Cleanup(jwksSrv.Close)

	providersDir := filepath.Join(t.TempDir(), "providers")
	if err := os.MkdirAll(providersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	providersDoc := map[string]any{
		"providers": map[string]any{
			"identity-provider": map[string]any{
				"type":            "realms",
				"issuerTemplate":  jwksSrv.URL + "/auth/realms/{realm}",
				"jwksUri":         jwksSrv.URL + "/auth/realms/{realm}/certs",
				"audience":        map[string]any{"mode": "ignore"},
				"readinessRealms": []string{"cloud-common"},
			},
		},
	}
	rawProviders, err := json.Marshal(providersDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(providersDir, "providers.json"), rawProviders, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := pgtest.Database(t)
	publicAddr := freeAddress(t)
	_, publicPort, err := net.SplitHostPort(publicAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", publicAddr, err)
	}
	internalAddr := freeAddress(t)

	child := startSignalChildWithLevel(
		t,
		cfg.ConnString(),
		publicPort,
		internalAddr,
		"",
		"info",
		"POLICY_ADMIN_TEST_PROVIDERS_DIR="+providersDir,
		"AUTHZ_TENANT_ADMIN_ROLE=ROLE_CUSTOM_ADMIN",
		"AUTHZ_DEFAULT_TENANT=default",
	)

	internalURL := "http://" + internalAddr
	publicURL := "http://" + publicAddr

	if got, err := getWithin(internalURL+"/ready", 15*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		child.stopAndJoin()
		t.Fatalf("GET /ready = %d, %v, want 200\nstdout:\n%s\nstderr:\n%s",
			got, err, child.stdout.String(), child.stderr.String())
	}

	signUser := func(role string) string {
		c := issuer.Claims()
		c["iss"] = jwksSrv.URL + "/auth/realms/cloud-common"
		c["sub"] = "user-1"
		c["tenant-id"] = "default"
		c["realm_access"] = map[string]any{"roles": []string{role}}
		c["iat"] = time.Now().Add(-time.Minute).Unix()
		c["exp"] = time.Now().Add(time.Hour).Unix()
		return issuer.Sign(c)
	}

	doReq := func(path, role string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, publicURL+path, nil)
		req.Header.Set("Authorization", "Bearer "+signUser(role))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s (%s): %v", path, role, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	if code, body := doReq("/access/v1/technical/defaultTenant", "ROLE_CUSTOM_ADMIN"); code != http.StatusOK {
		t.Errorf("configured role GET defaultTenant = %d %q, want 200", code, body)
	}
	if code, body := doReq("/access/v1/simplifiedPolicies/allDomains", "ROLE_CUSTOM_ADMIN"); code != http.StatusOK {
		t.Errorf("configured role GET allDomains = %d %q, want 200", code, body)
	}
	if code, body := doReq("/access/v1/technical/defaultTenant", "ROLE_TENANT-ADMIN"); code != http.StatusForbidden || body != "" {
		t.Errorf("default role alone GET defaultTenant = %d %q, want 403 empty body", code, body)
	}

	prom := scrapePrometheus(t, internalURL+"/prometheus")
	if want := `authz_policy_admin_refusals_total{reason_code="CALLER_NOT_ALLOWED"} 1`; !strings.Contains(prom, want) {
		t.Errorf("/prometheus missing %q:\n%s", want, prom)
	}

	if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}
	select {
	case <-child.waitDone:
		if *child.waitErr != nil {
			t.Errorf("child exited with %v after SIGTERM, want exit 0", *child.waitErr)
		}
	case <-time.After(15 * time.Second):
		child.stopAndJoin()
		t.Fatalf("child did not exit within 15s after SIGTERM")
	}
}

// Verifies start() LIFO shutdown order: /ready switches to stopping immediately
// on cancellation (including during migration) or migration failure, public
// requests drain while background workers remain alive, and workers cancel and
// join only after public stops and before internal closes.
func TestStart_ShutdownOrderPreservesLIFOAndMarksStoppingDuringMigration(t *testing.T) {
	t.Run("normal_shutdown_drains_public_before_canceling_workers", func(t *testing.T) {
		records(t)
		freshRegistry(t)
		tracker := &readinessTracker{}

		inHandler := make(chan struct{})
		releaseHandler := make(chan struct{})
		publicAddr := freeAddress(t)
		internalAddr := freeAddress(t)

		ports := []port{
			{
				name: "public",
				addr: publicAddr,
				spec: server.Port{
					Routes: []server.Route{{
						Method: http.MethodGet,
						Path:   "/hold",
						Handler: func(c fiber.Ctx) error {
							close(inHandler)
							<-releaseHandler
							return c.SendString("ok")
						},
					}},
				},
			},
			{
				name: "internal",
				addr: internalAddr,
				spec: server.Port{Routes: server.InternalRoutes(tracker.status)},
			},
		}

		bgCanceled := make(chan struct{})
		var bgAliveDuringDrain atomic.Bool
		ctx, cancel := context.WithCancel(context.Background())
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
		var startErr error
		startExited := make(chan struct{})
		go func() {
			defer close(startExited)
			startErr = start(ctx, ports, func(context.Context) error { return nil }, tracker, nil, func(bgCtx context.Context, wg *sync.WaitGroup) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-bgCtx.Done()
					close(bgCanceled)
				}()
			})
		}()
		t.Cleanup(func() {
			cancel()
			release()
			select {
			case <-startExited:
			case <-time.After(5 * time.Second):
			}
		})

		internalURL := "http://" + internalAddr
		publicURL := "http://" + publicAddr
		probeClient := &http.Client{Timeout: 2 * time.Second}
		t.Cleanup(probeClient.CloseIdleConnections)
		holdClient := &http.Client{Timeout: 5 * time.Second}
		t.Cleanup(holdClient.CloseIdleConnections)
		if got, err := getWithin(internalURL+"/ready", 5*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
			t.Fatalf("GET /ready = %d, %v, want 200", got, err)
		}

		reqDone := make(chan int, 1)
		go func() {
			resp, err := holdClient.Get(publicURL + "/hold")
			if err != nil {
				reqDone <- -1
				return
			}
			_ = resp.Body.Close()
			reqDone <- resp.StatusCode
		}()
		select {
		case <-inHandler:
		case code := <-reqDone:
			t.Fatalf("GET /hold finished early with status %d before entering handler", code)
		case <-startExited:
			t.Fatalf("start() exited early (%v) before /hold entered handler", startErr)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for /hold handler")
		}

		// Cancel ctx while the public handler is still in-flight.
		cancel()

		// /ready must switch to 503 stopping immediately while bgCtx stays alive.
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, err := probeClient.Get(internalURL + "/ready")
			if err == nil {
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(raw), `"stopping"`) {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("/ready did not report stopping while public drained")
			}
			time.Sleep(10 * time.Millisecond)
		}

		select {
		case <-bgCanceled:
			t.Fatalf("background worker canceled before public port finished draining")
		default:
			bgAliveDuringDrain.Store(true)
		}

		release()
		select {
		case code := <-reqDone:
			if code != http.StatusOK {
				t.Errorf("in-flight public request status = %d, want 200", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("in-flight public request did not complete after release")
		}
		select {
		case <-bgCanceled:
		case <-time.After(5 * time.Second):
			t.Fatalf("background worker did not cancel after public port drained")
		}
		select {
		case <-startExited:
			if !errors.Is(startErr, context.Canceled) {
				t.Errorf("start() = %v, want context.Canceled", startErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("start() did not return after public drain")
		}
		if !bgAliveDuringDrain.Load() {
			t.Error("expected background worker alive during public drain")
		}
	})

	t.Run("cancel_during_migration_marks_ready_stopping", func(t *testing.T) {
		records(t)
		freshRegistry(t)
		tracker := &readinessTracker{}
		publicAddr := freeAddress(t)
		internalAddr := freeAddress(t)
		ports := []port{
			{name: "public", addr: publicAddr, spec: server.Port{}},
			{name: "internal", addr: internalAddr, spec: server.Port{Routes: server.InternalRoutes(tracker.status)}},
		}

		inMigrate := make(chan struct{})
		releaseMigrate := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseMigrate) }) }
		ctx, cancel := context.WithCancel(context.Background())
		var startErr error
		startExited := make(chan struct{})
		go func() {
			defer close(startExited)
			startErr = start(ctx, ports, func(mCtx context.Context) error {
				close(inMigrate)
				<-releaseMigrate
				return mCtx.Err()
			}, tracker, nil, nil)
		}()
		t.Cleanup(func() {
			cancel()
			release()
			select {
			case <-startExited:
			case <-time.After(5 * time.Second):
			}
		})

		select {
		case <-inMigrate:
		case <-startExited:
			t.Fatalf("start() exited early (%v) before entering migrate", startErr)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting to enter migrate")
		}
		cancel()

		internalURL := "http://" + internalAddr
		probeClient := &http.Client{Timeout: 2 * time.Second}
		t.Cleanup(probeClient.CloseIdleConnections)
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, err := probeClient.Get(internalURL + "/ready")
			if err == nil {
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(raw), `"stopping"`) {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("/ready did not report stopping while migrate was unwinding")
			}
			time.Sleep(10 * time.Millisecond)
		}
		release()
		select {
		case <-startExited:
			if !errors.Is(startErr, context.Canceled) {
				t.Errorf("start() = %v, want context.Canceled", startErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("start() did not return after migrate unwound")
		}
		if tracker.becameReady.Load() {
			t.Errorf("tracker.becameReady = true after canceled migration, want false")
		}
	})

	t.Run("migrate_failure_marks_ready_stopping_before_joining_workers", func(t *testing.T) {
		records(t)
		freshRegistry(t)
		tracker := &readinessTracker{}
		publicAddr := freeAddress(t)
		internalAddr := freeAddress(t)
		ports := []port{
			{name: "public", addr: publicAddr, spec: server.Port{}},
			{name: "internal", addr: internalAddr, spec: server.Port{Routes: server.InternalRoutes(tracker.status)}},
		}

		workerSawCancel := make(chan struct{})
		releaseWorker := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseWorker) }) }
		ctx, cancel := context.WithCancel(context.Background())
		migrateErr := errors.New("boom-migration")
		var startErr error
		startExited := make(chan struct{})
		go func() {
			defer close(startExited)
			startErr = start(ctx, ports, func(context.Context) error {
				return migrateErr
			}, tracker, nil, func(bgCtx context.Context, wg *sync.WaitGroup) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-bgCtx.Done()
					close(workerSawCancel)
					<-releaseWorker
				}()
			})
		}()
		t.Cleanup(func() {
			cancel()
			release()
			select {
			case <-startExited:
			case <-time.After(5 * time.Second):
			}
		})

		select {
		case <-workerSawCancel:
		case <-startExited:
			t.Fatalf("start() exited early (%v) before worker observed cancellation", startErr)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for worker to observe cancellation")
		}
		internalURL := "http://" + internalAddr
		probeClient := &http.Client{Timeout: 2 * time.Second}
		t.Cleanup(probeClient.CloseIdleConnections)
		resp, err := probeClient.Get(internalURL + "/ready")
		if err != nil {
			t.Fatalf("GET /ready during pre-public worker unwind: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		release()
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), `"stopping"`) {
			t.Errorf("GET /ready on migrate failure during worker unwind = %d %s, want 503 stopping", resp.StatusCode, raw)
		}
		select {
		case <-startExited:
			if !errors.Is(startErr, migrateErr) {
				t.Errorf("start() = %v, want %v", startErr, migrateErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("start() did not return after worker unwound")
		}
		if tracker.becameReady.Load() {
			t.Errorf("tracker.becameReady = true after failed migration, want false")
		}
	})

	t.Run("migrate_cancels_ctx_but_returns_nil_never_latches_ready", func(t *testing.T) {
		records(t)
		freshRegistry(t)
		tracker := &readinessTracker{}
		publicAddr := freeAddress(t)
		internalAddr := freeAddress(t)
		ports := []port{
			{name: "public", addr: publicAddr, spec: server.Port{}},
			{name: "internal", addr: internalAddr, spec: server.Port{Routes: server.InternalRoutes(tracker.status)}},
		}

		ctx, cancel := context.WithCancel(context.Background())
		err := start(ctx, ports, func(context.Context) error {
			cancel()
			return nil
		}, tracker, nil, nil)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("start() = %v, want context.Canceled", err)
		}
		if tracker.becameReady.Load() {
			t.Error("tracker.becameReady = true after migrate canceled ctx, want false")
		}
		if tracker.dbMigrated.Load() {
			t.Error("tracker.dbMigrated = true after migrate canceled ctx, want false")
		}
		if tracker.publicListening.Load() {
			t.Error("tracker.publicListening = true after migrate canceled ctx, want false")
		}
	})

	t.Run("status_sees_canceled_stopCtx_before_afterFunc_fires", func(t *testing.T) {
		records(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		tracker := &readinessTracker{}
		tracker.stopCtx.Store(&ctx)
		tracker.dbMigrated.Store(true)
		tracker.publicListening.Store(true)

		st := tracker.status()
		if !st.Stopping || st.Ready {
			t.Errorf("tracker.status() = %+v, want {Stopping:true Ready:false}", st)
		}
		if tracker.becameReady.Load() {
			t.Error("tracker.becameReady = true when stopCtx already canceled, want false")
		}
	})
}

// Verifies that when AUTHZ_TENANT_MANAGER_URL is set and the initial OAuth2
// client-credentials grant is healthy but delayed, defaultTenant.Run waits for
// m2mSrc.Ready() instead of failing prematurely with ErrNoToken and entering a
// 1-second retry backoff.
func TestStart_DelayedInitialOAuth2GrantAvoidsPrematureTranslationFailure(t *testing.T) {
	const (
		expectedToken  = "delayed-oauth2-token"
		wantTenantUUID = "11111111-2222-3333-4444-555555555555"
	)

	var (
		tokenCalls atomic.Int64
		tmCalls    atomic.Int64
	)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tokenCalls.Add(1) == 1 {
			select {
			case <-time.After(250 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"`+expectedToken+`","expires_in":300}`)
	}))
	t.Cleanup(tokenSrv.Close)

	tmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tmCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+expectedToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, wantTenantUUID)
	}))
	t.Cleanup(tmSrv.Close)

	dir := t.TempDir()
	idFile := filepath.Join(dir, "username")
	secretFile := filepath.Join(dir, "password")
	if err := os.WriteFile(idFile, []byte("client-id"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("client-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := pgtest.Database(t)
	publicAddr := freeAddress(t)
	_, publicPort, err := net.SplitHostPort(publicAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", publicAddr, err)
	}
	internalAddr := freeAddress(t)

	child := startSignalChildWithLevel(
		t,
		cfg.ConnString(),
		publicPort,
		internalAddr,
		"",
		"info",
		"AUTHZ_TENANT_MANAGER_URL="+tmSrv.URL,
		"AUTHZ_DEFAULT_TENANT=default",
		"M2M_AUTH_MODE=legacy",
		"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL="+tokenSrv.URL,
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
	)

	internalURL := "http://" + internalAddr
	if got, err := getWithin(internalURL+"/ready", 15*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		child.stopAndJoin()
		t.Fatalf("GET /ready = %d, %v, want 200\nstdout:\n%s\nstderr:\n%s",
			got, err, child.stdout.String(), child.stderr.String())
	}

	prom := scrapePrometheus(t, internalURL+"/prometheus")
	if got := parsePrometheusMetric(t, prom, "authz_policy_admin_default_tenant_translation_failures_total"); got != 0 {
		t.Errorf("default_tenant_translation_failures_total = %v, want 0 (premature ErrNoToken before first OAuth2 grant)\nstdout:\n%s",
			got, child.stdout.String())
	}
	if got := tmCalls.Load(); got != 1 {
		t.Errorf("tenant-manager calls = %d, want 1", got)
	}

	if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}
	select {
	case <-child.waitDone:
		if *child.waitErr != nil {
			t.Errorf("child exited with %v after SIGTERM, want exit 0", *child.waitErr)
		}
	case <-time.After(15 * time.Second):
		child.stopAndJoin()
		t.Fatalf("child did not exit within 15s after SIGTERM")
	}
}

// Verifies that when the initial OAuth2 grant never arrives (token server
// returns 500) and SIGTERM is delivered, the defaultTenant goroutine exits
// cleanly on <-bgCtx.Done() with exit status 0, empty stderr, and zero
// tenant-manager calls instead of deadlocking bgWg.Wait().
func TestStart_ShutdownBeforeFirstOAuth2GrantExitsCleanly(t *testing.T) {
	var tmCalls atomic.Int64
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(tokenSrv.Close)

	tmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tmCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tmSrv.Close)

	dir := t.TempDir()
	idFile := filepath.Join(dir, "username")
	secretFile := filepath.Join(dir, "password")
	if err := os.WriteFile(idFile, []byte("client-id"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("client-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := pgtest.Database(t)
	publicAddr := freeAddress(t)
	_, publicPort, err := net.SplitHostPort(publicAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", publicAddr, err)
	}
	internalAddr := freeAddress(t)

	child := startSignalChildWithLevel(
		t,
		cfg.ConnString(),
		publicPort,
		internalAddr,
		"",
		"info",
		"AUTHZ_TENANT_MANAGER_URL="+tmSrv.URL,
		"AUTHZ_DEFAULT_TENANT=default",
		"M2M_AUTH_MODE=legacy",
		"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL="+tokenSrv.URL,
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
	)

	internalURL := "http://" + internalAddr
	if got, err := getWithin(internalURL+"/health", 15*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		child.stopAndJoin()
		t.Fatalf("GET /health = %d, %v, want 200\nstdout:\n%s\nstderr:\n%s",
			got, err, child.stdout.String(), child.stderr.String())
	}

	client := testHTTPClient(t)
	var readyDoc struct {
		Status string   `json:"status"`
		Unmet  []string `json:"unmet"`
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, gerr := client.Get(internalURL + "/ready")
		if gerr == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable &&
				json.Unmarshal(raw, &readyDoc) == nil &&
				slices.Contains(readyDoc.Unmet, "default tenant") {
				break
			}
		}
		if time.Now().After(deadline) {
			child.stopAndJoin()
			t.Fatalf("child /ready did not report default tenant unmet within 15s (last=%+v)\nstdout:\n%s\nstderr:\n%s",
				readyDoc, child.stdout.String(), child.stderr.String())
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}
	select {
	case <-child.waitDone:
		if *child.waitErr != nil {
			t.Errorf("child exited with %v after SIGTERM before first OAuth2 grant, want exit 0\nstdout:\n%s\nstderr:\n%s",
				*child.waitErr, child.stdout.String(), child.stderr.String())
		}
	case <-time.After(15 * time.Second):
		child.stopAndJoin()
		t.Fatalf("child deadlocked on SIGTERM before first OAuth2 grant\nstdout:\n%s\nstderr:\n%s",
			child.stdout.String(), child.stderr.String())
	}
	if child.stderr.Len() != 0 {
		t.Errorf("child stderr on clean SIGTERM = %q, want empty", child.stderr.String())
	}
	if got := tmCalls.Load(); got != 0 {
		t.Errorf("tenant-manager calls = %d, want 0 while waiting for first OAuth2 grant", got)
	}
}

// Verifies production main (POLICY_ADMIN_TEST_RUN_MAIN=1 via runMain) exits
// with status 1, empty stdout, and one stderr [ERROR] line naming the token
// file when a valid Kubernetes provider configures a missing or blank
// jwksBearerTokenFile (keys.New refusal path, ADR-0091 R19 / ADR-0104 R14),
// under both LOG_LEVEL=info and LOG_LEVEL=fatal.
func TestMain_RefusesUnusableJWKSBearerTokenFile(t *testing.T) {
	dir := t.TempDir()
	missingTokenFile := filepath.Join(dir, "missing-apiserver-token")
	blankTokenFile := filepath.Join(dir, "blank-apiserver-token")
	if err := os.WriteFile(blankTokenFile, []byte("   \n\t "), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		tokenFile string
	}{
		{"missing_file", missingTokenFile},
		{"blank_file", blankTokenFile},
	} {
		providersDir := filepath.Join(dir, "providers-"+tc.name)
		if err := os.MkdirAll(providersDir, 0o755); err != nil {
			t.Fatal(err)
		}
		rawProviders, err := json.Marshal(map[string]any{
			"providers": map[string]any{
				"kubernetes": map[string]any{
					"type":                "single",
					"issuer":              "https://kubernetes.default.svc.cluster.local",
					"jwksUri":             "https://kubernetes.default.svc/openid/v1/jwks",
					"jwksBearerTokenFile": tc.tokenFile,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(providersDir, "providers.json"), rawProviders, 0o600); err != nil {
			t.Fatal(err)
		}

		for _, level := range []string{"info", "fatal"} {
			t.Run(tc.name+"/LOG_LEVEL="+level, func(t *testing.T) {
				env := append([]string{
					"AUTHZ_TENANT_MANAGER_URL=",
					"POLICY_ADMIN_TEST_PROVIDERS_DIR=" + providersDir,
					"LOG_LEVEL=" + level,
				}, identity...)
				stdout, stderr, runErr := runMain(t, env...)
				var exit *exec.ExitError
				if !errors.As(runErr, &exit) || exit.ExitCode() != 1 {
					t.Errorf("runMain(%s, LOG_LEVEL=%s) ended with %v, want exit status 1", tc.name, level, runErr)
				}
				if stdout != "" {
					t.Errorf("stdout = %q, want empty", stdout)
				}
				lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
				if len(lines) != 1 || !strings.Contains(lines[0], "[ERROR]") ||
					!strings.Contains(lines[0], "trusted providers:") ||
					!strings.Contains(lines[0], tc.tokenFile) {
					t.Errorf("stderr = %q, want one [ERROR] line naming %q and %q",
						stderr, "trusted providers:", tc.tokenFile)
				}
			})
		}
	}
}

// Verifies watchReadiness updates default_tenant_ready and latches readiness
// without any /ready probe call, and stays unlatched when keys remain unmet.
func TestWatchReadiness_LatchesWithoutReadyProbe(t *testing.T) {
	t.Run("all_conditions_met_latches_without_probe", func(t *testing.T) {
		records(t)
		synctest.Test(t, func(t *testing.T) {
			var dtKey atomic.Pointer[string]
			reg := prometheus.NewRegistry()
			readyGauge, _, err := registerDefaultTenantMetrics(reg)
			if err != nil {
				t.Fatalf("registerDefaultTenantMetrics: %v", err)
			}
			tracker := &readinessTracker{
				defaultTenant: dynamicTenant{key: &dtKey},
				readyGauge:    readyGauge,
			}
			tracker.dbMigrated.Store(true)
			tracker.publicListening.Store(true)

			tenantReady := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				watchReadiness(ctx, tracker, tenantReady)
			}()
			synctest.Wait()

			if tracker.becameReady.Load() {
				t.Fatalf("becameReady = true before tenantReady closed")
			}
			if got := gatherGaugeFromReg(t, reg, "authz_policy_admin_default_tenant_ready"); got != 0 {
				t.Fatalf("default_tenant_ready before close = %v, want 0", got)
			}

			resolved := "tenant-uuid-1"
			dtKey.Store(&resolved)
			close(tenantReady)
			synctest.Wait()

			if !tracker.becameReady.Load() {
				t.Errorf("becameReady = false after tenantReady closed without probe, want true")
			}
			if got := gatherGaugeFromReg(t, reg, "authz_policy_admin_default_tenant_ready"); got != 1 {
				t.Errorf("default_tenant_ready after close = %v, want 1", got)
			}

			cancel()
			<-done
		})
	})

	t.Run("keys_unmet_updates_gauge_without_latching_ready", func(t *testing.T) {
		records(t)
		keysSet, err := keys.New(keys.Config{
			Providers: []keys.Provider{{
				ID:      "kubernetes",
				Type:    keys.Single,
				Issuer:  "https://kubernetes.default.svc.cluster.local",
				JWKSURI: "https://kubernetes.default.svc/openid/v1/jwks",
			}},
		}, keys.Options{Log: discardDiagLog{}})
		if err != nil {
			t.Fatalf("keys.New: %v", err)
		}

		synctest.Test(t, func(t *testing.T) {
			var dtKey atomic.Pointer[string]
			reg := prometheus.NewRegistry()
			readyGauge, _, err := registerDefaultTenantMetrics(reg)
			if err != nil {
				t.Fatalf("registerDefaultTenantMetrics: %v", err)
			}
			tracker := &readinessTracker{
				keysSet:       keysSet,
				defaultTenant: dynamicTenant{key: &dtKey},
				readyGauge:    readyGauge,
			}
			tracker.dbMigrated.Store(true)
			tracker.publicListening.Store(true)

			tenantReady := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				watchReadiness(ctx, tracker, tenantReady)
			}()
			synctest.Wait()

			resolved := "tenant-uuid-1"
			dtKey.Store(&resolved)
			close(tenantReady)
			synctest.Wait()

			if tracker.becameReady.Load() {
				t.Errorf("becameReady = true while keysSet is still unmet, want false")
			}
			if got := gatherGaugeFromReg(t, reg, "authz_policy_admin_default_tenant_ready"); got != 1 {
				t.Errorf("default_tenant_ready after close = %v, want 1", got)
			}

			cancel()
			<-done
		})
	})

	t.Run("remaining_condition_arriving_after_tenant_ready_latches_via_ticker", func(t *testing.T) {
		records(t)
		synctest.Test(t, func(t *testing.T) {
			var dtKey atomic.Pointer[string]
			reg := prometheus.NewRegistry()
			readyGauge, _, err := registerDefaultTenantMetrics(reg)
			if err != nil {
				t.Fatalf("registerDefaultTenantMetrics: %v", err)
			}
			tracker := &readinessTracker{
				defaultTenant: dynamicTenant{key: &dtKey},
				readyGauge:    readyGauge,
			}
			tracker.dbMigrated.Store(true)
			// publicListening starts false so tenantReady alone cannot latch readiness.

			tenantReady := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				watchReadiness(ctx, tracker, tenantReady)
			}()
			synctest.Wait()

			resolved := "tenant-uuid-1"
			dtKey.Store(&resolved)
			close(tenantReady)
			synctest.Wait()

			if tracker.becameReady.Load() {
				t.Fatalf("becameReady = true while publicListening is still false")
			}
			if got := gatherGaugeFromReg(t, reg, "authz_policy_admin_default_tenant_ready"); got != 1 {
				t.Errorf("default_tenant_ready after close = %v, want 1", got)
			}

			tracker.publicListening.Store(true)
			time.Sleep(readinessPollInterval)
			synctest.Wait()

			if !tracker.becameReady.Load() {
				t.Errorf("becameReady = false after remaining condition arrived and ticker fired, want true")
			}
			select {
			case <-done:
			default:
				t.Errorf("watchReadiness did not exit after latching ready via ticker")
			}
		})
	})
}

func gatherGaugeFromReg(t *testing.T, reg prometheus.Gatherer, name string) float64 {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, fam := range fams {
		if fam.GetName() == name && len(fam.GetMetric()) > 0 {
			return fam.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatalf("gauge %s not found", name)
	return 0
}

// Verifies loadConfig preserves an explicitly configured API_DBAAS_ADDRESS
// while overriding dbaas.baseclient.retry.max-attempts to int(0).
func TestLoadConfig_PreservesExplicitDbaaSAddressAndOverridesRetry(t *testing.T) {
	t.Cleanup(loadConfig)
	t.Setenv("API_DBAAS_ADDRESS", "http://dbaas-aggregator.dbaas:8080")
	t.Setenv("DBAAS_BASECLIENT_RETRY_MAX-ATTEMPTS", "7")

	configloader.Init(configloader.EnvPropertySource())
	if got := configloader.GetOrDefaultString("dbaas.baseclient.retry.max-attempts", ""); got != "7" {
		t.Fatalf("env-only dbaas.baseclient.retry.max-attempts = %q, want \"7\"", got)
	}

	loadConfig()
	if got := configloader.GetOrDefaultString("api.dbaas.address", ""); got != "http://dbaas-aggregator.dbaas:8080" {
		t.Errorf("api.dbaas.address = %q, want explicit address preserved", got)
	}
	if got := configloader.GetOrDefault("dbaas.baseclient.retry.max-attempts", 12); got != 0 {
		t.Errorf("dbaas.baseclient.retry.max-attempts = %#v, want int(0)", got)
	}
}

func parsePrometheusMetric(t *testing.T, body, name string) float64 {
	t.Helper()
	prefix := name + " "
	for line := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			val, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, prefix)), 64)
			if err != nil {
				t.Fatalf("parse metric line %q: %v", line, err)
			}
			return val
		}
	}
	t.Fatalf("metric %s not found in /prometheus output:\n%s", name, body)
	return 0
}

func testHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func scrapePrometheus(t *testing.T, url string) string {
	t.Helper()
	resp, err := testHTTPClient(t).Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d %s, want 200", url, resp.StatusCode, raw)
	}
	return string(raw)
}
