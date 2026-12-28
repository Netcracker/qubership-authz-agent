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
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RuntimeConfig holds environment-driven parameters for the test suite.
type RuntimeConfig struct {
	BaseURL                         string
	PIPStubURL                      string
	PIPStubInternalURL              string
	KcBaseURL                       string
	KcCloudCommonTokenURL           string
	KcM2MClientID                   string
	KcM2MClientSecret               string
	KcM2MReadonlyClientID           string
	KcM2MReadonlyClientSecret       string
	ExpectedDefaultTenant           string
	PolicyAdminMetricsURL           string
	PolicyAdminK8sTokenFile         string
	PolicyAdminK8sWrongAudTokenFile string
	KcClientID                      string
	KcClientSecret                  string
	KcExpiredClientID               string
	KcExpiredClientSecret           string
	KcOrderReaderUser               string
	KcAdminUser                     string
	KcPassword                      string
	KcTokenScope                    string
	KcExpiredWaitSeconds            int
	// KcTenantBaseURL is the base URL of a tenant realm that Keycloak names by
	// an identifier and the tenant-manager emulator knows by the name the
	// chart configures; KcUnregisteredTenantBaseURL is the base URL of a
	// tenant realm the emulator does not know. Both realms have a client and
	// an admin user with the client id, secret, and password of KcBaseURL.
	KcTenantBaseURL             string
	KcUnregisteredTenantBaseURL string
	// EntitlementsMockURL is the control URL of the second pip-stub instance
	// that serves the entitlements endpoint; the suite pins and resets it
	// there. The agent reaches the same stub through AUTHZ_ENTITLEMENTS_URL.
	EntitlementsMockURL string
	// OPADirectURL is the address of the agent's internal port, which serves
	// the probes. The lockdown steps check that it serves no store document.
	OPADirectURL string
	// ACStubURL is the URL of the authz-policy-admin that serves the
	// v3 config API to the PolicyPuller. The pap-client pull
	// loop (AUTHZ_PAP_CLIENT_SOURCE_URL) points at the same service; the suite
	// uploads simplified policies through this address.
	// Default: http://localhost:18090
	ACStubURL string
	// PullInterval is the PolicyPuller tick interval that the agent-under-test is
	// configured with (AUTHZ_PAP_CLIENT_PULL_INTERVAL). Where the agent cannot be
	// asked to pull, waitForACPull sleeps for this duration plus a grace period so
	// mid-test stub uploads are guaranteed to be applied before follow-up
	// assertions run.
	// Default: 2s (test stacks must set AUTHZ_PAP_CLIENT_PULL_INTERVAL=2 or shorter).
	PullInterval time.Duration
	// AgentPullURL is POST /internal/v1/pull on the agent's internal port
	// (AGENT_PULL_URL), which an agent built with the paritytest tag answers
	// with 204 once it has stored the policies. Empty, waitForACPull sleeps.
	AgentPullURL string
	// M2MKeycloakProfile is true when the agent under test fetches its M2M
	// token from Keycloak (M2M_KEYCLOAK_PROFILE=true), as the kind harness
	// configures it. When false, m2m_keycloak catalog steps are skipped.
	M2MKeycloakProfile bool
}

// LoadConfig builds RuntimeConfig from environment variables. The kind Job
// sets every address to a Service name (suite.env in
// test/k8s/test-stand-values.yaml). The defaults only keep the config
// well-formed: the suite runs inside the cluster, where every target is
// reachable by Service name.
func LoadConfig() RuntimeConfig {
	waitSec := 6
	if v := os.Getenv("KC_EXPIRED_WAIT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			waitSec = n
		}
	}
	pullInterval := 2 * time.Second
	if v := os.Getenv("AUTHZ_PAP_CLIENT_PULL_INTERVAL"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			pullInterval = time.Duration(n) * time.Second
		}
	}
	clientID := envOr("KC_CLIENT_ID", "authz-agent")
	clientSecret := envOr("KC_CLIENT_SECRET", "authz-agent-secret")
	return RuntimeConfig{
		BaseURL:                         envOr("BASE_URL", "http://localhost:18080"),
		PIPStubURL:                      envOr("PIP_STUB_URL", "http://localhost:19999"),
		PIPStubInternalURL:              envOr("PIP_STUB_INTERNAL_URL", "http://pip-stub:8090"),
		KcBaseURL:                       envOr("KC_BASE_URL", "http://localhost:15556/auth/realms/authz-test"),
		KcCloudCommonTokenURL:           envOr("KC_CLOUD_COMMON_TOKEN_URL", "http://localhost:15556/auth/realms/cloud-common/protocol/openid-connect/token"),
		KcM2MClientID:                   envOr("KC_M2M_CLIENT_ID", "test-app-client"),
		KcM2MClientSecret:               envOr("KC_M2M_CLIENT_SECRET", "test-app-secret"),
		KcM2MReadonlyClientID:           envOr("KC_M2M_READONLY_CLIENT_ID", "test-m2m-readonly-client"),
		KcM2MReadonlyClientSecret:       envOr("KC_M2M_READONLY_CLIENT_SECRET", "test-m2m-readonly-secret"),
		ExpectedDefaultTenant:           envOr("EXPECTED_DEFAULT_TENANT", "default"),
		PolicyAdminMetricsURL:           envOr("AUTHZ_POLICY_ADMIN_METRICS_URL", "http://authz-policy-admin-metrics:8181"),
		PolicyAdminK8sTokenFile:         envOr("POLICY_ADMIN_K8S_TOKEN_FILE", "/var/run/secrets/tokens/netcracker/token"),
		PolicyAdminK8sWrongAudTokenFile: envOr("POLICY_ADMIN_K8S_WRONG_AUD_TOKEN_FILE", "/var/run/secrets/tokens/wrong-aud/token"),
		KcClientID:                      clientID,
		KcClientSecret:                  clientSecret,
		KcExpiredClientID:               envOr("KC_EXPIRED_CLIENT_ID", "authz-agent-expired"),
		KcExpiredClientSecret:           envOr("KC_EXPIRED_CLIENT_SECRET", "authz-agent-expired-secret"),
		KcOrderReaderUser:               envOr("KC_USERNAME", "order-reader"),
		KcAdminUser:                     envOr("KC_ADMIN_USERNAME", "admin"),
		KcPassword:                      envOr("KC_PASSWORD", "password"),
		KcTokenScope:                    envOr("KC_TOKEN_SCOPE", "openid"),
		KcExpiredWaitSeconds:            waitSec,
		ACStubURL:                       envOr("AUTHZ_POLICY_ADMIN_URL", "http://localhost:18090"),
		EntitlementsMockURL:             envOr("ENTITLEMENTS_MOCK_URL", "http://localhost:19998"),
		OPADirectURL:                    envOr("OPA_DIRECT_URL", "http://localhost:18181"),
		PullInterval:                    pullInterval,
		AgentPullURL:                    os.Getenv("AGENT_PULL_URL"),
		M2MKeycloakProfile:              os.Getenv("M2M_KEYCLOAK_PROFILE") == "true",
		// The tenant realms of test/k8s/authn, described in REALM-DESCRIPTION.md.
		KcTenantBaseURL:             envOr("KC_TENANT_BASE_URL", "http://localhost:15556/auth/realms/6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b"),
		KcUnregisteredTenantBaseURL: envOr("KC_UNREGISTERED_TENANT_BASE_URL", "http://localhost:15556/auth/realms/0d9e8f7a-6b5c-4d3e-2f1a-0b9c8d7e6f5a"),
	}
}

// agentPullTimeout bounds one POST to AgentPullURL. A load on the test stand
// takes well under a second; an agent whose fetch from the stub hangs
// answers only after its own HTTP timeout, 30 s per fetch, so the suite gives
// up first and fails.
const agentPullTimeout = 10 * time.Second

// RequestAgentPull posts to pullURL and reports whether the agent stored the
// policies (204). It reports false and no error when pullURL is empty or the
// agent has no pull route (the 404 of a build without the paritytest tag), and
// an error naming the URL, the status, and the body for any other answer or a
// failed request.
func RequestAgentPull(pullURL string) (bool, error) {
	if strings.TrimSpace(pullURL) == "" {
		return false, nil
	}
	client := &http.Client{Timeout: agentPullTimeout}
	resp, err := client.Post(pullURL, "", nil)
	if err != nil {
		return false, fmt.Errorf("ask the agent to load the uploaded policies: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("the agent did not load the uploaded policies: POST %s: HTTP %d: %s",
			pullURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func setRequestIDHeader(req *http.Request, requestID string) {
	if strings.TrimSpace(requestID) == "" {
		return
	}
	req.Header.Set("X-Request-Id", requestID)
}

// WaitForKeycloak polls Keycloak OIDC discovery until it responds with 200 or timeout.
func WaitForKeycloak(kcBaseURL string, timeout time.Duration, requestID string) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	for time.Now().Before(deadline) {
		req, err := http.NewRequest("GET", kcBaseURL+"/.well-known/openid-configuration", nil)
		if err != nil {
			time.Sleep(1 * time.Second)
			continue
		}
		setRequestIDHeader(req, requestID)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
		}
		time.Sleep(1 * time.Second)
	}
	return fmt.Errorf("keycloak not ready at %s after %v", kcBaseURL, timeout)
}

// GetKeycloakToken issues an access_token from Keycloak using the password grant.
func GetKeycloakToken(kcBaseURL, clientID, clientSecret, scope, username, password, requestID string) (string, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("scope", scope)
	form.Set("username", username)
	form.Set("password", password)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	req, err := http.NewRequest("POST", kcBaseURL+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	setRequestIDHeader(req, requestID)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("keycloak token request failed: %d %s", resp.StatusCode, string(body))
	}

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	token, ok := result["access_token"].(string)
	if !ok {
		return "", fmt.Errorf("no access_token in keycloak response")
	}
	return token, nil
}

// WaitForAgent polls authz-agent check endpoint until it responds with 200 or timeout.
func WaitForAgent(baseURL, adminToken string, timeout time.Duration, requestID string) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 5 * time.Second}
	body := `{"type":"ATTACHMENT","operation":"READ","resource":{}}`

	for time.Now().Before(deadline) {
		req, err := http.NewRequest("POST",
			baseURL+"/access/v1/check/resource?tenant_id=default",
			strings.NewReader(body))
		if err != nil {
			time.Sleep(1 * time.Second)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+adminToken)
		setRequestIDHeader(req, requestID)

		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
		}
		time.Sleep(1 * time.Second)
	}
	return fmt.Errorf("authz-agent not ready at %s after %v", baseURL, timeout)
}

// ACStubDomain is the simplified-policy domain this suite seeds into. The stub
// serves access-control's own per-domain paths, so an upload needs a domain; the
// v3 export the PolicyPuller reads is the union of all domains, so a single one
// is enough here.
const ACStubDomain = "RUNTIME"

// UploadPoliciesToACStub sends simplified policies to the authz-policy-admin on
// access-control's own upload path so the PolicyPuller can fetch them on its
// next tick.
// authzPolicyAdminURL is the host-published URL of the authz-policy-admin (e.g. http://localhost:18090).
func UploadPoliciesToACStub(authzPolicyAdminURL string, policies []byte, requestID string) error {
	return UploadPoliciesToDomain(authzPolicyAdminURL, ACStubDomain, policies, requestID)
}

type tokenCacheKey struct {
	tokenURL     string
	clientID     string
	clientSecret string
}

type tokenCache struct {
	mu      sync.Mutex
	key     tokenCacheKey
	cached  string
	expires time.Time
	now     func() time.Time
}

func (c *tokenCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *tokenCache) token(ctx context.Context, cfg RuntimeConfig, requestID string) (string, error) {
	key := tokenCacheKey{
		tokenURL:     cfg.KcCloudCommonTokenURL,
		clientID:     cfg.KcM2MClientID,
		clientSecret: cfg.KcM2MClientSecret,
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != "" && c.key == key && c.clock().Before(c.expires) {
		return c.cached, nil
	}
	tok, ttl, err := GetKeycloakClientCredentialsTokenContext(ctx, key.tokenURL, key.clientID, key.clientSecret, requestID)
	if err != nil {
		return "", err
	}
	renewMargin := time.Minute
	if ttl <= renewMargin {
		renewMargin = ttl / 2
	}
	c.key = key
	c.cached = tok
	c.expires = c.clock().Add(ttl - renewMargin)
	return tok, nil
}

var policyAdminTokenCache = &tokenCache{}

// GetKeycloakClientCredentialsToken issues an access_token via the OAuth2
// client_credentials grant against tokenURL with a 10s timeout.
func GetKeycloakClientCredentialsToken(tokenURL, clientID, clientSecret, requestID string) (string, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return GetKeycloakClientCredentialsTokenContext(ctx, tokenURL, clientID, clientSecret, requestID)
}

// GetKeycloakClientCredentialsTokenContext issues an access_token via the
// OAuth2 client_credentials grant against tokenURL bounded by ctx.
func GetKeycloakClientCredentialsTokenContext(ctx context.Context, tokenURL, clientID, clientSecret, requestID string) (string, time.Duration, error) {
	client := &http.Client{}
	defer client.CloseIdleConnections()
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	setRequestIDHeader(req, requestID)

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return "", 0, fmt.Errorf("keycloak client_credentials token request failed: %d %s", resp.StatusCode, string(body))
	}

	var result struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", 0, err
	}
	if result.AccessToken == "" {
		return "", 0, fmt.Errorf("no access_token in keycloak client_credentials response")
	}
	ttl := time.Duration(result.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return result.AccessToken, ttl, nil
}

func policyAdminM2MToken(requestID string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return policyAdminTokenCache.token(ctx, LoadConfig(), requestID)
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// UploadPoliciesToDomain replaces the simplified policies of domain in the
// authz-policy-admin at authzPolicyAdminURL with policies. A test that seeds
// a domain of its own leaves the policies of [ACStubDomain] as they are.
func UploadPoliciesToDomain(authzPolicyAdminURL, domain string, policies []byte, requestID string) error {
	tok, err := policyAdminM2MToken(requestID)
	if err != nil {
		return fmt.Errorf("acquire M2M token for policy upload: %w", err)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("PUT", authzPolicyAdminURL+"/access/v1/simplifiedPolicies/domainPolicies/"+domain, bytes.NewReader(policies))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	setRequestIDHeader(req, requestID)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("authz-policy-admin policy upload to domain %s failed: %d %s", domain, resp.StatusCode, string(b))
	}
	return nil
}

// DefaultE2EPIPs returns the JSON payload declaring every PIP referenced by
// the runtime e2e simplified-policy fixtures.
func DefaultE2EPIPs(pipStubInternalURL string) []byte {
	return []byte(fmt.Sprintf(`[
		{"name":"subject.allowedCustomers","url":"%s/api/v1/pip/allowed","requestAttributes":{"resourceType":"Customer"}},
		{"name":"subject.brokenPip","url":"%s/nonexistent/path","requestAttributes":{"resourceType":"PIP_FAIL_TEST"}},
		{"name":"subject.emailFromToken","pipType":"TOKEN","claim":"email"},
		{"name":"subject.deptFromToken","pipType":"TOKEN","claim":"department","defaultValue":"unknown"}
	]`, pipStubInternalURL, pipStubInternalURL))
}

// MergeE2EPIPs overlays overrides (a JSON array of PIP declarations) onto
// [DefaultE2EPIPs], replacing declarations with matching names and appending
// any new ones so every PIP referenced by the runtime fixtures stays declared.
func MergeE2EPIPs(pipStubInternalURL string, overrides []byte) ([]byte, error) {
	var base, over []map[string]any
	if err := json.Unmarshal(DefaultE2EPIPs(pipStubInternalURL), &base); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(overrides, &over); err != nil {
		return nil, err
	}
	byName := make(map[string]int, len(base))
	for i, item := range base {
		if name, _ := item["name"].(string); name != "" {
			byName[name] = i
		}
	}
	for _, item := range over {
		name, _ := item["name"].(string)
		if idx, exists := byName[name]; exists {
			base[idx] = item
		} else {
			byName[name] = len(base)
			base = append(base, item)
		}
	}
	return json.Marshal(base)
}

// UploadPIPsToACStub sends simplified PIPs to the authz-policy-admin on access-control's
// own upload path.
func UploadPIPsToACStub(authzPolicyAdminURL string, pips []byte, requestID string) error {
	tok, err := policyAdminM2MToken(requestID)
	if err != nil {
		return fmt.Errorf("acquire M2M token for PIP upload: %w", err)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("PUT", authzPolicyAdminURL+"/access/v1/simplifiedPolicies/domainPIPs/"+ACStubDomain, bytes.NewReader(pips))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	setRequestIDHeader(req, requestID)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 201 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("authz-policy-admin PIP upload failed: %d %s, want 201", resp.StatusCode, string(b))
	}
	return nil
}

// WaitForACStub polls GET /access/v3/config/policySets of the
// authz-policy-admin until it answers 200, which it does only once it reads
// its database and verifies the M2M Bearer token, or until timeout.
func WaitForACStub(authzPolicyAdminURL string, timeout time.Duration, requestID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	var lastErr error
	for ctx.Err() == nil {
		tok, err := policyAdminTokenCache.token(ctx, LoadConfig(), requestID)
		if err != nil {
			lastErr = fmt.Errorf("acquire M2M token: %w", err)
			if !sleepWithContext(ctx, 500*time.Millisecond) {
				break
			}
			continue
		}
		req, err := http.NewRequestWithContext(ctx, "GET", authzPolicyAdminURL+"/access/v3/config/policySets", nil)
		if err != nil {
			lastErr = err
			if !sleepWithContext(ctx, 500*time.Millisecond) {
				break
			}
			continue
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		setRequestIDHeader(req, requestID)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
		} else {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
			lastErr = fmt.Errorf("GET %s/access/v3/config/policySets answered HTTP %d", authzPolicyAdminURL, resp.StatusCode)
		}
		if !sleepWithContext(ctx, 500*time.Millisecond) {
			break
		}
	}
	if lastErr != nil {
		return fmt.Errorf("authz-policy-admin not ready at %s after %v: %w", authzPolicyAdminURL, timeout, lastErr)
	}
	return fmt.Errorf("authz-policy-admin not ready at %s after %v", authzPolicyAdminURL, timeout)
}

// DefaultTenantOfPolicyAdmin returns the body of GET
// /access/v1/technical/defaultTenant on the authz-policy-admin, the key of the
// policy data of the default tenant, and an error for any status but 200.
func DefaultTenantOfPolicyAdmin(authzPolicyAdminURL, requestID string) (string, error) {
	tok, err := policyAdminM2MToken(requestID)
	if err != nil {
		return "", fmt.Errorf("acquire M2M token for defaultTenant: %w", err)
	}
	req, err := http.NewRequest(http.MethodGet, authzPolicyAdminURL+"/access/v1/technical/defaultTenant", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	setRequestIDHeader(req, requestID)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET /access/v1/technical/defaultTenant answered %d %s", resp.StatusCode, body)
	}
	return string(body), nil
}

// DoHTTP executes an HTTP request and returns status code and body bytes.
func DoHTTP(method, rawURL string, headers map[string]string, body interface{}) (int, []byte, error) {
	code, b, _, _, err := DoHTTPFull(method, rawURL, headers, body)
	return code, b, err
}

// DoHTTPFull is like DoHTTP but additionally returns the marshalled
// request body bytes and the response headers. Used by suite wrappers
// that pipe the exchange through OpenAPI spec validation.
func DoHTTPFull(method, rawURL string, headers map[string]string, body interface{}) (int, []byte, []byte, http.Header, error) {
	return doHTTPFullWithClient(&http.Client{Timeout: 30 * time.Second}, method, rawURL, headers, body)
}

// DoHTTPFullNoRedirect executes an HTTP request like DoHTTPFull without
// following 3xx redirects, returning the server's original response verbatim.
func DoHTTPFullNoRedirect(method, rawURL string, headers map[string]string, body interface{}) (int, []byte, []byte, http.Header, error) {
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return doHTTPFullWithClient(client, method, rawURL, headers, body)
}

func doHTTPFullWithClient(client *http.Client, method, rawURL string, headers map[string]string, body interface{}) (int, []byte, []byte, http.Header, error) {
	var bodyBytes []byte
	if body != nil {
		switch v := body.(type) {
		case []byte:
			bodyBytes = v
		case string:
			bodyBytes = []byte(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				return 0, nil, nil, nil, err
			}
			bodyBytes = b
		}
	}

	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}

	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, bodyBytes, resp.Header.Clone(), err
	}
	return resp.StatusCode, respBody, bodyBytes, resp.Header.Clone(), nil
}

// DecodeJWTPayload decodes the unverified JSON payload of a compact JWS token
// into a map with JSON numbers preserved as [json.Number].
func DecodeJWTPayload(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("JWT has %d segments, want 3", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return nil, fmt.Errorf("unmarshal JWT payload: %w", err)
	}
	return claims, nil
}

// ParsePrometheusRefusalCounts extracts authz_policy_admin_refusals_total
// counter values keyed by reason_code from Prometheus text exposition output.
func ParsePrometheusRefusalCounts(metricsText string) map[string]float64 {
	const prefix = `authz_policy_admin_refusals_total{reason_code="`
	counts := map[string]float64{}
	for _, line := range strings.Split(metricsText, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		rest := strings.TrimPrefix(line, prefix)
		code, after, ok := strings.Cut(rest, `"}`)
		if !ok {
			continue
		}
		fields := strings.Fields(after)
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseFloat(fields[0], 64)
		if err != nil {
			continue
		}
		counts[code] = val
	}
	return counts
}

// JWTRealmRoles extracts the Keycloak realm_access.roles string slice from
// decoded JWT claims. It returns nil if the claim is absent or malformed
// (including when any entry in roles is not a string).
func JWTRealmRoles(claims map[string]any) []string {
	ra, ok := claims["realm_access"].(map[string]any)
	if !ok {
		return nil
	}
	rawRoles, ok := ra["roles"].([]any)
	if !ok {
		return nil
	}
	roles := make([]string, 0, len(rawRoles))
	for _, r := range rawRoles {
		s, ok := r.(string)
		if !ok {
			return nil
		}
		roles = append(roles, s)
	}
	return roles
}

// FilterAppRoles returns the sorted, deduplicated subset of roles carrying the
// application "ROLE_" prefix, ignoring unrelated Keycloak built-in roles such
// as offline_access, uma_authorization, or default-roles-*.
func FilterAppRoles(roles []string) []string {
	var app []string
	for _, r := range roles {
		if strings.HasPrefix(r, "ROLE_") {
			app = append(app, r)
		}
	}
	slices.Sort(app)
	return slices.Compact(app)
}

// VerifyKeycloakFixtureClaims decodes a Keycloak JWT and verifies that its
// realm_access.roles claim is well-formed, its ROLE_* application-role subset
// matches wantAppRoles exactly (ignoring Keycloak built-in roles), and its
// tenant-id claim matches expectTenantID/wantTenantID.
func VerifyKeycloakFixtureClaims(label, token string, wantAppRoles []string, wantTenantID string, expectTenantID bool) error {
	claims, err := DecodeJWTPayload(token)
	if err != nil {
		return fmt.Errorf("decode %s JWT: %w", label, err)
	}
	rawRoles := JWTRealmRoles(claims)
	if rawRoles == nil {
		return fmt.Errorf("%s JWT has missing or malformed realm_access.roles", label)
	}
	gotAppRoles := FilterAppRoles(rawRoles)
	sortedWant := append([]string(nil), wantAppRoles...)
	slices.Sort(sortedWant)
	if !slices.Equal(gotAppRoles, sortedWant) {
		return fmt.Errorf("%s application roles = %v, want %v (all roles=%v)", label, gotAppRoles, sortedWant, rawRoles)
	}
	rawTenant, hasTenant := claims["tenant-id"]
	if expectTenantID {
		if !hasTenant || rawTenant != wantTenantID {
			return fmt.Errorf("%s tenant-id = %v (present=%v), want %q", label, rawTenant, hasTenant, wantTenantID)
		}
	} else if hasTenant {
		return fmt.Errorf("%s token unexpectedly carries tenant-id=%v", label, rawTenant)
	}
	return nil
}

// VerifyProjectedK8sTokenClaims decodes a Kubernetes projected ServiceAccount
// JWT and verifies its exact aud claim, sub ("system:serviceaccount:<ns>:<sa>"),
// and mandatory kubernetes.io identity claims (kubernetes.io.namespace == <ns>
// per ADR-0094 R18 and kubernetes.io.serviceaccount.name == <sa>), returning
// the verified namespace so callers can confirm fixtures share one namespace.
func VerifyProjectedK8sTokenClaims(label, token, wantAudience, wantServiceAccount string) (string, error) {
	claims, err := DecodeJWTPayload(token)
	if err != nil {
		return "", fmt.Errorf("decode %s projected JWT: %w", label, err)
	}
	var auds []string
	switch rawAud := claims["aud"].(type) {
	case string:
		auds = []string{rawAud}
	case []any:
		auds = make([]string, 0, len(rawAud))
		for _, a := range rawAud {
			s, ok := a.(string)
			if !ok {
				return "", fmt.Errorf("%s projected JWT aud contains non-string element %T", label, a)
			}
			auds = append(auds, s)
		}
	default:
		return "", fmt.Errorf("%s projected JWT aud = %T, want string or string array", label, claims["aud"])
	}
	if !slices.Equal(auds, []string{wantAudience}) {
		return "", fmt.Errorf("%s projected JWT aud = %v, want [%s]", label, auds, wantAudience)
	}
	sub, ok := claims["sub"].(string)
	if !ok {
		return "", fmt.Errorf("%s projected JWT sub = %T, want string", label, claims["sub"])
	}
	const saPrefix = "system:serviceaccount:"
	if !strings.HasPrefix(sub, saPrefix) {
		return "", fmt.Errorf("%s projected JWT sub = %q, want prefix %q", label, sub, saPrefix)
	}
	ns, saName, hasSep := strings.Cut(strings.TrimPrefix(sub, saPrefix), ":")
	if !hasSep || ns == "" || saName != wantServiceAccount {
		return "", fmt.Errorf("%s projected JWT sub = %q, want system:serviceaccount:<ns>:%s", label, sub, wantServiceAccount)
	}
	rawK8s, exists := claims["kubernetes.io"]
	if !exists {
		return "", fmt.Errorf("%s projected JWT missing kubernetes.io claim", label)
	}
	k8sMap, ok := rawK8s.(map[string]any)
	if !ok {
		return "", fmt.Errorf("%s projected JWT kubernetes.io = %T, want object", label, rawK8s)
	}
	k8sNS, ok := k8sMap["namespace"].(string)
	if !ok || k8sNS == "" || k8sNS != ns {
		return "", fmt.Errorf("%s projected JWT kubernetes.io.namespace = %v, want %q", label, k8sMap["namespace"], ns)
	}
	rawSA, saExists := k8sMap["serviceaccount"]
	if !saExists {
		return "", fmt.Errorf("%s projected JWT missing kubernetes.io.serviceaccount claim", label)
	}
	saMap, ok := rawSA.(map[string]any)
	if !ok {
		return "", fmt.Errorf("%s projected JWT kubernetes.io.serviceaccount = %T, want object", label, rawSA)
	}
	if name, ok := saMap["name"].(string); !ok || name != wantServiceAccount {
		return "", fmt.Errorf("%s projected JWT kubernetes.io.serviceaccount.name = %v, want %q", label, saMap["name"], wantServiceAccount)
	}
	return ns, nil
}

// VerifyProjectedK8sTokenPair validates both projected ServiceAccount tokens
// ("netcracker" and "other" audiences) for wantServiceAccount and confirms they
// belong to the same Kubernetes namespace.
func VerifyProjectedK8sTokenPair(netcrackerTok, wrongAudTok, wantServiceAccount string) error {
	k8sNS, err := VerifyProjectedK8sTokenClaims("netcracker SA", netcrackerTok, "netcracker", wantServiceAccount)
	if err != nil {
		return err
	}
	wrongAudNS, err := VerifyProjectedK8sTokenClaims("wrong-audience SA", wrongAudTok, "other", wantServiceAccount)
	if err != nil {
		return err
	}
	if k8sNS != wrongAudNS {
		return fmt.Errorf("projected SA token namespaces differ: netcracker=%q wrong-aud=%q", k8sNS, wrongAudNS)
	}
	return nil
}

// CompareRefusalDeltas checks that every reason_code across the union of
// before, after, and expected moved by exactly expected[reason_code], and
// reports disappeared series (present with positive count in before and absent
// in after) and counter resets/decreases explicitly.
func CompareRefusalDeltas(before, after, expected map[string]float64) error {
	keysMap := map[string]struct{}{}
	for k := range before {
		keysMap[k] = struct{}{}
	}
	for k := range after {
		keysMap[k] = struct{}{}
	}
	for k := range expected {
		keysMap[k] = struct{}{}
	}
	keys := make([]string, 0, len(keysMap))
	for k := range keysMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, reason := range keys {
		bVal, hasBefore := before[reason]
		aVal, hasAfter := after[reason]
		wantDelta := expected[reason]
		if hasBefore && bVal > 0 && !hasAfter {
			return fmt.Errorf("refusal metric %s disappeared between scrapes (before=%v, expectedDelta=%v)", reason, bVal, wantDelta)
		}
		if aVal < bVal {
			return fmt.Errorf("refusal metric %s decreased/reset between scrapes (before=%v, after=%v, expectedDelta=%v)", reason, bVal, aVal, wantDelta)
		}
		if gotDelta := aVal - bVal; gotDelta != wantDelta {
			return fmt.Errorf("refusal metric %s delta=%v (before=%v, after=%v), want %v", reason, gotDelta, bVal, aVal, wantDelta)
		}
	}
	return nil
}

// probeTarget identifies a tenant/domain pair written by a probe test.
// An empty TenantID denotes the default tenant.
type probeTarget struct {
	Domain   string
	TenantID string
}

// probeCleanupTracker records only the (domain, tenant) pairs an allowed write
// step attempted to modify, so read-only filtered runs issue zero cleanup PUTs
// and fallback cleanup targets the exact tenant under policy-manager credentials.
type probeCleanupTracker struct {
	pending map[probeTarget]bool
}

func newProbeCleanupTracker() *probeCleanupTracker {
	return &probeCleanupTracker{pending: map[probeTarget]bool{}}
}

func (p *probeCleanupTracker) MarkDirty(t probeTarget) {
	p.pending[t] = true
}

// ClearInline removes t from the pending fallback set only when the inline
// cleanup PUT succeeded with HTTP 200, the independent readback GET succeeded
// with HTTP 200, and none of the non-empty forbiddenMarkers remain in the
// readback body.
func (p *probeCleanupTracker) ClearInline(t probeTarget, putStatusCode, readbackStatusCode int, readbackBody []byte, forbiddenMarkers ...string) bool {
	if putStatusCode != http.StatusOK || readbackStatusCode != http.StatusOK {
		return false
	}
	bodyText := string(readbackBody)
	for _, marker := range forbiddenMarkers {
		if marker != "" && strings.Contains(bodyText, marker) {
			return false
		}
	}
	delete(p.pending, t)
	return true
}

const expiryWaitDeadlineMargin = 5 * time.Second

// BoundedTokenExpiryWait returns how long to sleep from now until waitUntil,
// failing fast if a test deadline is active and waitUntil plus a safety margin
// cannot finish before deadline (for example when a Keycloak realm fixture loses
// the short access.token.lifespan override on the expired-token client).
func BoundedTokenExpiryWait(now, waitUntil, deadline time.Time, hasDeadline bool) (time.Duration, error) {
	if !waitUntil.After(now) {
		return 0, nil
	}
	wait := waitUntil.Sub(now)
	if hasDeadline && waitUntil.Add(expiryWaitDeadlineMargin).After(deadline) {
		return 0, fmt.Errorf(
			"expired-token wait (%s until %s) cannot finish within test deadline %s (margin %s); verify expired-token client access.token.lifespan override in Keycloak realm fixture",
			wait.Round(time.Second),
			waitUntil.UTC().Format(time.RFC3339),
			deadline.UTC().Format(time.RFC3339),
			expiryWaitDeadlineMargin,
		)
	}
	return wait, nil
}

func (p *probeCleanupTracker) Pending() []probeTarget {
	out := make([]probeTarget, 0, len(p.pending))
	for t := range p.pending {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b probeTarget) int {
		if c := strings.Compare(a.Domain, b.Domain); c != 0 {
			return c
		}
		return strings.Compare(a.TenantID, b.TenantID)
	})
	return out
}

func (p *probeCleanupTracker) CleanupPath(t probeTarget) string {
	path := "/access/v1/simplifiedPolicies/domainPolicies/" + t.Domain
	if t.TenantID != "" {
		path += "?tenant_id=" + url.QueryEscape(t.TenantID)
	}
	return path
}

func (p *probeCleanupTracker) Flush(clearFn func(path string) (int, error)) []error {
	var errs []error
	for _, t := range p.Pending() {
		path := p.CleanupPath(t)
		code, err := clearFn(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("fallback cleanup PUT %s: %w", path, err))
			continue
		}
		if code != http.StatusOK {
			errs = append(errs, fmt.Errorf("fallback cleanup PUT %s returned HTTP %d, want 200", path, code))
			continue
		}
		delete(p.pending, t)
	}
	return errs
}

// DistributedPolicySetTenants parses a GET /access/v3/config/policySets JSON
// response and returns the stamped tenantId of every policy set whose target
// equals "resourceType == '<resourceType>'".
func DistributedPolicySetTenants(v3Body []byte, resourceType string) ([]string, error) {
	var env struct {
		PolicySets []struct {
			Target   string `json:"target"`
			TenantID string `json:"tenantId"`
		} `json:"policySets"`
	}
	if err := json.Unmarshal(v3Body, &env); err != nil {
		return nil, fmt.Errorf("unmarshal v3 policySets: %w", err)
	}
	wantTarget := fmt.Sprintf("resourceType == '%s'", resourceType)
	var tenants []string
	for _, ps := range env.PolicySets {
		if ps.Target == wantTarget {
			tenants = append(tenants, ps.TenantID)
		}
	}
	return tenants, nil
}

const defaultRawHTTPMaxBytes int64 = 32 << 20

// DoRawHTTP sends an HTTP/1.1 request over a raw TCP connection with
// Connection: close and returns the parsed status code, headers, and exact
// raw bytes transmitted after the CRLF-CRLF header terminator. Unlike
// net/http.Client, it does not mask body bytes sent illegally on HEAD, and
// returns an explicit error if the response exceeds defaultRawHTTPMaxBytes.
func DoRawHTTP(method, rawURL string, headers map[string]string) (int, http.Header, []byte, error) {
	return doRawHTTPWithLimit(method, rawURL, headers, defaultRawHTTPMaxBytes)
}

func doRawHTTPWithLimit(method, rawURL string, headers map[string]string, maxBytes int64) (int, http.Header, []byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("parse URL %q: %w", rawURL, err)
	}
	if u.Scheme != "http" {
		return 0, nil, nil, fmt.Errorf("DoRawHTTP supports only http scheme, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return 0, nil, nil, fmt.Errorf("DoRawHTTP URL %q has empty host", rawURL)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("dial %s: %w", rawURL, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, nil, nil, fmt.Errorf("set deadline: %w", err)
	}

	reqURI := u.RequestURI()
	var reqBuf strings.Builder
	reqBuf.WriteString(method + " " + reqURI + " HTTP/1.1\r\n")
	reqBuf.WriteString("Host: " + u.Host + "\r\n")
	reqBuf.WriteString("Connection: close\r\n")
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := headers[k]
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return 0, nil, nil, fmt.Errorf("header %q contains CR/LF", k)
		}
		reqBuf.WriteString(k + ": " + v + "\r\n")
	}
	reqBuf.WriteString("\r\n")
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		return 0, nil, nil, fmt.Errorf("write raw HTTP request: %w", err)
	}

	rawResp, err := io.ReadAll(io.LimitReader(conn, maxBytes+1))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read raw HTTP response: %w", err)
	}
	if int64(len(rawResp)) > maxBytes {
		return 0, nil, nil, fmt.Errorf("raw HTTP response exceeded %d-byte limit", maxBytes)
	}
	headBytes, wireBody, found := bytes.Cut(rawResp, []byte("\r\n\r\n"))
	if !found {
		return 0, nil, nil, fmt.Errorf("raw HTTP response missing header terminator: %q", string(rawResp))
	}
	headWithTerm := make([]byte, 0, len(headBytes)+4)
	headWithTerm = append(headWithTerm, headBytes...)
	headWithTerm = append(headWithTerm, "\r\n\r\n"...)
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(headWithTerm)), &http.Request{Method: http.MethodHead})
	if err != nil {
		return 0, nil, nil, fmt.Errorf("parse raw HTTP headers: %w", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Clone(), wireBody, nil
}

// ParsePrometheusGauge returns the scalar value of an unlabeled Prometheus
// metric line starting with metricName followed by whitespace.
func ParsePrometheusGauge(metricsText, metricName string) (float64, bool) {
	for _, line := range strings.Split(metricsText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != metricName {
			continue
		}
		val, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		return val, true
	}
	return 0, false
}

// MetricsSnapshot captures per-replica refusal counts, process start times,
// aggregated totals, and readiness gauge values from one scrape of the headless
// metrics Service.
type MetricsSnapshot struct {
	Replicas     map[string]map[string]float64
	ProcessStart map[string]float64
	Totals       map[string]float64
	Ready        map[string]float64
}

func validProcessStart(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0
}

// CompareMetricsSnapshots verifies that the sampled replica set did not change,
// that every replica has an identical positive finite process_start_time_seconds
// across scrapes (catching same-IP container restarts even when counters remain
// nondecreasing), that no individual replica lost a positive refusal series or
// suffered a counter decrease/reset, and that the aggregated refusal totals
// moved by exactly expected.
func CompareMetricsSnapshots(before, after MetricsSnapshot, expected map[string]float64) error {
	beforeIPs := make([]string, 0, len(before.Replicas))
	for ip := range before.Replicas {
		beforeIPs = append(beforeIPs, ip)
	}
	afterIPs := make([]string, 0, len(after.Replicas))
	for ip := range after.Replicas {
		afterIPs = append(afterIPs, ip)
	}
	slices.Sort(beforeIPs)
	slices.Sort(afterIPs)
	if !slices.Equal(beforeIPs, afterIPs) {
		return fmt.Errorf("sampled metrics replica set changed between scrapes: before=%v after=%v", beforeIPs, afterIPs)
	}
	for _, ip := range beforeIPs {
		bStart, okB := before.ProcessStart[ip]
		aStart, okA := after.ProcessStart[ip]
		if !okB || !okA {
			return fmt.Errorf("replica %s missing process_start_time_seconds (beforePresent=%v afterPresent=%v)", ip, okB, okA)
		}
		if !validProcessStart(bStart) || !validProcessStart(aStart) {
			return fmt.Errorf("replica %s invalid process_start_time_seconds (before=%v after=%v)", ip, bStart, aStart)
		}
		if bStart != aStart {
			return fmt.Errorf("replica %s restarted between scrapes (process_start_time_seconds before=%v after=%v)", ip, bStart, aStart)
		}

		bRep := before.Replicas[ip]
		aRep := after.Replicas[ip]
		keysMap := map[string]struct{}{}
		for k := range bRep {
			keysMap[k] = struct{}{}
		}
		for k := range aRep {
			keysMap[k] = struct{}{}
		}
		keys := make([]string, 0, len(keysMap))
		for k := range keysMap {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, reason := range keys {
			bVal, hasBefore := bRep[reason]
			aVal, hasAfter := aRep[reason]
			if hasBefore && bVal > 0 && !hasAfter {
				return fmt.Errorf("replica %s refusal metric %s disappeared between scrapes (before=%v)", ip, reason, bVal)
			}
			if aVal < bVal {
				return fmt.Errorf("replica %s refusal metric %s decreased/reset between scrapes (before=%v, after=%v)", ip, reason, bVal, aVal)
			}
		}
	}
	return CompareRefusalDeltas(before.Totals, after.Totals, expected)
}

func directHTTPTransport() *http.Transport {
	if tr, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.Proxy = nil
		return cloned
	}
	return &http.Transport{Proxy: nil}
}

// ScrapeAggregatedPrometheusMetrics resolves an HTTP metricsURL to all replica
// IPs of one address family (preferring IPv4 over IPv6 to avoid dual-stack
// double counting), scrapes every replica directly without following HTTP
// proxies or 3xx redirects, preserves per-replica refusal observations, sums
// authz_policy_admin_refusals_total across all replicas, and requires both
// authz_policy_admin_default_tenant_ready and a positive finite
// process_start_time_seconds gauge on every replica.
func ScrapeAggregatedPrometheusMetrics(
	metricsURL string,
	lookupHost func(string) ([]string, error),
	client *http.Client,
	headers map[string]string,
) (MetricsSnapshot, error) {
	u, err := url.Parse(metricsURL)
	if err != nil {
		return MetricsSnapshot{}, fmt.Errorf("parse metrics URL %q: %w", metricsURL, err)
	}
	if u.Scheme != "http" {
		return MetricsSnapshot{}, fmt.Errorf("unsupported metrics URL scheme %q (only http is supported)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return MetricsSnapshot{}, fmt.Errorf("metrics URL %q has empty host", metricsURL)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	baseURL := url.URL{
		Scheme:   u.Scheme,
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
	}
	if baseURL.Path == "" {
		baseURL.Path = "/prometheus"
		baseURL.RawPath = ""
		baseURL.RawQuery = ""
	}

	if lookupHost == nil {
		lookupHost = net.LookupHost
	}
	rawAddrs, err := lookupHost(host)
	if err != nil {
		return MetricsSnapshot{}, fmt.Errorf("resolve metrics host %q: %w", host, err)
	}
	v4Set := map[string]struct{}{}
	v6Set := map[string]struct{}{}
	for _, raw := range rawAddrs {
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(raw))
		if parseErr != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			v4Set[addr.String()] = struct{}{}
		} else {
			v6Set[addr.String()] = struct{}{}
		}
	}
	chosen := v4Set
	if len(chosen) == 0 {
		chosen = v6Set
	}
	if len(chosen) == 0 {
		return MetricsSnapshot{}, fmt.Errorf("metrics host %q resolved to zero usable IP addresses", host)
	}
	ips := make([]string, 0, len(chosen))
	for ip := range chosen {
		ips = append(ips, ip)
	}
	slices.Sort(ips)

	var (
		scrapeClient   http.Client
		ownedTransport *http.Transport
	)
	if client == nil {
		ownedTransport = directHTTPTransport()
		scrapeClient = http.Client{Timeout: 30 * time.Second, Transport: ownedTransport}
	} else {
		scrapeClient = *client
		if scrapeClient.Transport == nil {
			ownedTransport = directHTTPTransport()
			scrapeClient.Transport = ownedTransport
		} else if tr, ok := scrapeClient.Transport.(*http.Transport); ok && tr.Proxy != nil {
			ownedTransport = tr.Clone()
			ownedTransport.Proxy = nil
			scrapeClient.Transport = ownedTransport
		}
	}
	if ownedTransport != nil {
		defer ownedTransport.CloseIdleConnections()
	}
	scrapeClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	snap := MetricsSnapshot{
		Replicas:     make(map[string]map[string]float64, len(ips)),
		ProcessStart: make(map[string]float64, len(ips)),
		Totals:       map[string]float64{},
		Ready:        make(map[string]float64, len(ips)),
	}
	for _, ip := range ips {
		endpointURL := baseURL
		endpointURL.Host = net.JoinHostPort(ip, port)
		endpoint := endpointURL.String()
		req, reqErr := http.NewRequest(http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return MetricsSnapshot{}, fmt.Errorf("build metrics request %s: %w", endpoint, reqErr)
		}
		req.Host = u.Host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, doErr := scrapeClient.Do(req)
		if doErr != nil {
			return MetricsSnapshot{}, fmt.Errorf("scrape metrics %s: %w", endpoint, doErr)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return MetricsSnapshot{}, fmt.Errorf("read metrics %s: %w", endpoint, readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return MetricsSnapshot{}, fmt.Errorf("scrape metrics %s returned HTTP %d: %q", endpoint, resp.StatusCode, string(body))
		}
		text := string(body)
		repCounts := ParsePrometheusRefusalCounts(text)
		snap.Replicas[ip] = repCounts
		for code, count := range repCounts {
			snap.Totals[code] += count
		}
		ready, ok := ParsePrometheusGauge(text, "authz_policy_admin_default_tenant_ready")
		if !ok {
			return MetricsSnapshot{}, fmt.Errorf("metrics %s missing authz_policy_admin_default_tenant_ready gauge", endpoint)
		}
		snap.Ready[ip] = ready
		procStart, ok := ParsePrometheusGauge(text, "process_start_time_seconds")
		if !ok {
			return MetricsSnapshot{}, fmt.Errorf("metrics %s missing process_start_time_seconds gauge", endpoint)
		}
		if !validProcessStart(procStart) {
			return MetricsSnapshot{}, fmt.Errorf("metrics %s invalid process_start_time_seconds=%v", endpoint, procStart)
		}
		snap.ProcessStart[ip] = procStart
	}
	return snap, nil
}
