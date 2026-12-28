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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RuntimeConfig holds environment-driven parameters for the test suite.
type RuntimeConfig struct {
	BaseURL               string
	PIPStubURL            string
	PIPStubInternalURL    string
	KcBaseURL             string
	KcCloudCommonTokenURL string
	KcM2MClientID         string
	KcM2MClientSecret     string
	ExpectedDefaultTenant string
	KcClientID            string
	KcClientSecret        string
	KcExpiredClientID     string
	KcExpiredClientSecret string
	KcOrderReaderUser     string
	KcAdminUser           string
	KcPassword            string
	KcTokenScope          string
	KcExpiredWaitSeconds  int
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
		BaseURL:               envOr("BASE_URL", "http://localhost:18080"),
		PIPStubURL:            envOr("PIP_STUB_URL", "http://localhost:19999"),
		PIPStubInternalURL:    envOr("PIP_STUB_INTERNAL_URL", "http://pip-stub:8090"),
		KcBaseURL:             envOr("KC_BASE_URL", "http://localhost:15556/auth/realms/authz-test"),
		KcCloudCommonTokenURL: envOr("KC_CLOUD_COMMON_TOKEN_URL", "http://localhost:15556/auth/realms/cloud-common/protocol/openid-connect/token"),
		KcM2MClientID:         envOr("KC_M2M_CLIENT_ID", "test-app-client"),
		KcM2MClientSecret:     envOr("KC_M2M_CLIENT_SECRET", "test-app-secret"),
		ExpectedDefaultTenant: envOr("EXPECTED_DEFAULT_TENANT", "default"),
		KcClientID:            clientID,
		KcClientSecret:        clientSecret,
		KcExpiredClientID:     envOr("KC_EXPIRED_CLIENT_ID", "authz-agent-expired"),
		KcExpiredClientSecret: envOr("KC_EXPIRED_CLIENT_SECRET", "authz-agent-expired-secret"),
		KcOrderReaderUser:     envOr("KC_USERNAME", "order-reader"),
		KcAdminUser:           envOr("KC_ADMIN_USERNAME", "admin"),
		KcPassword:            envOr("KC_PASSWORD", "password"),
		KcTokenScope:          envOr("KC_TOKEN_SCOPE", "openid"),
		KcExpiredWaitSeconds:  waitSec,
		ACStubURL:             envOr("AUTHZ_POLICY_ADMIN_URL", "http://localhost:18090"),
		EntitlementsMockURL:   envOr("ENTITLEMENTS_MOCK_URL", "http://localhost:19998"),
		OPADirectURL:          envOr("OPA_DIRECT_URL", "http://localhost:18181"),
		PullInterval:          pullInterval,
		AgentPullURL:          os.Getenv("AGENT_PULL_URL"),
		M2MKeycloakProfile:    os.Getenv("M2M_KEYCLOAK_PROFILE") == "true",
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

	client := &http.Client{Timeout: 30 * time.Second}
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
