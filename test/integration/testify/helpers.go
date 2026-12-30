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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RuntimeConfig holds environment-driven parameters for the test suite.
type RuntimeConfig struct {
	BaseURL               string
	PIPStubURL            string
	PIPStubInternalURL    string
	KcBaseURL             string
	KcClientID            string
	KcClientSecret        string
	KcExpiredClientID     string
	KcExpiredClientSecret string
	KcOrderReaderUser     string
	KcAdminUser           string
	KcPassword            string
	KcTokenScope          string
	// KcExpiredWaitSeconds is how long the suite waits after it acquired the
	// tokens of the expired client before it uses them as expired ones
	// (KC_EXPIRED_WAIT_SECONDS): their lifetime of 5 seconds and the 30 seconds
	// by which the agent accepts a token after its exp, with a margin.
	KcExpiredWaitSeconds int
	// KcTenantBaseURL is the base URL of a tenant realm that Keycloak names by
	// the identifier the tenant-manager emulator gives the default tenant;
	// KcUnregisteredTenantBaseURL is the base URL of a tenant realm the
	// emulator does not know. Both realms have a
	// client and an admin user with the client id, secret, and password of
	// KcBaseURL.
	KcTenantBaseURL             string
	KcUnregisteredTenantBaseURL string
	// KubernetesTokenFile holds a service account token of the suite's own
	// namespace for the audience netcracker (KUBERNETES_TOKEN_FILE). It is
	// empty where the variable is set to the empty string: the stand has no
	// Kubernetes API server, and the run has no kubernetes_token steps.
	KubernetesTokenFile string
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
	// token from Keycloak (M2M_KEYCLOAK_PROFILE=true), as the kind and the
	// Docker stands configure it. When false, m2m_keycloak catalog steps are
	// skipped.
	M2MKeycloakProfile bool
}

// LoadConfig builds RuntimeConfig from environment variables. Both the kind
// Job and the Docker stand read shared service addresses from
// test/runtime-suite.env and set stand-specific BASE_URL in
// test/k8s/test-stand-values.yaml (suite.env) and test/docker/compose.yaml
// (runtime-suite). The defaults only keep the config well-formed: the suite
// runs on the network of its stand, where every target is reachable by name.
func LoadConfig() RuntimeConfig {
	waitSec := 40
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
	kubernetesTokenFile, set := os.LookupEnv("KUBERNETES_TOKEN_FILE")
	if !set {
		kubernetesTokenFile = "/var/run/secrets/tokens/netcracker/token"
	}
	clientID := envOr("KC_CLIENT_ID", "authz-agent")
	clientSecret := envOr("KC_CLIENT_SECRET", "authz-agent-secret")
	return RuntimeConfig{
		BaseURL:               envOr("BASE_URL", "http://localhost:18080"),
		PIPStubURL:            envOr("PIP_STUB_URL", "http://localhost:19999"),
		PIPStubInternalURL:    envOr("PIP_STUB_INTERNAL_URL", "http://pip-stub:8090"),
		KcBaseURL:             envOr("KC_BASE_URL", "http://localhost:15556/auth/realms/authz-test"),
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
		KubernetesTokenFile:   kubernetesTokenFile,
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
			baseURL+"/access/v1/check/resource",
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
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("PUT", authzPolicyAdminURL+"/access/v1/simplifiedPolicies/domainPolicies/"+ACStubDomain, bytes.NewReader(policies))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	setRequestIDHeader(req, requestID)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("authz-policy-admin policy upload failed: %d %s", resp.StatusCode, string(b))
	}
	return nil
}

// UploadPIPsToACStub sends simplified PIPs to the authz-policy-admin on access-control's
// own upload path.
func UploadPIPsToACStub(authzPolicyAdminURL string, pips []byte, requestID string) error {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("PUT", authzPolicyAdminURL+"/access/v1/simplifiedPolicies/domainPIPs/"+ACStubDomain, bytes.NewReader(pips))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	setRequestIDHeader(req, requestID)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("authz-policy-admin PIP upload failed: %d %s", resp.StatusCode, string(b))
	}
	return nil
}

// WaitForACStub polls the authz-policy-admin until it responds with 200 or timeout.
func WaitForACStub(authzPolicyAdminURL string, timeout time.Duration, requestID string) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	for time.Now().Before(deadline) {
		req, err := http.NewRequest("GET", authzPolicyAdminURL+"/authz-policy-admin/hash", nil)
		if err != nil {
			time.Sleep(500 * time.Millisecond)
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
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("authz-policy-admin not ready at %s after %v", authzPolicyAdminURL, timeout)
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

// MetricSeries returns, sorted, the series of the counter or gauge family
// named name in a Prometheus text exposition: each sample line of the family
// up to the blank before its value, such as `name{label="value"}`. A blank
// inside a quoted label value is part of the series. A family with no sample
// gives nil.
func MetricSeries(exposition []byte, name string) []string {
	var series []string
	for _, line := range strings.Split(string(exposition), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		sample, found := seriesOf(line)
		if found && (sample == name || strings.HasPrefix(sample, name+"{")) {
			series = append(series, sample)
		}
	}
	slices.Sort(series)
	return series
}

// seriesOf returns the series of a sample line: the text before the first
// space or tab outside a quoted label value, where a backslash escapes the
// byte after it. It reports false for a line with no such blank.
func seriesOf(line string) (string, bool) {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ' ' || c == '\t'):
			return line[:i], true
		}
	}
	return "", false
}
