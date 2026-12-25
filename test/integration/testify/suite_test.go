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
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/suite"

	"authz-agent/test/suitecheck"
)

type stepResult struct {
	Name    string
	Status  string
	Elapsed time.Duration
}

// RuntimeSuite is the top-level Testify suite for runtime integration tests.
// It bootstraps Keycloak tokens, uploads policies, and validates step coverage.
type RuntimeSuite struct {
	suitecheck.Suite

	cfg                     RuntimeConfig
	validOrderReaderToken   string
	validAdminToken         string
	expiredOrderReaderToken string
	expiredAdminToken       string
	currentStepName         string

	results []stepResult
	mu      sync.Mutex

	// noPullRoute reports once per run that the agent has no pull route, which
	// leaves every upload waiting a pull interval.
	noPullRoute sync.Once
}

func TestRuntimeSuite(t *testing.T) {
	suite.Run(t, new(RuntimeSuite))
}

// TestMain fails a run in which no step of TestRuntimeSuite ran without skipping;
// see [suitecheck.Main]. It lives in the file the integration tag builds, so
// a run of the package's other tests without that tag is unaffected. A run
// built with the tag fails when it selects only those tests.
func TestMain(m *testing.M) {
	suitecheck.Main(m, suitecheck.Names{Suite: "TestRuntimeSuite", Unit: "step"})
}

func (s *RuntimeSuite) SetupSuite() {
	s.cfg = LoadConfig()
	s.results = make([]stepResult, 0, len(Catalog))

	s.SetupStep("setup.wait_for_keycloak", func() error {
		return WaitForKeycloak(s.cfg.KcBaseURL, 60*time.Second, s.currentRequestID())
	})

	s.SetupStep("setup.token_acquire_expired", func() error {
		var err error
		s.expiredOrderReaderToken, err = GetKeycloakToken(
			s.cfg.KcBaseURL, s.cfg.KcExpiredClientID, s.cfg.KcExpiredClientSecret,
			s.cfg.KcTokenScope, s.cfg.KcOrderReaderUser, s.cfg.KcPassword, s.currentRequestID())
		if err != nil {
			return err
		}
		s.expiredAdminToken, err = GetKeycloakToken(
			s.cfg.KcBaseURL, s.cfg.KcExpiredClientID, s.cfg.KcExpiredClientSecret,
			s.cfg.KcTokenScope, s.cfg.KcAdminUser, s.cfg.KcPassword, s.currentRequestID())
		return err
	})

	s.SetupStep("setup.token_expiry_wait", func() error {
		fmt.Printf("[setup] waiting %ds for token expiry\n", s.cfg.KcExpiredWaitSeconds)
		time.Sleep(time.Duration(s.cfg.KcExpiredWaitSeconds) * time.Second)
		return nil
	})

	s.SetupStep("setup.token_acquire_valid", func() error {
		var err error
		s.validOrderReaderToken, err = GetKeycloakToken(
			s.cfg.KcBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, s.cfg.KcOrderReaderUser, s.cfg.KcPassword, s.currentRequestID())
		if err != nil {
			return err
		}
		s.validAdminToken, err = GetKeycloakToken(
			s.cfg.KcBaseURL, s.cfg.KcClientID, s.cfg.KcClientSecret,
			s.cfg.KcTokenScope, s.cfg.KcAdminUser, s.cfg.KcPassword, s.currentRequestID())
		return err
	})

	s.SetupStep("setup.wait_for_authz_policy_admin", func() error {
		return WaitForACStub(s.cfg.ACStubURL, 30*time.Second, s.currentRequestID())
	})

	s.SetupStep("setup.policy_upload", func() error {
		policies, err := os.ReadFile("testdata/runtime-simplified-policies.json")
		if err != nil {
			return err
		}
		return UploadPoliciesToACStub(s.cfg.ACStubURL, policies, s.currentRequestID())
	})

	s.SetupStep("setup.pip_upload", func() error {
		pips := fmt.Sprintf(`[{"name":"subject.allowedCustomers","url":"%s/api/v1/pip/allowed","requestAttributes":{"resourceType":"Customer"}}]`,
			s.cfg.PIPStubInternalURL)
		return UploadPIPsToACStub(s.cfg.ACStubURL, []byte(pips), s.currentRequestID())
	})

	s.SetupStep("setup.wait_for_agent", func() error {
		// Wait for the pull loop to apply the uploaded policies before the
		// agent health check, so the first decision assertions see live data.
		if err := s.awaitACPull(); err != nil {
			return err
		}
		return WaitForAgent(s.cfg.BaseURL, s.validAdminToken, 90*time.Second, s.currentRequestID())
	})

	fmt.Println("[setup] suite starting")
}

// SetupStep executes a named setup action with catalog validation, timing,
// and STEP PASS/FAIL output. On failure it aborts the suite.
func (s *RuntimeSuite) SetupStep(name string, fn func() error) {
	s.T().Helper()
	if _, ok := CatalogByName[name]; !ok {
		s.T().Fatalf("STEP FAIL %s 0ms — step not registered in catalog", name)
	}

	s.currentStepName = name
	defer func() {
		s.currentStepName = ""
	}()

	start := time.Now()
	err := fn()
	elapsed := time.Since(start)

	status := "PASS"
	if err != nil {
		status = "FAIL"
	}

	r := stepResult{Name: name, Status: status, Elapsed: elapsed}
	s.mu.Lock()
	s.results = append(s.results, r)
	s.mu.Unlock()

	fmt.Printf("STEP %s %s %dms\n", status, name, elapsed.Milliseconds())

	if err != nil {
		s.Require().NoError(err, "setup step %s failed", name)
	}
}

// Step executes a named test step, validates it against the catalog, measures
// duration, and prints a STEP PASS/FAIL line to stdout.
func (s *RuntimeSuite) Step(name string, fn func()) {
	s.T().Helper()
	if _, ok := CatalogByName[name]; !ok {
		s.T().Fatalf("STEP FAIL %s 0ms — step not registered in catalog", name)
	}

	s.currentStepName = name
	defer func() {
		s.currentStepName = ""
	}()

	start := time.Now()
	passed := s.Run(name, fn)
	elapsed := time.Since(start)

	status := "PASS"
	if !passed {
		status = "FAIL"
	}

	r := stepResult{Name: name, Status: status, Elapsed: elapsed}
	s.mu.Lock()
	s.results = append(s.results, r)
	s.mu.Unlock()

	fmt.Printf("STEP %s %s %dms\n", status, name, elapsed.Milliseconds())
}

func (s *RuntimeSuite) TearDownSuite() {
	fmt.Println("\n=== STEP SUMMARY ===")
	for _, r := range s.results {
		fmt.Printf("STEP %s %s %dms\n", r.Status, r.Name, r.Elapsed.Milliseconds())
	}
	fmt.Printf("=== %d/%d steps executed ===\n", len(s.results), len(Catalog))

	if os.Getenv("FULL_RUNTIME_SUITE") != "true" {
		return
	}

	executed := make(map[string]bool, len(s.results))
	for _, r := range s.results {
		executed[r.Name] = true
	}
	for _, e := range Catalog {
		if executed[e.Name] {
			continue
		}
		s.T().Errorf("catalog step %q was never executed", e.Name)
	}
}

// ── request helpers ──────────────────────────────────────────────────────

func (s *RuntimeSuite) currentRequestID() string {
	return strings.TrimSpace(s.currentStepName)
}

func (s *RuntimeSuite) headersWithRequestID(headers map[string]string) map[string]string {
	cloned := make(map[string]string, len(headers)+1)
	hasRequestID := false
	for key, value := range headers {
		cloned[key] = value
		if strings.EqualFold(key, "X-Request-Id") {
			hasRequestID = true
		}
	}
	if !hasRequestID && s.currentRequestID() != "" {
		cloned["X-Request-Id"] = s.currentRequestID()
	}
	return cloned
}

func (s *RuntimeSuite) post(path string, headers map[string]string, body interface{}) (int, []byte) {
	s.T().Helper()
	hdr := s.headersWithRequestID(headers)
	rawURL := s.cfg.BaseURL + path
	code, b, reqBody, respHdr, err := DoHTTPFull("POST", rawURL, hdr, body)
	s.Require().NoError(err)
	assertConformsToSpec(s.T(), "POST", rawURL, hdr, reqBody, code, respHdr, b)
	return code, b
}

// postRaw posts to the public Envoy listener without running the request-side
// spec validator. Use this for tests that intentionally send a malformed body
// to exercise the runtime's 400 reject path — the kin-openapi request-side
// schema check would otherwise reject the body client-side. Response-side
// validation still runs so the 400 envelope must remain spec-conformant.
func (s *RuntimeSuite) postRaw(path string, headers map[string]string, body interface{}) (int, []byte) {
	s.T().Helper()
	hdr := s.headersWithRequestID(headers)
	rawURL := s.cfg.BaseURL + path
	code, b, reqBody, respHdr, err := DoHTTPFull("POST", rawURL, hdr, body)
	s.Require().NoError(err)
	assertConformsToSpecResponseOnly(s.T(), "POST", rawURL, hdr, reqBody, code, respHdr, b)
	return code, b
}

// waitForACPull returns once a policy or PIP upload to the authz-policy-admin is
// applied to OPA, so follow-up decision assertions see it, and fails the test
// when the agent did not load it; see awaitACPull.
func (s *RuntimeSuite) waitForACPull() {
	s.T().Helper()
	s.Require().NoError(s.awaitACPull())
}

// awaitACPull asks the agent to pull at RuntimeConfig.AgentPullURL and returns
// on 204. With the URL empty, or on the 404 of an agent built without the
// paritytest tag, it sleeps for the PolicyPuller tick interval plus a grace
// period; RuntimeConfig.PullInterval (read from AUTHZ_PAP_CLIENT_PULL_INTERVAL)
// lets the test stack keep that short (e.g. AUTHZ_PAP_CLIENT_PULL_INTERVAL=2).
// Any other answer, or none, is returned as an error, so the assertions that
// follow do not run against the policies the agent held before the upload.
func (s *RuntimeSuite) awaitACPull() error {
	loaded, err := RequestAgentPull(s.cfg.AgentPullURL)
	if err != nil || loaded {
		return err
	}
	wait := s.cfg.PullInterval + 2*time.Second
	if strings.TrimSpace(s.cfg.AgentPullURL) != "" {
		s.noPullRoute.Do(func() {
			fmt.Printf("[suite] POST %s: 404, the agent was built without the paritytest tag; every upload waits %s for the pull\n",
				s.cfg.AgentPullURL, wait)
		})
	}
	time.Sleep(wait)
	return nil
}

func (s *RuntimeSuite) get(path string, headers map[string]string) (int, []byte) {
	s.T().Helper()
	hdr := s.headersWithRequestID(headers)
	rawURL := s.cfg.BaseURL + path
	code, b, reqBody, respHdr, err := DoHTTPFull("GET", rawURL, hdr, nil)
	s.Require().NoError(err)
	assertConformsToSpec(s.T(), "GET", rawURL, hdr, reqBody, code, respHdr, b)
	return code, b
}

func (s *RuntimeSuite) doHTTPDirect(method, url string, headers map[string]string, body interface{}) (int, []byte) {
	s.T().Helper()
	hdr := s.headersWithRequestID(headers)
	code, b, reqBody, respHdr, err := DoHTTPFull(method, url, hdr, body)
	s.Require().NoError(err)
	assertConformsToSpec(s.T(), method, url, hdr, reqBody, code, respHdr, b)
	return code, b
}

// postRefusedWith401 posts to the public surface and checks the 401 of a request
// whose Authorization the agent does not accept: the challenge in
// WWW-Authenticate, the X-Request-Id, and no body.
func (s *RuntimeSuite) postRefusedWith401(path string, headers map[string]string, body interface{}, challenge string) {
	s.T().Helper()
	hdr := s.headersWithRequestID(headers)
	rawURL := s.cfg.BaseURL + path
	code, b, reqBody, respHdr, err := DoHTTPFull("POST", rawURL, hdr, body)
	s.Require().NoError(err)
	assertConformsToSpec(s.T(), "POST", rawURL, hdr, reqBody, code, respHdr, b)
	s.Require().Equal(401, code, "body: %s", string(b))
	s.Assert().Empty(string(b), "body")
	s.Assert().Equal(challenge, respHdr.Get("WWW-Authenticate"), "WWW-Authenticate")
	s.Assert().NotEmpty(respHdr.Get("X-Request-Id"), "X-Request-Id")
}

// The challenges of a 401: of a request without a bearer token, and of one
// whose token is refused.
const (
	challengeNoToken      = `Bearer`
	challengeInvalidToken = `Bearer error="invalid_token"`
)

func jsonObj(b []byte) map[string]interface{} {
	var m map[string]interface{}
	_ = json.Unmarshal(b, &m)
	return m
}

func jsonArr(b []byte) []interface{} {
	var a []interface{}
	_ = json.Unmarshal(b, &a)
	return a
}

func jsonStrArr(b []byte) []string {
	var a []string
	_ = json.Unmarshal(b, &a)
	return a
}

func bodyStr(b []byte) string {
	return strings.TrimSpace(string(b))
}

func incomingTokenHeader(token string) map[string]string {
	return map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + token,
	}
}

func jsonHeader() map[string]string {
	return map[string]string{"Content-Type": "application/json"}
}
