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

package paritysuite

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const testStubBearerToken = "parity-m2m-test-token"

func mockM2MTokenServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"`+testStubBearerToken+`","expires_in":300}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// runWithAgent runs step on the authz-agent seeder against a stub that accepts
// every authenticated write and an agent whose pull route answers with agent,
// and returns how long step took and its error.
func runWithAgent(t *testing.T, agent http.HandlerFunc, step func(*authzAgentInternalSeeder) error) (time.Duration, error) {
	t.Helper()
	idp := mockM2MTokenServer(t)
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+testStubBearerToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(stub.Close)
	if agent != nil {
		srv := httptest.NewServer(agent)
		t.Cleanup(srv.Close)
		t.Setenv("PARITY_AGENT_PULL_URL", srv.URL+"/internal/v1/pull")
	} else {
		t.Setenv("PARITY_AGENT_PULL_URL", "")
	}
	t.Setenv("PARITY_PULL_SETTLE_SECONDS", "1")
	cfg := Config{
		ACStubBaseURL:   stub.URL,
		IDPBaseURL:      idp.URL,
		M2MClientID:     "parity-m2m",
		M2MClientSecret: "secret",
	}
	seeder := &authzAgentInternalSeeder{cfg: cfg, tokens: NewTokenFactory(cfg)}
	start := time.Now()
	err := step(seeder)
	return time.Since(start), err
}

func wipe(s *authzAgentInternalSeeder) error {
	return s.WipeDomain(context.Background(), "PARITY_DOMAIN")
}

func seedEmpty(s *authzAgentInternalSeeder) error {
	return s.SeedDomain(context.Background(), "PARITY_DOMAIN", fstest.MapFS{})
}

func answering(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestAwaitPull_ReturnsAtOnceWhenTheAgentLoaded(t *testing.T) {
	took, err := runWithAgent(t, answering(http.StatusNoContent, ""), wipe)

	if err != nil || took >= time.Second {
		t.Errorf("WipeDomain() = %v after %s, want nil before the 1s settle delay", err, took)
	}
}

func TestAwaitPull_FailsTheSeedWhenTheAgentLoadFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		step func(*authzAgentInternalSeeder) error
	}{
		{"WipeDomain", wipe},
		{"SeedDomain", seedEmpty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runWithAgent(t, answering(http.StatusBadGateway, `{"error":"fetch policySets: HTTP 500"}`), tc.step)

			if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "fetch policySets: HTTP 500") {
				t.Errorf("%s() = %v, want an error with the agent's status and body", tc.name, err)
			}
		})
	}
}

func TestAwaitPull_FailsTheSeedWhenTheAgentIsUnreachable(t *testing.T) {
	_, err := runWithAgent(t, func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}, wipe)

	if err == nil {
		t.Error("WipeDomain() = nil with the agent's connection aborted, want an error")
	}
}

func TestAwaitPull_WaitsTheSettleDelayWithoutAPullRoute(t *testing.T) {
	for _, tc := range []struct {
		name  string
		agent http.HandlerFunc
	}{
		{"404 from a build without the paritytest tag", answering(http.StatusNotFound, "")},
		{"PARITY_AGENT_PULL_URL empty", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			took, err := runWithAgent(t, tc.agent, wipe)

			if err != nil || took < time.Second {
				t.Errorf("WipeDomain() = %v after %s, want nil after the 1s settle delay", err, took)
			}
		})
	}
}

func TestSeedDomain_ImportsPolicySetsAfterSimplifiedAndAttachesDomain(t *testing.T) {
	type call struct {
		method string
		path   string
		auth   string
		body   []byte
	}
	var calls []call
	idp := mockM2MTokenServer(t)
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, call{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), body: body})
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(stub.Close)
	pull := httptest.NewServer(answering(http.StatusNoContent, ""))
	t.Cleanup(pull.Close)
	t.Setenv("PARITY_AGENT_PULL_URL", pull.URL+"/internal/v1/pull")

	fixtures := fstest.MapFS{
		"smoke/sample-pips.json": {
			Data: []byte(`[{"name":"subject.x","pipType":"TOKEN","claim":"x"}]`),
		},
		"policies/suite/simple.json": {
			Data: []byte(`[{"component":"PARITY","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]`),
		},
		"policies/import/rls.json": {
			Data: []byte(`[{"_comment":"ignored","policySetId":"00000000-0000-0000-0000-000000000f10","type":"SIMPLIFIED","status":"ACTIVE"}]`),
		},
	}

	cfg := Config{
		ACStubBaseURL:   stub.URL,
		IDPBaseURL:      idp.URL,
		M2MClientID:     "parity-m2m",
		M2MClientSecret: "secret",
	}
	seeder := &authzAgentInternalSeeder{cfg: cfg, tokens: NewTokenFactory(cfg)}
	if err := seeder.SeedDomain(context.Background(), "CUSTOM_DOMAIN", fixtures); err != nil {
		t.Fatalf("SeedDomain() = %v, want nil", err)
	}

	wantOrder := []string{
		"PUT /access/v1/simplifiedPolicies/domainPIPs/CUSTOM_DOMAIN",
		"PUT /access/v1/simplifiedPolicies/domainPolicies/CUSTOM_DOMAIN",
		"POST /access/v1/config/import",
	}
	if len(calls) != len(wantOrder) {
		t.Fatalf("stub received %d calls (%+v), want %d", len(calls), calls, len(wantOrder))
	}
	for i, want := range wantOrder {
		got := calls[i].method + " " + calls[i].path
		if got != want {
			t.Errorf("call[%d] = %q, want %q", i, got, want)
		}
		if calls[i].auth != "Bearer "+testStubBearerToken {
			t.Errorf("call[%d] Authorization = %q, want %q", i, calls[i].auth, "Bearer "+testStubBearerToken)
		}
	}

	var imported []map[string]any
	if err := json.Unmarshal(calls[2].body, &imported); err != nil {
		t.Fatalf("decode import body %s: %v", calls[2].body, err)
	}
	if len(imported) != 1 || imported[0]["domain"] != "CUSTOM_DOMAIN" {
		t.Errorf("imported sets = %+v, want 1 set with domain=CUSTOM_DOMAIN", imported)
	}
	if _, hasComment := imported[0]["_comment"]; hasComment {
		t.Errorf("imported set kept _comment: %+v", imported[0])
	}

	// Legacy loader ignores policies/import because it uses policies/regular instead.
	legacyPolicies, legacyPIPs, legacyRegular, err := loadFixturePayloads(fixtures)
	if err != nil {
		t.Fatalf("loadFixturePayloads() = %v, want nil", err)
	}
	if len(legacyPolicies) != 1 || len(legacyPIPs) != 1 || len(legacyRegular) != 0 {
		t.Errorf("loadFixturePayloads() = (%d policies, %d pips, %d regular), want (1, 1, 0)",
			len(legacyPolicies), len(legacyPIPs), len(legacyRegular))
	}
}
