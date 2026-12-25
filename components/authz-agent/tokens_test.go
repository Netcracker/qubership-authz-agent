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
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"authz-agent/components/authz-agent/internal/pull"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

// sourcesOfKeys are the required sources of a [readiness] whose keys a test
// takes away and gives back.
type sourcesOfKeys struct {
	unready []keys.Source
	stopped int
}

func (s *sourcesOfKeys) Unready() []keys.Source { return s.unready }
func (s *sourcesOfKeys) StopRetries()           { s.stopped++ }

var (
	apiServer   = keys.Source{Provider: &keys.Provider{ID: keys.KubernetesID}}
	cloudCommon = keys.Source{Provider: &keys.Provider{ID: keys.IdentityProviderID}, Realm: "cloud-common"}
)

func TestReadiness_NamesEachConditionThatIsNotMet(t *testing.T) {
	loaded := pull.Status{PoliciesLoaded: true}
	for _, c := range []struct {
		name     string
		unready  []keys.Source
		policies pull.Status
		tenant   string
		want     []string
	}{
		{"a provider without a key", []keys.Source{apiServer}, loaded, "id", []string{"no usable key yet of provider kubernetes"}},
		{"a realm without a key", []keys.Source{cloudCommon}, loaded, "id",
			[]string{`no usable key yet of realm "cloud-common" of provider identity-provider`}},
		{"no load of the policies", nil, pull.Status{}, "id", []string{"policies not loaded yet"}},
		{"tenants without a snapshot", nil, pull.Status{Waiting: []string{"a", "b"}}, "id",
			[]string{"no snapshot accepted yet for tenants a, b"}},
		{"an unresolved default tenant", nil, loaded, "", []string{`default tenant "acme" not resolved via tenant-manager yet`}},
		{"every condition", []keys.Source{cloudCommon, apiServer}, pull.Status{}, "", []string{
			`no usable key yet of realm "cloud-common" of provider identity-provider`,
			"no usable key yet of provider kubernetes",
			"policies not loaded yet",
			`default tenant "acme" not resolved via tenant-manager yet`,
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			sources := &sourcesOfKeys{unready: c.unready}
			r := &readiness{keys: sources, policies: func() pull.Status { return c.policies },
				defaultTenant: func() string { return c.tenant }, defaultTenantName: "acme"}
			if got := r.unmet(); !slices.Equal(got, c.want) {
				t.Errorf("unmet() = %q, want %q", got, c.want)
			}
			if sources.stopped != 0 {
				t.Errorf("StopRetries was called %d times before the agent became ready, want none", sources.stopped)
			}
		})
	}
}

// Each step changes one condition and leaves the others as the step before it
// left them.
func TestReadiness_HoldsFromTheFirstMomentEveryConditionIsMetAtOnce(t *testing.T) {
	sources := &sourcesOfKeys{}
	var policies pull.Status
	r := &readiness{keys: sources, policies: func() pull.Status { return policies },
		defaultTenant: func() string { return "id" }}
	noKey := []string{"no usable key yet of provider kubernetes"}
	for _, step := range []struct {
		name    string
		change  func()
		want    []string
		stopped int
	}{
		{"the keys are loaded before the policies", func() {}, []string{"policies not loaded yet"}, 0},
		{"the provider loses its key", func() { sources.unready = []keys.Source{apiServer} },
			append(slices.Clone(noKey), "policies not loaded yet"), 0},
		{"the policies are loaded", func() { policies.PoliciesLoaded = true }, noKey, 0},
		{"the key is back", func() { sources.unready = nil }, nil, 1},
		{"the provider loses its key again", func() { sources.unready = []keys.Source{apiServer} }, nil, 1},
		{"a tenant without a snapshot appears", func() { policies = pull.Status{Waiting: []string{"b"}} }, nil, 1},
	} {
		step.change()
		if got := r.unmet(); !slices.Equal(got, step.want) {
			t.Errorf("after %s: unmet() = %q, want %q", step.name, got, step.want)
		}
		if sources.stopped != step.stopped {
			t.Errorf("after %s: StopRetries was called %d times, want %d", step.name, sources.stopped, step.stopped)
		}
	}
}

// providerDir writes a provider directory with one file for each of providers.
func providerDir(t *testing.T, providers ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, provider := range providers {
		file := filepath.Join(dir, fmt.Sprintf("%d.json", i))
		if err := os.WriteFile(file, []byte(`{"providers": {`+provider+`}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// identityProvider is the provider identity-provider with the keys of issuer.
func identityProvider(issuer *tokentest.Issuer) string {
	return fmt.Sprintf(`"identity-provider": {"type": "single", "issuer": %q, "jwksUri": %q, "audience": {"mode": "ignore"}}`,
		issuer.URL(), issuer.URL()+"/jwks")
}

func TestNewTokenCheck_RefusesAProviderItCannotUse(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	kubernetes := providerDir(t, `"kubernetes": {"type": "single", "issuer": "https://api", "jwksUri": "https://api/jwks"}`)
	noToken := providerDir(t, `"kubernetes": {"type": "single", "issuer": "https://api",
		"jwksUri": "https://kubernetes.default.svc/openid/v1/jwks", "jwksBearerTokenFile": "`+missing+`"}`)
	for _, c := range []struct {
		name, dir, namespace string
		want                 []string
	}{
		{"no directory", missing, "own", []string{missing}},
		{"no token for the API server", noToken, "own", []string{missing, "jwksBearerTokenFile"}},
		{"kubernetes without the namespace of the agent", kubernetes, "", []string{"POD_NAMESPACE is not set", kubernetes}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := newTokenCheck(c.dir, c.namespace, quiet{})
			if err == nil {
				t.Fatalf("newTokenCheck(%q, %q) succeeded, want an error", c.dir, c.namespace)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("newTokenCheck(%q, %q) error = %q, want it to name %q", c.dir, c.namespace, err, want)
				}
			}
		})
	}
}

// trustTheTestServer makes this process trust the certificate that every
// [httptest.NewTLSServer] presents, and no other: the provider kubernetes reads
// its keys over https with the system roots. [x509.SetFallbackRoots] works once
// in a process.
var trustTheTestServer = sync.OnceFunc(func() {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	x509.SetFallbackRoots(roots)
})

func TestTokenCheck_AdmitsAKubernetesTokenOfItsOwnNamespaceAlone(t *testing.T) {
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	trustTheTestServer()
	issuer := tokentest.NewIssuer()
	defer issuer.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp, err := http.Get(issuer.URL() + "/jwks")
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(w, resp.Body)
	}))
	defer server.Close()
	check, err := newTokenCheck(providerDir(t, fmt.Sprintf(`"kubernetes": {"type": "single", "issuer": %q, "jwksUri": %q}`,
		issuer.URL(), server.URL+"/jwks")), "own", quiet{})
	if err != nil {
		t.Fatal(err)
	}
	if got := check.keys.Unready(); len(got) != 1 || got[0].Provider.ID != keys.KubernetesID {
		t.Errorf("Unready() before run = %v, want the provider kubernetes alone", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	check.run(ctx)
	for deadline := time.Now().Add(5 * time.Second); len(check.keys.Unready()) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the key of the provider kubernetes was not loaded within 5 seconds of run")
		}
	}

	for namespace, want := range map[string]verify.Code{"own": "", "foreign": verify.CodeNamespaceNotAllowed} {
		claims := issuer.Claims()
		claims["sub"] = "system:serviceaccount:" + namespace + ":caller"
		claims["aud"] = tokentest.Audience
		claims["kubernetes.io"] = map[string]any{"namespace": namespace}
		_, err := check.verifier.Verify(t.Context(), issuer.Sign(claims))
		var got verify.Code
		if refused, ok := errors.AsType[*verify.Error](err); ok {
			got = refused.Code
		}
		if got != want {
			t.Errorf("a token of the namespace %s is refused with code %q, want %q", namespace, got, want)
		}
	}
}

// The agent runs in a child process, as main starts it, with an issuer that
// serves its key and a policy source that serves one policy set of the default
// tenant.
func TestStart_DecidesARequestWithATokenOfItsProvider(t *testing.T) {
	runAsAgent()
	issuer := tokentest.NewIssuer()
	defer issuer.Close()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"client-credentials-token","expires_in":300}`))
	}))
	defer idp.Close()
	policySource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/access/v3/config/pips" {
			_, _ = io.WriteString(w, `{"pips": []}`)
			return
		}
		_, _ = io.WriteString(w, `{"policySets": [{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "default",
			"target": "resourceType == 'Order'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "default",
				"rules": [{"ruleId": "r", "target": "operation == 'read'", "condition": "subject.id == 'reader'",
					"effect": "ALLOW", "tenantId": "default"}]}]}]}`)
	}))
	defer policySource.Close()
	credentials := clientCredentials(t)
	credentials["AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"] = idp.URL
	public, internal := freeAddress(t), freeAddress(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	agent := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStart_DecidesARequestWithATokenOfItsProvider$")
	agent.Env = append(childOf(t), "TEST_PROVIDERS_DIR="+providerDir(t, identityProvider(issuer)),
		"AUTHZ_PUBLIC_ADDR="+public, "AUTHZ_HTTP_ADDR="+internal, "AUTHZ_PAP_CLIENT_SOURCE_URL="+policySource.URL)
	agent.Env = append(agent.Env, environ(credentials)...)
	var out bytes.Buffer
	agent.Stdout, agent.Stderr = &out, &out
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = agent.Wait()
		if t.Failed() {
			t.Logf("the output of the agent:\n%s", &out)
		}
	}()
	if got, want := waitForBody(t, "http://"+internal+"/ready"), `{"status":"ready"}`; got != want {
		t.Errorf("GET /ready = %s, want %s", got, want)
	}

	for user, want := range map[string]bool{"reader": true, "writer": false} {
		claims := issuer.Claims()
		claims["sub"] = user
		status, body := postCheck(t, public, issuer.Sign(claims))
		var allowed bool
		if err := json.Unmarshal([]byte(body), &allowed); status != http.StatusOK || err != nil || allowed != want {
			t.Errorf("the check for %s is answered %d %s, want 200 %t", user, status, body, want)
		}
	}
	other := tokentest.NewIssuer()
	defer other.Close()
	if status, body := postCheck(t, public, other.Sign(issuer.Claims())); status != http.StatusUnauthorized || body != "" {
		t.Errorf("the check with a token that another key signed is answered %d %q, want 401 and no body", status, body)
	}
}

// postCheck asks the agent at address whether the caller with token may read an
// Order, and returns the status and the body of the answer.
func postCheck(t *testing.T, address, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+address+"/access/v1/check/resource",
		strings.NewReader(`{"operation": "read", "type": "Order", "resource": {}}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}
