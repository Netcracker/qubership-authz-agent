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
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"

	"authz-agent/components/authz-agent/internal/pull"
	"authz-agent/components/authz-agent/internal/server"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/regogen"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/namespaces"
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

// The policies are loaded by a real [pull.Puller] into a [snapshot.Registry],
// and the internal routes answer GET /ready.
func TestReadiness_WaitsForEveryTenantOfTheLastLoad(t *testing.T) {
	const accepted, rejected = "resource.a == 'x'", "resource.a =="
	var policySets atomic.Value
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/access/v3/config/pips" {
			_, _ = io.WriteString(w, `{"pips": []}`)
			return
		}
		_, _ = io.WriteString(w, policySets.Load().(string))
	}))
	defer source.Close()
	table, err := regogen.DefaultTable()
	if err != nil {
		t.Fatal(err)
	}
	puller := pull.New(pull.Config{SourceURL: source.URL, Snapshots: snapshot.New(snapshot.Config{}, table, quiet{})}, nil, quiet{})
	required := &sourcesOfKeys{unready: []keys.Source{apiServer}}
	r := &readiness{keys: required, policies: puller.Status, defaultTenant: func() string { return "a" }}
	app := fiber.New()
	server.Register(app, server.Options{Log: logger, Health: func() server.Report { return server.Report{Unready: r.unmet()} }})
	load := func(sets ...string) func() {
		return func() {
			policySets.Store(`{"policySets": [` + strings.Join(sets, ",") + `]}`)
			if err := puller.PullNow(t.Context()); err != nil {
				t.Fatalf("PullNow() = %v", err)
			}
		}
	}

	for _, step := range []struct {
		name    string
		change  func()
		want    string
		stopped int
	}{
		{"tenant a is accepted", load(policySetOf("a", accepted)),
			`503 {"message":"no usable key yet of provider kubernetes","details":{}}`, 0},
		{"tenant b appears and is rejected", load(policySetOf("a", accepted), policySetOf("b", rejected)),
			`503 {"message":"no usable key yet of provider kubernetes; no snapshot accepted yet for tenants b","details":{}}`, 0},
		{"the key arrives", func() { required.unready = nil },
			`503 {"message":"no snapshot accepted yet for tenants b","details":{}}`, 0},
		{"tenant b is accepted", load(policySetOf("a", accepted), policySetOf("b", accepted)),
			`200 {"status":"ready"}`, 1},
		{"tenant c appears and is rejected", load(policySetOf("a", accepted), policySetOf("b", accepted), policySetOf("c", rejected)),
			`200 {"status":"ready"}`, 1},
	} {
		step.change()
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/ready", nil))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%d %s", resp.StatusCode, body); got != step.want {
			t.Errorf("after %s: GET /ready = %s, want %s", step.name, got, step.want)
		}
		if required.stopped != step.stopped {
			t.Errorf("after %s: StopRetries was called %d times, want %d", step.name, required.stopped, step.stopped)
		}
	}
}

// policySetOf is a policy set of tenant whose one rule holds condition.
func policySetOf(tenant, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s", "status": "ACTIVE", "tenantId": %[1]q,
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": %[1]q,
			"rules": [{"ruleId": "r", "target": "operation == 'read'", "condition": %[2]q, "effect": "ALLOW", "tenantId": %[1]q}]}]}`,
		tenant, condition)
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
	users := tokentest.NewIssuer()
	defer users.Close()
	check, err := newTokenCheck(providerDir(t, identityProvider(users), fmt.Sprintf(`"kubernetes": {"type": "single", "issuer": %q, "jwksUri": %q}`,
		issuer.URL(), server.URL+"/jwks")), "own", quiet{})
	if err != nil {
		t.Fatal(err)
	}
	var waiting []string
	for _, source := range check.keys.Unready() {
		waiting = append(waiting, source.Provider.ID)
	}
	if want := []string{keys.IdentityProviderID, keys.KubernetesID}; !slices.Equal(waiting, want) {
		t.Errorf("the providers of Unready() before run = %q, want %q", waiting, want)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	check.run(ctx)
	for deadline := time.Now().Add(5 * time.Second); len(check.keys.Unready()) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("5 seconds after run, no key is loaded yet from %v", check.keys.Unready())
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

func TestTokenCheck_FollowsTheNamespacesOfTheTopologyFile(t *testing.T) {
	issuer := tokentest.NewIssuer()
	defer issuer.Close()
	check, err := newTokenCheck(providerDir(t, identityProvider(issuer)), "own", quiet{})
	if err != nil {
		t.Fatal(err)
	}
	topology := writeFile(t, "data", `{}`)
	check.namespaces = namespaces.New(namespaces.Options{TopologyFile: topology, Namespace: "own", RefreshInterval: 5 * time.Millisecond})
	if err := os.WriteFile(topology, []byte(`{"composite": {"baseline": {"origin": "own", "peer": "own-peer"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	check.run(ctx)

	for deadline := time.Now().Add(5 * time.Second); !check.namespaces.Allows("own-peer"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("5 seconds after run, the namespace own-peer that the topology file names is still not allowed")
		}
	}
}

// logLines receives each line of a log. A line that finds it full is dropped.
type logLines chan string

func (l logLines) Infof(format string, args ...any) { l.Warnf(format, args...) }
func (l logLines) Warnf(format string, args ...any) {
	select {
	case l <- fmt.Sprintf(format, args...):
	default:
	}
}

// No topology file is mounted on the host of the test, and nothing serves the
// keys of the provider, so the namespaces and the keys each log a warning.
func TestTokenCheck_LogsToTheLoggerOfTheAgent(t *testing.T) {
	log := make(logLines, 10)
	check, err := newTokenCheck(providerDir(t, `"kubernetes": {"type": "single", "issuer": "https://api",
		"jwksUri": "https://127.0.0.1:1/jwks"}`), "own", log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	check.run(ctx)

	missing := []string{"topology file " + namespaces.DefaultTopologyFile + ": ", "trusted providers: "}
	timeout := time.After(5 * time.Second)
	for len(missing) != 0 {
		select {
		case line := <-log:
			missing = slices.DeleteFunc(missing, func(start string) bool { return strings.HasPrefix(line, start) })
		case <-timeout:
			t.Fatalf("5 seconds after run, the log has no line that starts with %q", missing)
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
	public, internal, _ := startAgent(t, append(environ(credentials), "TEST_PROVIDERS_DIR="+providerDir(t, identityProvider(issuer)),
		"AUTHZ_PAP_CLIENT_SOURCE_URL="+policySource.URL))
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

func TestStart_AnswersNotReadyWhileADependencyIsUnreachable(t *testing.T) {
	runAsAgent()
	for _, c := range []struct {
		name string
		env  []string
		want string
	}{
		{"the keys of its provider", nil, "no usable key yet of provider identity-provider"},
		{"tenant-manager", []string{"AUTHZ_DEFAULT_TENANT=acme", "AUTHZ_TENANT_MANAGER_URL=http://127.0.0.1:1"},
			`default tenant \"acme\" not resolved via tenant-manager yet`},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, internal, _ := startAgent(t, append(environ(clientCredentials(t)), c.env...))
			var resp *http.Response
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				var err error
				if resp, err = http.Get("http://" + internal + "/ready"); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("GET /ready got no answer within 5 seconds of the start; last: %v", err)
				}
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), c.want) {
				t.Errorf("GET /ready = %d %s, want 503 and a body that names %q", resp.StatusCode, body, c.want)
			}
		})
	}
}

func TestStart_LogsWhyARequestIsRefused(t *testing.T) {
	runAsAgent()
	public, internal, stop := startAgent(t, append(environ(clientCredentials(t)), "LOG_LEVEL=debug"))
	waitForBody(t, "http://"+internal+"/health")
	if status, body := postCheck(t, public, "not-a-token"); status != http.StatusUnauthorized {
		t.Fatalf("the check with a malformed token is answered %d %s, want 401", status, body)
	}

	want := "request refused path=/access/v1/check/resource status=401 header=Authorization reason=" + string(verify.CodeFormatInvalid)
	if output := stop(); !strings.Contains(output, want) {
		t.Errorf("the output of the agent at the log level debug lacks %q", want)
	}
}

// startAgent starts the agent in a child process that runs this test again, up
// to its call of [runAsAgent], with the settings of [childOf] and then env,
// until stop or the end of the test. It returns the addresses of the two
// surfaces, which may not listen yet. stop ends the agent and returns what it
// wrote.
func startAgent(t *testing.T, env []string) (public, internal string, stop func() string) {
	t.Helper()
	public, internal = freeAddress(t), freeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	agent := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$")
	agent.Env = append(childOf(t), "AUTHZ_PUBLIC_ADDR="+public, "AUTHZ_HTTP_ADDR="+internal)
	agent.Env = append(agent.Env, env...)
	var out bytes.Buffer
	agent.Stdout, agent.Stderr = &out, &out
	if err := agent.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	stop = sync.OnceValue(func() string {
		cancel()
		_ = agent.Wait()
		return out.String()
	})
	t.Cleanup(func() {
		if output := stop(); t.Failed() {
			t.Logf("the output of the agent:\n%s", output)
		}
	})
	return public, internal, stop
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
