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
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"authz-agent/components/authz-policy-admin/internal/server"
)

// testSettings are settings whose default tenant differs from
// tenant.DefaultName, so a test sees whether build passes it on.
var testSettings = settings{publicPort: "18090", defaultTenantName: "acme"}

func testBuild(t testing.TB, open server.Open, cfg settings, ready func() server.ReadyStatus) []port {
	t.Helper()
	dt := staticDefaultTenant(cfg.defaultTenantName)
	return build(open, cfg, mainTestGuard(t, dt), dt, ready)
}

// apps is the application of each port of build, by the name of the port.
type apps map[string]*fiber.App

// appsOf builds the application of each of ports, as start does.
func appsOf(t *testing.T, ports []port) apps {
	t.Helper()
	freshRegistry(t)
	built := apps{}
	for _, p := range ports {
		app, err := server.App(context.Background(), p.spec, logger)
		if err != nil {
			t.Fatalf("server.App for the %s port: %v", p.name, err)
		}
		built[p.name] = app
	}
	return built
}

// freshRegistry makes a new registry, with the collectors of the Go runtime
// and of the process, the default Prometheus registry until t ends. The
// metrics an internal port registers there would otherwise clash with those of
// the internal port of an earlier test.
func freshRegistry(t *testing.T) {
	t.Helper()
	registerer, gatherer := prometheus.DefaultRegisterer, prometheus.DefaultGatherer
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	prometheus.DefaultRegisterer, prometheus.DefaultGatherer = registry, registry
	t.Cleanup(func() { prometheus.DefaultRegisterer, prometheus.DefaultGatherer = registerer, gatherer })
}

// request sends a request with an Authorization header and the body `[]` to
// app, and returns its status and body.
func request(t *testing.T, app *fiber.App, method, path string, sent ...string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(strings.Join(append(sent, "[]")[:1], "")))
	req.Header.Set("Authorization", mainTestAuthHeader())
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: reading the body: %v", method, path, err)
	}
	return resp.StatusCode, string(body)
}

// requestWithoutAuth sends a request without an Authorization header to app
// and returns its status, WWW-Authenticate header, and body.
func requestWithoutAuth(t *testing.T, app *fiber.App, method, path string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("%s %s (no auth): %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s (no auth): reading the body: %v", method, path, err)
	}
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate"), string(body)
}

// The public port binds the port it is given and the internal port binds
// 8181, the port the probes of the chart name, both on every interface.
func TestBuild_BindsThePublicPortAndPort8181OnAllInterfaces(t *testing.T) {
	var got []string
	for _, p := range testBuild(t, nil, testSettings, readyStatus(true)) {
		got = append(got, p.name+" "+p.addr)
	}
	if want := []string{"public 0.0.0.0:18090", "internal 0.0.0.0:8181"}; !slices.Equal(got, want) {
		t.Errorf("build returned the ports %q, want %q", got, want)
	}
}

// Every route a port lists is one of the routes the port may serve: on the
// public port the simplified-policy routes, the policy-set routes, the PIP
// routes, the v3 routes, and the default tenant; on the internal port the
// probes, with the metrics served beside them.
// [TestBuild_EveryPortRefusesUnlistedRequests] sends each of [probedMethods]
// that a path does not list to that path and requires 404 or 405 for supported
// methods and 501 for unsupported methods.
func TestBuild_EveryPortListsOnlyItsRoutes(t *testing.T) {
	ports := testBuild(t, nil, testSettings, readyStatus(true))
	want := map[string][]string{
		"public": {
			"DELETE /access/v1/pip/delete/:name",
			"DELETE /access/v1/policySets/:id",
			"DELETE /access/v1/simplifiedPolicies/domainPIPs/:domainName",
			"GET /access/v1/config/export",
			"GET /access/v1/config/export/all/active",
			"GET /access/v1/permissions/list",
			"GET /access/v1/permissions/list/:role",
			"GET /access/v1/pip/export",
			"GET /access/v1/pip/export/all",
			"GET /access/v1/policySets/:id",
			"GET /access/v1/simplifiedPolicies/allDomains",
			"GET /access/v1/simplifiedPolicies/domainPIPs/:domainName",
			"GET /access/v1/simplifiedPolicies/domainPolicies/:domainName",
			"GET /access/v1/technical/defaultTenant",
			"GET /access/v3/config/obligations",
			"GET /access/v3/config/pips",
			"GET /access/v3/config/policySets",
			"GET /access/v3/config/polling",
			"GET /access/v4/config/policySets",
			"GET /api-version",
			"PATCH /access/v1/policySets/:id",
			"PATCH /access/v1/policySets/:id/activate",
			"PATCH /access/v1/policySets/:id/archive",
			"PATCH /access/v1/policySets/:id/deactivate",
			"PATCH /access/v1/policySets/:id/draft",
			"POST /access/v1/config/clear",
			"POST /access/v1/config/import",
			"POST /access/v1/permissions/assign",
			"POST /access/v1/pip/import",
			"POST /access/v1/policySets",
			"POST /access/v1/policySets/:id",
			"POST /access/v1/simplifiedPolicies/domainPIPs/:domainName",
			"PUT /access/v1/pip/replaceAll",
			"PUT /access/v1/simplifiedPolicies/allDomains",
			"PUT /access/v1/simplifiedPolicies/domainPIPs/:domainName",
			"PUT /access/v1/simplifiedPolicies/domainPolicies/:domainName",
			"PUT /access/v2/obligations/domainObligations/:domainName",
		},
		"internal": {"GET /health", "GET /ready", "metrics"},
	}
	if len(ports) != len(want) {
		t.Errorf("build returned %d ports, want %d", len(ports), len(want))
	}
	for _, p := range ports {
		allowed, ok := want[p.name]
		if !ok {
			t.Errorf("build returned the port %q, which this test lists no routes for", p.name)
			continue
		}
		var got []string
		for _, r := range p.spec.Routes {
			got = append(got, r.Method+" "+r.Path)
		}
		if p.spec.Metrics {
			got = append(got, "metrics")
		}
		slices.Sort(got)
		if !slices.Equal(got, allowed) {
			t.Errorf("the %s port lists %q, want %q", p.name, got, allowed)
		}
	}
}

// The public port answers the default tenant of the settings it is built with.
func TestBuild_ThePublicPortServesTheDefaultTenantOfItsSettings(t *testing.T) {
	public := appsOf(t, testBuild(t, nil, testSettings, readyStatus(true)))["public"]
	code, body := request(t, public, http.MethodGet, "/access/v1/technical/defaultTenant")
	if code != http.StatusOK || body != "acme" {
		t.Errorf("GET /access/v1/technical/defaultTenant on the public port = %d %q, want 200 %q", code, body, "acme")
	}
}

// Unauthenticated requests under /access/ on the public port answer 401 before
// routing (including unknown paths and wrong methods), while /template/,
// unlisted public paths, and internal-port requests bypass authentication.
// Once authenticated on /access/, or unauthenticated elsewhere, a request whose
// method and path no route of the port lists answers 404 or 405 for supported
// methods (or 501 before routing for methods Fiber does not support) and
// changes no policy or PIP. Besides the requests listed here, the test sends
// each of [probedMethods] that no route of a path lists to that path. A route
// that a later change adds to a port is therefore sent requests, not only
// compared with the list.
func TestBuild_EveryPortRefusesUnlistedRequests(t *testing.T) {
	records(t)
	ports := testBuild(t, containerDatabase(t).store, testSettings, readyStatus(true))
	built := appsOf(t, ports)
	const (
		policies = "/access/v1/simplifiedPolicies/domainPolicies/billing"
		pips     = "/access/v1/simplifiedPolicies/domainPIPs/billing"
		unknown  = "/access/v1/config/unknown"
		template = "/template/v1/templates"
	)
	unlisted := map[string][]call{
		"public": {
			{http.MethodPost, policies}, {http.MethodDelete, policies}, {http.MethodPatch, policies},
			{http.MethodPatch, pips},
			{http.MethodPost, "/access/v3/config/policySets"}, {http.MethodPut, "/access/v3/config/pips"},
			{http.MethodGet, unknown}, {http.MethodPut, unknown}, {http.MethodPost, unknown},
			{http.MethodGet, template}, {http.MethodPut, template}, {http.MethodPost, template},
			{http.MethodGet, "/unlisted"},
		},
		"internal": {
			{http.MethodGet, policies}, {http.MethodPut, policies}, {http.MethodPut, pips},
			{http.MethodGet, "/access/v3/config/policySets"}, {http.MethodGet, "/access/v1/technical/defaultTenant"},
			{http.MethodGet, unknown}, {http.MethodPut, unknown}, {http.MethodPost, unknown},
			{http.MethodGet, template}, {http.MethodPut, template}, {http.MethodPost, template},
			{http.MethodGet, "/unlisted"},
		},
	}
	for _, p := range ports {
		unlisted[p.name] = append(unlisted[p.name], unlistedMethods(p)...)
	}
	public := built["public"]
	for path, body := range map[string]string{
		policies: `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`,
		pips:     `[{"name":"subject.tenant","pipType":"TOKEN","claim":"tenant_id"}]`,
	} {
		if code, answer := request(t, public, http.MethodPut, path, body); code >= 300 {
			t.Fatalf("PUT %s = %d %s", path, code, answer)
		}
	}
	// state is what v3 serves: the policy sets, PIPs, and obligations, each
	// with the time of the last write that changed it.
	state := func() string {
		_, sets := request(t, public, http.MethodGet, "/access/v3/config/policySets")
		_, pipList := request(t, public, http.MethodGet, "/access/v3/config/pips")
		_, obls := request(t, public, http.MethodGet, "/access/v3/config/obligations")
		return sets + "\n" + pipList + "\n" + obls
	}
	before := state()

	// Every public-only distribution and version-discovery path must answer
	// exactly 404 on the internal port (ADR-0108 R5).
	internal := built["internal"]

	// Unauthenticated requests under /access/ on the public port must be refused
	// with 401 before routing (even for unknown paths or wrong methods), while
	// /template/, unlisted public paths, and internal-port requests bypass auth.
	for _, c := range []call{
		{http.MethodGet, unknown},
		{http.MethodPost, policies},
	} {
		code, wwwAuth, body := requestWithoutAuth(t, public, c.method, c.path)
		if code != http.StatusUnauthorized || wwwAuth != "Bearer" || body != "" {
			t.Errorf("unauthenticated %s %s on public port = (%d, WWW-Authenticate=%q, body=%q), want (401, \"Bearer\", \"\")",
				c.method, c.path, code, wwwAuth, body)
		}
	}
	for _, tc := range []struct {
		portName string
		app      *fiber.App
		path     string
	}{
		{"public", public, template},
		{"public", public, "/unlisted"},
		{"internal", internal, unknown},
		{"internal", internal, "/unlisted"},
	} {
		code, _, _ := requestWithoutAuth(t, tc.app, http.MethodGet, tc.path)
		if code != http.StatusNotFound {
			t.Errorf("unauthenticated GET %s on %s port = %d, want 404", tc.path, tc.portName, code)
		}
	}
	for _, pubPath := range []string{
		"/access/v3/config/obligations",
		"/access/v3/config/polling",
		"/access/v4/config/policySets",
		"/access/v1/config/export/all/active",
		"/access/v1/pip/export/all",
		"/api-version",
	} {
		if got, _ := request(t, internal, http.MethodGet, pubPath); got != http.StatusNotFound {
			t.Errorf("GET %s on the internal port = %d, want 404", pubPath, got)
		}
	}

	for _, p := range ports {
		for _, c := range unlisted[p.name] {
			got, _ := request(t, built[p.name], c.method, c.path)
			if !slices.Contains(fiber.DefaultMethods, c.method) {
				if got != http.StatusNotImplemented {
					t.Errorf("%s %s on the %s port = %d, want 501", c.method, c.path, p.name, got)
				}
				continue
			}
			if got != http.StatusNotFound && got != http.StatusMethodNotAllowed {
				t.Errorf("%s %s on the %s port = %d, want 404 or 405", c.method, c.path, p.name, got)
			}
		}
	}
	if after := state(); after != before {
		t.Errorf("v3 after the unlisted requests serves\n%s\nwant\n%s", after, before)
	}

	request(t, public, http.MethodPut, policies, `[]`)
	if after := state(); after == before {
		t.Errorf("v3 after PUT [] of %s serves %s, as before it", policies, after)
	}
}

// call is a request line: a method and a path.
type call struct{ method, path string }

// probedMethods are the methods that [unlistedMethods] sends: the methods the
// routes use, OPTIONS, and BREW, a method that Fiber does not know.
var probedMethods = []string{http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete, http.MethodPatch, http.MethodOptions, "BREW"}

// unlistedMethods returns, for each path that a route of p lists, a request
// in each of [probedMethods] that no route of the path lists, with each
// :parameter segment of the path replaced by BSS.
func unlistedMethods(p port) []call {
	listed := map[string][]string{}
	var paths []string
	for _, r := range p.spec.Routes {
		if _, seen := listed[r.Path]; !seen {
			paths = append(paths, r.Path)
		}
		listed[r.Path] = append(listed[r.Path], r.Method)
	}
	if p.spec.Metrics {
		paths = append(paths, "/prometheus")
		listed["/prometheus"] = []string{http.MethodGet}
	}
	var calls []call
	for _, path := range paths {
		for _, method := range probedMethods {
			if !slices.Contains(listed[path], method) {
				calls = append(calls, call{method, parametersAsBSS(path)})
			}
		}
	}
	return calls
}

// parametersAsBSS returns path with each :parameter segment replaced by BSS.
func parametersAsBSS(path string) string {
	segments := strings.Split(path, "/")
	for i, s := range segments {
		if strings.HasPrefix(s, ":") {
			segments[i] = "BSS"
		}
	}
	return strings.Join(segments, "/")
}
