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
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/server"
)

// testSettings are settings whose default tenant differs from
// tenant.DefaultName, so a test sees whether build passes it on.
var testSettings = settings{publicPort: "18090", defaultTenant: "acme"}

// request sends a request with an Authorization header and the body `[]` to
// the routes of p.
func request(p port, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(`[]`))
	req.Header.Set("Authorization", "Bearer test")
	rec := httptest.NewRecorder()
	server.Mux(p.routes).ServeHTTP(rec, req)
	return rec
}

// The public port binds the port it is given and the internal port binds
// 8181, the port the probes of the chart name, both on every interface.
func TestBuild_BindsThePublicPortAndPort8181OnAllInterfaces(t *testing.T) {
	var got []string
	for _, p := range build(nil, testSettings, func() bool { return true }) {
		got = append(got, p.name+" "+p.addr)
	}
	if want := []string{"public 0.0.0.0:18090", "internal 0.0.0.0:8181"}; !slices.Equal(got, want) {
		t.Errorf("build returned the ports %q, want %q", got, want)
	}
}

// Every pattern a port registers, with a method or without, is one of the
// routes the port may serve: on the public port the simplified-policy routes
// that the stub serves, the default tenant, the hash route, and the patterns
// without a method that refuse the other methods and paths; on the internal
// port the probes and the metrics.
// [TestBuild_EveryPortRefusesUnlistedRequests] sends requests to each pattern
// without a method and requires 404 or 405.
func TestBuild_EveryPortRegistersOnlyItsRoutes(t *testing.T) {
	ports := build(nil, testSettings, func() bool { return true })
	want := map[string][]string{
		"public": {
			"/",
			"/access/v1/simplifiedPolicies/domainPIPs/{domainName}",
			"/access/v1/simplifiedPolicies/domainPolicies/{domainName}",
			"/access/v1/technical/defaultTenant",
			"GET /access/v1/simplifiedPolicies/domainPIPs/{domainName}",
			"GET /access/v1/simplifiedPolicies/domainPolicies/{domainName}",
			"GET /access/v1/technical/defaultTenant",
			"GET /access/v3/config/pips",
			"GET /access/v3/config/policySets",
			"GET /authz-policy-admin/hash",
			"PUT /access/v1/simplifiedPolicies/domainPIPs/{domainName}",
			"PUT /access/v1/simplifiedPolicies/domainPolicies/{domainName}",
		},
		"internal": {"GET /health", "GET /prometheus", "GET /ready"},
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
		for _, r := range p.routes {
			got = append(got, r.Pattern)
		}
		slices.Sort(got)
		if !slices.Equal(got, allowed) {
			t.Errorf("the %s port registers %q, want %q", p.name, got, allowed)
		}
	}
}

// The public port answers the default tenant of the settings it is built with.
func TestBuild_ThePublicPortServesTheDefaultTenantOfItsSettings(t *testing.T) {
	public := build(nil, testSettings, func() bool { return true })[0]
	rec := request(public, http.MethodGet, "/access/v1/technical/defaultTenant")
	if rec.Code != http.StatusOK || rec.Body.String() != "acme" {
		t.Errorf("GET /access/v1/technical/defaultTenant on the public port = %d %q, want 200 %q", rec.Code, rec.Body, "acme")
	}
}

// On every port, a request whose method and path no route of the port lists,
// under /access/ or /template/, answers 404 or 405 and changes no policy or
// PIP. Besides the requests listed here, the test sends a request to every
// pattern without a method, in each method that no pattern of its path lists
// and at the paths it matches. A pattern without a method that a later change
// adds to a port is therefore sent requests, not only compared with the list.
func TestBuild_EveryPortRefusesUnlistedRequests(t *testing.T) {
	records(t)
	ports := build(containerDatabase(t).store, testSettings, func() bool { return true })
	const (
		policies = "/access/v1/simplifiedPolicies/domainPolicies/BSS"
		pips     = "/access/v1/simplifiedPolicies/domainPIPs/BSS"
		unknown  = "/access/v1/config/unknown"
		template = "/template/v1/templates"
	)
	unlisted := map[string][]call{
		"public": {
			{http.MethodPost, policies}, {http.MethodDelete, policies}, {http.MethodPatch, policies},
			{http.MethodPost, pips}, {http.MethodDelete, pips}, {http.MethodPatch, pips},
			{http.MethodPost, "/access/v3/config/policySets"}, {http.MethodPut, "/access/v3/config/pips"},
			{http.MethodGet, unknown}, {http.MethodPut, unknown}, {http.MethodPost, unknown},
			{http.MethodGet, template}, {http.MethodPut, template}, {http.MethodPost, template},
		},
		"internal": {
			{http.MethodGet, policies}, {http.MethodPut, policies}, {http.MethodPut, pips},
			{http.MethodGet, "/access/v3/config/policySets"}, {http.MethodGet, "/access/v1/technical/defaultTenant"},
			{http.MethodGet, unknown}, {http.MethodPut, unknown}, {http.MethodPost, unknown},
			{http.MethodGet, template}, {http.MethodPut, template}, {http.MethodPost, template},
		},
	}
	for _, p := range ports {
		unlisted[p.name] = append(unlisted[p.name], callsWithoutARoute(p, unknown, template)...)
	}
	public := ports[0]
	before := request(public, http.MethodGet, "/authz-policy-admin/hash").Body.String()

	for _, p := range ports {
		for _, c := range unlisted[p.name] {
			if got := request(p, c.method, c.path).Code; got != http.StatusNotFound && got != http.StatusMethodNotAllowed {
				t.Errorf("%s %s on the %s port = %d, want 404 or 405", c.method, c.path, p.name, got)
			}
		}
	}
	if after := request(public, http.MethodGet, "/authz-policy-admin/hash").Body.String(); after != before {
		t.Errorf("GET /authz-policy-admin/hash after the unlisted requests = %s, want %s", after, before)
	}

	request(public, http.MethodPut, policies)
	if after := request(public, http.MethodGet, "/authz-policy-admin/hash").Body.String(); after == before {
		t.Errorf("GET /authz-policy-admin/hash after PUT %s = %s, want a revision other than in %s", policies, after, before)
	}
}

// call is a request line: a method and a path.
type call struct{ method, path string }

// callsWithoutARoute returns, for each pattern of p without a method, a
// request in each method that no pattern of the same path lists, at each path
// that pathsMatchedBy gives for the pattern.
func callsWithoutARoute(p port, samples ...string) []call {
	listed := listedMethods(p)
	var calls []call
	for _, r := range p.routes {
		if strings.Contains(r.Pattern, " ") {
			continue
		}
		paths := pathsMatchedBy(r.Pattern, samples)
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete, http.MethodPatch} {
			if slices.Contains(listed[r.Pattern], method) {
				continue
			}
			for _, path := range paths {
				calls = append(calls, call{method, path})
			}
		}
	}
	return calls
}

// listedMethods returns the methods that the patterns of p list, by the path
// of the pattern.
func listedMethods(p port) map[string][]string {
	listed := map[string][]string{}
	for _, r := range p.routes {
		if method, path, ok := strings.Cut(r.Pattern, " "); ok {
			listed[path] = append(listed[path], method)
		}
	}
	return listed
}

// pathsMatchedBy returns paths that pattern, a pattern without a method,
// matches: the path itself for an exact pattern; for a pattern that ends in a
// slash, a path below it and each of samples that begins with it. A wildcard
// segment becomes BSS.
func pathsMatchedBy(pattern string, samples []string) []string {
	path := wildcardsAsBSS(strings.TrimSuffix(pattern, "{$}"))
	if !strings.HasSuffix(pattern, "/") {
		return []string{path}
	}
	paths := []string{path + "unlisted"}
	for _, sample := range samples {
		if strings.HasPrefix(sample, path) {
			paths = append(paths, sample)
		}
	}
	return paths
}

// wildcardsAsBSS returns pattern with each {wildcard} or {wildcard...} segment
// replaced by BSS.
func wildcardsAsBSS(pattern string) string {
	segments := strings.Split(pattern, "/")
	for i, s := range segments {
		if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
			segments[i] = "BSS"
		}
	}
	return strings.Join(segments, "/")
}
