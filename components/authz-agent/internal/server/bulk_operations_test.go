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

package server

import (
	"net/http"
	"testing"

	"authz-agent/components/authz-agent/internal/snapshot"
)

// inTenantA is the options of a service that decides in tenant a by default
// over reg.
func inTenantA(reg *snapshot.Registry) Options {
	return Options{Snapshots: reg, DefaultTenant: func() string { return "a" }}
}

// Items that carry different resources are decided each on its own
// resource, also where the policy reads a path of the resource lazily.
func TestBulkOperations_EachItemIsDecidedOnItsOwnResource(t *testing.T) {
	for _, condition := range []string{"resource.b == 'x'", "resource..secret IS NOT NULL"} {
		t.Run(condition, func(t *testing.T) {
			reg := registry(t, `{"policySets": [`+tenantSet("a", condition)+`]}`)
			app := newPublicAppOver(t, parityTokens, inTenantA(reg))
			const body = `[{"id":"x","type":"doc","operations":["read","write"],"resource":{"b":"x","c":{"secret":1}}},
				{"id":"y","type":"doc","operations":["read","write"],"resource":{"b":"y","c":{}}},
				{"id":"z","type":"doc","operations":["read"],"resource":{"b":"x","secret":2}}]`
			const want = `{"read":["x","z"],"write":[]}`
			code, got, _ := call(t, app, http.MethodPost, "/access/v1/check/resource/bulk/operations", body, admin)
			if code != http.StatusOK || got != want {
				t.Errorf("POST bulk/operations = %d %s, want 200 %s", code, got, want)
			}
		})
	}
}

// Tenant a has policies, and tenant b has none.
func TestBulkOperations_AnEmptyListIsAnsweredOnlyAfterTheTokensAreChecked(t *testing.T) {
	reg := registry(t, `{"policySets": [`+tenantSet("a", "resource.b == 'x'")+`]}`)
	app := newPublicAppOver(t, parityTokens, inTenantA(reg))
	routes := []struct{ path, body, empty string }{
		{"/access/v1/check/resource/bulk/operations", `[]`, `{}`},
		{"/access/v2/check/resource/bulk/operations", `{"type":"doc","entries":[]}`, `{"decision":{}}`},
	}
	callers := []struct {
		name    string
		headers map[string]string
		status  int
	}{
		{"without a token", nil, http.StatusUnauthorized},
		{"with an expired token", map[string]string{"Authorization": "Bearer expired"}, http.StatusUnauthorized},
		{"from a user of another tenant", map[string]string{"Authorization": "Bearer of-b", "Tenant": "a"}, http.StatusForbidden},
		{"about a tenant with policies", admin, http.StatusOK},
		{"about a tenant without policies", map[string]string{"Authorization": "Bearer m2m", "Tenant": "b"}, http.StatusOK},
		{"with an expired Incoming-Token", map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "Bearer expired"}, http.StatusOK},
	}
	for _, r := range routes {
		for _, c := range callers {
			t.Run(r.path+" "+c.name, func(t *testing.T) {
				want := ""
				if c.status == http.StatusOK {
					want = r.empty
				}
				code, got, _ := call(t, app, http.MethodPost, r.path, r.body, c.headers)
				if code != c.status || got != want {
					t.Errorf("POST %s with body %s = %d %q, want %d %q", r.path, r.body, code, got, c.status, want)
				}
			})
		}
	}
}
