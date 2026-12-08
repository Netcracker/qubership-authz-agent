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

package snapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// A token whose realm_access.roles the agent refuses denies every item of a
// check and every row of a filter without calling a PIP (ADR-0095 R18, R19),
// whichever form the refused claim takes; a token whose roles the agent reads
// is decided by the policies.
func TestATokenWhoseRolesTheAgentRefusesIsDeniedWithoutAPIPCall(t *testing.T) {
	for _, tc := range []struct {
		roles   string
		refused bool
	}{
		{`"R"`, true},
		{`["R", null]`, true},
		{`["R", {"k": "v"}]`, true},
		{`["R", 5, true]`, false},
		{`null`, false},
	} {
		t.Run(tc.roles, func(t *testing.T) {
			srv, calls := pipServer(t, http.StatusOK, `["x"]`)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), set("a", "subject.g == 'x'"))
			claims := mustObject(t, `{"sub": "u1", "preferred_username": "alice",
				"realm_access": {"roles": `+tc.roles+`}}`).(*jsonvalue.Object)
			req := readDoc(t, "a", "y", 2)
			req.Claims = claims

			got := decide(t, r, req)
			op := "read"
			a, err := r.Filter(context.Background(), FilterRequest{Subject: Subject{Tenant: "a", Claims: claims},
				ResourceType: "doc", Operation: &op})
			if err != nil {
				t.Fatalf("Filter(doc, read): %v", err)
			}
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}

			wantItem, wantFilter, wantCalls := Result{Allowed: true}, allow, int32(2)
			if tc.refused {
				wantItem, wantFilter, wantCalls = Result{Reason: ReasonRolesRefused}, deny, 0
			}
			if len(got) != len(req.Items) {
				t.Fatalf("Decide(roles %s) = %d results, want %d", tc.roles, len(got), len(req.Items))
			}
			for i, g := range got {
				if g != wantItem {
					t.Errorf("Decide(roles %s) item %d = %+v, want %+v", tc.roles, i, g, wantItem)
				}
			}
			if string(raw) != wantFilter {
				t.Errorf("Filter(roles %s) = %s, want %s", tc.roles, raw, wantFilter)
			}
			if calls.Load() != wantCalls {
				t.Errorf("roles %s: the PIP was called %d times, want %d", tc.roles, calls.Load(), wantCalls)
			}

			unpublished := readDoc(t, "b", "y", 1)
			unpublished.Claims = claims
			wantUnpublished := Result{Reason: fmt.Sprintf(ReasonNoTenant, "b")}
			if tc.refused {
				wantUnpublished = Result{Reason: ReasonRolesRefused}
			}
			if got := decide(t, r, unpublished); len(got) != 1 || got[0] != wantUnpublished {
				t.Errorf("Decide(roles %s, tenant b without policies) = %+v, want [%+v]", tc.roles, got,
					wantUnpublished)
			}
		})
	}
}

// A token whose roles the agent refuses is denied before the agent reads the
// permission scope of an iterating policy, so the scope service is not called
// either; a token whose roles it reads gets its scope read.
func TestATokenWhoseRolesTheAgentRefusesDoesNotReadThePermissionScope(t *testing.T) {
	for _, tc := range []struct {
		roles   string
		refused bool
	}{
		{`"R"`, true},
		{`["R", null]`, true},
		{`["R"]`, false},
	} {
		t.Run(tc.roles, func(t *testing.T) {
			scope, requests := countingServer(t, "/api/v1/permission-scope/user/u1/policies",
				`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "y"}]}]}]}]}`)
			r := pipRegistry(t)
			load(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "`+
				scope.URL+`"}`, `{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
				"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
					"tenantId": "a", "rules": [{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "a"}]}]}`)
			claims := mustObject(t, `{"sub": "u1", "preferred_username": "alice",
				"realm_access": {"roles": `+tc.roles+`}}`).(*jsonvalue.Object)
			req := readDoc(t, "a", "y", 1)
			req.Claims = claims

			got := decide(t, r, req)
			afterDecide := len(requests())
			filtered := filterOfClaims(t, r, claims, "a", "read")
			byFilter := len(requests()) - afterDecide

			wantItem, wantFilter := Result{Allowed: true}, allow
			if tc.refused {
				wantItem, wantFilter = Result{Reason: ReasonRolesRefused}, deny
			}
			if len(got) != 1 || got[0] != wantItem {
				t.Errorf("Decide(roles %s) = %+v, want [%+v]", tc.roles, got, wantItem)
			}
			if filtered != wantFilter {
				t.Errorf("Filter(roles %s) = %s, want %s", tc.roles, filtered, wantFilter)
			}
			wantCalls := 1
			if tc.refused {
				wantCalls = 0
			}
			if afterDecide != wantCalls || byFilter != wantCalls {
				t.Errorf("roles %s: the scope service got %d calls from Decide and %d from Filter, want %d each",
					tc.roles, afterDecide, byFilter, wantCalls)
			}
		})
	}
}

// A request that names an anonymous subject reads the roles of the token in
// Authorization, and a form of them the agent refuses denies it as it denies
// a named subject.
func TestAnAnonymousSubjectWhoseRolesTheAgentRefusesIsDenied(t *testing.T) {
	srv, calls := pipServer(t, http.StatusOK, `["x"]`)
	r := pipRegistry(t)
	load(t, r, generalPIP(srv.URL, ""), set("a", "subject.g == 'x'"))
	req := readDoc(t, "a", "y", 1)
	req.Anonymous = true
	req.Claims = mustObject(t, `{"sub": "u1", "realm_access": {"roles": "R"}}`).(*jsonvalue.Object)

	got := decide(t, r, req)

	if want := (Result{Reason: ReasonRolesRefused}); len(got) != 1 || got[0] != want || calls.Load() != 0 {
		t.Errorf("Decide(anonymous, roles \"R\") = %+v after %d PIP calls, want [%+v] after none", got, calls.Load(),
			want)
	}
}
