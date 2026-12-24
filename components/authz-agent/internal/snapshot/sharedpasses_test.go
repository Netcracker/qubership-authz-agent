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
	"fmt"
	"net/http"
	"testing"
)

// A load prepares the query of the rules over iterate passes that the items
// of a bulk request share before it publishes the snapshot, and Decide hands
// it to the bulk: without it a bulk request fails. Each item is decided as a
// request of that item alone is: allowed where a pass of the scope holds the
// domain, denied where none does.
func TestALoadPreparesThePassesTheItemsOfABulkRequestShare(t *testing.T) {
	const iterate = `{"policySetId": "it", "name": "it", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
			"rules": [{"ruleId": "r", "target": "true", "condition": "subject.permissionScope.domain CONTAINS 'z'",
				"effect": "ALLOW", "tenantId": "a"}]}]}`
	scope := func(domain string) string {
		return fmt.Sprintf(`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain",
			"values": [{"id": "y"}]}]}, {"scopeItems": [{"key": "domain", "values": [{"id": %q}]}]}]}]}`, domain)
	}
	for _, tc := range []struct {
		domain  string
		allowed bool
	}{{"z", true}, {"x", false}} {
		t.Run("the second pass holds the domain "+tc.domain, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusOK, scope(tc.domain))
			r := pipRegistry(t)
			load(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE",
				"url": "`+srv.URL+`"}`, iterate)
			s, ok := r.Snapshot("a")
			if !ok {
				t.Fatal("no snapshot of tenant a")
			}
			if s.q.shared == nil {
				t.Fatal("the snapshot holds no prepared query of the shared passes")
			}
			for _, items := range []int{1, 3} {
				got := decide(t, r, readDoc(t, "a", "v", items))
				for i, res := range got {
					if res.Allowed != tc.allowed {
						t.Errorf("Decide(%d items, scope domain %s) item %d = %+v, want allowed %t", items, tc.domain,
							i, res, tc.allowed)
					}
				}
			}
			s.q.shared = nil
			if got, err := r.Decide(context.Background(), readDoc(t, "a", "v", 2)); err == nil {
				t.Errorf("Decide(2 items) with no prepared query of the shared passes = %+v, want an error", got)
			}
		})
	}
}

func TestADenialOfEachItemNamesTheSourceThatFailedInAPassTheItemsShare(t *testing.T) {
	scope, _ := pipServer(t, http.StatusOK, `{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain",
		"values": [{"id": "z"}]}]}]}]}`)
	failing, calls := pipServer(t, http.StatusInternalServerError, `oops`)
	r := pipRegistry(t)
	load(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "`+scope.URL+`"},
		{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "`+failing.URL+`", "httpMethod": "GET"}`,
		`{"policySetId": "it", "name": "it", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
			"rules": [{"ruleId": "r", "target": "true", "condition": "subject.permissionScope.domain CONTAINS ANY subject.g",
				"effect": "ALLOW", "tenantId": "a"}]}]}`)
	s, ok := r.Snapshot("a")
	if !ok {
		t.Fatal("no snapshot of tenant a")
	}
	if s.q.shared == nil {
		t.Fatal("the snapshot holds no prepared query of the shared passes")
	}
	for i, got := range namedSources(decide(t, r, readDoc(t, "a", "v", 2))) {
		if want := ReasonUnknown + ": subject.g"; got.Allowed || got.Reason != want {
			t.Errorf("item %d = %+v, want a denial for the reason %q", i, got, want)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("calls of subject.g = %d, want 1", got)
	}
}
