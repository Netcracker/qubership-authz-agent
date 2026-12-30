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
	"net/http"
	"slices"
	"testing"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
	"authz-agent/internal/regogen/refusalcases"
)

// jsonPathTenant is tenant t with set and the PIP subject.g, which selects
// jsonPath from the answer body, and the log of its calls.
func jsonPathTenant(t *testing.T, jsonPath, body, set string) (*Registry, *lockedWarnings) {
	t.Helper()
	srv, _ := pipServer(t, http.StatusOK, body)
	var log lockedWarnings
	r := New(Config{HTTP: &regobuiltins.HTTP{Log: regobuiltins.NewPIPLog(&log),
		Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	sets, pips := documents(jsonPIPOf(srv.URL, jsonPath), set)
	if err := r.LoadSnapshots(t.Context(), sets, pips); err != nil {
		t.Fatalf("LoadSnapshots: %v", err)
	}
	return r, &log
}

// filterDocAs is the answer to a filter of doc in tenant t for the user u1 to read.
func filterDocAs(t *testing.T, r *Registry) regogen.FilterAnswer {
	t.Helper()
	op := "read"
	got, err := r.Filter(t.Context(), FilterRequest{Subject: readDocAs(t, "u1", "t", "x", 1).Subject, ResourceType: "doc", Operation: &op})
	if err != nil {
		t.Fatalf("Filter(doc, read): %v", err)
	}
	return got
}

func TestAPredicateWritesTheValuesAJSONPathOfSeveralPlacesSelects(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"several values", `{"a": [{"id": "u"}, {"id": "v"}, {"id": "u"}]}`, `id=in=("u", "v")`},
		{"one value", `{"a": [{"id": "u"}]}`, `id=in=("u")`},
		{"one number", `{"a": [{"id": 5}]}`, `id=in=("5")`},
		{"no value", `{"a": []}`, `id=in=(${subject.g})`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := jsonPathTenant(t, "$.a[*].id", tc.body, allowSet(`"rsqlPredicate": "id=in=(${subject.g})"`))
			got := filterDocAs(t, r)
			if text := got.Text[policyir.DialectRSQL]; got.Result != regogen.FilterCondition || text != tc.want {
				t.Errorf("Filter(doc, read) = %s %q, want %s %q", got.Result, text, regogen.FilterCondition, tc.want)
			}
		})
	}
}

func TestAnAnswerWhoseSelectionStopsAtTheWorkLimitFailsItsPIP(t *testing.T) {
	const wantReason = "PIP resolution failed: subject.g"
	const wantWarning = `PIP "subject.g" of tenant "t": its jsonPath selection stopped at the work limit, ` +
		"so the source fails for this decision request; the limit keeps the time of a selection linear in the size of the " +
		"answer, so select a member of the nested values, as $..children[*].id does, instead of the values that hold each " +
		"other, as $..children does, or make the source return only the values the policies read"
	warned := func(t *testing.T, log *lockedWarnings) {
		t.Helper()
		if got := log.all(); !slices.Equal(got, []string{wantWarning}) {
			t.Errorf("warnings = %q, want %q alone", got, wantWarning)
		}
	}
	t.Run("in a condition", func(t *testing.T) {
		r, log := jsonPathTenant(t, refusalcases.ClaimPath, refusalcases.Claims, set("t", "subject.g != 'x'"))
		got, err := r.Decide(t.Context(), readDocAs(t, "u1", "t", "x", 1))
		if err != nil {
			t.Fatalf("Decide: %v", err)
		}
		if want := []Result{{Reason: wantReason}}; !slices.Equal(got, want) {
			t.Errorf("Decide = %+v, want %+v", got, want)
		}
		warned(t, log)
	})
	t.Run("in a predicate", func(t *testing.T) {
		r, log := jsonPathTenant(t, refusalcases.ClaimPath, refusalcases.Claims, allowSet(`"rsqlPredicate": "id=in=(${subject.g})"`))
		if got := filterDocAs(t, r); got.Result != regogen.FilterDeny || got.Reason != wantReason {
			t.Errorf("Filter(doc, read) = %s with the reason %q, want %s with %q", got.Result, got.Reason, regogen.FilterDeny, wantReason)
		}
		warned(t, log)
	})
	t.Run("in a predicate below a target of an undeclared PIP", func(t *testing.T) {
		r, log := jsonPathTenant(t, refusalcases.ClaimPath, refusalcases.Claims, `{"policySetId": "s", "name": "s",
			"status": "ACTIVE", "tenantId": "t", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"policies": [{"policyId": "p", "target": "subject.other == 'x'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t", "rules": [{"ruleId": "allow", "target": "operation == 'read'", "effect": "ALLOW",
					"tenantId": "t", "rsqlPredicate": "id=in=(${subject.g})"}]}]}`)
		const wantReason = "PIP resolution failed: subject.g, subject.other"
		if got := filterDocAs(t, r); got.Result != regogen.FilterDeny || got.Reason != wantReason {
			t.Errorf("Filter(doc, read) = %s with the reason %q, want %s with %q", got.Result, got.Reason, regogen.FilterDeny, wantReason)
		}
		warned(t, log)
	})
}
