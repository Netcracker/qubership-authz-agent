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
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

// decideOverSource returns whether read is allowed on the doc row where
// condition holds, and how often the decision called subject.g, whose answer
// is answer.
func decideOverSource(t *testing.T, condition, answer, row string) (allowed bool, calls int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	load(t, r, `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "`+srv.URL+`", "httpMethod": "GET"}`,
		set("a", condition))
	req := readDoc(t, "a", "", 0)
	req.Items = []regogen.Body{{Operation: "read", ResourceType: "doc", Resource: mustObject(t, row), HasResource: true}}
	allowed = decide(t, r, req)[0].Allowed
	return allowed, n.Load()
}

func TestAFalseComparisonOverTheResourceStopsTheCallOfASource(t *testing.T) {
	for _, tc := range []struct{ name, condition string }{
		{"a path after the source", "subject.g == 'y' AND resource.a[0] == 'x'"},
		{"a path before the source", "resource.a[0] == 'x' AND subject.g == 'y'"},
		{"a path in each operand of OR, after the source",
			"subject.g == 'y' AND resource.a[0] == 'x' OR subject.g == 'z' AND resource.a[0] == 'w'"},
		{"a path in each operand of OR, before the source",
			"resource.a[0] == 'x' AND subject.g == 'y' OR resource.a[0] == 'w' AND subject.g == 'z'"},
		{"a path that the source is compared with", "subject.g == resource.a[0] AND resource.a[0] == 'x'"},
		{"an attribute after the source", "subject.g == 'y' AND resource.b == 'x'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowed, calls := decideOverSource(t, tc.condition, `["y"]`, `{"a": ["zzz"], "b": "bb"}`)
			if allowed || calls != 0 {
				t.Errorf("%s: allowed = %v after %d calls of subject.g, want false after 0", tc.condition, allowed, calls)
			}
		})
	}
}

func TestAComparisonOverTheResourceThatHoldsLeavesTheDecisionToTheSource(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		want         bool
	}{{"the source matches", `["y"]`, true}, {"the source does not match", `["n"]`, false}} {
		t.Run(tc.name, func(t *testing.T) {
			allowed, calls := decideOverSource(t, "subject.g == 'y' AND resource.a[0] == 'x'", tc.answer, `{"a": ["x"], "b": "bb"}`)
			if allowed != tc.want || calls != 1 {
				t.Errorf("subject.g = %s: allowed = %v after %d calls, want %v after 1", tc.answer, allowed, calls, tc.want)
			}
		})
	}
}
