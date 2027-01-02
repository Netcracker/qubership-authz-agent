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
	"strings"
	"testing"

	"authz-agent/internal/regogen"
)

// writeUnder is a set that permits write only where the target of its policy
// holds, with the member iterate of the set where it is not empty.
func writeUnder(target, iterate string) string {
	s := strings.NewReplacer(`"s-a"`, `"s-write"`, `"policyId": "p", "target": "true"`, `"policyId": "pw", "target": `+quote(target),
		"operation == 'read'", "operation == 'write'").Replace(set("a", "true"))
	if iterate != "" {
		s = strings.Replace(s, `"policies":`, `"iterate": `+iterate+`, "policies":`, 1)
	}
	return s
}

func TestAReadThroughSubjectDeniedOverAFailedTargetIsDeniedOnEveryRoute(t *testing.T) {
	const declared = `{"tenantId": "a", "name": "subject.x", "pipType": "GENERAL", "url": "http://pip/x", "httpMethod": "GET"}`
	for _, tc := range []struct {
		name, pips string
		status     int
		value      string
		allowed    bool
		reason     string // of a denied check
		// filterReason is that of the filter, which names no source for a denial
		// that none leaves unknown
		filterReason string
	}{
		{"the PIP answers 500", declared, http.StatusInternalServerError, `[]`, false,
			`PIP resolution failed: subject.x; PIP "subject.x" answered 500; only 200 is read`,
			`PIP resolution failed: subject.x; PIP "subject.x" answered 500; only 200 is read`},
		{"the PIP is not declared", "", http.StatusOK, `["x"]`, false, "PIP resolution failed: subject.x",
			"PIP resolution failed: subject.x"},
		{"the PIP answers the value that permits the write", declared, http.StatusOK, `["x"]`, false, ReasonDenied, ""},
		{"the PIP answers another value", declared, http.StatusOK, `["y"]`, true, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &bulkSources{answer: func(string, string) (int, string) { return tc.status, tc.value }}
			r := bulkRegistry(t, src, 1, tc.pips, writeUnder("subject.x == 'x'", ""), set("a", "subject denied 'write' on resource"))
			item := bulkElement{`"doc"`, `"read"`, `{}`}
			want := Result{Allowed: tc.allowed, Reason: tc.reason}
			if got := decideAs(t, r, src, checkAlone(t, item)).results[0]; got != want {
				t.Errorf("check of read = %+v, want %+v", got, want)
			}
			for _, form := range bulkForms {
				if got := decideAs(t, r, src, form.parse(t, []bulkElement{item})).results[0]; got != want {
					t.Errorf("%s of read = %+v, want %+v", form.name, got, want)
				}
			}
			op, wantFilter := "read", regogen.FilterDeny
			if tc.allowed {
				wantFilter = regogen.FilterAllow
			}
			filter, err := r.Filter(t.Context(), FilterRequest{Subject: readDoc(t, "a", "", 0).Subject, ResourceType: "doc", Operation: &op})
			if err != nil {
				t.Fatalf("Filter(doc, read): %v", err)
			}
			if filter.Result != wantFilter || filter.Reason != tc.filterReason {
				t.Errorf("Filter(doc, read) = %s with the reason %q, want %s with %q", filter.Result, filter.Reason, wantFilter,
					tc.filterReason)
			}
		})
	}
}

// No value of subject.x equals the domains of both passes, so the write is
// denied whatever the PIP answers. The agent still reads the failed value in
// each pass on its own, as ADR-0098 R1 reads two comparisons of a condition.
func TestAReadThroughSubjectDeniedOverTwoPassesIsDeniedWhileTheirPIPFails(t *testing.T) {
	const scope = `{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "x"}]}]},
		{"scopeItems": [{"key": "domain", "values": [{"id": "y"}]}]}]}]}`
	pips := bulkPIPs + `, {"tenantId": "a", "name": "subject.x", "pipType": "GENERAL", "url": "http://pip/x", "httpMethod": "GET"}`
	write := writeUnder("subject.x == subject.permissionScope.domain",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`)
	for _, tc := range []struct {
		name   string
		status int
		value  string
		want   Result
	}{
		{"the PIP answers 500", http.StatusInternalServerError, `[]`,
			Result{Reason: `PIP resolution failed: subject.x; PIP "subject.x" answered 500; only 200 is read`}},
		{"the PIP answers the domain of one pass", http.StatusOK, `["x"]`, Result{Allowed: true}},
		{"the PIP answers the domain of no pass", http.StatusOK, `["z"]`, Result{Allowed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &bulkSources{answer: func(path, body string) (int, string) {
				switch {
				case path == "/x":
					return tc.status, tc.value
				case strings.HasPrefix(path, "/scope/"):
					return http.StatusOK, scope
				}
				return answerOfSource(path, body)
			}}
			r := checkOnlyRegistry(t, src, 1, pips, write, set("a", "subject denied 'write' on resource"))
			if got := decideAs(t, r, src, checkAlone(t, bulkElement{`"doc"`, `"read"`, `{}`})).results[0]; got != tc.want {
				t.Errorf("check of read = %+v, want %+v", got, tc.want)
			}
		})
	}
}
