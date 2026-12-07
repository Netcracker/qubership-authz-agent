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
	"strings"
	"testing"

	"authz-agent/internal/regobuiltins"
)

// denseBody is a JSON list of n bytes of empty lists ending in "x": a body
// whose decoded answer is many times its size, about 54 MiB by the
// estimate of the agent for n of 3 MiB.
func denseBody(n int) string {
	return "[" + strings.Repeat("[],", (n-6)/3) + `"x"]`
}

// budgetPIPs declares the GENERAL PIPs subject.p1 to subject.p3 of tenant a,
// each at its own path of a server that answers each with body.
func budgetPIPs(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	var pips []string
	for _, name := range []string{"p1", "p2", "p3"} {
		pips = append(pips, `{"tenantId": "a", "name": "subject.`+name+`", "pipType": "GENERAL", "url": "`+
			srv.URL+"/"+name+`", "httpMethod": "GET"}`)
	}
	return strings.Join(pips, ",")
}

// The answers of the PIPs that the items of one bulk request read share the
// memory budget of the request: of three answers that would together take
// over 128 MiB, the call read last fails its PIP with too_big, and every
// item that rests on it is denied with the reason that names that PIP,
// instead of the agent holding them all. With two of the PIPs the same bulk
// stays within the budget and every item is allowed, and so is an item that
// reads all three PIPs with bodies a hundred times smaller.
func TestTheAnswersOfABulkRequestShareOneMemoryBudget(t *testing.T) {
	big := denseBody(3 << 20)
	for _, tc := range []struct {
		name, body, condition string
		wantFailed            bool
	}{
		{"three answers past the budget", big,
			"subject.p1 CONTAINS 'x' AND subject.p2 CONTAINS 'x' AND subject.p3 CONTAINS 'x'", true},
		{"two answers within the budget", big, "subject.p1 CONTAINS 'x' AND subject.p2 CONTAINS 'x'", false},
		{"three small answers", denseBody(30 << 10),
			"subject.p1 CONTAINS 'x' AND subject.p2 CONTAINS 'x' AND subject.p3 CONTAINS 'x'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{BulkWorkers: 4, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}},
				tab(t), quiet{})
			load(t, r, budgetPIPs(t, tc.body), set("a", tc.condition))

			got := namedSources(decide(t, r, readDoc(t, "a", "y", 8)))

			for i, res := range got {
				failed := !res.Allowed && strings.HasPrefix(res.Reason, ReasonUnknown+": subject.p")
				if failed != tc.wantFailed || !failed && !res.Allowed {
					t.Errorf("item %d of 8: %+v; want allowed %t, or denied for a failed PIP %t",
						i, res, !tc.wantFailed, tc.wantFailed)
				}
			}
			if tc.wantFailed && len(got) > 0 {
				for i, res := range got[1:] {
					if res.Reason != got[0].Reason {
						t.Errorf("item %d of 8 is denied for %q, item 0 for %q; want the one PIP that failed",
							i+1, res.Reason, got[0].Reason)
					}
				}
			}
		})
	}
}
