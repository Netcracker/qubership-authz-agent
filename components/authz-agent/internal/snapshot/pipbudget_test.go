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
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/regobuiltins"
)

// denseBody is a JSON list of about n bytes of empty objects ending in "x"
// and name: a body whose decoded answer is many times its size, about 58
// MiB by the estimate of the agent for n of 1200 KiB.
func denseBody(n int, name string) string {
	return "[" + strings.Repeat("{},", (n-6)/3) + `"x","` + name + `"]`
}

// budgetPIPs declares the GENERAL PIPs subject.p1 to subject.p3 of tenant a,
// each at its own path of a server that answers each with its own body of
// about n bytes, so that no two calls share one decoded answer.
func budgetPIPs(t *testing.T, n int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(denseBody(n, strings.TrimPrefix(r.URL.Path, "/"))))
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
// item is denied with the reason that names that one PIP, instead of the
// agent holding them all. With two of the PIPs the same bulk stays within
// the budget and every item is allowed, and so is an item that reads all
// three PIPs with bodies forty times smaller.
func TestTheAnswersOfABulkRequestShareOneMemoryBudget(t *testing.T) {
	const all = "subject.p1 CONTAINS 'x' AND subject.p2 CONTAINS 'x' AND subject.p3 CONTAINS 'x'"
	for _, tc := range []struct {
		name, condition string
		size            int
		wantFailed      bool
	}{
		{"three answers past the budget", all, 1200 << 10, true},
		{"two answers within the budget", "subject.p1 CONTAINS 'x' AND subject.p2 CONTAINS 'x'", 1200 << 10, false},
		{"three small answers", all, 30 << 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log lockedWarnings
			h := &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }, Log: regobuiltins.NewPIPLog(&log)}
			r := New(Config{BulkWorkers: 4, HTTP: h}, tab(t), quiet{})
			load(t, r, budgetPIPs(t, tc.size), set("a", tc.condition))

			got := namedSources(decide(t, r, readDoc(t, "a", "y", 8)))

			if len(got) != 8 {
				t.Fatalf("got %d decisions for 8 items, want 8", len(got))
			}
			oneFailed := []string{ReasonUnknown + ": subject.p1", ReasonUnknown + ": subject.p2", ReasonUnknown + ": subject.p3"}
			for i, res := range got {
				switch {
				case tc.wantFailed && (res.Allowed || !slices.Contains(oneFailed, res.Reason) || res.Reason != got[0].Reason):
					t.Errorf("item %d of 8: %+v; want denied for one failed PIP, the one item 0 names: %q",
						i, res, got[0].Reason)
				case !tc.wantFailed && !res.Allowed:
					t.Errorf("item %d of 8: %+v; want allowed", i, res)
				}
			}
			tooBig := 0
			for _, w := range log.all() {
				if strings.Contains(w, "would take over 128 MiB of memory together") {
					tooBig++
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.wantFailed]; tooBig != want {
				t.Errorf("warnings of a call past the budget = %d, want %d; warnings:\n%s",
					tooBig, want, strings.Join(log.all(), "\n"))
			}
		})
	}
}
