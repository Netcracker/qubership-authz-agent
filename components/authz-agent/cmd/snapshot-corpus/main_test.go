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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/regogen"
)

// The bundle records an answer by path alone, so a recorded path is answered
// whatever the method of the call.
func TestReplay_AnswersARecordedPathWhateverTheMethod(t *testing.T) {
	tr := &replay{}
	tr.paths.Store(&map[string][2]json.RawMessage{"/ent/u1": {json.RawMessage("200"), json.RawMessage(`"granted"`)}})
	for _, tc := range []struct{ method, path, want string }{
		{http.MethodGet, "/ent/u1", "200 granted"},
		{http.MethodPost, "/ent/u1", "200 granted"},
		{http.MethodGet, "/other", "200 null"},
	} {
		resp, err := tr.RoundTrip(httptest.NewRequest(tc.method, "http://pip"+tc.path, nil))
		if err != nil {
			t.Errorf("RoundTrip(%s %s): %v", tc.method, tc.path, err)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		if got := fmt.Sprintf("%d %s", resp.StatusCode, body); got != tc.want {
			t.Errorf("RoundTrip(%s %s) = %s, want %s", tc.method, tc.path, got, tc.want)
		}
	}
}

// set is a policy set of tenant that allows reading a doc where condition
// holds.
func set(tenant, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s", "status": "ACTIVE", "tenantId": %[1]q,
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": %[1]q, "rules": [{"ruleId": "r", "target": "operation == 'read'",
				"condition": %[2]q, "effect": "ALLOW", "tenantId": %[1]q}]}]}`, tenant, condition)
}

// read is a request of a user to read a doc whose member a is a, which the
// agent profile recorded as allowed or denied.
func read(id, a string, allowed bool) request {
	body := `{"type": "doc", "operation": "read", "resource": {"a": "` + a + `"}}`
	claims := `{"sub": "u1"}`
	return request{ID: id, Body: &body, Claims: &claims, Headers: map[string]string{"Authorization": "Bearer u"}, Agent: allowed}
}

// generalPIP is a GENERAL PIP subject.g of tenant, whose jsonPath is path.
func generalPIP(tenant, path string) string {
	return `{"tenantId": "` + tenant + `", "name": "subject.g", "pipType": "GENERAL", "type": "JSON",
		"url": "http://pip.invalid", "jsonPath": "` + path + `"}`
}

// run compares each request of a bundle whose module reads no GENERAL or
// FILTERED PIP and counts a disagreement as a mismatch, skips each request of
// a module that reads one, counts a bundle of a rejected tenant as rejected,
// and compares the requests of a tenant the export does not name, whatever
// other tenant of the export was rejected.
func TestRun_CountsEachRequestOnce(t *testing.T) {
	tab, err := regogen.DefaultTable()
	if err != nil {
		t.Fatal(err)
	}
	// $.a.concat('x') is a jsonPath the agent does not compile, so a tenant
	// that reads subject.g with it is rejected
	rejecting := `{"pips": [` + generalPIP("b", "$.a.concat('x')") + `]}`
	for _, tc := range []struct {
		name, tenant, policySets, pips string
		requests                       []request
		want                           string
	}{
		{"a module without a GENERAL PIP", "a", `{"policySets": [` + set("a", "resource.a == 'x'") + `]}`, `{"pips": []}`,
			[]request{read("allowed", "x", true), read("denied", "y", false), read("recorded as allowed", "y", true)},
			"compared 3 skipped 0 mismatch [recorded as allowed] errors 0 rejected false"},
		{"a module with a GENERAL PIP", "a", `{"policySets": [` + set("a", "subject.g == 'x'") + `]}`,
			`{"pips": [` + generalPIP("a", "$.g") + `]}`,
			[]request{read("one", "x", true), read("two", "y", false)},
			"compared 0 skipped 2 mismatch [] errors 0 rejected false"},
		{"a rejected tenant", "b", `{"policySets": [` + set("b", "subject.g == 'x'") + `]}`, rejecting,
			[]request{read("one", "x", false)},
			"compared 0 skipped 0 mismatch [] errors 0 rejected true"},
		{"a tenant the export does not name, beside a rejected tenant", "c",
			`{"policySets": [` + set("b", "subject.g == 'x'") + `]}`, rejecting,
			[]request{read("denied", "x", false), read("recorded as allowed", "x", true)},
			"compared 2 skipped 0 mismatch [recorded as allowed] errors 0 rejected false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := run(bundle{Key: "k", Tenant: tc.tenant, PolicySets: json.RawMessage(tc.policySets),
				PIPs: json.RawMessage(tc.pips), Requests: tc.requests}, tab, 1)
			var ids []string
			for _, m := range o.mismatch {
				ids = append(ids, m[:strings.Index(m, ":")])
			}
			got := fmt.Sprintf("compared %d skipped %d mismatch %v errors %d rejected %v",
				o.compared, o.skipped, ids, len(o.errors), o.rejected != "")
			if got != tc.want {
				t.Errorf("run = %s (errors %q, rejected %q), want %s", got, o.errors, o.rejected, tc.want)
			}
		})
	}
}

// runAll refuses a pool without a worker, which would never take a bundle.
func TestRunAll_RefusesFewerThanOneWorker(t *testing.T) {
	for _, workers := range []int{0, -1} {
		if _, err := runAll([]bundle{{Key: "k"}}, workers, func(bundle) outcome { return outcome{} }); err == nil ||
			!strings.Contains(err.Error(), "-workers") {
			t.Errorf("runAll with %d workers: error = %v, want one that names -workers", workers, err)
		}
	}
	results, err := runAll([]bundle{{Key: "a"}, {Key: "b"}}, 1, func(b bundle) outcome { return outcome{key: b.Key} })
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for o := range results {
		keys = append(keys, o.key)
	}
	if !slices.Equal(keys, []string{"a", "b"}) {
		t.Errorf("runAll with 1 worker = %v, want the outcomes of a and b", keys)
	}
}
