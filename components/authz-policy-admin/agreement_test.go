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
	"net/http"
	"slices"
	"testing"

	"authz-agent/internal/policyir"
)

// knownConditionDisagreements maps a condition on which
// TestTheAdminRefusesAConditionWhereAccessControlOrTheAgentDoes finds the
// admin and access-control apart to the defect in one phrase. A fix of the
// defect removes the entry; an entry the admin no longer disagrees on fails
// the test.
var knownConditionDisagreements = map[string]string{
	`resource.x MATCH a\.b`: "the admin accepts an unquoted pattern with a character access-control refuses there",
	`resource.x MATCH a\w`:  "the admin accepts an unquoted pattern with a character access-control refuses there",
	`resource.x MATCH ^a$`:  "the admin accepts an unquoted pattern with a character access-control refuses there",
	`subject.permissionScope IS NOT EMPTY`: "the admin stores a condition that access-control stores too, " +
		"which the agent leaves out at load",
	`resource.x IN subject.permissionScope FILTERED 'READ'`: "the admin stores a condition that the agent leaves out at load",
}

// The admin refuses a simplified condition exactly where access-control 6.1.6
// refuses it or the agent leaves the policy out at load. The second half is
// decided here from the operands of the parsed condition, the way the
// export reader documents it, and not by the admin's own code.
func TestTheAdminRefusesAConditionWhereAccessControlOrTheAgentDoes(t *testing.T) {
	for _, tc := range []struct {
		condition string
		// accessControlRefuses is the answer of access-control 6.1.6: it
		// refuses an unquoted pattern with a backslash or a square bracket, a
		// quoted pattern, a quantifier it does not take, and a placeholder.
		accessControlRefuses bool
	}{
		{`resource.x MATCH abc`, false},
		{`resource.x NOT MATCH abc`, false},
		{`resource.y == 'v' AND resource.x MATCH abc`, false},
		{`resource.y == 'v' OR resource.x MATCH abc`, false},
		{`subject.id MATCH abc`, false},
		{`resource.x MATCH a*`, false},
		{`resource.x MATCH .*`, false},
		{`resource.x MATCH a)`, false},
		{`resource.x NOT MATCH a)`, false},
		{`resource.y == 'v' AND resource.x MATCH a)`, false},
		{`resource.y == 'v' OR resource.x MATCH a)`, false},
		{`subject.id MATCH a)`, false},
		{`resource.x MATCH (a`, false},
		{`resource.x MATCH a|b`, false},
		{`resource.x MATCH a?`, false},
		{`resource.x MATCH a\.b`, true},
		{`resource.x MATCH a\w`, true},
		{`resource.x MATCH a+`, true},
		{`resource.x MATCH ^a$`, true},
		{`resource.x MATCH a\h`, true},
		{`resource.x NOT MATCH a\h`, true},
		{`resource.y == 'v' AND resource.x MATCH a\h`, true},
		{`resource.y == 'v' OR resource.x MATCH a\h`, true},
		{`subject.id MATCH a\h`, true},
		{`resource.x MATCH (a)\1`, true},
		{`resource.x MATCH a\Z`, true},
		{`resource.x MATCH a\`, true},
		{`resource.x MATCH a[`, true},
		{`resource.x MATCH a\d+`, true},
		{`resource.x MATCH [a-z]+`, true},
		{`resource.x MATCH a{2}`, true},
		{`resource.x MATCH 'abc'`, true},
		{`resource.x MATCH 'a\h'`, true},
		{`subject.roles[0] == 'admin'`, false},
		{`resource.y == 'v' AND subject.roles[0] == 'admin'`, false},
		{`subject.permissionScope IS NOT EMPTY`, false},
		{`resource.x IN subject.permissionScope FILTERED 'READ'`, false},
		{`subject.permissionScope IS NOT EMPTY AND subject.roles[0] == 'admin'`, false},
		{`subject.permissionScope IS NOT EMPTY AND resource.x MATCH a)`, false},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			agentLeavesOut := agentLeavesOut(tc.condition)
			want := http.StatusOK
			if tc.accessControlRefuses || agentLeavesOut != "" {
				want = http.StatusBadRequest
			}
			cond, err := json.Marshal(tc.condition)
			if err != nil {
				t.Fatalf("marshal the condition: %v", err)
			}
			mux := newTestServer(t, t.TempDir())
			got := serve(mux, http.MethodPut, policiesPath+"PARITY",
				`[{"component":"PARITY","resourceType":"PARITY_DOC","operation":"READ","roles":["R"],"condition":`+
					string(cond)+`}]`, "")
			known, isKnown := knownConditionDisagreements[tc.condition]
			switch {
			case got.Code == http.StatusOK && want == http.StatusBadRequest && isKnown:
				t.Logf("known disagreement: %s", known)
			case got.Code != want:
				t.Errorf("PUT the condition %q: status %d, want %d; access-control refuses it: %v; "+
					"the agent leaves it out: %q; answer %s",
					tc.condition, got.Code, want, tc.accessControlRefuses, agentLeavesOut, got.Body)
			case isKnown:
				t.Errorf("PUT the condition %q: status %d as wanted; remove its entry %q from "+
					"knownConditionDisagreements", tc.condition, got.Code, known)
			}
		})
	}
}

// agentLeavesOut returns why the export reader leaves out a simplified
// policy of the condition text, or "": the text does not parse, or holds a
// [policyir.RefusedSubject] operand or a MATCH or NOT MATCH pattern that
// [policyir.Pattern.Anchored] refuses.
func agentLeavesOut(text string) string {
	c, err := policyir.ParseCondition(text, policyir.PlaceSimplified, "")
	if err != nil {
		return "does not parse: " + err.Error()
	}
	for _, d := range c.Disjuncts {
		for _, a := range d {
			cmp, ok := a.(policyir.Compare)
			if !ok {
				continue
			}
			for _, o := range []policyir.Operand{cmp.Left, cmp.Right} {
				if r, ok := o.(policyir.RefusedSubject); ok {
					return r.Reason()
				}
			}
			if p, ok := cmp.Right.(policyir.Pattern); ok {
				if _, err := p.Anchored(); err != nil {
					return "pattern: " + err.Error()
				}
			}
		}
	}
	return ""
}

// The admin refuses a GENERAL PIP whose url references a subject attribute
// exactly where access-control 6.1.6 does: a url references only
// ${subject.id}, and only where no PIP of that name is declared in the tenant
// or in the same upload. Every upload it accepts loads in the agent whole.
func TestTheAdminRefusesAPIPURLReferenceWhereAccessControlDoes(t *testing.T) {
	const tokenID = `{"name":"subject.id","pipType":"TOKEN","claim":"sub"}`
	for _, tc := range []struct {
		name string
		// earlier is an upload to another domain of the tenant before body,
		// or "" for none.
		earlier, body string
		want          int
	}{
		{"no reference", "", `[{"name":"subject.g","url":"http://x/a"}]`, http.StatusOK},
		{"subject.id", "", `[{"name":"subject.g","url":"http://x/${subject.id}"}]`, http.StatusOK},
		{"subject.id twice", "", `[{"name":"subject.g","url":"http://x/${subject.id}/${subject.id}"}]`, http.StatusOK},
		{"subject.id in the query", "", `[{"name":"subject.g","url":"http://x/a?u=${subject.id}"}]`, http.StatusOK},
		{"subject.id beside an unrelated declaration", "",
			`[{"name":"subject.t","pipType":"TOKEN","claim":"t"},{"name":"subject.g","url":"http://x/${subject.id}"}]`,
			http.StatusOK},
		{"subject.id declared before it in the upload", "",
			`[` + tokenID + `,{"name":"subject.g","url":"http://x/${subject.id}"}]`, http.StatusBadRequest},
		{"subject.id declared after it in the upload", "",
			`[{"name":"subject.g","url":"http://x/${subject.id}"},` + tokenID + `]`, http.StatusBadRequest},
		{"subject.id declared as a HEADER PIP", "",
			`[{"name":"subject.id","pipType":"HEADER","header":"X-A"},{"name":"subject.g","url":"http://x/${subject.id}"}]`,
			http.StatusBadRequest},
		{"subject.id declared as a GENERAL PIP", "",
			`[{"name":"subject.id","url":"http://y"},{"name":"subject.g","url":"http://x/${subject.id}"}]`,
			http.StatusBadRequest},
		{"subject.id declared in another domain", `[` + tokenID + `]`,
			`[{"name":"subject.g","url":"http://x/${subject.id}"}]`, http.StatusBadRequest},
		{"a declared PIP", "",
			`[{"name":"subject.t","pipType":"TOKEN","claim":"t"},{"name":"subject.g","url":"http://x/${subject.t}"}]`,
			http.StatusBadRequest},
		{"an undeclared attribute", "", `[{"name":"subject.g","url":"http://x/${subject.t}"}]`, http.StatusBadRequest},
		{"subject.name", "", `[{"name":"subject.g","url":"http://x/${subject.name}"}]`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := newTestServer(t, t.TempDir())
			if tc.earlier != "" {
				do(t, mux, http.MethodPut, pipsPath+"PARITY_OTHER", tc.earlier, http.StatusOK)
			}
			got := serve(mux, http.MethodPut, pipsPath+"PARITY", tc.body, "")
			if got.Code != tc.want {
				t.Fatalf("PUT %s: status %d, want %d; answer %s", tc.body, got.Code, tc.want, got.Body)
			}
			if got.Code != http.StatusOK {
				return
			}
			exp, err := policyir.FromRegular([]byte(`{"policySets": []}`),
				serve(mux, http.MethodGet, "/access/v3/config/pips", "", "").Body.Bytes())
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			if len(exp.Failed) != 0 || len(exp.Dropped) != 0 || len(exp.Orphans) != 0 {
				t.Errorf("the agent fails %v, drops %v, orphans %v of the accepted %s; want it whole",
					exp.Failed, exp.Dropped, exp.Orphans, tc.body)
			}
			var uploaded []struct{ Name string }
			if err := json.Unmarshal([]byte(tc.body), &uploaded); err != nil {
				t.Fatalf("decode the upload: %v", err)
			}
			var wantNames, gotNames []string
			for _, p := range uploaded {
				wantNames = append(wantNames, p.Name)
			}
			if tree := exp.Trees[defaultTenant]; tree != nil {
				for _, p := range tree.PIPs {
					gotNames = append(gotNames, p.Name)
				}
			}
			slices.Sort(wantNames)
			slices.Sort(gotNames)
			if !slices.Equal(gotNames, wantNames) {
				t.Errorf("the agent reads the PIPs %q of the accepted %s, want %q", gotNames, tc.body, wantNames)
			}
		})
	}
}
