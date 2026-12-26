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

package regogen

import (
	"fmt"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// The negation of a predicate follows its template: with the name 1,b==2,
// a==${subject.name} negates to a!=1,b==2 and a==1,b==2 to a!=1;b!=2.
func TestTwoDenyRulesOfOneIDAndTextAreBothSubtracted(t *testing.T) {
	policy := func(id, ruleID, predicate string) string {
		return fmt.Sprintf(`{"policyId": %q, "target": "true", "tenantId": "t1", "combiningAlgorithm": "DENY_OVERRIDES",
			"rules": [{"ruleId": %q, "target": "true", "effect": "DENY", "tenantId": "t1", "rsqlPredicate": %q}]}`,
			id, ruleID, predicate)
	}
	const template, plain = "a==${subject.name}", "a==1,b==2"
	const quotedTemplate, quotedPlain = `a=="${subject.name}"`, `a=="1",b=="2"`
	for _, tc := range []struct {
		name, firstID, first, second, value string
	}{
		{"a comma and a comparison in the value", "r", template, plain, "1,b==2"},
		{"a quote and a comparison in the value", "r", quotedTemplate, quotedPlain, `1",b=="2`},
		{"the literal text first", "r", plain, template, "1,b==2"},
		{"two rule IDs", "r0", template, plain, "1,b==2"},
		{"two texts", "r", template, plain, "7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := `{"policySetId": "s", "status": "ACTIVE", "tenantId": "t1", "target": "resourceType == 'doc'",
				"combiningAlgorithm": "PERMIT_UNLESS_DENY", "policies": [` + policy("p1", tc.firstID, tc.first) + ", " +
				policy("p2", "r", tc.second) + `]}`
			values := map[string]Resolved{specKey("subj", "name"): resolved(t, "VALUE", fmt.Sprintf("%q", tc.value))}
			text := filterOfRead(t, set, values).Text[policyir.DialectRSQL]
			admits, err := compileText(policyir.DialectRSQL, text)
			if err != nil {
				t.Fatalf("compileText(%q): %v", text, err)
			}
			for _, row := range []struct {
				values textRow
				want   bool
			}{
				{textRow{"a": "3", "b": "2"}, false},
				{textRow{"a": "3", "b": "4"}, true},
			} {
				if got := admits(row.values) == isTrue; got != row.want {
					t.Errorf("%s admits the row %v: %t, want %t", text, row.values, got, row.want)
				}
			}
		})
	}
}

func TestEachPassHasAPathOfItsOwnForAPredicateThatReadsNoPass(t *testing.T) {
	const entry = `{"predicate":"p","params":{}}`
	for passes, want := range map[int]string{
		2: `{"logic":{"op":"OR","apply":[{"path":"s_0_r"},{"path":"s_1_r"}]},"data":{"s_0_r":` + entry + `,"s_1_r":` + entry + `}}`,
		3: `{"logic":{"op":"OR","apply":[{"path":"s_0_r"},{"path":"s_1_r"},{"path":"s_2_r"}]},"data":{"s_0_r":` + entry +
			`,"s_1_r":` + entry + `,"s_2_r":` + entry + `}}`,
	} {
		_, fa := iterateAnswer(t, iteratePolicy("p", "true", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
			"tenantId": "t1", "condition": "subject.id == 'u'", "rsqlPredicate": "c==1",
			"customPredicate": {"predicate": "p", "params": {}}}`), passes)
		if got := jsonvalue.Encode(fa.Custom); got != want {
			t.Errorf("customFilterCondition over %d passes = %s, want %s", passes, got, want)
		}
	}
}
