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
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// A source has no value where the built-in function that reads it fails, since
// the agent asks OPA for no error of one. The test leaves the function out by
// writing another name for it into the module.
func TestANodeThatDeniesOverASourceWithoutAValueDeniesTheFilter(t *testing.T) {
	denies := func(set, policy, rule, condition string) string {
		return inappSet("s2", set, inappDO, inappPolicy("p2", policy, inappPUD, inappRule("r2", rule, condition, "DENY")))
	}
	for _, place := range []struct {
		name  string
		build func(c string) string
	}{
		{"the target of the set", func(c string) string { return denies(c, "true", "true", "true") }},
		{"the target of the policy", func(c string) string { return denies("true", c, "true", "true") }},
		{"the target of the rule", func(c string) string { return denies("true", "true", c, "true") }},
		{"the condition of the rule", func(c string) string { return denies("true", "true", "true", c) }},
		{"the target of the set above", func(c string) string {
			return inappNested(inappSet("s3", c, inappDO), denies("true", "true", "true", "true"))
		}},
		{"the target of an iterate", func(c string) string { return inappIterate(denies(c, "true", "true", "true")) }},
		{"the condition of a rule of an iterate", func(c string) string { return inappIterate(denies("true", "true", "true", c)) }},
	} {
		for _, tc := range []struct{ condition, want string }{
			{"resourceType == 'doc' AND subject.g == 'x'", FilterDeny},
			{"resourceType == 'doc' AND subject.g == subject.h", FilterDeny},
			{"resourceType == 'doc' AND subject.g IS SUBSET subject.h OR operation == 'pay'", FilterDeny},
			{"resourceType == 'zzz' AND subject.g == 'x'", FilterAllow},
		} {
			m := inappLoad(t, []string{inappNested(inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappPUD)), place.build(tc.condition))})
			m.status = withoutPIPRecords(t, m.filter)
			r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{}`)}}
			if got := m.answer(t, inappFilter, r).answers[0]; !strings.HasPrefix(got, "{Result:"+tc.want+" ") {
				t.Errorf("%s in %s: check/filter = %s, want %s", tc.condition, place.name, got, tc.want)
			}
		}
	}
}

// withoutPIPRecords prepares the module m of check/filter with a function
// without a value in place of nc.pip.record.
func withoutPIPRecords(t *testing.T, m *Module) rego.PreparedEvalQuery {
	t.Helper()
	text := strings.ReplaceAll(m.Text, PIPRecordDecl.Name+"(", "test.none(")
	if text == m.Text {
		t.Fatalf("the module does not call %s:\n%s", PIPRecordDecl.Name, text)
	}
	none := rego.FunctionDyn(&rego.Function{Name: "test.none", Decl: PIPRecordDecl.Decl},
		func(rego.BuiltinContext, []*ast.Term) (*ast.Term, error) { return nil, nil })
	q, err := rego.New(append([]func(*rego.Rego){rego.Query(FilterQuery(DefaultOptions().Package)),
		rego.Module("filter.rego", text), none}, Builtins()...)...).PrepareForEval(t.Context())
	if err != nil {
		t.Fatalf("PrepareForEval: %v", err)
	}
	return q
}
