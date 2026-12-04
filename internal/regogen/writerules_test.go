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

	"authz-agent/internal/policyir"
)

// A function of the pass whose body always holds is written as name(_), one
// rule: an iterate over a policy whose one ALLOW rule applies with no
// condition gives such a function in the module of check/resource and of the
// decision. The head name(_)(_) would parse as the function and a second rule
// named _. No module of the same tree with a DENY rule, and no module of
// check/filter, has a rule named _ either.
func TestAFunctionOfThePassThatAlwaysHoldsHasOneHead(t *testing.T) {
	for _, effect := range []string{"ALLOW", "DENY"} {
		t.Run(effect, func(t *testing.T) {
			policy := `{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
				"rules": [{"ruleId": "r", "target": "true", "effect": "` + effect + `", "tenantId": "t1"}]}`
			set := railSet("it", "resourceType == 'doc'", "DENY_UNLESS_PERMIT",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{policy})
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+set+`]}`), []byte(`{"pips": []}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			opt := DefaultOptions()
			opt.Decision = true
			m, err := Generate(exp.Trees["t1"], table(t), opt)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			f, err := GenerateFilter(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("GenerateFilter: %v", err)
			}
			for name, text := range map[string]string{"check": m.Text, "decision": m.DecisionText, "filter": f.Text} {
				if effect == "ALLOW" && name != "filter" && !strings.Contains(text, "(_) := true") {
					t.Errorf("%s: no function of the pass that always holds:\n%s", name, text)
				}
				mod, err := ast.ParseModule(name+".rego", text)
				if err != nil {
					t.Fatalf("%s: ParseModule: %v\n%s", name, err, text)
				}
				for _, r := range mod.Rules {
					if h := r.Head.Ref().String(); h == "_" {
						t.Errorf("%s: rule %s at %s, want none named _", name, h, r.Location)
					}
				}
				if strings.Contains(text, ")(_)") {
					t.Errorf("%s: a head ends in )(_):\n%s", name, text)
				}
			}
		})
	}
}
