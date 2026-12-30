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

//go:build unix && complexity

package regogen

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// alternatingChain is a chain of depth nested sets whose algorithms
// alternate, starting from first: a PERMIT_OVERRIDES set does not deny the
// rows it allows, and its DENY_OVERRIDES parent intersects those two sets, so
// the expressions of each level hold those of the level below twice. Each
// level has an ALLOW and a DENY rule whose predicates end in pad.
func alternatingChain(depth int, first int, pad string) string {
	algs := [2]string{"PERMIT_OVERRIDES", "DENY_OVERRIDES"}
	var build func(i int) string
	build = func(i int) string {
		inner := ""
		if i+1 < depth {
			inner = `, "policySets": [` + build(i+1) + `]`
		}
		return fmt.Sprintf(`{"policySetId": "s%d", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": %q, "tenantId": "t1", "policies": [{"policyId": "p%d", "target": "true",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "rules": [
			{"ruleId": "a%d", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "a==%s%d"},
			{"ruleId": "d%d", "target": "true", "effect": "DENY", "tenantId": "t1", "rsqlPredicate": "b==%s%d"}]}]%s}`,
			i, algs[(i+first)%2], i, i, pad, i, i, pad, i, inner)
	}
	return build(0)
}

// The Go side of check/filter over sets nested depth deep whose algorithms
// alternate costs in proportion to the text it returns: the key of each
// expression is computed once, so the work follows the shared expressions
// rather than the tree they unfold to; before, each level doubled the work.
// The text itself grows geometrically with the levels, up to
// policyir.MaxSetDepth, as the shared expressions are written out whole;
// this test bounds the work for each of its bytes, not the text.
func TestTheFilterOfAlternatingNestedSetsCostsInProportionToItsText(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first int
		pad   string
	}{
		{"PERMIT_OVERRIDES first, short predicates", 0, ""},
		{"DENY_OVERRIDES first, short predicates", 1, ""},
		{"PERMIT_OVERRIDES first, predicates of a kilobyte", 0, strings.Repeat("x", 1000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var perByte []float64
			for depth := 2; depth <= policyir.MaxSetDepth; depth++ {
				m, st, req := nestedFilter(t, alternatingChain(depth, tc.first, tc.pad))
				var text int
				act := func() {
					fa, err := m.Filter(context.Background(), st, req)
					if err != nil {
						t.Fatalf("Filter: %v", err)
					}
					text = len(fa.Text[policyir.DialectRSQL])
				}
				act()
				c := measure(act, 3, true)
				perByte = append(perByte, float64(c.bytes)/float64(text))
				t.Logf("depth %d: %d bytes of text, %d bytes allocated, %.1f per byte of text, %v of CPU", depth, text,
					c.bytes, perByte[len(perByte)-1], c.time)
			}
			// the text itself grows with the depth; the work done for each of
			// its bytes stays within a fifth of what depth 4 needs, where it
			// grew by a fifth with each level before. Below depth 4 the fixed
			// cost of a request outweighs its text
			for i, b := range perByte[2:] {
				if b > 1.2*perByte[2] {
					t.Errorf("depth %d allocates %.1f bytes per byte of text, depth 4 %.1f: the work outgrows the text",
						i+4, b, perByte[2])
				}
			}
		})
	}
}

// nestedFilter generates the filter of the policy sets sets of tenant t1 and
// returns it with the statuses its module answers for a read of doc.
func nestedFilter(t *testing.T, sets string) (*Module, *Statuses, *Request) {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+sets+`]}`), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	m, err := GenerateFilter(exp.Trees["t1"], table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	req := &Request{Body: Body{Operation: "read", ResourceType: "doc"}, Roles: []jsonvalue.Value{"R"}}
	in, err := Project(m, *req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	rs, err := prepareFilter(t, m).Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	st, err := ReadStatuses(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatalf("ReadStatuses: %v", err)
	}
	return m, st, req
}
