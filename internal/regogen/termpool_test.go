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

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen/spectables"
)

func TestTheFieldsOfARecordHoldEachTextInOneTerm(t *testing.T) {
	// Ref{} reads every field, so each element is in every index of the
	// record. The string "5" gives its scalar deep a text; the object's
	// deep is exact and has none. With 600 elements the
	// ids of eq_ids and subset_ids exceed 512, the largest integer OPA
	// interns itself, so only the pool can share them. The number 7 has one
	// deep in element_alts and eq_alts, as a scalar and exactly, so both
	// fields hold it in one term; alpha has two deeps there, folded and
	// exact, and the fields hold two terms.
	obj := jsonvalue.NewObject()
	obj.Set("a", "5")
	v := []jsonvalue.Value{"alpha", "beta", jsonvalue.Number("7"), "5", obj}
	for i := range 600 {
		v = append(v, fmt.Sprintf("s%03d", i))
	}
	rec := sourceRecord(&Ref{}, Resolved{State: spectables.StateValue, Value: v, PIPList: true}, func() {}, func(refusal) {})
	for _, tc := range []struct {
		name   string
		fields func() map[string]*ast.Term
	}{
		{"term", func() map[string]*ast.Term {
			m := map[string]*ast.Term{}
			rec.term().Value.(ast.Object).Foreach(func(k, v *ast.Term) { m[string(k.Value.(ast.String))] = v })
			return m
		}},
		{"fields", func() map[string]*ast.Term {
			m := map[string]*ast.Term{}
			rec.fields(0, func(f string, v *ast.Term) { m[f] = v })
			return m
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := tc.fields()
			held := map[string]map[*ast.Term]bool{}
			for _, root := range fields {
				ast.WalkTerms(root, func(x *ast.Term) bool {
					switch x.Value.(type) {
					case ast.String, ast.Number:
						k := x.Value.String()
						if held[k] == nil {
							held[k] = map[*ast.Term]bool{}
						}
						held[k][x] = true
					}
					return false
				})
			}
			if _, ok := held[`"t:\"alpha\""`]; !ok {
				t.Fatalf("no term holds the shape of alpha; texts held: %v", textsOf(held))
			}
			shared := 0
			for text, ts := range held {
				if len(ts) > 1 {
					shared++
					if shared <= 5 {
						t.Errorf("%s is held by %d terms, want 1", text, len(ts))
					}
				}
			}
			if shared > 5 {
				t.Errorf("%d texts in all are held by more than one term", shared)
			}
			alt := fields[fieldElementAlts].Value.(*ast.Array).Elem(2).Value.(*ast.Array).Elem(0)
			if eq := fields[fieldEqAlts].Value.(*ast.Array).Elem(2); alt != eq {
				t.Errorf("the deep of 7 in element_alts is %v at %p, in eq_alts %v at %p, want one term", alt, alt, eq, eq)
			}
		})
	}
}

func textsOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestThePoolSharesADeepWithANumericSpelling(t *testing.T) {
	p := newTermPool()
	decimal := deepOf("1.0", inputNumberValue)
	a, b := p.deep(decimal), p.deep(deepOf("1.0", inputNumberValue))
	if a != b {
		t.Errorf("the deep of \"1.0\" occupies terms %p and %p, want one", a, b)
	}
	for _, value := range []jsonvalue.Value{"1.00", jsonvalue.Number("1")} {
		if other := p.deep(deepOf(value, inputNumberValue)); other == a {
			t.Errorf("the deep of %s shares a term with \"1.0\", want separate terms", jsonvalue.Encode(value))
		}
	}
}
