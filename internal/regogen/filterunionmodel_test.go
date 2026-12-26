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
	"math/rand/v2"
	"slices"
	"testing"

	"authz-agent/internal/policyir"
)

// unionAtoms is the number of atoms a row of the union model assigns; row r
// holds atom i where bit i of r is set.
const unionAtoms = 3

// atomLeaf is the predicate that holds on the rows that hold atom i.
func atomLeaf(i int) *fexpr {
	name := fmt.Sprintf("a%d", i)
	return textLeaf(name, policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{policyir.DialectRSQL: name + "==1"})})
}

// textLeaf is the predicate p of the rule key.
func textLeaf(key string, p policyir.Predicates) *fexpr {
	return (&substituter{m: &Module{}, req: &Request{}}).term(templates{}.of(p), key, -1)
}

func templatesOf(texts map[policyir.Dialect]string) map[policyir.Dialect]policyir.PredicateTemplate {
	out := map[policyir.Dialect]policyir.PredicateTemplate{}
	for d, text := range texts {
		out[d] = policyir.NewPredicateTemplate(text)
	}
	return out
}

// holds evaluates x on row r.
func holds(t *testing.T, x *fexpr, r int) bool {
	switch x.kind {
	case "leaf":
		var i int
		if _, err := fmt.Sscanf(x.term.key, "a%d", &i); err != nil {
			t.Fatalf("leaf %q: %v", x.term.key, err)
		}
		return r&(1<<i) != 0
	case "not":
		return !holds(t, x.parts[0], r)
	case "and":
		for _, p := range x.parts {
			if !holds(t, p, r) {
				return false
			}
		}
		return true
	case "or", "grp":
		for _, p := range x.parts {
			if holds(t, p, r) {
				return true
			}
		}
		return false
	}
	t.Fatalf("unknown kind %q", x.kind)
	return false
}

// member reports whether row r is in x.
func member(t *testing.T, x rows, r int) bool {
	return x.kind == rowsAll || slices.ContainsFunc(x.groups, func(g *fexpr) bool { return holds(t, g, r) })
}

// combine gives, row by row, the allowed rows of ADR-0099 R2 and the rows out
// of its denied ones, where the pairs of the children are exact.
func TestCombineMatchesTheTableOfTheAlgorithmsOnEveryRow(t *testing.T) {
	pool := []*fexpr{atomLeaf(0), atomLeaf(1), atomLeaf(2)}
	pool = append(pool, negations(pool)...)
	pool = append(pool, andOf([]*fexpr{pool[0], pool[1]}), anyOf([]*fexpr{pool[1], pool[5]}))
	set := func(rng *rand.Rand) rows {
		switch rng.IntN(5) {
		case 0:
			return none
		case 1:
			return allRows
		}
		return unionRows(rows{kind: rowsSome, groups: []*fexpr{pool[rng.IntN(len(pool))], pool[rng.IntN(len(pool))]}})
	}
	for seed := range uint64(20000) {
		rng := rand.New(rand.NewPCG(seed, 1))
		kids := make([]pair, 1+rng.IntN(4))
		for i := range kids {
			kids[i] = pair{set(rng), set(rng)}
		}
		for alg, want := range map[policyir.Algorithm]func(a, d bool) (bool, bool){
			policyir.AlgorithmDenyOverrides:    func(a, d bool) (bool, bool) { return a && !d, d },
			policyir.AlgorithmPermitOverrides:  func(a, d bool) (bool, bool) { return a, d && !a },
			policyir.AlgorithmDenyUnlessPermit: func(a, _ bool) (bool, bool) { return a, !a },
			policyir.AlgorithmPermitUnlessDeny: func(_, d bool) (bool, bool) { return !d, d },
		} {
			got := (&filterEval{}).combine(alg, kids)
			for r := range 1 << unionAtoms {
				a, d := false, false
				for _, k := range kids {
					a, d = a || member(t, k.a, r), d || !member(t, k.n, r)
				}
				wantA, wantD := want(a, d)
				if gotA, gotD := member(t, got.a, r), !member(t, got.n, r); gotA != wantA || gotD != wantD {
					t.Fatalf("seed %d, %s, row %03b: allowed %t, denied %t, want %t, %t", seed, alg, r, gotA, gotD, wantA, wantD)
				}
			}
		}
	}
}

func TestAnANDWritesTheAllowedRowsBeforeTheNegationsOfTheSiblings(t *testing.T) {
	x, y, z := atomLeaf(0), atomLeaf(1), atomLeaf(2)
	allows := func(g *fexpr) pair {
		a := rows{kind: rowsSome, groups: []*fexpr{g}}
		return pair{a: a, n: allRows}
	}
	denies := func(g *fexpr) pair { return pair{n: rows{kind: rowsSome, groups: negations([]*fexpr{g})}} }
	e := &filterEval{}
	for _, tc := range []struct {
		name   string
		nested pair
		want   string
	}{
		{"a nested set that allows rows",
			e.combine(policyir.AlgorithmDenyOverrides, []pair{denies(y),
				e.combine(policyir.AlgorithmDenyUnlessPermit, []pair{allows(x)})}), "(a0==1);a1!=1;a2!=1"},
		{"a nested set that only denies rows",
			e.combine(policyir.AlgorithmDenyOverrides, []pair{denies(x), denies(y)}), "a2!=1;a0!=1;a1!=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := e.combine(policyir.AlgorithmPermitUnlessDeny, []pair{denies(z), tc.nested}).a
			if text := filterAnswer(got).Text[policyir.DialectRSQL]; text != tc.want {
				t.Errorf("rsql = %q, want %q", text, tc.want)
			}
		})
	}
}

func TestAnOperandThatAnotherOperandAbsorbsIsNotWritten(t *testing.T) {
	x, y, z := atomLeaf(0), atomLeaf(1), atomLeaf(2)
	for _, tc := range []struct {
		name string
		expr *fexpr
		want string
	}{
		{"x and (x or y)", andOf([]*fexpr{x, anyOf([]*fexpr{x, y})}), "a0==1"},
		{"x and (y or z)", andOf([]*fexpr{x, anyOf([]*fexpr{y, z})}), "a0==1;(a1==1,a2==1)"},
		{"x or (x and y)", anyOf([]*fexpr{x, andOf([]*fexpr{x, y})}), "a0==1"},
		{"x or (y and z)", anyOf([]*fexpr{x, andOf([]*fexpr{y, z})}), "a0==1,(a1==1;a2==1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterAnswer(rows{kind: rowsSome, groups: []*fexpr{tc.expr}}).Text[policyir.DialectRSQL]
			if got != tc.want {
				t.Errorf("rsql = %q, want %q", got, tc.want)
			}
		})
	}
}
