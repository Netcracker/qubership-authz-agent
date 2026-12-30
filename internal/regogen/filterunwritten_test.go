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
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

var filterAlgorithms = []string{"DENY_OVERRIDES", "PERMIT_OVERRIDES", "DENY_UNLESS_PERMIT", "PERMIT_UNLESS_DENY"}

// unwrittenTree is a set of resource type doc over a nested set over policy
// p0, which holds rule bad, whose predicate no source renders, and a sibling
// that allows or denies every row: rule r1 in p0, or policy p1 in the
// nested set. unknown names the node whose target reads the resource.
type unwrittenTree struct {
	rootAlg, setAlg, policyAlg string
	unknown                    string // "", "set", "policy", or "rule"
	effect                     string
	sibling                    string // "", "ALLOW rule", "DENY rule", "ALLOW policy", "DENY policy"
	siblingFirst               bool
}

func (u unwrittenTree) String() string {
	at := "no unknown target"
	if u.unknown != "" {
		at = "an unknown " + u.unknown + " target"
	}
	sib := "no sibling"
	if u.sibling != "" {
		order := "after"
		if u.siblingFirst {
			order = "before"
		}
		sib = "an " + u.sibling + " that applies to every row " + order + " it"
	}
	return fmt.Sprintf("%s set over %s set over %s policy, %s rule under %s, %s", u.rootAlg, u.setAlg, u.policyAlg,
		u.effect, at, sib)
}

func (u unwrittenTree) tree() *genTree {
	target := func(node string) string {
		if u.unknown == node {
			return "resource.d == 'y'"
		}
		return "true"
	}
	rules := []*genRule{{id: "bad", target: target("rule"), effect: u.effect, pred: &diffBad}}
	effect, kind, _ := strings.Cut(u.sibling, " ")
	sibling := &genRule{id: "r1", target: "true", effect: effect}
	if kind == "rule" {
		rules = withSibling(rules, sibling, u.siblingFirst)
	}
	policies := []*genPolicy{{id: "p0", target: target("policy"), alg: u.policyAlg, rules: rules}}
	if kind == "policy" {
		policies = withSibling(policies, &genPolicy{id: "p1", target: "true", alg: u.policyAlg,
			rules: []*genRule{sibling}}, u.siblingFirst)
	}
	return &genTree{sets: []*genSet{{id: "s", target: "resourceType == 'doc'", alg: u.rootAlg,
		nested: []*genSet{{id: "n", target: target("set"), alg: u.setAlg, policies: policies}}}}}
}

// withSibling is xs with x before or after them.
func withSibling[T any](xs []T, x T, first bool) []T {
	if first {
		return append([]T{x}, xs...)
	}
	return append(xs, x)
}

// withPredicateRead is tr with the predicate of rule bad read as the
// condition cond on every row.
func withPredicateRead(tr *genTree, cond string) *genTree {
	c := tr.clone()
	c.eachSet(func(s *genSet) {
		for _, p := range s.policies {
			for _, r := range p.rules {
				if r.pred == &diffBad {
					r.cond, r.pred = genAtom(cond), nil
				}
			}
		}
	})
	return c
}

// A predicate the filter cannot write is unknown on every row, so check/filter
// admits only rows that check/resource allows whatever the predicate holds:
// with it read as true and as false (ADR-0099 R1). Where no target on the
// rule's path reads the resource, the answer is DENY (R6). Where one does, R9
// gives the rule its rows and the algorithms combine them with the siblings':
// a tree that check/resource allows on every row in both readings answers
// ALLOW.
func TestAnUnwritablePredicateUnderAnUnknownTargetIsCombinedWithItsSiblings(t *testing.T) {
	subject := newDiffSubject(t, "x", "x", "x")
	var cases []unwrittenTree
	for _, rootAlg := range []string{"DENY_UNLESS_PERMIT", "PERMIT_UNLESS_DENY"} {
		for _, setAlg := range filterAlgorithms {
			for _, policyAlg := range filterAlgorithms {
				for _, unknown := range []string{"", "set", "policy", "rule"} {
					for _, effect := range []string{"ALLOW", "DENY"} {
						for _, sibling := range []string{"", "ALLOW rule", "DENY rule", "ALLOW policy", "DENY policy"} {
							for _, first := range []bool{false, true} {
								if sibling == "" && first {
									continue
								}
								cases = append(cases, unwrittenTree{rootAlg, setAlg, policyAlg, unknown, effect, sibling, first})
							}
						}
					}
				}
			}
		}
	}
	batchIdx := 0
	for chunk := range slices.Chunk(cases, 64) {
		batch := chunk
		name := fmt.Sprintf("batch-%d", batchIdx)
		batchIdx++
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkUnwrittenBatch(t, batch, subject)
		})
	}
}

func checkUnwrittenBatch(t *testing.T, batch []unwrittenTree, s diffSubject) {
	combined := &genTree{}
	for i, u := range batch {
		tr := u.tree()
		prefix := fmt.Sprintf("u%d_", i)
		tr.eachSet(func(st *genSet) {
			st.id = prefix + st.id
			for _, p := range st.policies {
				p.id = prefix + p.id
				for _, r := range p.rules {
					r.id = prefix + r.id
				}
			}
		})
		tr.sets[0].target = fmt.Sprintf("resourceType == 'doc' AND operation == 'op%d'", i)
		combined.sets = append(combined.sets, tr.sets[0])
	}
	tree, err := combined.export()
	if err != nil {
		t.Fatalf("export: %v\n%s", err, combined.policySets())
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v\n%s", err, combined.policySets())
	}
	fq := prepareFilter(t, m)
	checkPairs := make([]diffCheck, 0, 2)
	for _, cond := range []string{"true", "false"} {
		checks, ok := checksOf(t, withPredicateRead(combined, cond), nil)
		if !ok {
			t.Fatalf("Generate refused the batch with the predicate read as %s", cond)
		}
		checkPairs = append(checkPairs, checks[0])
	}
	// u.tree() reads only resource.d, so check/resource depends only on d ("y", "z", or "").
	var dRows []diffRow
	dIdx := map[string]int{}
	rowToD := make([]int, len(diffRows))
	for ri, r := range diffRows {
		d := r.cols["d"]
		idx, ok := dIdx[d]
		if !ok {
			idx = len(dRows)
			dIdx[d] = idx
			dRows = append(dRows, r)
		}
		rowToD[ri] = idx
	}
	for i, u := range batch {
		op := fmt.Sprintf("op%d", i)
		fa := evalFilter(t, m, fq, Request{Body: Body{Operation: op, ResourceType: "doc"},
			Values: s.values, Roles: s.mmSubject.roles})
		// allowed[ri] holds whether check/resource allows row ri whatever the
		// predicate holds
		allowedD := make([]bool, len(dRows))
		for di := range allowedD {
			allowedD[di] = true
		}
		for _, chk := range checkPairs {
			for di, r := range dRows {
				allowedD[di] = allowedD[di] && chk.allowsTo(t, op, s, r)
			}
		}
		allowed := make([]bool, len(diffRows))
		all := true
		for ri := range diffRows {
			allowed[ri] = allowedD[rowToD[ri]]
			all = all && allowed[ri]
		}
		for _, d := range filterDialects {
			f, ok, err := answerFormula(fa, d)
			if err != nil {
				t.Fatalf("%s: check/filter(%s) = %s: %v", u, op, filterText(fa, d), err)
			}
			if !ok {
				continue
			}
			admits, err := compileFormula(f, func(a string) (rowPredicate, error) { return compileAtom(d, a) })
			if err != nil {
				t.Fatalf("%s: check/filter(%s) = %s: %v", u, op, filterText(fa, d), err)
			}
			for ri, r := range diffRows {
				if admits(r.text()) == isTrue && !allowed[ri] {
					t.Errorf("%s: check/filter(%s) = %s admits %s in %s, which check/resource(%s) denies with the "+
						"predicate read as true or as false", u, op, filterText(fa, d), r.name, d, op)
				}
			}
		}
		switch {
		case u.unknown == "" && fa.Result != FilterDeny:
			t.Errorf("%s: check/filter(%s) = %s, want %s: no target above the predicate is unknown (ADR-0099 R6)",
				u, op, filterText(fa, policyir.DialectRSQL), FilterDeny)
		case u.unknown != "" && all && fa.Result != FilterAllow:
			t.Errorf("%s: check/filter(%s) = %s, want %s: check/resource(%s) allows every row with the predicate "+
				"read as true and as false (ADR-0099 R1, R9)", u, op, filterText(fa, policyir.DialectRSQL), FilterAllow, op)
		}
	}
}
