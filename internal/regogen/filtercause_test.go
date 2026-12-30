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

// occurrence is a rule in a pass of an iterate, or in pass -1 outside one.
type occurrence struct {
	rule *fnode
	pass int
}

// causeTree is a random tree of a filter whose rules have both predicates, an
// rsqlPredicate alone, or none. A condition holds or fails apart in each pass, or
// alike in all of them.
type causeTree struct {
	r     *rand.Rand
	e     *filterEval
	rules int
}

func (c *causeTree) node(depth int) *fnode {
	holds := status{konst: true}
	if depth == 0 || c.r.IntN(10) < 3 {
		c.rules++
		n := &fnode{kind: kindRule, tgt: holds, ruleID: fmt.Sprint(c.rules), effect: "ALLOW",
			cond: status{key: fmt.Sprint("c", c.rules)}}
		if c.r.IntN(2) == 0 {
			n.effect = "DENY"
		}
		apart, held := c.r.IntN(2) == 0, c.r.IntN(5) > 0
		c.e.m.filter.perPass[n.cond.key] = apart
		c.e.st.t[n.cond.key] = held
		for pass := -1; pass < len(c.e.req.Scope.Passes); pass++ {
			if apart {
				held = c.r.IntN(5) > 0
			}
			c.e.st.tp[passKey{n.cond.key, pass}] = held
		}
		text := map[policyir.Dialect]policyir.PredicateTemplate{
			policyir.DialectRSQL: policyir.NewPredicateTemplate("a==1")}
		switch c.r.IntN(6) {
		case 0:
			return n
		case 1, 2:
			text[policyir.DialectSQL] = policyir.NewPredicateTemplate("a = 1")
		}
		n.tmpl = parseTemplate(policyir.Predicates{Text: text})
		return n
	}
	n := &fnode{kind: kindPolicy, tgt: holds, alg: c.alg()}
	for range 1 + c.r.IntN(3) {
		n.kids = append(n.kids, c.node(depth-1))
	}
	// the evaluation reads rules only in a policy, and policies only in a set
	for _, k := range n.kids {
		if k.kind != kindRule {
			n.kind = kindSet
		}
	}
	if n.kind == kindSet {
		for i, k := range n.kids {
			if k.kind == kindRule {
				n.kids[i] = &fnode{kind: kindPolicy, tgt: holds, alg: c.alg(), kids: []*fnode{k}}
			}
		}
	}
	return n
}

func (c *causeTree) alg() policyir.Algorithm {
	return []policyir.Algorithm{policyir.AlgorithmDenyOverrides, policyir.AlgorithmPermitOverrides,
		policyir.AlgorithmDenyUnlessPermit, policyir.AlgorithmPermitUnlessDeny}[c.r.IntN(4)]
}

// written reports by the table of ADR-0099 R2 whether n allows rows in SQL and
// whether its denied rows are known there, where the occurrences marked in given
// have an sqlPredicate beside those that have one in the tree. It adds to
// lacking the occurrences that apply and have only an rsqlPredicate.
func (c *causeTree) written(n *fnode, pass int, given map[occurrence]bool, lacking map[occurrence]bool) (a, kept bool) {
	switch n.kind {
	case kindRule:
		at := occurrence{n, pass}
		applies := c.e.st.tp[passKey{n.cond.key, pass}]
		every := n.tmpl == nil
		text := !every && n.tmpl.text[policyir.DialectSQL] != nil
		if applies && !every && !text {
			lacking[at] = true
			text = given[at]
		}
		if n.effect == "DENY" {
			return false, !applies || text
		}
		return applies && (every || text), true
	case kindIterate:
		kept = true
		for i := range c.e.req.Scope.Passes {
			ka, kk := c.written(n.kids[0], i, given, lacking)
			a, kept = a || ka, kept && kk
		}
	default:
		kept = true
		for _, k := range n.kids {
			ka, kk := c.written(k, pass, given, lacking)
			a, kept = a || ka, kept && kk
		}
	}
	switch n.alg {
	case policyir.AlgorithmDenyOverrides:
		return a && kept, kept
	case policyir.AlgorithmPermitOverrides:
		return a, a || kept
	case policyir.AlgorithmDenyUnlessPermit:
		return a, a
	}
	return kept, kept
}

// minimalCauses returns every set of occurrences that gives top a text in SQL
// once they have an sqlPredicate, and none of whose members can be left out.
func (c *causeTree) minimalCauses(top *fnode) (sets []map[occurrence]bool) {
	lacking := map[occurrence]bool{}
	c.written(top, -1, nil, lacking)
	var at []occurrence
	for o := range lacking {
		at = append(at, o)
	}
	writes := func(set map[occurrence]bool) bool {
		a, _ := c.written(top, -1, set, map[occurrence]bool{})
		return a
	}
	for bits := range 1 << len(at) {
		set := map[occurrence]bool{}
		for i, o := range at {
			if bits>>i&1 == 1 {
				set[o] = true
			}
		}
		minimal := writes(set)
		for _, o := range at {
			if minimal && set[o] {
				set[o] = false
				minimal = !writes(set)
				set[o] = true
			}
		}
		if minimal {
			sets = append(sets, set)
		}
	}
	return sets
}

// namedIn reports whether set holds the rules of c, and an ALLOW or a DENY rule
// only where c does.
func (c cause) namedIn(set map[occurrence]bool) bool {
	var allow, deny, anyAllow, anyDeny bool
	for o := range set {
		if o.rule.effect == "ALLOW" {
			anyAllow, allow = true, allow || o.rule == c.allow
		} else {
			anyDeny, deny = true, deny || o.rule == c.deny
		}
	}
	return allow == (c.allow != nil) && anyAllow == allow && deny == (c.deny != nil) && anyDeny == deny
}

// A failure names the seed that builds its tree again.
func TestTheCauseOfAFilterWithoutADialectIsAMinimalSetOfRules(t *testing.T) {
	const trees = 20000
	found, iterates := 0, 0
	for seed := range uint64(trees) {
		c := &causeTree{r: rand.New(rand.NewPCG(seed, 0)), e: &filterEval{
			m:   &Module{filter: &filterPlan{perPass: map[string]bool{}}},
			req: &Request{Scope: &Scope{Passes: make([]map[string]Resolved, 2)}},
			st:  &Statuses{t: map[string]bool{}, tp: map[passKey]bool{}}}}
		c.e.sub = &substituter{m: c.e.m, req: c.e.req}
		iterate := seed%2 == 1
		top := c.node(2)
		if top.kind == kindRule {
			continue
		}
		if iterate {
			top = &fnode{kind: kindIterate, tgt: status{konst: true}, alg: c.alg(), kids: []*fnode{top}}
		}
		readsPassBelow(top, c.e.m.filter.perPass)
		sets := c.minimalCauses(top)
		if len(sets) > 0 && len(sets[0]) > 0 {
			found++
			if iterate {
				iterates++
			}
		}
		p, err := c.e.node(top, -1, "")
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if got, want := p.a.canWrite(policyir.DialectSQL), len(sets) > 0 && len(sets[0]) == 0; got != want {
			t.Errorf("seed %d: the allowed rows have a text in SQL: %v, want %v", seed, got, want)
		}
		got := c.e.causes(top, -1)[slices.Index(outputs[:], policyir.DialectSQL)].a
		ok := got.never && len(sets) == 0
		for _, set := range sets {
			ok = ok || !got.never && got.namedIn(set)
		}
		if !ok {
			t.Errorf("seed %d: the cause is %s, which none of the %d minimal sets holds", seed, got, len(sets))
		}
	}
	if found < trees/10 || iterates < trees/20 {
		t.Errorf("%d trees have a cause, %d of them with an iterate; want at least %d and %d", found, iterates, trees/10, trees/20)
	}
}

func (c cause) String() string {
	if c.never {
		return "none"
	}
	id := func(n *fnode) string {
		if n == nil {
			return "-"
		}
		return n.ruleID
	}
	return fmt.Sprintf("ALLOW rule %s and DENY rule %s", id(c.allow), id(c.deny))
}
