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
	"authz-agent/internal/policyir"
)

// cause is a set of rules without a predicate in a dialect that keep a node
// from giving a text there (ADR-0099 R5): the node gives the text if each of
// them declares a predicate in the dialect, and does not if any of them still
// has none. Inside an iterate, a rule counts once per pass. Only one ALLOW rule
// and one DENY rule of the set are held, as the reason names no other. The zero
// cause is the empty set, of a node that gives the text already.
type cause struct {
	allow, deny *fnode
	// never is set where no predicate of a rule gives the node a text.
	never bool
}

func (c cause) empty() bool { return c == cause{} }

// and is the cause of the text that needs both the text of c and that of d.
func (c cause) and(d cause) cause {
	if c.never || d.never {
		return cause{never: true}
	}
	if c.allow == nil {
		c.allow = d.allow
	}
	if c.deny == nil {
		c.deny = d.deny
	}
	return c
}

// pairCause holds the causes of the two sets of rows of a [pair].
type pairCause struct {
	a, n cause
	// both is set where the rules of n give a its text too.
	both bool
}

// dialectCauses holds the causes of a node by the index of [outputs].
type dialectCauses [len(outputs)]pairCause

var never = cause{never: true}

// inEvery is c in every dialect.
func inEvery(c pairCause) (out dialectCauses) {
	for i := range out {
		out[i] = c
	}
	return out
}

// causes returns the causes of node n in pass, for a filter that
// [filterEval.top] has evaluated.
func (e *filterEval) causes(n *fnode, pass int) dialectCauses {
	if n.kind == kindRule {
		return e.ruleCauses(n, pass)
	}
	switch e.status(n.tgt, pass).v {
	case 0:
		return inEvery(pairCause{a: never})
	case -1:
		// ADR-0099 R9: the node allows no row, and whether it denies rows
		// the filter cannot name does not depend on a dialect. Its error is
		// nil, as top has evaluated the node.
		if p, _ := e.node(n, pass, ""); p.n.kind == rowsAll {
			return inEvery(pairCause{a: never})
		}
		return inEvery(pairCause{a: never, n: never})
	}
	if e.failsAt(n.own) {
		return inEvery(pairCause{a: never, n: never})
	}
	var sum causeSums
	if n.kind == kindIterate {
		for i := range e.req.Scope.Passes {
			sum.add(e.causes(n.kids[0], i))
		}
		return sum.combine(n.alg)
	}
	kids := n.kids
	if pass >= 0 {
		sum, kids = e.passFreeCauses(n, pass), n.passKids
	}
	for _, k := range kids {
		sum.add(e.causes(k, pass))
	}
	return sum.combine(n.alg)
}

// passFreeCauses gathers the causes of the children of n marked
// [fnode.passFree], computed in the first pass that asks for them.
func (e *filterEval) passFreeCauses(n *fnode, pass int) causeSums {
	if s, ok := e.fixedCauses[n]; ok {
		return s
	}
	var s causeSums
	for _, k := range n.kids {
		if k.passFree {
			s.add(e.causes(k, pass))
		}
	}
	if e.fixedCauses == nil {
		e.fixedCauses = map[*fnode]causeSums{}
	}
	e.fixedCauses[n] = s
	return s
}

// ruleCauses is [filterEval.causes] for the rule r.
func (e *filterEval) ruleCauses(r *fnode, pass int) (out dialectCauses) {
	var acc ruleRows
	if err := e.rule(r, pass, "", &acc); err != nil {
		return inEvery(pairCause{a: never, n: never})
	}
	rows := len(acc.allow)+len(acc.deny) > 0
	for i, d := range outputs {
		lacks := acc.noPredicate || rows && !r.tmpl.hasDialect(d, false)
		c := &out[i]
		if r.effect == "DENY" {
			c.a = never
			if lacks {
				c.n = cause{deny: r}
			} else if acc.denyAll || rows && !r.tmpl.hasDialect(d, true) {
				c.n = never
			}
			continue
		}
		switch {
		case lacks:
			c.a = cause{allow: r}
		case acc.allowAll || rows:
			c.both = true
		default:
			c.a = never
		}
	}
	return out
}

// causeSum is what an algorithm reads of the causes of the children of a node
// in one dialect. The zero causeSum is that of a node without children.
type causeSum struct {
	// n is the cause of the text of an intersection of the children's n, which
	// needs the text of every child.
	n cause
	// one is the child whose a gives a union of the children's a its text: one
	// that has the text, else one that gets it with the rules of its n, else
	// the first that can get it. rank tells these apart, and is 0 where no
	// child can have the text.
	one  pairCause
	rank int
	// others is n without the child one.
	others cause
}

// add adds the causes k of the next child to s.
func (s *causeSum) add(k pairCause) {
	rank := 0
	switch {
	case k.a.empty():
		rank = 3
	case k.both:
		rank = 2
	case !k.a.never:
		rank = 1
	}
	if rank > s.rank {
		s.one, s.rank, s.others = k, rank, s.n
	} else {
		s.others = s.others.and(k.n)
	}
	s.n = s.n.and(k.n)
}

// causeSums holds the [causeSum] of a node by the index of [outputs].
type causeSums [len(outputs)]causeSum

func (s *causeSums) add(k dialectCauses) {
	for i := range s {
		s[i].add(k[i])
	}
}

// combine applies algorithm alg to the causes of the children, as
// [filterEval.combine] does to their rows.
func (s *causeSums) combine(alg policyir.Algorithm) (out dialectCauses) {
	for i := range out {
		out[i] = s[i].combine(alg)
	}
	return out
}

// combine is [causeSums.combine] in one dialect.
func (s *causeSum) combine(alg policyir.Algorithm) pairCause {
	n, a := s.n, pairCause{a: never}
	if s.rank > 0 {
		a = s.one
	}
	switch alg {
	case policyir.AlgorithmPermitUnlessDeny:
		return pairCause{a: n, n: n, both: !n.never}
	case policyir.AlgorithmDenyUnlessPermit:
		return pairCause{a: a.a, n: a.a, both: !a.a.never}
	case policyir.AlgorithmPermitOverrides:
		switch {
		case a.a.empty():
			return pairCause{both: true}
		case a.both:
			return a
		case !n.never:
			return pairCause{a: a.a, n: n}
		}
		return pairCause{a: a.a, n: a.a, both: !a.a.never}
	case policyir.AlgorithmDenyOverrides:
		switch {
		case n.never:
			return pairCause{a: never, n: never}
		case a.both:
			return pairCause{a: n, n: n, both: true}
		}
		return pairCause{a: a.a.and(s.others), n: n}
	}
	return pairCause{a: never, n: never}
}

// unwrittenReason is the reason of the DENY of a filter whose allowed rows
// have no text in the dialects at the indexes of unwritten: the fields of the
// answer, and then, by rule, the predicates that the rules of the cause in
// each dialect lack.
func (e *filterEval) unwrittenReason(unwritten []int) string {
	field := func(i int) policyir.Text {
		for _, f := range filterFields {
			if f.d == outputs[i] {
				return policyir.Clip(f.field)
			}
		}
		return policyir.Clip("customFilterCondition")
	}
	// a simplified policy is no rule, and the answer has a text in each dialect
	// of its predicate
	var tops causeSums
	for _, n := range e.m.filter.tops {
		if n.kind != kindSimplified {
			tops.add(e.causes(n, -1))
		}
	}
	// the root combines its children as PERMIT_OVERRIDES does (ADR-0099 R4)
	root := tops.combine(policyir.AlgorithmPermitOverrides)
	var fields []policyir.Text
	var rules []*fnode
	lacks := map[*fnode][]policyir.Text{}
	for _, i := range unwritten {
		fields = append(fields, field(i))
		c := root[i].a
		for _, r := range []*fnode{c.allow, c.deny} {
			if r == nil {
				continue
			}
			if lacks[r] == nil {
				rules = append(rules, r)
			}
			lacks[r] = append(lacks[r], policyir.Clip(outputs[i].Field()))
		}
	}
	reason := policyir.Textf("the filter cannot be written in %s", policyir.Join(", ", fields...))
	var causes []policyir.Text
	for _, r := range rules {
		causes = append(causes, policyir.Textf("the %s rule set %s > policy %s > rule %s has no %s", policyir.Clip(r.effect),
			policyir.Quote(r.setID), policyir.Quote(r.policyID), policyir.Quote(r.ruleID), policyir.Join(", ", lacks[r]...)))
	}
	if len(causes) > 0 {
		reason = policyir.Textf("%s: %s", reason, policyir.Join("; ", causes...))
	}
	return reason.String()
}
