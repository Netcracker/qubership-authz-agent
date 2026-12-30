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
// has none. Inside an iterate, a rule counts once per pass. Only the first
// ALLOW rule and the first DENY rule of the set are held, as the reason names
// no other. The zero cause is the empty set, of a node that gives the text
// already.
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
	var kids []dialectCauses
	if n.kind == kindIterate {
		for i := range e.req.Scope.Passes {
			kids = append(kids, e.causes(n.kids[0], i))
		}
	} else {
		for _, k := range n.kids {
			kids = append(kids, e.causes(k, pass))
		}
	}
	return combineCauses(n.alg, kids)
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

// combineCauses applies algorithm alg to the causes of the children, as
// [filterEval.combine] does to their rows.
func combineCauses(alg policyir.Algorithm, kids []dialectCauses) (out dialectCauses) {
	in := make([]pairCause, len(kids))
	for i := range out {
		for j := range kids {
			in[j] = kids[j][i]
		}
		out[i] = combineIn(alg, in)
	}
	return out
}

// combineIn is [combineCauses] in one dialect. An intersection needs the text of
// every child, and a union that of one: a child that has it, else one that
// gets it with the rules of its n, else the first that can get it.
func combineIn(alg policyir.Algorithm, kids []pairCause) pairCause {
	n, one := cause{}, -1
	rank := func(k pairCause) int {
		switch {
		case k.a.empty():
			return 3
		case k.both:
			return 2
		case !k.a.never:
			return 1
		}
		return 0
	}
	for i, k := range kids {
		n = n.and(k.n)
		if rank(k) > 0 && (one < 0 || rank(k) > rank(kids[one])) {
			one = i
		}
	}
	a := pairCause{a: never}
	if one >= 0 {
		a = kids[one]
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
		case one < 0:
			return pairCause{a: never, n: n}
		}
		with := a.a
		for i, k := range kids {
			if i != one {
				with = with.and(k.n)
			}
		}
		return pairCause{a: with, n: n}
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
	var tops []dialectCauses
	for _, n := range e.m.filter.tops {
		if n.kind != kindSimplified {
			tops = append(tops, e.causes(n, -1))
		}
	}
	// the root combines its children as PERMIT_OVERRIDES does (ADR-0099 R4)
	root := combineCauses(policyir.AlgorithmPermitOverrides, tops)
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
