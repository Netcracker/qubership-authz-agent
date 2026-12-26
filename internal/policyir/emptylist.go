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

package policyir

import "slices"

// EmptyListWarnings returns, in tree order, one [WarnEmptiesList] for each
// DENY rule that ADR-0099 R15 names: a rule without a predicate because of
// which check/filter can answer DENY. It evaluates no condition and no
// target, so a rule it names can leave the answer as it is for some
// subjects, or for all of them.
//
// algorithm returns the algorithm that a node written with its argument has,
// and effect returns [EffectAllow] or [EffectDeny] for an effect that counts
// as one of them.
func (t *Tree) EmptyListWarnings(algorithm func(Algorithm) Algorithm, effect func(Effect) Effect) []Warning {
	l := lister{algorithm: algorithm, effect: effect}
	top := labels(t.Sets, setLabel)
	for i, s := range t.Sets {
		n := l.set(s, true, 1)
		l.warnSet((*node)(nil).at(top[i]), s, &n, denied{})
	}
	return l.out
}

type lister struct {
	algorithm func(Algorithm) Algorithm
	effect    func(Effect) Effect
	out       []Warning
}

// listNode is what [Tree.EmptyListWarnings] reads of a policy, a set, or an
// iterate. The node of a set with an iterate is that of the iterate, whose one
// kid is the set in a pass.
type listNode struct {
	alg Algorithm
	// readsResource is set where the target of the node reads an attribute of
	// the resource.
	readsResource bool
	// lists is set for a PERMIT_UNLESS_DENY node that can list rows, and
	// holds where a node below can, a rule included.
	lists, holds bool
	// kids are the policies of a set and then its sets; a policy has none.
	kids []listNode
}

// node returns the node with alg and target, where reach is set when the
// target of every node above it can hold without the resource, and whether
// that is so for the nodes below it too.
func (l *lister) node(alg Algorithm, target *Condition, reach bool) (n listNode, below bool) {
	n = listNode{alg: l.algorithm(alg), readsResource: readsResource(target)}
	below = reach && holdsWithoutResource(target)
	n.lists = below && n.alg == AlgorithmPermitUnlessDeny
	return n, below
}

func (n *listNode) add(kid listNode) {
	n.holds = n.holds || kid.lists || kid.holds
	n.kids = append(n.kids, kid)
}

func (l *lister) set(s *PolicySet, reach bool, depth int) listNode {
	if depth > MaxSetDepth || s.AlwaysFails != "" || s.Isolated != "" {
		// the tenant is refused, or the agent does not evaluate the set
		return listNode{}
	}
	n, below := l.node(s.Algorithm, s.Target, reach)
	for _, p := range s.Policies {
		n.add(l.policy(p, below))
	}
	for _, c := range s.Sets {
		n.add(l.set(c, below, depth+1))
	}
	if s.Iterate == nil {
		return n
	}
	it, _ := l.node(s.Iterate.Algorithm, s.Target, reach)
	it.add(n)
	return it
}

func (l *lister) policy(p *Policy, reach bool) listNode {
	if p.Isolated != "" {
		return listNode{}
	}
	n, below := l.node(p.Algorithm, p.Target, reach)
	n.holds = below && slices.ContainsFunc(p.Rules, func(r *Rule) bool {
		return l.effect(r.Effect) == EffectAllow && holdsWithoutResource(r.Target) &&
			(r.Predicates.Present() || holdsWithoutResource(r.Condition))
	})
	return n
}

// denied describes the nodes above a place in the tree by which a DENY rule at
// that place can empty the list: a PERMIT_UNLESS_DENY node that can list rows,
// or a DENY_OVERRIDES node over a node that can.
type denied struct {
	// clear is set where no DENY_UNLESS_PERMIT node stands between one of
	// these nodes and the place.
	clear bool
	// crossed is set where the target of a node between one of them and the
	// place reads an attribute of the resource, and every DENY_UNLESS_PERMIT
	// node between them is that node or stands below it.
	crossed bool
}

// below returns d for the children of n, where d describes the nodes above n.
func (d denied) below(n *listNode) denied {
	if n.readsResource {
		d.crossed = d.crossed || d.clear
	}
	if n.alg == AlgorithmDenyUnlessPermit {
		d.clear = false
	}
	if n.lists || n.alg == AlgorithmDenyOverrides && n.holds {
		d.clear = true
	}
	return d
}

func (l *lister) warnSet(here *node, s *PolicySet, n *listNode, d denied) {
	d = d.below(n)
	if s.Iterate != nil && len(n.kids) > 0 {
		n = &n.kids[0]
		d = d.below(n)
	}
	if len(n.kids) == 0 {
		return
	}
	for i, at := range labels(s.Policies, policyLabel) {
		l.warnPolicy(here.at(at), s.Policies[i], d.below(&n.kids[i]))
	}
	for i, at := range labels(s.Sets, setLabel) {
		l.warnSet(here.at(at), s.Sets[i], &n.kids[len(s.Policies)+i], d)
	}
}

func (l *lister) warnPolicy(here *node, p *Policy, d denied) {
	if !d.clear && !d.crossed {
		return
	}
	for i, at := range labels(p.Rules, ruleLabel) {
		r := p.Rules[i]
		if l.effect(r.Effect) == EffectDeny && !r.Predicates.Present() &&
			(dependsOnResource(r.Condition) || dependsOnResource(r.Target)) {
			l.out = append(l.out, warning(here.at(at), WarnEmptiesList, ""))
		}
	}
}

// Present reports whether p holds a predicate in any dialect.
func (p Predicates) Present() bool { return len(p.Text) > 0 || p.Custom != nil }

// readsResource reports whether a comparison of c reads an attribute of the
// resource; an absent condition holds none.
func readsResource(c *Condition) bool {
	return c != nil && slices.ContainsFunc(c.Disjuncts, func(d []Atom) bool {
		return slices.ContainsFunc(d, atomReadsResource)
	})
}

// dependsOnResource reports whether c reads an attribute of the resource, or
// holds an [Access], whose decision can depend on one.
func dependsOnResource(c *Condition) bool {
	return readsResource(c) || c != nil && slices.ContainsFunc(c.Disjuncts, func(d []Atom) bool {
		return slices.ContainsFunc(d, func(a Atom) bool { _, ok := a.(Access); return ok })
	})
}

// holdsWithoutResource reports whether c is an expression that can hold
// without the resource, as ADR-0099 defines it. An absent condition is true.
func holdsWithoutResource(c *Condition) bool {
	return c == nil || slices.ContainsFunc(c.Disjuncts, func(d []Atom) bool {
		return !slices.ContainsFunc(d, func(a Atom) bool { return a == Atom(Const{}) || atomReadsResource(a) })
	})
}

func atomReadsResource(a Atom) bool {
	cmp, _ := a.(Compare)
	_, left := cmp.Left.(Resource)
	_, right := cmp.Right.(Resource)
	return left || right
}
