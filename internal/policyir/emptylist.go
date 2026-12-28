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
// DENY rule that ADR-0099 R15 names: a rule because of which check/filter can
// answer DENY, since it has no predicate, or has none in a dialect that an
// ALLOW rule declares. It evaluates no condition and no target, so a rule it
// names can leave the answer as it is for some subjects, or for all of them.
//
// algorithm returns the algorithm that a node written with its argument has,
// and effect returns [EffectAllow] or [EffectDeny] for an effect that counts
// as one of them. sendsResource reports whether check/filter leaves the PIP of
// a name uncalled because its call would send an attribute of the resource
// (item 11 of the unknown values of ADR-0098); a comparison with such a PIP
// counts as one with an attribute of the resource.
func (t *Tree) EmptyListWarnings(algorithm func(Algorithm) Algorithm, effect func(Effect) Effect,
	sendsResource func(pip string) bool) []Warning {
	l := lister{algorithm: algorithm, effect: effect, sendsResource: sendsResource}
	top := labels(t.Sets, setLabel)
	for i, s := range t.Sets {
		n := l.set((*node)(nil).at(top[i]), s, true, 1)
		l.warnSet(s, &n, above{})
	}
	return l.out
}

type lister struct {
	algorithm     func(Algorithm) Algorithm
	effect        func(Effect) Effect
	sendsResource func(pip string) bool
	out           []Warning
}

// listNode is what [Tree.EmptyListWarnings] reads of a policy, a set, or an
// iterate. The node of a set with an iterate is that of the iterate, whose one
// kid is the set in a pass.
type listNode struct {
	alg Algorithm
	// readsResource is set where the target of the node reads the resource
	// ([lister.readsResource]), and holdsAlone where the target can hold without the
	// resource.
	readsResource, holdsAlone bool
	// lists is set for a PERMIT_UNLESS_DENY node that can list rows, and
	// holds where a node below can, a rule included.
	lists, holds bool
	// allow holds the ALLOW rules below the node, and declares, by the index of
	// ruleDialects, those that can list rows and have a predicate in the dialect.
	allow    witnesses
	declares [len(ruleDialects)]witnesses
	// iterate marks the node of an iterate, where each pass is another child.
	iterate bool
	// kids are the policies of a set and then its sets; a policy has none.
	kids []listNode
	// rules are the paths of the rules of a policy.
	rules []*node
}

// ruleDialects are the forms in which a rule declares a predicate.
var ruleDialects = [...]Dialect{DialectRSQL, DialectSQL, DialectMongoDB, DialectQueryDSL, DialectCustom}

// witnesses holds the paths of rules of one kind below a node: the first one,
// in the child first, and the first one of any other child, each nil for none.
type witnesses struct {
	child         int
	first, second *node
}

// add adds the rule of a child, nil for none. A child has one call at most.
func (w *witnesses) add(child int, rule *node) {
	switch {
	case rule == nil:
	case w.first == nil:
		w.child, w.first = child, rule
	case w.second == nil:
		w.second = rule
	}
}

// beside returns one of w, witnesses of n, in a child of n other than child,
// nil for none.
func (n *listNode) beside(w *witnesses, child int) *node {
	if w.child == child && !n.iterate {
		return w.second
	}
	return w.first
}

// node returns the node with alg and target, where reach is set when the
// target of every node above it can hold without the resource, and whether
// that is so for the nodes below it too.
func (l *lister) node(alg Algorithm, target *Condition, reach bool) (n listNode, below bool) {
	n = listNode{alg: l.algorithm(alg), readsResource: l.readsResource(target), holdsAlone: l.holdsWithoutResource(target)}
	below = reach && n.holdsAlone
	n.lists = below && n.alg == AlgorithmPermitUnlessDeny
	return n, below
}

func (n *listNode) add(kid listNode) {
	i := len(n.kids)
	n.holds = n.holds || kid.lists || kid.holds
	n.allow.add(i, kid.allow.first)
	for d := range n.declares {
		n.declares[d].add(i, kid.declares[d].first)
	}
	n.kids = append(n.kids, kid)
}

func (l *lister) set(here *node, s *PolicySet, reach bool, depth int) listNode {
	if depth > MaxSetDepth || s.AlwaysFails != "" || s.Isolated != "" {
		// the tenant is refused, or the agent does not evaluate the set
		return listNode{}
	}
	n, below := l.node(s.Algorithm, s.Target, reach)
	for i, at := range labels(s.Policies, policyLabel) {
		n.add(l.policy(here.at(at), s.Policies[i], below))
	}
	for i, at := range labels(s.Sets, setLabel) {
		n.add(l.set(here.at(at), s.Sets[i], below, depth+1))
	}
	if s.Iterate == nil {
		return n
	}
	it, _ := l.node(s.Iterate.Algorithm, s.Target, reach)
	it.iterate = true
	it.add(n)
	return it
}

func (l *lister) policy(here *node, p *Policy, reach bool) listNode {
	if p.Isolated != "" {
		return listNode{}
	}
	n, below := l.node(p.Algorithm, p.Target, reach)
	for i, at := range labels(p.Rules, ruleLabel) {
		r, rule := p.Rules[i], here.at(at)
		n.rules = append(n.rules, rule)
		if l.effect(r.Effect) != EffectAllow {
			continue
		}
		n.allow.add(i, rule)
		if !below || !l.holdsWithoutResource(r.Target) {
			continue
		}
		n.holds = n.holds || r.Predicates.Present() || l.holdsWithoutResource(r.Condition)
		for d, dialect := range ruleDialects {
			if r.Predicates.Declares(dialect) {
				n.declares[d].add(i, rule)
			}
		}
	}
	return n
}

// above describes the nodes above a place in the tree by which a DENY rule at
// that place can empty the list.
type above struct {
	denied denied
	rivals [len(ruleDialects)]rival
}

// below returns a for the child of n at index child, where a describes the
// nodes above n.
func (a above) below(n *listNode, child int) above {
	a.denied = a.denied.below(n)
	for d := range a.rivals {
		a.rivals[d] = a.rivals[d].below(n, &n.declares[d], child)
	}
	return a
}

// rival is an ALLOW rule that can list rows and has a predicate in one
// dialect, from whose rows a DENY rule at a place in the tree subtracts: a
// DENY_OVERRIDES or PERMIT_UNLESS_DENY node holds the two in different
// children, and the target of every node between it and the place can hold
// without the resource. The zero rival is none.
type rival struct {
	rule *node
	// blocked is set where a DENY_UNLESS_PERMIT node between that node and the
	// place has no node below it, above the place, that lists rows less those
	// that the DENY rule denies.
	blocked bool
}

// below returns r for the child of n at index child, where r describes the
// nodes above n and declares are the rules below n that can be a rival.
func (r rival) below(n *listNode, declares *witnesses, child int) rival {
	subtracts := n.alg == AlgorithmDenyOverrides || n.alg == AlgorithmPermitUnlessDeny
	switch {
	case !n.holdsAlone:
		r = rival{}
	case n.alg == AlgorithmDenyUnlessPermit:
		r.blocked = true
	case n.alg == AlgorithmPermitUnlessDeny, subtracts && n.beside(&n.allow, child) != nil:
		r.blocked = false
	}
	if subtracts {
		if rule := n.beside(declares, child); rule != nil {
			r = rival{rule: rule}
		}
	}
	return r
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

func (l *lister) warnSet(s *PolicySet, n *listNode, a above) {
	if n.iterate {
		a = a.below(n, 0)
		n = &n.kids[0]
	}
	if len(n.kids) == 0 {
		return
	}
	for i, p := range s.Policies {
		l.warnPolicy(p, &n.kids[i], a.below(n, i))
	}
	for i, c := range s.Sets {
		k := len(s.Policies) + i
		l.warnSet(c, &n.kids[k], a.below(n, k))
	}
}

func (l *lister) warnPolicy(p *Policy, n *listNode, a above) {
	for i, at := range n.rules {
		r := p.Rules[i]
		if l.effect(r.Effect) != EffectDeny {
			continue
		}
		over := a.below(n, i)
		if r.Predicates.Present() {
			l.warnLacks(at, r, &over)
		} else if (over.denied.clear || over.denied.crossed) && (l.dependsOnResource(r.Condition) || l.dependsOnResource(r.Target)) {
			l.out = append(l.out, warning(at, WarnEmptiesList, ""))
		}
	}
}

// warnLacks warns of the DENY rule r at at, which has a predicate, where it
// lacks a dialect of a rival in a.
func (l *lister) warnLacks(at *node, r *Rule, a *above) {
	var lacks []Text
	var declares *node
	for d, dialect := range ruleDialects {
		if v := a.rivals[d]; v.rule != nil && !v.blocked && !r.Predicates.Declares(dialect) {
			lacks = append(lacks, Clip(dialect.Field()))
			if declares == nil {
				declares = v.rule
			}
		}
	}
	if declares == nil {
		return
	}
	w := warning(at, WarnEmptiesList, "")
	w.Lacks, w.Rival = Join(", ", lacks...), declares.text(true)
	l.out = append(l.out, w)
}

// Present reports whether p holds a predicate in any dialect.
func (p Predicates) Present() bool { return len(p.Text) > 0 || p.Custom != nil }

// Declares reports whether p holds a predicate in d, which may be
// [DialectCustom].
func (p Predicates) Declares(d Dialect) bool {
	if d == DialectCustom {
		return p.Custom != nil
	}
	_, ok := p.Text[d]
	return ok
}

// readsResource reports whether a comparison of c reads an attribute of the
// resource or a PIP that sends one ([lister].sendsResource); an absent
// condition holds none.
func (l *lister) readsResource(c *Condition) bool {
	return c != nil && slices.ContainsFunc(c.Disjuncts, func(d []Atom) bool {
		return slices.ContainsFunc(d, l.atomReadsResource)
	})
}

// dependsOnResource reports whether c is one that [lister.readsResource] names,
// or holds an [Access], whose decision can depend on the resource.
func (l *lister) dependsOnResource(c *Condition) bool {
	return l.readsResource(c) || c != nil && slices.ContainsFunc(c.Disjuncts, func(d []Atom) bool {
		return slices.ContainsFunc(d, func(a Atom) bool { _, ok := a.(Access); return ok })
	})
}

// holdsWithoutResource reports whether c is an expression that can hold
// without the resource, as ADR-0099 defines it. An absent condition is true.
func (l *lister) holdsWithoutResource(c *Condition) bool {
	return c == nil || slices.ContainsFunc(c.Disjuncts, func(d []Atom) bool {
		return !slices.ContainsFunc(d, func(a Atom) bool { return a == Atom(Const{}) || l.atomReadsResource(a) })
	})
}

func (l *lister) atomReadsResource(a Atom) bool {
	reads := func(o Operand) bool {
		switch o := o.(type) {
		case Resource:
			return true
		case PIPRef:
			return l.sendsResource(o.Name)
		}
		return false
	}
	cmp, _ := a.(Compare)
	return reads(cmp.Left) || reads(cmp.Right)
}
