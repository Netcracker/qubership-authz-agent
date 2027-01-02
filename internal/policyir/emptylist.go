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

import (
	"cmp"
	"slices"
)

// EmptyListWarnings returns, in tree order, one warning for each rule that can
// shorten the list of check/filter, as ADR-0099 R15 defines it: a
// [WarnEmptiesList] for a DENY rule that has no predicate, or has none in a
// dialect that another rule declares, and a [WarnLacksDialect] for an ALLOW
// rule that has a predicate, but none in a dialect that a DENY rule declares.
// It evaluates no condition and no target, so a rule it names can leave the
// answer as it is for some subjects, or for all of them.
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
	// reached is set where the target of the node and of every node above it
	// can hold without the resource.
	reached bool
	// lists is set for a PERMIT_UNLESS_DENY node that can list rows, and
	// holds where a node below can, a rule included. holdsPUD is holds for the
	// PERMIT_UNLESS_DENY nodes alone.
	lists, holds, holdsPUD bool
	// always is set where the target of the node is true, and so is the target
	// of every node between it and an ALLOW rule below it that has no predicate
	// and whose own target and condition are true.
	always bool
	// listing, allowing, and applying count the children that are or hold a node
	// that can list rows, that are or hold an ALLOW rule, and that are such a
	// rule as always describes or have always set.
	listing, allowing, applying int
	// By the index of ruleDialects, declares holds the first rule below the
	// node with a predicate in the dialect, denies the first such DENY rule
	// where the target of every node above it can hold without the resource, and
	// allows whether an ALLOW rule with one can list rows.
	declares, denies [len(ruleDialects)]*node
	allows           [len(ruleDialects)]bool
	// iterate marks the node of an iterate, where each pass is another child.
	iterate bool
	// kids are the policies of a set and then its sets; a policy has none.
	kids []listNode
	// rules are the paths of the rules of a policy.
	rules []*node
}

// ruleDialects are the forms in which a rule declares a predicate.
var ruleDialects = [...]Dialect{DialectRSQL, DialectSQL, DialectMongoDB, DialectQueryDSL, DialectCustom}

// besides reports whether a child of n other than one is among the count
// children of n that have a property, where has tells whether that one does.
func (n *listNode) besides(count int, has bool) bool {
	if has && !n.iterate {
		count--
	}
	return count > 0
}

// node returns the node with alg and target, where reach is set when the
// target of every node above it can hold without the resource, and whether
// that is so for the nodes below it too.
func (l *lister) node(alg Algorithm, target *Condition, reach bool) (n listNode, below bool) {
	n = listNode{alg: l.algorithm(alg), readsResource: l.readsResource(target), holdsAlone: l.holdsWithoutResource(target)}
	below = reach && n.holdsAlone
	n.reached = below
	n.lists = below && n.alg == AlgorithmPermitUnlessDeny
	return n, below
}

func (n *listNode) add(kid listNode) {
	if kid.canList() {
		n.holds = true
		n.listing++
	}
	n.holdsPUD = n.holdsPUD || kid.lists || kid.holdsPUD
	if kid.allowing > 0 {
		n.allowing++
	}
	if kid.always {
		n.applying++
	}
	for d := range ruleDialects {
		n.declares[d] = cmp.Or(n.declares[d], kid.declares[d])
		n.denies[d] = cmp.Or(n.denies[d], kid.denies[d])
		n.allows[d] = n.allows[d] || kid.allows[d]
	}
	n.kids = append(n.kids, kid)
}

// canList reports whether n, or a node below it, can list rows.
func (n *listNode) canList() bool { return n.lists || n.holds }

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
	n.always = n.applying > 0 && alwaysHolds(s.Target)
	if s.Iterate == nil {
		return n
	}
	it, _ := l.node(s.Iterate.Algorithm, s.Target, reach)
	it.iterate = true
	it.add(n)
	it.always = n.always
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
		effect := l.effect(r.Effect)
		if effect != EffectAllow && effect != EffectDeny {
			continue
		}
		lists := effect == EffectAllow && below && l.canList(r)
		for d, dialect := range ruleDialects {
			if !r.Predicates.Declares(dialect) {
				continue
			}
			n.declares[d] = cmp.Or(n.declares[d], rule)
			n.allows[d] = n.allows[d] || lists
			if effect == EffectDeny && below {
				n.denies[d] = cmp.Or(n.denies[d], rule)
			}
		}
		if effect != EffectAllow {
			continue
		}
		n.allowing++
		if lists {
			n.holds = true
			n.listing++
		}
		if !r.Predicates.Present() && alwaysHolds(r.Target) && alwaysHolds(r.Condition) {
			n.applying++
		}
	}
	n.always = n.applying > 0 && alwaysHolds(p.Target)
	return n
}

// canList reports whether the ALLOW rule r is a node that can list rows where
// the target of every node above it can hold without the resource.
func (l *lister) canList(r *Rule) bool {
	return l.holdsWithoutResource(r.Target) && (r.Predicates.Present() || l.holdsWithoutResource(r.Condition))
}

// above describes the nodes above a place in the tree by which a rule at that
// place can shorten the list.
type above struct {
	denied denied
	rivals [len(ruleDialects)]rival
	// allowsAll is set where one of these nodes has PERMIT_UNLESS_DENY.
	allowsAll bool
	// needs holds, by the index of ruleDialects, what decides whether an ALLOW
	// rule at the place needs a predicate in the dialect.
	needs [len(ruleDialects)]need
}

// below returns a for the child of n at index child, or for a rule that has a
// predicate where n is a policy and child is -1, where a describes the nodes
// above n.
func (a above) below(n *listNode, child int) above {
	kid := &listNode{}
	if child >= 0 {
		kid = &n.kids[child]
	}
	a.denied = a.denied.below(n)
	a.allowsAll = a.allowsAll || n.alg == AlgorithmPermitUnlessDeny
	beside := n.besides(n.applying, kid.always)
	for d := range ruleDialects {
		a.rivals[d] = a.rivals[d].below(n, n.declares[d], kid)
		if rule := n.denies[d]; rule != nil {
			a.needs[d] = need{rule: rule, met: n.allows[d] || n.holdsPUD}
		}
		a.needs[d].met = a.needs[d].met || beside
	}
	return a
}

// need is a DENY rule because of which check/filter answers DENY where nothing
// allows rows in one dialect that the rule declares. The nearest node above the
// place that holds such a rule decides: the nodes above it hold every node that
// this one does. The zero need is none.
type need struct {
	rule *node
	// met is set where that node holds a rule or a node that can allow rows in
	// the dialect wherever an ALLOW rule at the place applies.
	met bool
}

// rival is a rule with a predicate in one dialect, held by a node that
// subtracts the rows of a DENY rule at a place in the tree from the rows that
// another node lists: a PERMIT_UNLESS_DENY node that can list rows, or a
// DENY_OVERRIDES node over a node that can in another child than the one with
// the place. The target of every node between that node and the place can hold
// without the resource. The zero rival is none.
type rival struct {
	rule *node
	// blocked is set where a DENY_UNLESS_PERMIT node between that node and the
	// place has no node below it, above the place, that lists rows less those
	// that the DENY rule denies.
	blocked bool
}

// below returns r for the child kid of n, where r describes the nodes above n
// and declares is a rule below n with a predicate in the dialect, nil for none.
func (r rival) below(n *listNode, declares *node, kid *listNode) rival {
	switch {
	case !n.holdsAlone:
		r = rival{}
	case n.alg == AlgorithmDenyUnlessPermit:
		r.blocked = true
	case n.alg == AlgorithmPermitUnlessDeny,
		n.alg == AlgorithmDenyOverrides && n.besides(n.allowing, kid.allowing > 0):
		r.blocked = false
	}
	if declares != nil && (n.lists || n.alg == AlgorithmDenyOverrides && n.besides(n.listing, kid.canList())) {
		r = rival{rule: declares}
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
	if len(n.rules) == 0 {
		return
	}
	over := a.below(n, -1)
	for i, at := range n.rules {
		r := p.Rules[i]
		switch l.effect(r.Effect) {
		case EffectDeny:
			l.warnDeny(at, r, &over)
		case EffectAllow:
			if n.reached && !over.allowsAll && r.Predicates.Present() && l.canList(r) {
				l.warnAllow(at, r, &over)
			}
		}
	}
}

// warnDeny warns of the DENY rule r at at, where a describes the nodes above
// it: of a rule without a predicate that depends on the resource, and of one
// that lacks a dialect of a rival in a.
func (l *lister) warnDeny(at *node, r *Rule, a *above) {
	if !r.Predicates.Present() {
		if (a.denied.clear || a.denied.crossed) && (l.dependsOnResource(r.Condition) || l.dependsOnResource(r.Target)) {
			l.out = append(l.out, warning(at, WarnEmptiesList, ""))
		}
		return
	}
	var lacks []Text
	var declares *node
	for d, dialect := range ruleDialects {
		if v := a.rivals[d]; v.rule != nil && !v.blocked && !r.Predicates.Declares(dialect) {
			lacks = append(lacks, Clip(dialect.Field()))
			declares = cmp.Or(declares, v.rule)
		}
	}
	if declares == nil {
		return
	}
	w := warning(at, WarnEmptiesList, "")
	w.Lacks, w.Rival = Join(", ", lacks...), declares.text(true)
	l.out = append(l.out, w)
}

// warnAllow warns of the ALLOW rule r at at, which has a predicate and can list
// rows, where it lacks a dialect that a DENY rule needs by a.
func (l *lister) warnAllow(at *node, r *Rule, a *above) {
	var rules []*node
	fields := map[*node][]Text{}
	for d, dialect := range ruleDialects {
		if v := a.needs[d]; v.rule != nil && !v.met && !r.Predicates.Declares(dialect) {
			if fields[v.rule] == nil {
				rules = append(rules, v.rule)
			}
			fields[v.rule] = append(fields[v.rule], Clip(dialect.Field()))
		}
	}
	if len(rules) == 0 {
		return
	}
	lacks := make([]Text, len(rules))
	for i, rule := range rules {
		lacks[i] = Textf("%s, which the DENY rule %s has", Join(", ", fields[rule]...), rule.text(true))
	}
	w := warning(at, WarnLacksDialect, "")
	w.Lacks = Join(", and ", lacks...)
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

// alwaysHolds reports whether c is absent, or the expression true alone in one
// of its disjuncts.
func alwaysHolds(c *Condition) bool {
	return c == nil || slices.ContainsFunc(c.Disjuncts, func(d []Atom) bool {
		return !slices.ContainsFunc(d, func(a Atom) bool { return a != Atom(Const{Value: true}) })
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
	c, _ := a.(Compare)
	return reads(c.Left) || reads(c.Right)
}
