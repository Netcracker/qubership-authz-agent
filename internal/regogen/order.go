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
	"slices"
	"strings"

	"authz-agent/internal/regogen/spectables"
)

// ordered returns the expressions of c in the order a body runs them.
func (g *gen) ordered(c clause) clause {
	out := slices.Clone(c)
	slices.SortStableFunc(out, func(a, b expr) int { return g.class(a) - g.class(b) })
	return out
}

// class is the class of e in a clause. A reference takes it from the rules it
// reaches, so no caller states that a rule reads a source.
func (g *gen) class(e expr) int {
	if e.rule == "" || e.cls == clsWalk {
		return e.cls // the parts of a walk keep their order
	}
	return max(e.cls, g.ruleClass(e.rule))
}

// ruleClass is the class of a reference to the rule name.
func (g *gen) ruleClass(name string) int {
	if r, ok := g.classes[name]; ok {
		return r
	}
	d, ok := g.rules[name]
	if !ok {
		// The rule is not written yet, such as one of a decision that a rule
		// before it reads. Where it reads a source, a clause reads it before
		// other sources; that changes the order of the calls and no answer.
		return clsRule
	}
	r := clsRule
	for _, c := range d {
		for _, e := range c {
			r = max(r, min(e.cls, clsBuiltin))
			if e.rule != "" {
				r = max(r, g.ruleClass(e.rule))
			}
		}
	}
	switch r {
	case clsPath:
		r = clsAfterPath
	case clsBuiltin:
		r = clsSourceRule
	}
	g.classes[name] = r
	return r
}

// requestFirst returns c with, before the sources, what each rule that reads
// a source requires of the request alone. A clause that reads one source
// needs no such bound: the rule that reads it checks the request itself.
// Without the bounds, the first of two such rules would call its source where
// the second is false whatever its own source answers.
func (g *gen) requestFirst(c clause) clause {
	sources := 0
	for _, e := range c {
		if cls := g.class(e); cls == clsBuiltin || cls == clsSourceRule {
			sources++
		}
	}
	if sources < 2 {
		return c
	}
	out := slices.Clone(c)
	for _, e := range c {
		if g.class(e) != clsSourceRule {
			continue
		}
		if b, ok := g.bound(e, true); ok {
			out = append(out, b...)
		}
	}
	return conj(out)
}

// bound returns what the request alone says of e: where upper is set, a
// clause that holds wherever e may hold, and otherwise one that holds only
// where e holds whatever the sources answer. It reports false where the
// request alone says nothing: e may then hold anywhere, or nowhere for
// certain.
func (g *gen) bound(e expr, upper bool) (clause, bool) {
	switch cls := g.class(e); {
	case cls < clsWalk:
		return clause{e}, true
	case e.rule == "" || cls != clsSourceRule:
		return nil, false
	}
	negated := e.text == "not "+g.call(e.rule)
	if !negated && e.text != g.call(e.rule) {
		return nil, false // a function of another argument than the pass
	}
	k := boundKey{rule: e.rule, upper: upper, negated: negated}
	b, ok := g.bounds[k]
	if !ok {
		b = g.ruleBound(k)
		g.bounds[k] = b
	}
	return b.clause, b.ok
}

// boundKey names a [gen.bound] of a reference to a rule that reads a source.
type boundKey struct {
	rule           string
	upper, negated bool
}

// ruleBound is what [gen.bound] returns for k.
type ruleBound struct {
	clause clause
	ok     bool
}

// ruleBound builds the bound that k names. Every clause that reads the rule
// takes the same one, so a rule that n clauses read costs one bound, not n.
func (g *gen) ruleBound(k boundKey) ruleBound {
	d := g.boundOf(g.rules[k.rule], k.upper != k.negated)
	if d.isTrue() || d.isFalse() {
		// no expression to add; a lower bound that is true means the reference holds
		return ruleBound{ok: !k.upper && d.isTrue() != k.negated}
	}
	saved := g.pass
	g.pass = g.params[k.rule]
	defer func() { g.pass = saved }()
	c := g.refRule(d, prefixAnd, k.negated)[0]
	c[0].src = nil // the comments of the clause name the nodes of the reference it bounds
	return ruleBound{clause: c, ok: true}
}

// boundOf returns where one of the clauses d may hold (upper), or where one
// holds for certain whatever the sources answer, as the request alone says it.
func (g *gen) boundOf(d dnf, upper bool) dnf {
	var out dnf
	for _, c := range d {
		var kept clause
		certain := true
		for _, e := range c {
			b, ok := g.bound(e, upper)
			kept, certain = append(kept, b...), certain && ok
		}
		if upper || certain {
			out = append(out, conj(kept))
		}
	}
	return union(out)
}

// requestPart returns where, as far as the request alone tells, one of the
// clauses d may hold in some pass of the iterate it is under.
func (g *gen) requestPart(d dnf) dnf { return g.passFree(d, true) }

// passFree bounds d by clauses that read neither a source nor a pass: where
// upper is set, they hold wherever d holds in some pass whatever the sources
// answer, and otherwise d holds in every pass wherever they do. An expression
// that reads a rule contributes the bound of that rule, so what the rule
// requires of the request stays although another clause of it reads a pass.
func (g *gen) passFree(d dnf, upper bool) dnf {
	var out dnf
next:
	for _, c := range d {
		var kept clause
		for _, e := range c {
			b := g.passFreeExpr(e, upper)
			if b.isFalse() {
				continue next
			}
			kept = append(kept, b[0]...)
		}
		out = append(out, conj(kept))
	}
	return union(out)
}

// passFreeExpr is [gen.passFree] of e alone, in at most one clause, so the
// bound of a clause grows with its expressions and not with their product.
// The bound of a rule is built once, however many clauses read the rule.
func (g *gen) passFreeExpr(e expr, upper bool) dnf {
	if g.class(e) < clsWalk && !g.exprReadsPass(e.text) {
		return dnf{{e}}
	}
	name, negated := strings.CutPrefix(e.text, "not ")
	body, ok := g.rules[e.rule]
	if !ok || name != g.call(e.rule) {
		if upper {
			return dnfTrue
		}
		return dnfFalse
	}
	k := boundKey{rule: e.rule, upper: upper, negated: negated}
	if _, ok := g.passFrees[k]; !ok {
		b := g.passFree(body, upper != negated)
		if negated || len(b) > 1 {
			saved := g.pass
			g.pass = false
			b = g.refRule(b, prefixAnd, negated)
			g.pass = saved
		}
		g.passFrees[k] = b
	}
	return g.passFrees[k]
}

// needsChild reports whether n has no decision, whatever its target gives,
// where none of its children applies: n is a set or a policy whose algorithm
// gives none over children that do not apply. An iterate reads its scope, and
// a simplified group or a node the agent never executes decides, without
// one.
func (g *gen) needsChild(n *node) bool {
	return (n.kind == kindSet || n.kind == kindPolicy) &&
		g.nodes.Algorithms[string(n.alg)].None == spectables.NodeNotApplicable
}

// targetRegion returns where the target of n may change a decision, above the
// targets of whose nodes reach is not false: where reach holds and, as far as
// the request alone tells, n has a decision once its target holds. Whatever
// a module makes of the target of a node beside the decision of the node
// itself, such as a count of the targets that are unknown, holds only there:
// [gen.readIndex] leaves the operands of the target out of the input of the
// other requests.
func (g *gen) targetRegion(n *node, reach dnf) dnf { return g.product(reach, g.childrenApply(n)) }

// childrenApply returns where, as far as the request alone tells, the node n
// may have a decision once its target holds: everywhere for a node that needs
// no child for one ([gen.needsChild]), and otherwise where a child of n may
// have one. It is not limited by what a child reads of a pass, so n has one
// status in all passes where its own target has.
func (g *gen) childrenApply(n *node) dnf {
	if !g.needsChild(n) {
		return dnfTrue
	}
	if d, ok := g.applies[n]; ok {
		return d
	}
	var out dnf
	for _, kid := range n.kids {
		out = append(out, g.product(g.requestPart(kid.tgt.notF()), g.childrenApply(kid))...)
	}
	out = union(out)
	if len(out) > g.opt.SharedClauses {
		out = g.factor(out)
	}
	g.applies[n] = out
	return out
}

// childrenReadItem reports whether [gen.childrenApply] of n may read an operand
// that differs between the items of a bulk request.
func (g *gen) childrenReadItem(n *node) bool {
	return g.needsChild(n) &&
		slices.ContainsFunc(n.kids, func(k *node) bool { return k.tgt.item || g.childrenReadItem(k) })
}
