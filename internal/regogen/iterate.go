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

// An iterate over subject.permissionScope evaluates its set once per
// assignment of the subject's permission scope, and combines the passes by
// the iterate's algorithm. The projection writes the passes to input.scope_passes, each
// with the records of the scope keys the module reads in the layout of the
// input (p.state["subject.permissionScope.x"], ...), and sets input.scope_failed
// when the
// permission scope cannot be read. The subtree of the set is translated with
// the pass as a parameter: its rules are functions of p, and a pass value
// reads p.
//
// No pass is no kid, so an empty scope gives the algorithm's outcome over no
// children. A failed scope makes the iterate fail as a source by itself
// ([failsWithTheScope]) under its set's target.
//
// The items of a bulk request share the passes. Where the set below an
// iterate reads nothing that differs between the items, whether some pass
// gives the set an outcome is the same for every item, so
// a bulk request decides it once ([Bulk.SharePasses]), at the first item
// that reads it, and its items read the answer through nc.bulk.pass instead
// of walking the passes. So does a search of the passes for a target unknown
// through a failed source that reads nothing that differs between the items
// ([gen.passRule]).

import (
	"slices"

	"authz-agent/internal/policyir"
)

const scopeFailed = "input." + memberScopeFailed

// anyPass returns the clauses of "some pass of iterate node n has flag f", or
// of their negation, as a reference to a rule: a rule keeps the pass variable
// out of the clause that reads it.
func (g *gen) anyPass(n *node, f nodeFlag, negate bool) (dnf, error) {
	name := n.id + "_any_" + f.String()
	if b, ok := g.anyBodies[name]; !ok || b.forFailedDenial && !g.forFailedDenial {
		saved := g.pass
		g.pass = true
		d, err := g.flag(n.kids[0], f)
		if err != nil {
			g.pass = saved
			return nil, err
		}
		fn := g.rule(n.id+"_pass_"+f.String(), d)
		g.pass = saved
		body := dnf{{{cls: clsWalk, text: "some p in input." + memberScopePasses}, {cls: clsWalk, text: g.call(fn), rule: fn}}}
		switch {
		case d.isFalse():
			body = dnfFalse
		case !g.filter && !n.kids[0].readsItem():
			// outside a bulk request no input.shared_passes is there, and
			// the module walks the passes
			body[0] = append(clause{{cls: clsCheck, text: "not input." + memberSharedPasses}}, body[0]...)
			body = append(body, clause{{cls: clsCheck, text: "input." + memberSharedPasses},
				{cls: clsCheck, text: BulkPassDecl.Name + "(" + lit(name) + ")"}})
			if !ok {
				g.sharedPasses = append(g.sharedPasses, name)
			}
		}
		g.rule(name, body)
		g.anyBodies[name] = anyBody{body, g.forFailedDenial}
	}
	if negate {
		if g.anyBodies[name].isFalse() {
			return dnfTrue, nil
		}
		return dnf{{{cls: clsCheck, text: "not " + name, rule: name}}}, nil
	}
	if g.anyBodies[name].isFalse() {
		return dnfFalse, nil
	}
	return dnf{{{cls: clsCheck, text: name, rule: name}}}, nil
}

// readsItem reports whether the subtree of n reads an operand that differs
// between the items of a bulk request ([gen.atomReadsItem]), so that a pass of
// an iterate above it may give each item another outcome.
func (n *node) readsItem() bool {
	for _, c := range []*cond{n.tgt, n.cond} {
		if c != nil && c.item {
			return true
		}
	}
	for _, k := range n.kids {
		if k.readsItem() {
			return true
		}
	}
	return false
}

// atomReadsItem reports whether a reads an operand that differs between the
// items of a bulk request ([perItem]), as the answer of a PIP whose call reads
// the item does, or is no comparison: a decision on another operation. An
// operand with no reference yet counts as one that differs.
func (g *gen) atomReadsItem(a policyir.Atom) bool {
	switch a := a.(type) {
	case policyir.Const, policyir.IsM2M:
		return false
	case policyir.Compare:
		return g.operandReadsItem(a.Left) || g.operandReadsItem(a.Right)
	}
	return true
}

func (g *gen) operandReadsItem(o policyir.Operand) bool {
	switch o.(type) {
	case nil, policyir.String, policyir.Number, policyir.Bool, policyir.List, policyir.Pattern, policyir.PassValue:
		return false
	case policyir.Operation:
		return g.fixedOp == nil
	case policyir.Resource, policyir.ResourceType:
		return true
	}
	k, ok := SpecKey(o)
	if !ok {
		return true
	}
	r, ok := g.refs[k]
	return !ok || perItem(r)
}

// sharedPassesOf returns the passes the items of a bulk request share in m,
// or nil where m has none: the rules whose call of nc.bulk.pass an expression
// of m holds. A rule the generator built but no emitted rule reads
// is left out, so two modules of the same text share the same passes. The
// query reads the decision module where m has one, which holds every rule of
// the module and more, and the module otherwise.
func (g *gen) sharedPassesOf(m *Module) *sharedPasses {
	called := map[string]bool{}
	for text := range g.written {
		called[g.readsOf(text).sharedPass] = true
	}
	var names []string
	reads := map[string][]Read{}
	byID := g.refsByID()
	for _, n := range g.sharedPasses {
		if called[n] {
			names = append(names, n)
			reads[n] = g.sourcesOf(n, byID)
		}
	}
	if len(names) == 0 {
		return nil
	}
	pkg, text := g.opt.Package, m.Text
	if m.DecisionText != "" {
		pkg, text = g.opt.Package+"_decision", m.DecisionText
	}
	return &sharedPasses{names: names, reads: reads, text: text,
		query: "held := data." + pkg + "[input." + memberSharedPass + "]"}
}

// sourcesOf returns the sources whose records the rule name may read, itself
// or through the rules it reads, in the order of the references, each with the
// fields that those rules read. Each has fieldSubsetLeft too: no rule reads
// that mark, but where any policy of the item compares the source on the left of
// IS SUBSET, it can turn the whole record into a failure ([checkSize]).
func (g *gen) sourcesOf(name string, byID map[string]*Ref) []Read {
	found := refFields{}
	seen := map[string]bool{}
	for todo := []string{name}; len(todo) > 0; {
		rule := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, c := range g.rules[rule] {
			for _, e := range c {
				for _, s := range g.readsOf(e.text).sources {
					found[byID[g.vars[s.ref]]] |= s.fields | fieldBit(fieldSubsetLeft)
				}
				if !seen[e.rule] {
					seen[e.rule] = true
					todo = append(todo, e.rule)
				}
			}
		}
	}
	out := make([]Read, 0, len(found))
	for r, fields := range found {
		out = append(out, Read{r, fields, fields})
	}
	slices.SortFunc(out, func(a, b Read) int { return a.order - b.order })
	return out
}
