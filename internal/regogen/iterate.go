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
// iterate reads nothing that differs between the items and calls no source,
// whether some pass gives the set an outcome is the same for every item, so
// a bulk request decides it once ([Bulk.SharePasses]), at the first item
// that reads it, and its items read the answer through nc.bulk.pass instead
// of walking the passes. So does a search of the passes for a target unknown
// through a failed source that reads nothing that differs between the items
// ([gen.passRule]).

import (
	"strings"

	"authz-agent/internal/policyir"
)

const scopeFailed = "input." + memberScopeFailed

// anyPass returns the clauses of "some pass of iterate node n has bound b
// equal to x", or of their negation, as a reference to a rule: a rule keeps
// the pass variable out of the clause that reads it.
func (g *gen) anyPass(n *node, b, x string, negate bool) (dnf, error) {
	name := n.id + "_any_" + b + x
	if _, ok := g.anyBodies[name]; !ok {
		saved := g.pass
		g.pass = true
		d, err := g.flag(n.kids[0], b, x)
		if err != nil {
			g.pass = saved
			return nil, err
		}
		fn := g.rule(n.id+"_pass_"+b+x, d)
		g.pass = saved
		body := dnf{{{cls: clsCheck, text: "some p in input." + memberScopePasses}, {cls: clsCheck, text: g.call(fn), rule: fn}}}
		switch {
		case d.isFalse():
			body = dnfFalse
		case !g.filter && !n.kids[0].readsItem():
			// outside a bulk request no input.shared_passes is there, and
			// the module walks the passes
			body[0] = append(clause{{cls: clsCheck, text: "not input." + memberSharedPasses}}, body[0]...)
			body = append(body, clause{{cls: clsCheck, text: "input." + memberSharedPasses},
				{cls: clsCheck, text: BulkPassDecl.Name + "(" + lit(name) + ")"}})
			g.sharedPasses = append(g.sharedPasses, name)
		}
		g.rule(name, body)
		g.anyBodies[name] = body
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
// between the items of a bulk request, or calls a source, so that a pass of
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
// items of a bulk request ([perItem]), or calls a source: a decision on the
// resource, a PIP the module calls, or the entitlements service. An operand
// with no reference yet counts as one that does.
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
	return !ok || perItem(r) || r.Network || r.pip != nil || r.ent != nil
}

// sharedPassesOf returns the passes the items of a bulk request share in m,
// or nil where m has none: the rules whose call of nc.bulk.pass m's text or
// decision text holds. A rule the generator built but no emitted rule reads
// is left out, so two modules of the same text share the same passes. The
// query reads the decision module where m has one, which holds every rule of
// the module and more, and the module otherwise.
func (g *gen) sharedPassesOf(m *Module) *sharedPasses {
	called := map[string]bool{}
	for _, text := range []string{m.Text, m.DecisionText} {
		for rest := text; ; {
			_, after, ok := strings.Cut(rest, BulkPassDecl.Name+"(")
			if !ok {
				break
			}
			call, tail, _ := strings.Cut(after, ")")
			called[call], rest = true, tail
		}
	}
	var names []string
	for _, n := range g.sharedPasses {
		if called[lit(n)] {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil
	}
	pkg, text := g.opt.Package, m.Text
	if m.DecisionText != "" {
		pkg, text = g.opt.Package+"_decision", m.DecisionText
	}
	return &sharedPasses{names: names, text: text,
		query: "held := data." + pkg + "[input." + memberSharedPass + "]"}
}
