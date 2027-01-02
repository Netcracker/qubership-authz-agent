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

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/policyir"
)

// takes records that the module reads the rail d of c.
func (c *cond) takes(d dnf) {
	if o := c.owner.condition; o != nil {
		c.g.taken[o] = append(c.g.taken[o], d)
	}
}

// excludes records clauses whose reads of the type and the operation every
// request carries, whichever policies apply to it: without the fields that show
// a condition not true, the module could take the condition for true. Their
// other operands are read under the conditions alone.
func (g *gen) excludes(d dnf) { g.excluding = append(g.excluding, d) }

// provable returns the false rail d without the expressions that hold wherever
// the rest of their clause holds, which only help the rule index
// ([segmentGuards]). Every request carries what a false rail reads of the type
// and the operation ([gen.excludes]), and those expressions read a list as long
// as the value.
func provable(d dnf) dnf {
	out := make(dnf, len(d))
	for i, c := range d {
		out[i] = slices.DeleteFunc(slices.Clone(c), func(e expr) bool { return e.test != nil && e.test.kind == "noop" })
	}
	return out
}

// refFields holds fields of the records of references.
type refFields map[*Ref]fieldSet

func (f refFields) add(from refFields) {
	for r, fields := range from {
		f[r] |= fields
	}
}

// exprReads is what an expression of a module reads.
type exprReads struct {
	// pass is set where the expression reads the variable p.
	pass bool
	// fields are the fields of the records in the input or in p.
	fields []fieldReads
	// sharedPass is the rule that a call of nc.bulk.pass names, empty for any
	// other expression.
	sharedPass string
	// sources are the reads of the records of sources, whose ref is the Var of
	// the source rather than the ID: fieldsKnown where the expression binds the
	// record ([side.bind]), and each field it reads of a record bound before.
	sources []fieldReads
}

// readsOf returns what the expression text reads, as a parse of it finds: a
// string of a policy inside the expression reads nothing, whatever it spells.
func (g *gen) readsOf(text string) exprReads {
	if r, ok := g.textReads[text]; ok {
		return r
	}
	x, err := ast.ParseExpr(text)
	// no module that holds an expression that does not parse compiles
	r := exprReads{pass: err != nil}
	if err == nil {
		r = readsOfExpr(x)
	}
	if g.textReads == nil {
		g.textReads = map[string]exprReads{}
	}
	g.textReads[text] = r
	return r
}

func readsOfExpr(x *ast.Expr) exprReads {
	var out exprReads
	ast.WalkVars(x, func(v ast.Var) bool {
		out.pass = out.pass || v == passVar
		for _, rule := range []string{"pip_", "ent_"} {
			if source, ok := strings.CutPrefix(string(v), rule); ok {
				out.sources = append(out.sources, fieldReads{source, fieldsKnown})
			}
		}
		return false
	})
	if x.IsCall() && x.Operator().Equal(BulkPassDecl.Ref()) {
		name, _ := x.Operand(0).Value.(ast.String)
		out.sharedPass = string(name)
	}
	ast.WalkRefs(x, func(r ast.Ref) bool {
		if v, ok := r[0].Value.(ast.Var); ok && len(r) > 1 {
			if source, ok := strings.CutPrefix(string(v), "p_"); ok {
				field, _ := r[1].Value.(ast.String)
				out.sources = append(out.sources, fieldReads{source, fieldBit(string(field))})
			}
		}
		if len(r) < 3 || !r[0].Equal(ast.InputRootDocument) && r[0].Value.Compare(passVar) != 0 {
			return false
		}
		field, _ := r[1].Value.(ast.String)
		id, ok := r[2].Value.(ast.String)
		if i := slices.Index(recordFields, string(field)); ok && i >= 0 {
			out.fields = append(out.fields, fieldReads{string(id), 1 << i})
		}
		return false
	})
	return out
}

// refsByID returns the references of the module by their IDs.
func (g *gen) refsByID() map[string]*Ref {
	out := make(map[string]*Ref, len(g.refList))
	for _, r := range g.refList {
		out[r.ID] = r
	}
	return out
}

// railReads finds the fields of the records in the input that the rails of a
// condition read, directly and through the rules that conditions share.
type railReads struct {
	g          *gen
	byID       map[string]*Ref
	rules      map[string]refFields
	conditions map[*policyir.Condition]refFields
	// all holds the fields that the conditions of the module read.
	all refFields
}

func newRailReads(g *gen) *railReads {
	x := &railReads{g: g, byID: g.refsByID(), rules: map[string]refFields{},
		conditions: map[*policyir.Condition]refFields{}, all: refFields{}}
	for c, rails := range g.taken {
		read := refFields{}
		for _, d := range rails {
			read.add(x.clauses(d))
		}
		x.conditions[c] = read
		x.all.add(read)
	}
	return x
}

func (x *railReads) clauses(d dnf) refFields {
	out := refFields{}
	for _, c := range d {
		for _, e := range c {
			for _, f := range x.g.readsOf(e.text).fields {
				out[x.byID[f.ref]] |= f.fields
			}
			if e.rule != "" && x.g.shared[e.rule] {
				out.add(x.rule(e.rule))
			}
		}
	}
	return out
}

func (x *railReads) rule(name string) refFields {
	f, ok := x.rules[name]
	if !ok {
		f = x.clauses(x.g.rules[name])
		x.rules[name] = f
	}
	return f
}
