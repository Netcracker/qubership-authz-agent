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
)

// Expression classes. A clause writes its expressions in this order
// ([gen.ordered]), because OPA evaluates a body in the order written: what the
// type and the operation alone decide first, so that a policy they exclude
// reads nothing else, and the network last. The rule index of OPA does not
// depend on the order.
const (
	clsTargetEq    = iota // clsIndexEq of the type or the operation
	clsTargetIn           // clsIndexIn of the type or the operation
	clsTargetCheck        // clsCheck of the type or the operation
	clsIndexEq            // an equality the rule index of OPA uses
	clsIndexIn            // a membership the rule index of OPA uses
	clsCheck              // a check after the index; a reference to a rule has the class its body gives it
	clsRule               // a reference to a rule that walks nothing and reads no path or source
	clsPath               // the binding of a path of the resource
	clsAfterPath          // a check of such a value, or a reference to a rule that reads one and no source
	clsWalk               // the variable of a walk over the passes or the candidates, and what reads it
	clsBuiltin            // the binding of a source
	clsAfterBuilt         // a check of the value of a source
	clsSourceRule         // a reference to a rule that reads a source
)

// expr is one expression of a clause body.
type expr struct {
	cls  int
	text string
	// fact records what the expression requires of one reference, so that a
	// product can drop a clause that requires two states, or classes that no
	// value has at once, of it.
	fact fact
	// test is the expression as a subject-group test, or nil when the group
	// evaluator does not know it.
	test *test
	// once is the text that answers the expression once per bulk request
	// where it walks a list and reads nothing that differs between the items
	// ([sharedWalk]); a leaf the subject groups do not answer takes it in
	// place of text ([answerOnce]). It is empty for any other expression.
	once string
	// rule names the rule the expression references, or is empty.
	rule string
	// element is the variable of a walk over a list that the expression binds
	// or reads, or is empty.
	element string
	// src is the leaf the expression came from, for the comments of the
	// module; nil for an expression no leaf wrote.
	src *exprSrc
	// cell is the comment after the expression: for a subject group, the
	// comparisons it holds; for a comparison of a number with a literal, the
	// literal's number.
	cell string
}

// fact is the requirement an expression puts on a reference: a state, a class
// or one of several classes (which implies the state VALUE), or any value at
// all (state VALUE).
type fact struct {
	ref   string
	field factField
	val   string
	// vals are the classes a factClass allows when there are several; val
	// is then empty.
	vals []string
}

// factField is what a fact requires of its reference.
type factField byte

// The fields of a fact; the zero factField is no fact.
const (
	factState factField = iota + 1
	factClass
	factValue
)

// clause is a conjunction of expressions without repeats.
type clause []expr

// dnf is a disjunction of clauses. The empty dnf is false; a dnf holding one
// empty clause is true.
type dnf []clause

var (
	dnfTrue  = dnf{clause{}}
	dnfFalse = dnf{}
)

func (c clause) key() string {
	texts := make([]string, len(c))
	for i, e := range c {
		texts[i] = e.text
	}
	slices.Sort(texts)
	return strings.Join(texts, "\x00")
}

func (d dnf) key() string {
	keys := make([]string, len(d))
	for i, c := range d {
		keys[i] = c.key()
	}
	return strings.Join(keys, "\x01")
}

func (d dnf) isTrue() bool  { return len(d) == 1 && len(d[0]) == 0 }
func (d dnf) isFalse() bool { return len(d) == 0 }

// conj joins clauses, keeping the first of repeated expressions.
func conj(parts ...clause) clause {
	var out clause
	seen := map[string]bool{}
	for _, p := range parts {
		for _, e := range p {
			if !seen[e.text] {
				seen[e.text] = true
				out = append(out, e)
			}
		}
	}
	return out
}

// union joins disjunctions, dropping repeated clauses.
func union(ds ...dnf) dnf {
	out := dnf{}
	seen := map[string]bool{}
	for _, d := range ds {
		for _, c := range d {
			k := c.key()
			if !seen[k] {
				seen[k] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// prod is a × b without the clauses that cannot hold.
func prod(a, b dnf) dnf {
	out := make(dnf, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			c := conj(x, y)
			if consistent(c) {
				out = append(out, c)
			}
		}
	}
	return union(out)
}

// consistent reports whether a clause can hold: one state per reference, a
// class that every class check of the reference allows, and a value only in
// the state VALUE. A product of two leaves over one reference often asks for
// two states at once; such a clause never holds and only costs the compiler.
func consistent(c clause) bool {
	type slot struct {
		ref   string
		field factField
	}
	seen := map[slot]string{}
	classes := map[string][]string{}
	set := func(ref string, field factField, v string) bool {
		k := slot{ref, field}
		if old, ok := seen[k]; ok {
			return old == v
		}
		seen[k] = v
		return true
	}
	for _, e := range c {
		f := e.fact
		switch f.field {
		case factState:
			if !set(f.ref, factState, f.val) {
				return false
			}
		case factClass:
			if !set(f.ref, factState, "VALUE") {
				return false
			}
			vs := f.vals
			if vs == nil {
				vs = []string{f.val}
			}
			if old, ok := classes[f.ref]; ok {
				vs = slices.DeleteFunc(slices.Clone(vs), func(v string) bool { return !slices.Contains(old, v) })
				if len(vs) == 0 {
					return false
				}
			}
			classes[f.ref] = vs
		case factValue:
			if !set(f.ref, factState, "VALUE") {
				return false
			}
		}
	}
	return true
}

// indexed reports whether the rule index of OPA uses e.
func (e expr) indexed() bool { return e.cls <= clsIndexIn && e.cls != clsTargetCheck }

// guarded reports whether every clause has an expression the index uses.
func guarded(d dnf) bool {
	for _, c := range d {
		if !slices.ContainsFunc(c, expr.indexed) {
			return false
		}
	}
	return true
}

// refsNodeRule reports whether a clause of d references the rule of a node or
// a materialized rule: any rule but a condition rail's and a decision for
// another operation's.
func (g *gen) refsNodeRule(d dnf) bool {
	for _, c := range d {
		for _, e := range c {
			if e.rule != "" && !g.light[e.rule] {
				return true
			}
		}
	}
	return false
}
