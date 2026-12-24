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

// railReads finds the fields of the records in the input that the rails of a
// condition read, directly and through the rules that conditions share.
type railReads struct {
	g          *gen
	byIndex    map[string]*Ref
	texts      map[string]refFields
	rules      map[string]refFields
	conditions map[*policyir.Condition]refFields
	// all holds the fields that the conditions of the module read.
	all refFields
}

func newRailReads(g *gen) *railReads {
	x := &railReads{g: g, byIndex: map[string]*Ref{}, texts: map[string]refFields{}, rules: map[string]refFields{},
		conditions: map[*policyir.Condition]refFields{}, all: refFields{}}
	for _, r := range g.refList {
		x.byIndex[refIndex(r.ID)] = r
	}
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
			out.add(x.text(e.text))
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

func (x *railReads) text(s string) refFields {
	f, ok := x.texts[s]
	if ok {
		return f
	}
	for _, m := range fieldReadRE.FindAllStringSubmatch(s, -1) {
		i := slices.Index(recordFields, m[1])
		if r := x.byIndex[m[2]]; i >= 0 && r != nil {
			if f == nil {
				f = refFields{}
			}
			f[r] |= 1 << i
		}
	}
	x.texts[s] = f
	return f
}
