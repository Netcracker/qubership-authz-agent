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

	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// A missing constraint matches any string, including the empty string.
type keyPart struct {
	value string
	set   bool
}

func exact(s string) keyPart { return keyPart{legacyvalue.Fold(s), true} }

type readKey struct{ typ, op keyPart }

type restriction struct {
	key          readKey
	falseClauses [][]*test
}

// A guard keeps alternatives with exclusions together. Expanding the
// exclusions across nested ORs could multiply the number of index entries.
type guard struct {
	parent       *guard
	alternatives []restriction
}

func (k readKey) matches(b readKey) bool {
	return (!k.typ.set || k.typ == b.typ) && (!k.op.set || k.op == b.op)
}

func (g *guard) allows(b readKey, e *groupEval) bool {
	for ; g != nil; g = g.parent {
		if !slices.ContainsFunc(g.alternatives, func(r restriction) bool {
			return r.key.matches(b) && !slices.ContainsFunc(r.falseClauses, e.clauseHolds)
		}) {
			return false
		}
	}
	return true
}

type readSiteKey struct {
	readKey
	guard *guard
}

func (k readKey) intersect(other readKey) (readKey, bool) {
	if !k.typ.set {
		k.typ = other.typ
	}
	if !k.op.set {
		k.op = other.op
	}
	return k, other.matches(k)
}

// keyEquality extracts the indexable part of a comparison.
func keyEquality(c policyir.Compare) (readKey, bool) {
	if c.Op != policyir.OpEQ {
		return readKey{}, false
	}
	field, value := c.Left, c.Right
	if _, ok := field.(policyir.String); ok {
		field, value = value, field
	}
	lit, ok := value.(policyir.String)
	if !ok {
		return readKey{}, false
	}
	switch field.(type) {
	case policyir.Operation:
		return readKey{op: exact(lit.Value)}, true
	case policyir.ResourceType:
		return readKey{typ: exact(lit.Value)}, true
	}
	return readKey{}, false
}

// keyClauses keeps the translator's proofs of falsehood that need only
// the two request keys. A missing test leaves the comparison possible.
func keyClauses(d dnf) [][]*test {
	index := func(ref string) int {
		switch ref {
		case "resourceType":
			return 0
		case "operation":
			return 1
		case "":
			return -1
		}
		return -2
	}
	var out [][]*test
next:
	for _, cl := range d {
		var tests []*test
		for _, x := range cl {
			if x.test == nil || !groupTests[x.test.kind] || x.test.kind == "m2m" {
				continue next
			}
			t := *x.test
			t.refIndex, t.rightRefIndex = index(t.ref), index(t.rightRef)
			if t.refIndex == -2 || t.rightRefIndex == -2 {
				continue next
			}
			tests = append(tests, &t)
		}
		out = append(out, tests)
	}
	return out
}

func restrict(d []policyir.Atom, rails []leafRails) (restriction, bool) {
	var r restriction
	for i, a := range d {
		if cmp, ok := a.(policyir.Compare); ok {
			if k, indexed := keyEquality(cmp); indexed {
				if r.key, ok = r.key.intersect(k); !ok {
					return restriction{}, false
				}
				continue
			}
		}
		if rails[i].f.isTrue() {
			return restriction{}, false
		}
		r.falseClauses = append(r.falseClauses, keyClauses(rails[i].f)...)
	}
	return r, true
}

// under intersects the possible keys of a target with its ancestors.
// Equality alone needs at most one entry per distinct type and operation pair.
func (g *gen) under(parents []readSiteKey, c *policyir.Condition) []readSiteKey {
	if len(g.targets[c]) == 0 || len(parents) == 0 {
		return parents
	}
	var alternatives []restriction
	exclusions := false
	for i, d := range c.Disjuncts {
		if r, ok := restrict(d, g.targets[c][i]); ok {
			alternatives = append(alternatives, r)
			exclusions = exclusions || len(r.falseClauses) > 0
		}
	}
	filter := parents[0].guard
	if exclusions {
		filter = &guard{filter, alternatives}
	}
	var keys []readSiteKey
	seen := map[readKey]bool{}
	for _, parent := range parents {
		for _, r := range alternatives {
			if k, ok := parent.intersect(r.key); ok && !seen[k] {
				seen[k] = true
				keys = append(keys, readSiteKey{k, filter})
			}
		}
	}
	return keys
}

type predicateID struct{ set, policy, rule string }

type fieldsUsed struct {
	read     fieldSet
	segments bool
}

type reads struct {
	fields         map[*Ref]fieldsUsed
	refs           []*Ref
	access         []string
	placeholders   []string
	iterate, roles bool
}

type readIndex map[readKey]map[*guard]*reads

func (idx readIndex) at(k readSiteKey) *reads {
	if idx[k.readKey] == nil {
		idx[k.readKey] = map[*guard]*reads{}
	}
	if idx[k.readKey][k.guard] == nil {
		idx[k.readKey][k.guard] = &reads{}
	}
	return idx[k.readKey][k.guard]
}

// decidesAlone reports whether the set or the policy n has a decision where
// none of its children applies.
func (g *gen) decidesAlone(n *node) bool {
	return g.nodes.Algorithms[string(n.alg)].None != spectables.NodeNotApplicable
}

// readIndex files the operands that the module reads of each condition at or
// below tops under the requests in which the node of the condition may apply.
// The target of a node that has no decision where none of its children applies
// goes under the requests of the children: without one of them, no value of
// the target changes the decision. It keeps no pointer to a condition or to
// the policy tree.
func (g *gen) readIndex(m *Module, tops []*node) readIndex {
	idx := readIndex{}
	all := idx.at(readSiteKey{})
	for _, r := range m.Refs {
		switch r.Kind {
		case spectables.KindResourceType:
			m.keyRefs[0] = r
		case spectables.KindOperation:
			m.keyRefs[1] = r
		default:
			continue
		}
		all.refs = append(all.refs, r)
	}
	m.groupReads = map[string][]*reads{}
	addGroups := func(dst *reads, owner groupOwner) {
		for id := range g.groupUses[owner] {
			m.groupReads[id] = append(m.groupReads[id], dst)
		}
	}
	add := func(k readSiteKey, c *policyir.Condition) {
		if !g.read[c] {
			return
		}
		dst := idx.at(k)
		addGroups(dst, groupOwner{condition: c})
		for _, side := range g.operands[c] {
			if dst.fields == nil {
				dst.fields = map[*Ref]fieldsUsed{}
			}
			r := side.ref
			use, seen := dst.fields[r]
			if !seen {
				dst.refs = append(dst.refs, r)
			}
			dst.fields[r] = fieldsUsed{use.read | side.read, use.segments || side.segments}
		}
		for _, d := range c.Disjuncts {
			for _, a := range d {
				if access, ok := a.(policyir.Access); ok {
					dst.access = append(dst.access, access.Operation)
				}
			}
		}
	}
	predicate := func(k readSiteKey, id predicateID) {
		if !g.filter {
			return
		}
		for _, p := range g.predicateCalls[id] {
			dst := idx.at(k)
			dst.placeholders = append(dst.placeholders, pipPlaceholders(p, g.plan(p), m.pips)...)
		}
	}
	// visit files what n and the nodes below it read, and returns the keys
	// of the requests in which n may be applicable.
	var visit func([]readSiteKey, *node) []readSiteKey
	visit = func(parents []readSiteKey, n *node) []readSiteKey {
		if n.kind == kindSimplified {
			for _, s := range n.simp {
				k := readSiteKey{readKey: s.keys}
				if len(s.roles) > 0 {
					idx.at(k).roles = true
					addGroups(idx.at(k), groupOwner{roles: s.c.owner.roles})
				}
				add(k, s.c.owner.condition)
				predicate(k, s.pred)
			}
			return parents
		}
		keys := g.under(parents, n.tgt.owner.condition)
		applies := keys
		if n.kind == kindSet || n.kind == kindPolicy {
			applies = nil
			for _, kid := range n.kids {
				applies = append(applies, visit(keys, kid)...)
			}
			if g.decidesAlone(n) {
				applies = keys
			}
		}
		seen := map[readSiteKey]bool{}
		applies = slices.DeleteFunc(slices.Clone(applies), func(k readSiteKey) bool {
			defer func() { seen[k] = true }()
			return seen[k]
		})
		for _, k := range applies {
			add(k, n.tgt.owner.condition)
			switch n.kind {
			case kindRule:
				add(k, n.cond.owner.condition)
				predicate(k, n.pred)
			case kindIterate:
				idx.at(k).iterate = true
			}
		}
		if n.kind == kindIterate {
			visit(keys, n.kids[0])
		}
		return applies
	}
	for _, n := range tops {
		visit([]readSiteKey{{}}, n)
	}
	for _, bucket := range idx {
		for _, d := range bucket {
			for _, r := range d.refs {
				if r.pip != nil {
					d.placeholders = append(d.placeholders, pipPlaceholders(r.pip, r.plan, m.pips)...)
				}
			}
		}
	}
	return idx
}

type requestKeys struct{ typ, op string }

// evaluator binds the two slots of keyClauses once for all guards.
// Keep the original spelling for comparisons that read the text.
func (k requestKeys) evaluator(refs [2]*Ref) groupEval {
	e := groupEval{recs: make([]Record, len(refs)), loaded: []int8{1, 1}}
	for i, value := range [...]string{k.typ, k.op} {
		if r := refs[i]; r != nil {
			e.recs[i] = record(r, Resolved{State: spectables.StateValue, Value: value})
		}
	}
	return e
}

// ForBodies selects the reads a request may need before it resolves the
// subject. A bulk request shares the union. An item selects its own resource
// reads again. Non-string keys keep the whole plan.
func (m *Module) ForBodies(bodies []Body) *Module {
	if m.index == nil {
		return m
	}
	view := *m
	if m.ix != nil {
		view.selected = map[*reads]bool{}
	}
	view.Refs, view.placeholders, view.narrowed = nil, nil, nil
	view.Iterates, view.readsRoles = false, false
	selected := map[*Ref]fieldsUsed{}

	visited := map[requestKeys]bool{}
	var queue []requestKeys
	for _, b := range bodies {
		typ, tok := b.ResourceType.(string)
		op, ook := b.Operation.(string)
		if !tok || !ook {
			return m
		}
		queue = append(queue, requestKeys{typ, op})
	}
	for len(queue) > 0 {
		raw := queue[0]
		queue = queue[1:]
		if visited[raw] {
			continue
		}
		visited[raw] = true
		k := readKey{exact(raw.typ), exact(raw.op)}
		var e groupEval
		for _, key := range []readKey{{}, {typ: k.typ}, {op: k.op}, k} {
			for filter, d := range m.index[key] {
				if filter != nil && e.recs == nil {
					e = raw.evaluator(m.keyRefs)
				}
				if !filter.allows(k, &e) {
					continue
				}
				if view.selected != nil {
					view.selected[d] = true
				}
				view.Iterates = view.Iterates || d.iterate
				view.readsRoles = view.readsRoles || d.roles
				for _, r := range d.refs {
					use, seen := selected[r]
					if !seen {
						view.Refs = append(view.Refs, r)
					}
					fields := d.fields[r]
					selected[r] = fieldsUsed{use.read | fields.read, use.segments || fields.segments}
				}
				for _, p := range d.placeholders {
					if !slices.Contains(view.placeholders, p) {
						view.placeholders = append(view.placeholders, p)
					}
				}
				for _, op := range d.access {
					queue = append(queue, requestKeys{raw.typ, op})
				}
			}
		}
	}
	for i, r := range view.Refs {
		use := selected[r]
		// The operation and resource type are always present. Other
		// references need only the fields of applicable comparisons.
		if use.read == 0 || use.read == r.read && use.segments == r.Segments {
			continue
		}
		item := *r
		item.read, item.Segments = use.read, use.segments
		item.emit &= use.read | fieldsKnown
		view.Refs[i] = &item
		if r.Network {
			if view.narrowed == nil {
				view.narrowed = map[string]fieldSet{}
			}
			key := r.ID
			if r.ent != nil {
				key = r.Key
			}
			view.narrowed[key] = use.read
		}
	}
	slices.SortFunc(view.Refs, func(a, b *Ref) int { return a.order - b.order })
	if len(bodies) == 1 {
		view.index = nil
	}
	return &view
}
