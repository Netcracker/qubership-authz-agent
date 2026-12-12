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
	key    readKey
	except []readKey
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

func (g *guard) allows(b readKey) bool {
	for ; g != nil; g = g.parent {
		if !slices.ContainsFunc(g.alternatives, func(r restriction) bool {
			return r.key.matches(b) && !slices.ContainsFunc(r.except, func(k readKey) bool { return k.matches(b) })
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

// restrict keeps necessary conditions only. A leaf we cannot decide
// from the request keys leaves the conjunction possible.
func restrict(d []policyir.Atom) (restriction, bool) {
	var r restriction
	for _, a := range d {
		switch x := a.(type) {
		case policyir.Const:
			if !x.Value {
				return restriction{}, false
			}
		case policyir.Compare:
			if x.Op != policyir.OpEQ && x.Op != policyir.OpNE {
				continue
			}
			field, literal := x.Left, x.Right
			if _, ok := field.(policyir.String); ok {
				field, literal = literal, field
			}
			lit, ok := literal.(policyir.String)
			if !ok {
				continue
			}
			var k readKey
			switch field.(type) {
			case policyir.Operation:
				k.op = exact(lit.Value)
			case policyir.ResourceType:
				k.typ = exact(lit.Value)
			default:
				continue
			}
			if x.Op == policyir.OpNE {
				r.except = append(r.except, k)
				continue
			}
			if r.key, ok = r.key.intersect(k); !ok {
				return restriction{}, false
			}
		}
	}
	return r, true
}

// under intersects the possible keys of a target with its ancestors.
// Equality alone needs at most one entry per distinct type and operation pair.
func under(parents []readSiteKey, c *policyir.Condition) []readSiteKey {
	if c == nil || len(parents) == 0 {
		return parents
	}
	var alternatives []restriction
	exclusions := false
	for _, d := range c.Disjuncts {
		if r, ok := restrict(d); ok {
			alternatives = append(alternatives, r)
			exclusions = exclusions || len(r.except) > 0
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

// readIndex files each condition's operands under its ancestors' targets.
// It keeps no pointer to a condition or to the policy tree.
func (g *gen) readIndex(m *Module) readIndex {
	idx := readIndex{}
	all := idx.at(readSiteKey{})
	for _, r := range m.Refs {
		if r.Kind == spectables.KindResourceType || r.Kind == spectables.KindOperation {
			all.refs = append(all.refs, r)
		}
	}
	m.groupReads = map[string][]*reads{}
	addGroups := func(dst *reads, owner groupOwner) {
		for id := range g.groupUses[owner] {
			m.groupReads[id] = append(m.groupReads[id], dst)
		}
	}
	add := func(k readSiteKey, c *policyir.Condition) {
		if c == nil {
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
					dst.access = append(dst.access, legacyvalue.Fold(access.Operation))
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
	var visit func([]readSiteKey, *policyir.PolicySet)
	visit = func(parents []readSiteKey, s *policyir.PolicySet) {
		keys := under(parents, s.Target)
		for _, k := range keys {
			add(k, s.Target)
			if s.Iterate != nil && s.AlwaysFails == "" && s.Isolated == "" {
				idx.at(k).iterate = true
			}
		}
		for _, p := range s.Policies {
			pk := under(keys, p.Target)
			for _, k := range pk {
				add(k, p.Target)
			}
			for _, r := range p.Rules {
				for _, k := range under(pk, r.Target) {
					add(k, r.Target)
					add(k, r.Condition)
					predicate(k, predicateID{s.ID, p.ID, r.ID})
				}
			}
		}
		for _, child := range s.Sets {
			visit(keys, child)
		}
	}
	for _, s := range g.tree.Sets {
		visit([]readSiteKey{{}}, s)
	}
	for _, sg := range g.tree.Simplified {
		for _, p := range sg.Policies {
			k := readSiteKey{readKey: readKey{typ: exact(sg.ResourceType)}}
			if p.Operation != "ALL" {
				k.op = exact(p.Operation)
			}
			if len(p.Roles) > 0 {
				idx.at(k).roles = true
				addGroups(idx.at(k), groupOwner{roles: p})
			}
			add(k, p.Condition)
			predicate(k, predicateID{sg.ID, p.ID, ""})
		}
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

// ForBodies selects the reads a request may need before it resolves the
// subject. A bulk request shares the union. An item selects its own resource
// reads again. Non-string keys keep the whole plan.
func (m *Module) ForBodies(bodies []Body) *Module {
	if m.index == nil {
		return m
	}
	view := *m
	view.selected = map[*reads]bool{}
	view.Refs, view.placeholders, view.narrowed = nil, nil, nil
	view.Iterates, view.readsRoles = false, false
	selected := map[*Ref]fieldsUsed{}
	visited := map[readKey]bool{}
	var queue []readKey
	for _, b := range bodies {
		typ, tok := b.ResourceType.(string)
		op, ook := b.Operation.(string)
		if !tok || !ook {
			return m
		}
		queue = append(queue, readKey{typ: exact(typ), op: exact(op)})
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		if visited[k] {
			continue
		}
		visited[k] = true
		for _, key := range []readKey{{}, {typ: k.typ}, {op: k.op}, k} {
			for filter, d := range m.index[key] {
				if !filter.allows(k) {
					continue
				}
				view.selected[d] = true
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
					queue = append(queue, readKey{typ: k.typ, op: keyPart{op, true}})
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
		item.emit &= use.read | fieldsKnown | fieldBit(fieldClass) | fieldBit(fieldState)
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
