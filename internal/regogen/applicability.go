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

// A readKey restricts reads to a resource type, an operation, or both.
// An empty field puts no restriction on that dimension.
type readKey struct {
	typ, op    string
	impossible bool
}

// under keeps only necessary equalities. The request always supplies the
// operation and type. If either rules out the target, its other operands
// cannot make it true. A disjunction may match through another arm.
func (k readKey) under(c *policyir.Condition) readKey {
	if c == nil || len(c.Disjuncts) != 1 {
		return k
	}
	for _, a := range c.Disjuncts[0] {
		eq, ok := a.(policyir.Compare)
		if !ok || eq.Op != policyir.OpEQ {
			continue
		}
		lit, ok := eq.Right.(policyir.String)
		if !ok {
			continue
		}
		var key *string
		switch eq.Left.(type) {
		case policyir.ResourceType:
			key = &k.typ
		case policyir.Operation:
			key = &k.op
		default:
			continue
		}
		value := legacyvalue.Fold(lit.Value)
		if *key != "" && *key != value {
			k.impossible = true
			return k
		}
		*key = value
	}
	return k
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

type readIndex map[readKey]*reads

func (idx readIndex) at(k readKey) *reads {
	if idx[k] == nil {
		idx[k] = &reads{}
	}
	return idx[k]
}

// readIndex files each condition's operands under its ancestors' targets.
// It keeps no pointer to a condition or to the policy tree.
func (g *gen) readIndex(m *Module) readIndex {
	idx := readIndex{}
	all := idx.at(readKey{})
	for _, r := range m.Refs {
		if r.Kind == spectables.KindResourceType || r.Kind == spectables.KindOperation {
			all.refs = append(all.refs, r)
		}
	}
	add := func(k readKey, c *policyir.Condition) {
		if c == nil {
			return
		}
		dst := idx.at(k)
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
	predicate := func(k readKey, id predicateID) {
		if !g.filter {
			return
		}
		for _, p := range g.predicateCalls[id] {
			dst := idx.at(k)
			dst.placeholders = append(dst.placeholders, pipPlaceholders(p, g.plan(p), m.pips)...)
		}
	}
	var visit func(readKey, *policyir.PolicySet)
	visit = func(k readKey, s *policyir.PolicySet) {
		k = k.under(s.Target)
		add(k, s.Target)
		if s.Iterate != nil && s.AlwaysFails == "" && s.Isolated == "" {
			idx.at(k).iterate = true
		}
		for _, p := range s.Policies {
			pk := k.under(p.Target)
			add(pk, p.Target)
			for _, r := range p.Rules {
				rk := pk.under(r.Target)
				add(rk, r.Target)
				add(rk, r.Condition)
				predicate(rk, predicateID{s.ID, p.ID, r.ID})
			}
		}
		for _, child := range s.Sets {
			visit(k, child)
		}
	}
	for _, s := range g.tree.Sets {
		visit(readKey{}, s)
	}
	for _, sg := range g.tree.Simplified {
		for _, p := range sg.Policies {
			k := readKey{typ: g.fold(sg.ResourceType)}
			if p.Operation != "ALL" {
				k.op = g.fold(p.Operation)
			}
			if len(p.Roles) > 0 {
				idx.at(k).roles = true
			}
			add(k, p.Condition)
			predicate(k, predicateID{sg.ID, p.ID, ""})
		}
	}
	for k, d := range idx {
		if k.impossible {
			delete(idx, k)
			continue
		}
		for _, r := range d.refs {
			if r.pip != nil {
				d.placeholders = append(d.placeholders, pipPlaceholders(r.pip, r.plan, m.pips)...)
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
		queue = append(queue, readKey{typ: legacyvalue.Fold(typ), op: legacyvalue.Fold(op)})
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		if visited[k] {
			continue
		}
		visited[k] = true
		for _, key := range []readKey{{}, {typ: k.typ}, {op: k.op}, k} {
			d := m.index[key]
			if d == nil {
				continue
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
				queue = append(queue, readKey{typ: k.typ, op: op})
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
