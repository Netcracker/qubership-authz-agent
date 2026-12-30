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
	"encoding/binary"
	"maps"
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

// folded is the constraint that a part of a key equals s after
// [legacyvalue.Fold], so that the case of s does not matter.
func folded(s string) keyPart { return keyPart{legacyvalue.Fold(s), true} }

// A readKey is the resource type and the operation of a request, or what a
// condition requires of them.
type readKey struct{ typ, op keyPart }

// A restriction is what one disjunct of a target requires of a request: key,
// and that no clause of falseClauses holds, since each proves the disjunct
// false.
type restriction struct {
	key          readKey
	falseClauses [][]*test
}

// A guard decides for which requests the index files a read. It admits a
// request where it and each of its parents have an alternative whose key
// matches the request and none of whose falseClauses hold ([guard.allows]); a
// nil guard admits every request.
//
// The alternatives of one target, with their exclusions, stay together in one
// guard: expanding the exclusions across nested ORs could multiply the number
// of index entries.
type guard struct {
	parent       *guard
	alternatives []restriction
	// parts are the keys that the guard and its parents read.
	parts keyParts
}

func newGuard(parent *guard, alternatives []restriction) *guard {
	g := &guard{parent: parent, alternatives: alternatives}
	if parent != nil {
		g.parts = parent.parts
	}
	for _, r := range alternatives {
		g.parts |= r.key.parts()
		for _, c := range r.falseClauses {
			for _, t := range c {
				for _, i := range []int{t.refIndex, t.rightRefIndex} {
					if i >= 0 {
						g.parts |= 1 << i
					}
				}
			}
		}
	}
	return g
}

// keyParts is a set of the keys of a request: the resource type, the
// operation, both, or neither.
type keyParts uint8

const (
	partType keyParts = 1 << iota
	partOperation
	allKeyParts = partType | partOperation
)

func (k readKey) parts() keyParts {
	var p keyParts
	if k.typ.set {
		p |= partType
	}
	if k.op.set {
		p |= partOperation
	}
	return p
}

func (k readKey) matches(b readKey) bool {
	return (!k.typ.set || k.typ == b.typ) && (!k.op.set || k.op == b.op)
}

func (g *guard) allows(b readKey, e *guardEval) bool {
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
		return readKey{op: folded(lit.Value)}, true
	case policyir.ResourceType:
		return readKey{typ: folded(lit.Value)}, true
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
		filter = newGuard(filter, alternatives)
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

// A readSet is what the conditions of some nodes read: the operands in the
// order of [Module.Refs], and the rest as sorted sets.
type readSet struct {
	// forFailedDenial holds the reads marked by [gen.forFailedDenial].
	forFailedDenial *readSet
	// failedDenial reports whether a node in this set may deny under
	// a target over a failed source.
	failedDenial bool
	refs         []Read
	// access holds the operations whose decisions the conditions name.
	access []string
	// asks maps an operation to the operations whose decisions its own
	// decision reads in these conditions. It serves the decisions that another
	// decision reads. For them access is too broad, as it also holds what only
	// the decisions for other operations read.
	asks           map[string][]string
	placeholders   []string
	iterate, roles bool
	groups         []*groupSet
	// failing holds the [Failure.Part]s that the nodes and the conditions
	// fail for.
	failing []string
}

// union returns what a and b read together. It changes neither.
func (a *readSet) union(b *readSet) *readSet {
	switch {
	case a == nil || a == b:
		return b
	case b == nil:
		return a
	}
	out := &readSet{
		forFailedDenial: a.forFailedDenial.union(b.forFailedDenial),
		failedDenial:    a.failedDenial || b.failedDenial,
		refs:            make([]Read, 0, len(a.refs)+len(b.refs)),
		access:          sortedUnion(a.access, b.access),
		asks:            unionAsks(a.asks, b.asks),
		placeholders:    sortedUnion(a.placeholders, b.placeholders),
		iterate:         a.iterate || b.iterate,
		roles:           a.roles || b.roles,
		groups:          slices.Concat(a.groups, b.groups),
		failing:         sortedUnion(a.failing, b.failing),
	}
	x, y := a.refs, b.refs
	for len(x) > 0 && len(y) > 0 {
		switch {
		case x[0].order < y[0].order:
			out.refs, x = append(out.refs, x[0]), x[1:]
		case x[0].order > y[0].order:
			out.refs, y = append(out.refs, y[0]), y[1:]
		default:
			out.refs = append(out.refs, x[0].with(y[0].read, y[0].input))
			x, y = x[1:], y[1:]
		}
	}
	out.refs = append(append(out.refs, x...), y...)
	return out
}

// unionAll halves the list, so that a set is copied at most as many times as the
// logarithm of the length of the list.
func unionAll(all []*readSet) *readSet {
	switch len(all) {
	case 0:
		return nil
	case 1:
		return all[0]
	}
	h := len(all) / 2
	return unionAll(all[:h]).union(unionAll(all[h:]))
}

func sortedUnion(a, b []string) []string {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// unionAsks returns the [readSet.asks] of two sets read together. It changes
// neither.
func unionAsks(a, b map[string][]string) map[string][]string {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := maps.Clone(a)
	for by, asked := range b {
		out[by] = sortedUnion(out[by], asked)
	}
	return out
}

// indexSite is where the index files read sets: under the requests that guard
// allows.
type indexSite struct {
	guard *guard
	reads []*readSet
}

// numberedKey is a readKey by the numbers of its texts in the index, 0 for a
// part that is not set.
type numberedKey struct{ typ, op int32 }

// unknownText numbers a text that no key of the index holds.
const unknownText = -1

// A readIndex holds what the conditions of the module read, by the requests in
// which they may apply. Conditions that may apply in the same requests share
// one read set, however many keys those requests have.
type readIndex struct {
	// texts numbers the resource types and the operations of the keys.
	texts [2]map[string]int32
	// sites holds the sites by the parts of a request that decide whether a
	// site applies, its key and its guard together, then by the key.
	sites [allKeyParts + 1]map[numberedKey][]*indexSite
	// always is what every request reads.
	always *readSet
}

func (x *readIndex) number(i int, k keyPart) int32 {
	if !k.set {
		return 0
	}
	if n, ok := x.texts[i][k.value]; ok {
		return n
	}
	return unknownText
}

// matching returns what the sites read whose requests parts decide, for the
// pair p. e evaluates their guards.
func (x *readIndex) matching(parts keyParts, p keyPair, e *guardEval) *readSet {
	sites := x.sites[parts]
	if len(sites) == 0 {
		return nil
	}
	keys := []numberedKey{{}}
	if parts&partType != 0 {
		keys = append(keys, numberedKey{typ: p[0].number})
	}
	if parts&partOperation != 0 {
		for _, k := range keys {
			k.op = p[1].number
			keys = append(keys, k)
		}
	}
	k := p.key()
	seen := map[*readSet]bool{}
	var all []*readSet
	for _, key := range keys {
		for _, s := range sites[key] {
			if !s.guard.allows(k, e) {
				continue
			}
			for _, r := range s.reads {
				if !seen[r] {
					seen[r] = true
					all = append(all, r)
				}
			}
		}
	}
	return unionAll(all)
}

// readSetBuilder collects a readSet from conditions that repeat operands.
type readSetBuilder struct {
	forFailedDenial      *readSetBuilder
	failedDenial         bool
	refs                 map[*Ref]Read
	access, placeholders map[string]bool
	asks                 map[string]map[string]bool
	iterate, roles       bool
	groups               map[string]bool
	failing              []string
}

func (b *readSetBuilder) add(r *Ref, read, input fieldSet) {
	if b.refs == nil {
		b.refs = map[*Ref]Read{}
	}
	have, ok := b.refs[r]
	if !ok {
		have = Read{Ref: r, read: fieldsKnown, input: fieldsKnown}
	}
	b.refs[r] = have.with(read, input)
}

func addAll(set *map[string]bool, values []string) {
	if *set == nil && len(values) > 0 {
		*set = map[string]bool{}
	}
	for _, v := range values {
		(*set)[v] = true
	}
}

func (b *readSetBuilder) build(m *Module) *readSet {
	for r := range b.refs {
		if r.pip != nil {
			addAll(&b.placeholders, pipPlaceholders(r.pip, r.plan))
		}
	}
	s := &readSet{access: slices.Sorted(maps.Keys(b.access)), placeholders: slices.Sorted(maps.Keys(b.placeholders)),
		iterate: b.iterate, roles: b.roles}
	if len(b.asks) > 0 {
		s.asks = make(map[string][]string, len(b.asks))
		for by, asked := range b.asks {
			s.asks[by] = slices.Sorted(maps.Keys(asked))
		}
	}
	s.failedDenial = b.failedDenial
	if b.forFailedDenial != nil {
		s.forFailedDenial = b.forFailedDenial.build(m)
	}
	slices.Sort(b.failing)
	s.failing = slices.Compact(b.failing)
	for _, r := range b.refs {
		s.refs = append(s.refs, r)
	}
	slices.SortFunc(s.refs, func(a, b Read) int { return a.order - b.order })
	if len(b.groups) > 0 {
		s.groups = []*groupSet{m.ix.set(b.groups)}
	}
	return s
}

// selectReads sets which operands, and which fields of their records, the
// requests of m read, once every expression of m is written ([gen.write]).
// tops are the top-level nodes of the tree.
func (g *gen) selectReads(m *Module, tops []*node) {
	byID := g.refsByID()
	for _, r := range g.refList {
		r.emit = fieldsKnown
	}
	for text := range g.written {
		for _, f := range g.readsOf(text).fields {
			byID[f.ref].emit |= f.fields
		}
	}
	for i, r := range m.Refs {
		m.Refs[i] = r.whole()
	}
	m.index = g.readIndex(m, tops)
}

// readIndex files what the module reads of each condition at or below tops
// under the requests in which the node of the condition may apply. The target
// of a node that needs a child for a decision ([gen.needsChild]) goes under
// the requests of its children: without one of them, no value of the target
// changes the decision. The index keeps no pointer to a condition or to the
// policy tree.
func (g *gen) readIndex(m *Module, tops []*node) *readIndex {
	rails := newRailReads(g)
	numbers := map[readSiteKey]uint32{}
	var keys []readSiteKey
	builders := map[string]*readSetBuilder{}
	// at returns the builder of what the requests of all sites read.
	at := func(sites []readSiteKey) *readSetBuilder {
		ids := make([]uint32, len(sites))
		for i, k := range sites {
			n, ok := numbers[k]
			if !ok {
				n = uint32(len(keys))
				numbers[k] = n
				keys = append(keys, k)
			}
			ids[i] = n
		}
		slices.Sort(ids)
		var name []byte
		for _, n := range ids {
			name = binary.BigEndian.AppendUint32(name, n)
		}
		b := builders[string(name)]
		if b == nil {
			b = &readSetBuilder{}
			builders[string(name)] = b
		}
		return b
	}
	addGroups := func(dst *readSetBuilder, owner groupOwner) {
		addAll(&dst.groups, slices.Collect(maps.Keys(g.groupUses[owner])))
	}
	add := func(dst *readSetBuilder, c *policyir.Condition) {
		dst.failing = append(dst.failing, g.condFailing[c]...)
		independent, ok := g.read[c]
		if !ok {
			return
		}
		if !independent {
			if dst.forFailedDenial == nil {
				dst.forFailedDenial = &readSetBuilder{}
			}
			dst = dst.forFailedDenial
		}
		addGroups(dst, groupOwner{condition: c})
		for _, side := range g.operands[c] {
			dst.add(side.ref, side.read, 0)
		}
		for r, input := range rails.conditions[c] {
			dst.add(r, input, input)
		}
		for by, asked := range g.asks[c] {
			if dst.asks == nil {
				dst.asks = map[string]map[string]bool{}
			}
			if dst.asks[by] == nil {
				dst.asks[by] = map[string]bool{}
			}
			maps.Copy(dst.asks[by], asked)
		}
		for _, d := range c.Disjuncts {
			for _, a := range d {
				if access, ok := a.(policyir.Access); ok {
					addAll(&dst.access, []string{access.Operation})
				}
			}
		}
	}
	predicate := func(dst *readSetBuilder, id predicateID) {
		if !g.filter {
			return
		}
		for _, p := range g.predicateCalls[id] {
			addAll(&dst.placeholders, pipPlaceholders(p, g.plan(p)))
		}
	}
	// visit files what n and the nodes below it read, and returns the keys
	// of the requests in which n may be applicable.
	var visit func([]readSiteKey, *node) []readSiteKey
	visit = func(parents []readSiteKey, n *node) []readSiteKey {
		if n.kind == kindSimplified {
			for _, s := range n.simp {
				dst := at([]readSiteKey{{readKey: s.keys}})
				if len(s.roles) > 0 {
					dst.roles = true
					addGroups(dst, groupOwner{roles: s.c.owner.roles})
				}
				add(dst, s.c.owner.condition)
				predicate(dst, s.pred)
			}
			return parents
		}
		keys := g.under(parents, n.tgt.owner.condition)
		applies := keys
		if n.kind == kindSet || n.kind == kindPolicy {
			var below []readSiteKey
			for _, kid := range n.kids {
				below = append(below, visit(keys, kid)...)
			}
			if g.needsChild(n) {
				applies = below
			}
		}
		seen := map[readSiteKey]bool{}
		applies = slices.DeleteFunc(slices.Clone(applies), func(k readSiteKey) bool {
			defer func() { seen[k] = true }()
			return seen[k]
		})
		if len(applies) > 0 {
			dst := at(applies)
			dst.failedDenial = dst.failedDenial || n.failedDenial()
			add(dst, n.tgt.owner.condition)
			if n.failing != "" {
				dst.failing = append(dst.failing, n.failing)
			}
			switch n.kind {
			case kindRule:
				add(dst, n.cond.owner.condition)
				predicate(dst, n.pred)
			case kindIterate:
				dst.iterate = true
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

	idx := &readIndex{texts: [2]map[string]int32{{}, {}}}
	number := func(i int, k keyPart) int32 {
		if k.set && idx.texts[i][k.value] == 0 {
			idx.texts[i][k.value] = int32(len(idx.texts[i]) + 1)
		}
		return idx.number(i, k)
	}
	sites := make([]*indexSite, len(keys))
	for i, k := range keys {
		sites[i] = &indexSite{guard: k.guard}
		parts := k.parts()
		if k.guard != nil {
			parts |= k.guard.parts
		}
		if idx.sites[parts] == nil {
			idx.sites[parts] = map[numberedKey][]*indexSite{}
		}
		at := numberedKey{number(0, k.typ), number(1, k.op)}
		idx.sites[parts][at] = append(idx.sites[parts][at], sites[i])
	}
	for name, b := range builders {
		s := b.build(m)
		for ids := []byte(name); len(ids) > 0; ids = ids[4:] {
			site := sites[binary.BigEndian.Uint32(ids)]
			site.reads = append(site.reads, s)
		}
	}
	idx.always = idx.matching(0, keyPair{&keyRead{}, &keyRead{}}, nil).union(g.keyReadSet(m, rails))
	return idx
}

// keyReadSet sets m.keyRefs and returns what every request reads: the type
// and the operation, with the fields that show that a policy does not apply,
// and each field that the text of m reads outside a condition.
func (g *gen) keyReadSet(m *Module, rails *railReads) *readSet {
	var b readSetBuilder
	kept := refFields{}
	for _, d := range g.excluding {
		kept.add(rails.clauses(d))
	}
	for _, r := range m.Refs {
		left := r.input &^ rails.all[r.Ref] &^ fieldsKnown
		switch r.Kind {
		case spectables.KindResourceType:
			m.keyRefs[0] = r.Ref
		case spectables.KindOperation:
			m.keyRefs[1] = r.Ref
		default:
			if left != 0 {
				b.add(r.Ref, left, left)
			}
			continue
		}
		fields := left | kept[r.Ref]
		b.add(r.Ref, fields, fields&r.input)
	}
	return b.build(m)
}

// ApplicableParts returns the [Failure.Part]s of the static failures
// ([Failure.Static]) that the policies which may apply to the requests of a
// view of m read, sorted and without duplicates, and true. A policy may apply
// where the type and the operation of the request allow it, or where subject
// allowed or denied in such a policy asks about its operation, as for the reads
// of the view. An operation whose decision those policies ask for deeper than
// the agent evaluates is among them, as "operation <name>". The missing scope
// of an iterate is not among them: the projection of a request records it
// wherever an iterate may apply. It returns false for a module that is not such
// a view, where every part may apply. The slice must not be changed.
func (m *Module) ApplicableParts() ([]string, bool) {
	return m.failing, m.narrowed
}

// UnevaluatedOperations returns "operation <name>" for each operation whose
// decision some policy of m asks for deeper than the agent evaluates, sorted.
// [Module.ApplicableParts] of a view holds those its requests may reach. The
// slice must not be changed.
func (m *Module) UnevaluatedOperations() []string { return m.unevaluated }

// ForEntries returns m with only the reads that the operations of entries may
// need, so that a bulk request resolves the subject for their union;
// [PrepareBulk] selects the reads of each operation again. It returns m itself
// where a type or an operation is not a string. The module it returns lacks
// what a request of another resource type or operation reads, so do not project
// one through it.
//
// Bulks prepared with the returned module share what it read of the types and
// the operations, so they may not be prepared at the same time.
func (m *Module) ForEntries(entries []Entry) *Module {
	if m.index == nil {
		return m
	}
	ks := newKeyReads(m)
	var pairs []keyPair
	for _, e := range entries {
		typ := ks.of(0, e.Type)
		for _, op := range e.Ops {
			pairs = append(pairs, keyPair{typ, ks.of(1, op)})
		}
	}
	view := m.forPairs(ks, pairs)
	if view != m {
		view.keys = ks
	}
	return view
}

// ForBody is [Module.ForEntries] for the one request b. A module it narrows
// to b is not narrowed again by a second ForBody.
func (m *Module) ForBody(b Body) *Module {
	if m.index == nil {
		return m
	}
	ks := newKeyReads(m)
	return m.forPair(ks, keyPair{ks.ofValue(0, b.ResourceType), ks.ofValue(1, b.Operation)})
}

// forPair is [Module.forPairs] of one pair, which has nothing left to select.
func (m *Module) forPair(ks *keyReads, p keyPair) *Module {
	if m.index == nil {
		return m
	}
	view := m.forPairs(ks, []keyPair{p})
	if view != m {
		view.index = nil
	}
	return view
}

// forPairs returns m with the reads of the decisions of pairs alone, or m
// itself where a type or an operation is not a string.
func (m *Module) forPairs(ks *keyReads, pairs []keyPair) *Module {
	for _, p := range pairs {
		if !p[0].text || !p[1].text {
			return m
		}
	}
	s := ks.closure(m.index, pairs)
	view := *m
	view.Refs, view.placeholders, view.Iterates, view.readsRoles, view.groupSets = s.refs, s.placeholders, s.iterate, s.roles, s.groups
	view.narrowed, view.failing = true, s.failing
	if len(m.unevaluated) > 0 {
		view.failing = sortedUnion(s.failing, ks.unevaluated(m.index, pairs))
	}
	return &view
}
