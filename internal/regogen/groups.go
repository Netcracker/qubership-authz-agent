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
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"authz-agent/internal/jsonvalue"
)

// test is one expression of a subject-only clause, in the form the group
// evaluator runs over the projected input. Each kind answers as the Rego
// expression it stands for: a positive test fails on a missing field and a
// negated one passes.
type test struct {
	kind string // a case of test.holds
	ref  string // role_keys for the roles a simplified policy matches
	val  string
	set  []string // a literal's keys; for clsin, the classes
	// rightRef is the reference on the right of a comparison of two
	// references, empty for a comparison with a literal.
	rightRef string
	// field and rightField name the scalar field of the record of ref and of
	// rightRef that a test of a scalar reads: key when empty, or value_key or
	// match_key.
	field, rightField string
	// num is the literal number rel compares with.
	num *jsonvalue.Decimal
	// lits are the literal sides of a list comparison.
	lits [2][]jsonvalue.Value
	// rx is the regular expression of MATCH that match and nomatch test
	// the text of ref against.
	rx *regexp.Regexp
	// refIndex and rightRefIndex number ref and rightRef among the references
	// of the module's groups, -1 for none and for role_keys, and slot and
	// rightSlot number their lists (listSlot).
	// [newGroupIndex] sets them for the tests of the factors it holds.
	refIndex, rightRefIndex, slot, rightSlot int
}

// Group is a subject group: a conjunction of factors, each a disjunction of
// clauses of tests. The module reads it as "g_<hash>" in
// input.subject_groups, where <hash> is the first 12 hex digits of the SHA-256
// of its factors, or all 64 ([names.hashed]).
type Group struct {
	Factors [][][]*test
	// factorIDs numbers each factor among the factors of the module's
	// groups, so that groups share a factor by its number.
	factorIDs []int
}

// groupTests are the kinds of test that [test.holds] answers, and so the
// only ones a subject group holds. A leaf with any other, such as the null
// guard of a list (non0) or the negated equality of two references
// (noteqref), joins no group and is answered by its rails.
var groupTests = map[string]bool{"m2m": true, "noop": true, "has": true, "nothas": true, "eq": true,
	"ne": true, "in": true, "notin": true, "none": true, "rel": true, "relref": true, "nonum": true,
	"match": true, "nomatch": true, "list": true, "nolist": true,
	"state": true, "cls": true, "clsin": true, "eqref": true, "neref": true, "inref": true, "notinref": true}

// subjectClauses returns the tests of every clause of d, and false when an
// expression has none or has one that [test.holds] does not answer
// ([groupTests]).
func subjectClauses(d dnf) ([][]*test, bool) {
	out := make([][]*test, 0, len(d))
	for _, c := range d {
		ts := make([]*test, 0, len(c))
		for _, e := range c {
			if e.test == nil || !groupTests[e.test.kind] {
				return nil, false
			}
			ts = append(ts, e.test)
		}
		out = append(out, ts)
	}
	return out, true
}

// group returns a one-clause disjunction that reads the subject group of the
// conjunction of the factors. The factors stay apart: their product is what
// the group saves the module.
func (c *cond) group(factors ...dnf) dnf {
	g := c.g
	type f struct {
		key string
		d   dnf
	}
	var fs []f
	seen := map[string]bool{}
	for _, d := range factors {
		if d.isFalse() {
			return dnfFalse
		}
		if slices.ContainsFunc(d, func(c clause) bool { return len(c) == 0 }) {
			continue
		}
		k := d.key()
		if !seen[k] {
			seen[k] = true
			fs = append(fs, f{k, d})
		}
	}
	if len(fs) == 0 {
		return dnfTrue
	}
	slices.SortFunc(fs, func(a, b f) int { return strings.Compare(a.key, b.key) })
	keys := make([]string, len(fs))
	for i, x := range fs {
		keys[i] = x.key
	}
	key := strings.Join(keys, "\x02")
	id, ok := g.groupIDs[key]
	if !ok {
		id = g.names.hashed("g", key)
		g.groupIDs[key] = id
		var grp Group
		for _, x := range fs {
			cs, ok := subjectClauses(x.d)
			if !ok {
				panic("regogen: a group factor holds an expression without a test")
			}
			grp.Factors = append(grp.Factors, cs)
			fid, ok := g.factorIDs[x.key]
			if !ok {
				fid = len(g.factorIDs)
				g.factorIDs[x.key] = fid
			}
			grp.factorIDs = append(grp.factorIDs, fid)
		}
		g.groups[id] = grp
	}
	if g.groupUses[c.owner] == nil {
		g.groupUses[c.owner] = map[string]bool{}
	}
	g.groupUses[c.owner][id] = true
	var as []string
	var all dnf
	for _, x := range fs {
		as = append(as, atoms(x.d)...)
		all = append(all, x.d...)
	}
	slices.Sort(as)
	return dnf{{{cls: clsIndexIn, text: lit(id) + " in input." + memberSubjectGroups, cell: "group: " + strings.Join(slices.Compact(as), "; "),
		src: &exprSrc{nodes: dnfNodes(all)}}}}
}

func (l leafRails) grouped() bool {
	if !l.subjectOnly {
		return false
	}
	_, okT := subjectClauses(l.t)
	_, okF := subjectClauses(l.f)
	return okT && okF
}

// groupedT is the true rail of one disjunct with its subject-only leaves, and
// subj, in one group.
func (c *cond) groupedT(grp []leafRails, subj dnf) dnf {
	g := c.g
	factors, rest := []dnf{}, []dnf{}
	if subj != nil {
		factors = append(factors, subj)
	}
	for _, l := range grp {
		if l.grouped() {
			factors = append(factors, l.t)
		} else {
			rest = append(rest, l.t)
		}
	}
	x := g.productAll(rest)
	if len(factors) > 0 {
		x = g.operandFactor(x)
	}
	return g.product(c.group(factors...), x)
}

// groupedF is the union of the false rails of one disjunct's leaves, the
// subject-only ones in one group.
func (c *cond) groupedF(grp []leafRails) dnf {
	var subj, rest []dnf
	for _, l := range grp {
		if l.grouped() {
			subj = append(subj, l.f)
		} else {
			rest = append(rest, l.f)
		}
	}
	out := union(rest...)
	if subj != nil {
		out = union(c.group(union(subj...)), out)
	}
	return out
}

// tWithSubject is the true rail where subj, a subject-only condition, joins
// the group of every disjunct.
func (c *cond) tWithSubject(subj dnf) dnf {
	if c.isTrue != nil {
		if *c.isTrue {
			return c.group(subj)
		}
		return dnfFalse
	}
	c.markRead()
	ts := make([]dnf, len(c.groups))
	for i, grp := range c.groups {
		ts[i] = c.groupedT(grp, subj)
	}
	d := union(ts...)
	c.takes(d)
	return d
}

// EvalGroups returns the IDs of the module's groups the input satisfies, of
// those that the requests of m may read.
func EvalGroups(m *Module, in *Input) []string {
	ix := m.ix
	out := []string{}
	if ix == nil {
		return out
	}
	e := ix.pool.Get().(*groupEval)
	defer e.release(ix)
	e.in, e.ix = in, ix
	try := func(gs []int32) {
		for _, g := range gs {
			if !e.seen[g] {
				e.seen[g] = true
				if e.groupHolds(ix.groups[g]) {
					out = append(out, ix.ids[g])
				}
			}
		}
	}
	var keys []int32
	for _, s := range m.groupSets {
		if s.keys == nil {
			try(s.always)
			continue
		}
		if keys == nil {
			keys = ix.keysIn(in)
		}
		if len(s.all) <= len(keys) {
			try(s.all)
			continue
		}
		try(s.always)
		for _, k := range keys {
			try(s.under(k))
		}
	}
	slices.Sort(out)
	return out
}

// keysIn returns the numbers of the keys that in has of those the groups are
// filed under.
func (ix *groupIndex) keysIn(in *Input) []int32 {
	keys := []int32{}
	add := func(prefix, value string) {
		if n, ok := ix.keys[prefix+value]; ok {
			keys = append(keys, n)
		}
	}
	for _, r := range in.RoleKeys {
		add("has\x00"+memberRoleKeys+"\x00", r)
	}
	for id, rec := range in.Records {
		for _, k := range rec.ElementKeys {
			add("has\x00"+id+"\x00", k)
		}
		if rec.Key != nil {
			add("eq\x00"+id+"\x00", *rec.Key)
		}
		if rec.ValueKey != nil {
			add("eq"+fieldValueKey+"\x00"+id+"\x00", *rec.ValueKey)
		}
	}
	return keys
}

// groupIndex numbers the subject groups of a module.
//
// A factor that several groups share is held once, so one evaluation answers
// it for all of them, and a reference the tests read is numbered, so a test
// reads its record from a slice rather than from [Input.Records].
type groupIndex struct {
	ids    []string
	groups [][]int // the factors of each group, as indexes into factors
	// entries holds, for each group, the numbers of the keys one of which every
	// input that satisfies the group has, and nil for a group without such
	// keys: the keys of a factor whose every clause requires a key among a
	// list's keys (has) or a scalar's key (eq). keys numbers them.
	entries [][]int32
	keys    map[string]int32
	// factors holds each distinct factor.
	factors []groupFactor
	// refs lists the references the tests read; test.refIndex and test.rightRefIndex index
	// it.
	refs []string
	pool sync.Pool
}

// groupFactor is a disjunction of clauses.
type groupFactor struct {
	clauses [][]*test
	// filed lists, by [compareKeys], the test of a key among a list's keys
	// that each clause requires, and slots the lists (listSlot). filed is nil
	// for a factor of at most maxPlainClauses clauses and for one with a clause
	// that requires no such key.
	filed []filedClause
	slots []int
}

// filedClause is a clause of a factor and the index of the test it is filed
// under.
type filedClause struct{ clause, test int32 }

// filedTest returns the test that c is filed under.
func (f *groupFactor) filedTest(c filedClause) *test { return f.clauses[c.clause][c.test] }

// compareKeys orders t, a test of a key among a list's keys, against the key k
// of the list in slot.
func compareKeys(t *test, slot int, k string) int {
	return cmp.Or(cmp.Compare(t.slot, slot), cmp.Compare(t.val, k))
}

// maxPlainClauses is the number of clauses up to which a factor is cheaper to
// evaluate clause by clause than through the keys of the input.
const maxPlainClauses = 4

// groupSet is some of the groups of a groupIndex, with those that have entries
// filed under them. keys is nil for a set of at most maxPlainGroups groups, all
// of which are in always.
type groupSet struct {
	all, always []int32
	// keys lists the numbers of the entries in ascending order, and the groups
	// under keys[i] are filed[ends[i-1]:ends[i]], from 0 for the first.
	keys, ends, filed []int32
}

// under returns the groups that s files under the key k.
func (s *groupSet) under(k int32) []int32 {
	i, ok := slices.BinarySearch(s.keys, k)
	if !ok {
		return nil
	}
	from := int32(0)
	if i > 0 {
		from = s.ends[i-1]
	}
	return s.filed[from:s.ends[i]]
}

// maxPlainGroups is the number of groups up to which a set is cheaper to
// evaluate group by group than through the keys of the input.
const maxPlainGroups = 8

// set returns the groups whose IDs are the keys of ids.
func (ix *groupIndex) set(ids map[string]bool) *groupSet {
	var all []int32
	for id := range ids {
		g, _ := slices.BinarySearch(ix.ids, id)
		all = append(all, int32(g))
	}
	slices.Sort(all)
	return ix.newSet(all)
}

// whole returns the set of every group.
func (ix *groupIndex) whole() *groupSet {
	all := make([]int32, len(ix.ids))
	for g := range all {
		all[g] = int32(g)
	}
	return ix.newSet(all)
}

func (ix *groupIndex) newSet(all []int32) *groupSet {
	s := &groupSet{all: all}
	if len(s.all) <= maxPlainGroups {
		s.always = s.all
		return s
	}
	type entry struct{ key, group int32 }
	var entries []entry
	for _, g := range s.all {
		if ix.entries[g] == nil {
			s.always = append(s.always, g)
		}
		for _, k := range ix.entries[g] {
			entries = append(entries, entry{k, g})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.group, b.group)) })
	s.keys, s.ends, s.filed = []int32{}, []int32{}, make([]int32, len(entries))
	for i, e := range entries {
		if n := len(s.keys); n == 0 || s.keys[n-1] != e.key {
			s.keys, s.ends = append(s.keys, e.key), append(s.ends, 0)
		}
		s.filed[i], s.ends[len(s.ends)-1] = e.group, int32(i+1)
	}
	s.keys, s.ends = slices.Clip(s.keys), slices.Clip(s.ends)
	return s
}

// newGroupIndex indexes groups, the subject groups of a module, for
// [EvalGroups]; nil for none.
func newGroupIndex(groups map[string]Group) *groupIndex {
	if len(groups) == 0 {
		return nil
	}
	ix := &groupIndex{keys: map[string]int32{}}
	ix.ids = slices.Sorted(maps.Keys(groups))
	factorIDs := map[int]int{}
	refIDs := map[string]int{}
	refID := func(ref string) int {
		if ref == "" || ref == memberRoleKeys {
			return -1
		}
		i, ok := refIDs[ref]
		if !ok {
			i = len(ix.refs)
			refIDs[ref] = i
			ix.refs = append(ix.refs, ref)
		}
		return i
	}
	for _, id := range ix.ids {
		grp := groups[id]
		fs := make([]int, len(grp.Factors))
		for i, f := range grp.Factors {
			fi, ok := factorIDs[grp.factorIDs[i]]
			if !ok {
				fi = len(ix.factors)
				factorIDs[grp.factorIDs[i]] = fi
				for _, c := range f {
					for _, t := range c {
						t.refIndex, t.rightRefIndex = refID(t.ref), refID(t.rightRef)
						t.slot, t.rightSlot = listSlot(t.refIndex), listSlot(t.rightRefIndex)
					}
				}
				ix.factors = append(ix.factors, newGroupFactor(f))
			}
			fs[i] = fi
		}
		ix.groups = append(ix.groups, fs)
		var best []string
		for _, f := range grp.Factors {
			var keys []string
			ok := true
			for _, c := range f {
				k := ""
				for _, t := range c {
					if t.kind == "has" && t.field == "" || t.kind == "eq" {
						k = t.kind + t.field + "\x00" + t.ref + "\x00" + t.val
						break
					}
				}
				if k == "" {
					ok = false
					break
				}
				keys = append(keys, k)
			}
			if ok && (best == nil || len(keys) < len(best)) {
				best = keys
			}
		}
		var numbers []int32
		for _, k := range best {
			n, ok := ix.keys[k]
			if !ok {
				n = int32(len(ix.keys))
				ix.keys[k] = n
			}
			numbers = append(numbers, n)
		}
		slices.Sort(numbers)
		ix.entries = append(ix.entries, slices.Compact(numbers))
	}
	ix.pool.New = func() any {
		return &groupEval{seen: make([]bool, len(ix.ids)), factors: make([]int8, len(ix.factors)),
			recs: make([]Record, len(ix.refs)), loaded: make([]int8, len(ix.refs)),
			sets: make([]map[string]struct{}, len(ix.refs)+1)}
	}
	return ix
}

func newGroupFactor(clauses [][]*test) groupFactor {
	f := groupFactor{clauses: clauses}
	if len(clauses) <= maxPlainClauses {
		return f
	}
	filed := make([]filedClause, len(clauses))
	for i, c := range clauses {
		j := slices.IndexFunc(c, func(t *test) bool { return t.kind == "has" })
		if j < 0 {
			return f
		}
		filed[i] = filedClause{int32(i), int32(j)}
		if slot := c[j].slot; !slices.Contains(f.slots, slot) {
			f.slots = append(f.slots, slot)
		}
	}
	slices.SortFunc(filed, func(a, b filedClause) int {
		t := f.filedTest(b)
		return cmp.Or(compareKeys(f.filedTest(a), t.slot, t.val), cmp.Compare(a.clause, b.clause))
	})
	f.filed = filed
	return f
}

// groupEval holds what one call of [EvalGroups] has learned about its input:
// the groups it tried, the answer of each factor it evaluated, and the
// record of each reference it read.
type groupEval struct {
	in      *Input
	ix      *groupIndex
	seen    []bool
	factors []int8 // 0 not evaluated, 1 holds, 2 does not
	recs    []Record
	loaded  []int8 // 0 not read, 1 in recs
	// sets holds, as a set, each long list a test has looked a key up in,
	// by listSlot.
	sets []map[string]struct{}
	// lists is the table of [groupEval.table].
	lists *lists
}

// keysOf returns the keys of the list in slot.
func (e *groupEval) keysOf(slot int) []string {
	if slot == listSlot(-1) {
		return e.in.RoleKeys
	}
	if r, ok := e.rec(slot - listSlot(0)); ok {
		return r.ElementKeys
	}
	return nil
}

func (e *groupEval) release(ix *groupIndex) {
	e.in, e.ix, e.lists = nil, nil, nil
	clear(e.seen)
	clear(e.factors)
	clear(e.recs)
	clear(e.loaded)
	clear(e.sets)
	ix.pool.Put(e)
}

// rec returns the record of reference i when the request reads it.
// A group of an excluded policy can refer to an unprojected operand.
func (e *groupEval) rec(i int) (*Record, bool) {
	if i < 0 {
		return nil, false
	}
	if e.loaded[i] == 0 {
		r, ok := e.in.Records[e.ix.refs[i]]
		if !ok {
			return nil, false
		}
		e.recs[i], e.loaded[i] = r, 1
	}
	return &e.recs[i], true
}

// contains reports whether keys, the list in the slot listSlot names, holds k.
// A list longer than eight keys is looked up in a set that the first lookup
// builds.
func (e *groupEval) contains(slot int, keys []string, k string) bool {
	if len(keys) <= 8 {
		return slices.Contains(keys, k)
	}
	set := e.sets[slot]
	if set == nil {
		set = make(map[string]struct{}, len(keys))
		for _, x := range keys {
			set[x] = struct{}{}
		}
		e.sets[slot] = set
	}
	_, ok := set[k]
	return ok
}

// listSlot numbers the list a test reads: the list of the record that
// refIndex numbers, or the subject's roles for -1.
func listSlot(refIndex int) int { return refIndex + 1 }

func (e *groupEval) groupHolds(fs []int) bool {
	for _, f := range fs {
		if !e.factorHolds(f) {
			return false
		}
	}
	return true
}

func (e *groupEval) factorHolds(f int) bool {
	if a := e.factors[f]; a != 0 {
		return a == 1
	}
	ok := e.anyClauseHolds(e.ix.factors[f])
	e.factors[f] = 2
	if ok {
		e.factors[f] = 1
	}
	return ok
}

// anyClauseHolds evaluates every clause of f, or only those filed under the
// keys of the input where the input has fewer keys than f has clauses.
func (e *groupEval) anyClauseHolds(f groupFactor) bool {
	keys := 0
	for _, s := range f.slots {
		keys += len(e.keysOf(s))
	}
	if f.filed == nil || keys >= len(f.clauses) {
		return slices.ContainsFunc(f.clauses, e.clauseHolds)
	}
	for _, s := range f.slots {
		for _, k := range e.keysOf(s) {
			i, _ := slices.BinarySearchFunc(f.filed, k, func(c filedClause, k string) int { return compareKeys(f.filedTest(c), s, k) })
			for ; i < len(f.filed) && compareKeys(f.filedTest(f.filed[i]), s, k) == 0; i++ {
				if e.clauseHolds(f.clauses[f.filed[i].clause]) {
					return true
				}
			}
		}
	}
	return false
}

func (e *groupEval) clauseHolds(c []*test) bool {
	for _, t := range c {
		if !t.holds(e) {
			return false
		}
	}
	return true
}

func (t *test) holds(e *groupEval) bool {
	if t.kind == "m2m" {
		return e.in.M2M == (t.val == "true")
	}
	if t.kind == "noop" {
		return true
	}
	var keys []string
	var k *string
	var st, cl string
	var num *jsonvalue.Decimal
	var text *string
	if t.ref == memberRoleKeys {
		keys = e.in.RoleKeys
	} else if r, ok := e.rec(t.refIndex); ok {
		keys, k, st, cl, num, text = r.ElementKeys, r.scalar(t.field), r.State, r.Class, r.Number, r.Text
	}
	right := func() ([]string, *string) {
		if r, ok := e.rec(t.rightRefIndex); ok {
			return r.ElementKeys, r.scalar(t.rightField)
		}
		return nil, nil
	}
	switch t.kind {
	case "has":
		return e.contains(t.slot, keys, t.val)
	case "nothas":
		return !e.contains(t.slot, keys, t.val)
	case "eq":
		return k != nil && *k == t.val
	case "ne":
		return k != nil && *k != t.val
	case "in":
		return k != nil && slices.Contains(t.set, *k)
	case "notin":
		return k == nil || !slices.Contains(t.set, *k)
	case "none":
		return keys != nil && !slices.ContainsFunc(t.set, func(x string) bool { return e.contains(t.slot, keys, x) })
	case "rel":
		return relHolds(t.val, num, t.num)
	case "relref":
		var rightNum *jsonvalue.Decimal
		if r, ok := e.rec(t.rightRefIndex); ok {
			rightNum = r.Number
		}
		return relHolds(t.val, num, rightNum)
	case "nonum":
		return num == nil
	case "match":
		return text != nil && t.rx.MatchString(*text)
	case "nomatch":
		return text == nil || !t.rx.MatchString(*text)
	case "list", "nolist":
		return t.listHolds(e)
	case "state":
		return st == t.val
	case "cls":
		return cl == t.val
	case "clsin":
		return slices.Contains(t.set, cl)
	case "eqref", "neref", "inref", "notinref":
		rightKeys, rightKey := right()
		switch t.kind {
		case "eqref":
			return k != nil && rightKey != nil && *k == *rightKey
		case "neref":
			return k != nil && rightKey != nil && *k != *rightKey
		case "inref":
			return k != nil && rightKeys != nil && e.contains(t.rightSlot, rightKeys, *k)
		default:
			return k == nil || rightKeys == nil || !e.contains(t.rightSlot, rightKeys, *k)
		}
	}
	panic("unknown test " + t.kind)
}

// scalar returns the scalar field f of the record: Key when f is empty,
// ValueKey for value_key, or MatchKey for match_key.
func (r Record) scalar(f string) *string {
	switch f {
	case fieldValueKey:
		return r.ValueKey
	case fieldMatchKey:
		return r.MatchKey
	}
	return r.Key
}
