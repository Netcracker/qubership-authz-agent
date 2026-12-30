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
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen/spectables"
)

// Entry is one element of the body of a bulk request: a resource, its type,
// and the operations asked about it, one decision each.
type Entry struct {
	// Resource is the member resource; HasResource tells an entry without
	// it from one whose resource is null.
	Resource    jsonvalue.Value
	HasResource bool
	Type        *Key
	Ops         []*Key
}

// Body returns the request of operation op of e alone.
func (e Entry) Body(op int) Body {
	return Body{Operation: e.Ops[op].value, ResourceType: e.Type.value, Resource: e.Resource, HasResource: e.HasResource}
}

// Key is a resource type or an operation where the body of a request holds
// it. Entries that share a Key share what the agent reads of its text.
type Key struct {
	value jsonvalue.Value
	// whole is set for the type a body holds beside its entries.
	whole bool
}

// NewKey returns the key of value, the type or an operation of one entry.
func NewKey(value jsonvalue.Value) *Key { return &Key{value: value} }

// NewBodyKey returns the key of value, the one type of all entries of a body.
// The refusal of such a type names no entry.
func NewBodyKey(value jsonvalue.Value) *Key { return &Key{value: value, whole: true} }

// Value returns the JSON value of k.
func (k *Key) Value() jsonvalue.Value { return k.value }

// keyRead is what a request read of a type or an operation.
type keyRead struct {
	value jsonvalue.Value
	// text tells a string, whose folded text the module looks up in its index
	// of applicability, from any other value.
	text   bool
	folded keyPart
	// number is the number of folded in the index.
	number int32
	// selected is what the module reads whatever the other key is, once done
	// is set.
	selected *readSet
	done     bool
	// rec is the record the guards of the index read, built at the first one,
	// and matched the answer of each of their MATCH.
	rec     *Record
	matched map[*test]bool
}

// keyReads holds the reads of the types, at index 0, and of the operations, at
// index 1, of one request; refs are their operands, of a nil Ref for one the
// module does not read, with the fields the guards read. It is not safe for
// concurrent use.
type keyReads struct {
	index *readIndex
	refs  [2]Read
	byKey [2]map[*Key]*keyRead
	// pairs holds what the module reads for both keys together.
	pairs map[keyPair]*readSet
	// byText shares the read of a text that several keys hold.
	byText [2]map[string]*keyRead
	// lists is the table of the comparisons of the guards.
	lists lists
}

func newKeyReads(m *Module) *keyReads {
	ks := &keyReads{index: m.index, pairs: map[keyPair]*readSet{}}
	if m.index != nil {
		for _, r := range m.index.always.refs {
			for i := range ks.refs {
				if r.Ref == m.keyRefs[i] {
					ks.refs[i] = r
				}
			}
		}
	}
	for i := range ks.byKey {
		ks.byKey[i], ks.byText[i] = map[*Key]*keyRead{}, map[string]*keyRead{}
	}
	return ks
}

// of returns the read of k, a type for i 0 and an operation for i 1.
func (ks *keyReads) of(i int, k *Key) *keyRead {
	r := ks.byKey[i][k]
	if r == nil {
		r = ks.ofValue(i, k.value)
		ks.byKey[i][k] = r
	}
	return r
}

func (ks *keyReads) ofValue(i int, v jsonvalue.Value) *keyRead {
	s, text := v.(string)
	if !text {
		return &keyRead{value: v}
	}
	r := ks.byText[i][s]
	if r == nil {
		r = &keyRead{value: v, text: true, folded: folded(s)}
		if ks.index != nil {
			r.number = ks.index.number(i, r.folded)
		}
		ks.byText[i][s] = r
	}
	return r
}

// keyPair is the type and the operation of one decision.
type keyPair [2]*keyRead

func (p keyPair) key() readKey { return readKey{p[0].folded, p[1].folded} }

// guardEval evaluates the guards of the index of applicability for a pair.
type guardEval struct {
	ks   *keyReads
	pair keyPair
	eval *groupEval
}

// readSets returns what the module reads for the pair p alone: whatever the
// request, by the type, by the operation, and by both. The last four sets
// hold the extra reads where a target over a failed source may deny for p.
// A set may be nil. [keyReads.closure] adds the reads of other operations.
func (ks *keyReads) readSets(x *readIndex, p keyPair) [8]*readSet {
	e := &guardEval{ks: ks, pair: p}
	for i, parts := range []keyParts{partType, partOperation} {
		if !p[i].done {
			p[i].selected, p[i].done = x.matching(parts, p, e), true
		}
	}
	both, ok := ks.pairs[p]
	if !ok {
		both = x.matching(allKeyParts, p, e)
		ks.pairs[p] = both
	}
	sets := [8]*readSet{x.always, p[0].selected, p[1].selected, both}
	if slices.ContainsFunc(sets[:4], func(s *readSet) bool { return s != nil && s.failedDenial }) {
		for i, s := range sets[:4] {
			if s != nil {
				sets[i+4] = s.forFailedDenial
			}
		}
	}
	return sets
}

// closure returns what the module reads for the decisions of pairs and for the
// decisions of other operations that they ask for, directly or through another
// one.
func (ks *keyReads) closure(x *readIndex, pairs []keyPair) *readSet {
	// A set asks for the same operations whichever pair of the type reads it,
	// and decisions may ask for each other in a circle.
	type ofType struct {
		typ *keyRead
		set *readSet
	}
	var all []*readSet
	added, expanded := map[*readSet]bool{}, map[ofType]bool{}
	for queue := slices.Clone(pairs); len(queue) > 0; queue = queue[1:] {
		p := queue[0]
		for _, s := range ks.readSets(x, p) {
			if s == nil || expanded[ofType{p[0], s}] {
				continue
			}
			expanded[ofType{p[0], s}] = true
			for _, op := range s.access {
				queue = append(queue, keyPair{p[0], ks.ofValue(1, op)})
			}
			if !added[s] {
				added[s] = true
				all = append(all, s)
			}
		}
	}
	if len(all) == 0 {
		return &readSet{}
	}
	return unionAll(all)
}

// unevaluated returns the [operationPart] of each operation whose decision the
// decisions of pairs may ask for one level deeper than [maxAccessLevel], sorted.
func (ks *keyReads) unevaluated(x *readIndex, pairs []keyPair) []string {
	level := ks.nested(x, pairs, func(s *readSet, _ keyPair) []string { return s.access })
	for range maxAccessLevel {
		level = ks.nested(x, level, func(s *readSet, p keyPair) []string { return s.asks[p[1].value.(string)] })
	}
	out := make([]string, len(level))
	for i, p := range level {
		out[i] = operationPart(p[1].value.(string))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nested returns the decisions that the decisions of pairs read, one level
// deeper. A pair stands for a decision, and the result holds each pair once.
// asked returns the operations whose decisions the decision of its second
// argument reads in the conditions of its first.
func (ks *keyReads) nested(x *readIndex, pairs []keyPair, asked func(*readSet, keyPair) []string) []keyPair {
	var out []keyPair
	seen := map[keyPair]bool{}
	for _, p := range pairs {
		for _, s := range ks.readSets(x, p) {
			if s == nil {
				continue
			}
			for _, op := range asked(s, p) {
				if k := (keyPair{p[0], ks.ofValue(1, op)}); !seen[k] {
					seen[k] = true
					out = append(out, k)
				}
			}
		}
	}
	return out
}

func (g *guardEval) clauseHolds(c []*test) bool {
	for _, t := range c {
		if !g.holds(t) {
			return false
		}
	}
	return true
}

// holds answers t. A MATCH reads the whole text, so its answer stays with the
// type or the operation rather than with the pair.
func (g *guardEval) holds(t *test) bool {
	if t.rx == nil || t.refIndex < 0 {
		return t.holds(g.groupEval())
	}
	r := g.pair[t.refIndex]
	holds, ok := r.matched[t]
	if !ok {
		holds = t.holds(g.groupEval())
		if r.matched == nil {
			r.matched = map[*test]bool{}
		}
		r.matched[t] = holds
	}
	return holds
}

func (g *guardEval) groupEval() *groupEval {
	if g.eval == nil {
		g.eval = &groupEval{recs: make([]Record, len(g.pair)), loaded: []int8{1, 1}, lists: &g.ks.lists}
		for i, r := range g.pair {
			if g.ks.refs[i].Ref == nil {
				continue
			}
			if r.rec == nil {
				rec := record(g.ks.refs[i], Resolved{State: spectables.StateValue, Value: r.value})
				r.rec = &rec
			}
			g.eval.recs[i] = *r.rec
		}
	}
	return g.eval
}

// A resourceView holds what the operations of one entry of a bulk request, or
// a request alone, read of its resource.
type resourceView struct {
	// body is the resource and its type; its operation is not read.
	body Body
	// values holds the value of each operand of the resource, lazily read
	// paths included. [resourceView.check] fills it before evaluation.
	values map[*Ref]*checkedValue
	// mu guards records, calls, and bodies.
	mu      sync.Mutex
	records map[Read]*builtRecord
	// sent holds what each call that reads the resource sends
	// ([resourceView.checkCalls]), calls the request of each such call, and
	// bodies the long bodies they share.
	sent   map[*Ref]*pipRequest
	calls  map[*Ref]*ast.Term
	bodies map[string]*ast.Term
	// compared holds the answers of the comparisons that [lists.answersOf]
	// keeps with the resource.
	compared map[comparison]bool
}

// checkedValue is the value of an operand of a resource, whose limits hold.
type checkedValue struct {
	Resolved
	// left is set where the value may also stand on the left of IS SUBSET.
	left bool
	// list is the value as nc.list.compare reads it, one for all its records.
	list *list
}

// builtRecord is the record of one read, built at its first use: the entries
// of the maps of the input, or for a lazily read path the term of the whole
// record.
type builtRecord struct {
	once   sync.Once
	rec    Record
	fields []fieldEntry
	term   *ast.Term
	err    error
}

type fieldEntry struct {
	field     string
	id, value *ast.Term
}

func newResourceView(body Body) *resourceView {
	return &resourceView{body: body, values: map[*Ref]*checkedValue{}, records: map[Read]*builtRecord{}}
}

// checkPaths fails where the value at a lazily read path of refs is over a
// limit of recordLimits ([overLimits]). The module reads the record of a path
// only where evaluation reaches it, so without the check an alternative of an
// OR ahead of it would decide whether the request fails.
func (v *resourceView) checkPaths(refs []Read) error {
	for _, r := range refs {
		if r.Path == "" {
			continue
		}
		if err := v.check(r, checkSize, func() Resolved { return selection(v.body.Resource, r.sel) }); err != nil {
			return err
		}
	}
	return nil
}

// checkOperands fails where an operand of the resource in refs has a value
// that a request may not carry ([checkValue]).
func (v *resourceView) checkOperands(refs []Read) error {
	for _, r := range refs {
		if !resourceOperand(r.Ref) {
			continue
		}
		if err := v.check(r, checkValue, func() Resolved { return v.body.resolve(r.Ref) }); err != nil {
			return err
		}
	}
	return nil
}

// checkCalls fails where the call of a PIP of refs that reads the resource
// would send a value over a limit of recordLimits ([pipRequest.tooBig]).
// subject gives what such a call reads of the subject. resource reports
// whether the value comes from the resource.
func (v *resourceView) checkCalls(refs []Read, subject func(*Ref) *pipRequest) (resource bool, err error) {
	for _, r := range refs {
		if r.pip == nil || !r.plan.readsResource || v.sent[r.Ref] != nil {
			continue
		}
		p := subject(r.Ref).withResource(v.body)
		if resource, err = p.tooBig(); err != nil {
			return resource, err
		}
		if v.sent == nil {
			v.sent = map[*Ref]*pipRequest{}
		}
		v.sent[r.Ref] = p
	}
	return false, nil
}

// check fails where refuse refuses the value of r. It resolves the value once,
// and checks it again only for the left of IS SUBSET, which has a limit of its
// own.
func (v *resourceView) check(r Read, refuse func(Read, Resolved) (Record, bool), resolve func() Resolved) error {
	left := r.reads(fieldSubsetLeft)
	val := v.values[r.Ref]
	if val != nil && (val.left || !left) {
		return nil
	}
	if val == nil {
		val = &checkedValue{Resolved: resolve()}
	}
	if refused, ok := refuse(r, val.Resolved); !ok {
		return refused.err(r.ID)
	}
	val.left = left
	v.values[r.Ref] = val
	return nil
}

// record returns the record of r, an operand that the view has checked. t
// numbers its list.
func (v *resourceView) record(t *lists, r Read) *builtRecord {
	v.mu.Lock()
	b := v.records[r]
	if b == nil {
		b = &builtRecord{}
		v.records[r] = b
	}
	v.mu.Unlock()
	b.once.Do(func() {
		val := v.values[r.Ref]
		rec := record(r, val.Resolved)
		if rec.List != nil {
			v.mu.Lock()
			rec.shareList(&val.list)
			v.mu.Unlock()
		}
		if r.Path != "" {
			b.term, b.err = pathRecord(t, rec, r.ID)
			return
		}
		b.build(t, r, rec)
	})
	return b
}

// build sets the entries of rec, the record of r.
func (b *builtRecord) build(t *lists, r Read, rec Record) {
	if b.err = rec.err(r.ID); b.err != nil {
		return
	}
	b.rec = rec
	id := strTerm(r.ID)
	rec.fields(t, r.input, func(f string, term *ast.Term) { b.fields = append(b.fields, fieldEntry{f, id, term}) })
}

// call returns the request of the PIP r, whose call reads the resource and
// which [resourceView.checkCalls] has checked. req holds what the entries
// share.
func (v *resourceView) call(req Request, r *Ref) *ast.Term {
	v.mu.Lock()
	defer v.mu.Unlock()
	if q := v.calls[r]; q != nil {
		return q
	}
	if v.calls == nil {
		v.calls = map[*Ref]*ast.Term{}
	}
	req.Body, req.preparedBodies = v.body, v.bodies
	q := v.sent[r].term(&req)
	v.calls[r], v.bodies = q, req.preparedBodies
	return q
}

// inEntry names entry i in err, the refusal of a value that the entry holds.
func inEntry(i int, err error) error {
	var bad *badrequest.Error
	if errors.As(err, &bad) {
		return &badrequest.Error{Message: fmt.Sprintf("bulk item %d: %s", i, bad.Message), Err: err}
	}
	return fmt.Errorf("project item %d of the bulk request: %w", i, err)
}
