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
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"unsafe"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// Bulk shares source calls, subject values, and the permission scope across
// a bulk request. If the left of IS SUBSET refuses a value of a source or a
// defaultValue ([maxLookup]), items that do not read it there share a separate
// projection with its own subject groups and pass results. A [PreparedItem]
// adds the operation, resource type, and resource operands of one item. Call
// [Bulk.SharePasses] before building any items. After that the items may be
// built concurrently.
type Bulk struct {
	in *Input
	// fields holds the maps of [fieldMaps] over the shared records, and top
	// the members role_keys, m2m, subject_groups, scope_passes, and
	// scope_failed of the input.
	fields map[string]*ast.Term
	top    [][2]*ast.Term
	// m and req are the module and the shared request, which the calls of
	// its GENERAL and FILTERED PIPs read with each item's body. in.calls holds
	// the requests shared by all items.
	m   *Module
	req Request
	// keys holds what the request read of its types and operations, and
	// keyRecords the record of each.
	keys       *keyReads
	keyRecords map[*keyRead]*keyRecord
	// keyRefs are the reads of the type and the operation that the items
	// share, and views the selections of the pairs of the items.
	keyRefs []Read
	views   map[keyPair]*Module
	// mu guards variants and passes.
	mu sync.Mutex
	// records holds the record of each answer of a source the items have
	// read, which they share ([answerRecord]).
	records *records
	// Items that differ in whether they read a value the left of IS SUBSET
	// refuses share a projection each.
	variants map[string]*Bulk
	// passQuery decides a shared pass rule over the passInput of this
	// projection ([Bulk.SharePasses]). Under mu, passes holds the answer
	// of each rule an item of this projection has read, by the rule and what
	// the item reads of the sources of the rule ([Bulk.passHolds]).
	passQuery *rego.PreparedEvalQuery
	passInput ast.Object
	passes    map[string]*sharedPass
}

// records holds the records of the answers of sources that the inputs of one
// decision request read: those of a single input ([Project]), or those the
// items of a bulk request share ([Bulk]). Each record counts against the
// memory of the answers of the decision request ([records.answer]).
type records struct {
	// mu guards answers and noted.
	mu sync.Mutex
	// answers holds the record of each answer of a source by the answer and
	// the form of the record ([recordKey]).
	answers map[string]func() (sharedAnswer, error)
	// noted holds each call and reason whose refusal [records.answer]
	// counted.
	noted map[string]bool
	lists lists
}

// recordKey returns the key of [records.answers] for the record the built-in fn
// reads for r from resp, a response of nc.http.send. It names what the record
// depends on: the answer, how r selects its value, the fields read, and the
// owner of the value ([ownerOf]). An answer of status 200 with a body is named
// by the address and length of the text of its body, which the calls under one
// cache that get equal bodies share ([regobuiltins.Send]), so their readers
// share one record; body is that text, which the record keeps. Any other answer
// carries no body, since raw_body is read for status 200 only, and is named by
// its text; body is empty.
func recordKey(fn string, resp *ast.Term, r Read) (key, body string) {
	selects := r.pipPath
	if r.ent != nil {
		selects = r.Key
	}
	shape := fmt.Sprintf("%s\x00%d\x00%d\x00%q\x00", fn, r.read, ownerOf(r.Ref), selects)
	if text, ok := answerBody(resp); ok {
		return shape + fmt.Sprintf("body %p %d", unsafe.StringData(text), len(text)), text
	}
	return shape + "answer " + resp.String(), ""
}

// answerBody returns the raw_body of resp, a response of nc.http.send, where
// it is an answer of status 200 with a body that is not empty.
func answerBody(resp *ast.Term) (string, bool) {
	o, ok := resp.Value.(ast.Object)
	if !ok || o.Get(ast.InternedTerm("error")) != nil {
		return "", false
	}
	if st := o.Get(ast.InternedTerm("status_code")); st == nil || !st.Equal(ast.InternedTerm(200)) {
		return "", false
	}
	t := o.Get(ast.InternedTerm("raw_body"))
	if t == nil {
		return "", false
	}
	text, ok := t.Value.(ast.String)
	return string(text), ok && text != ""
}

// The heap, in bytes, that [termCost] counts for each part of a term beside
// the bytes of its strings and numbers. With them termCost was measured,
// once and by hand with runtime.ReadMemStats, at 1.3 to 1.9 times the heap
// of sets, arrays, and objects of 200000 strings or numbers, short and long,
// and at 1.9 times the heap of the record of a list of 5000 strings.
const (
	recordScalar  = 64
	recordElement = 64
	recordObject  = 256
)

// termCost estimates the heap t keeps: the bytes of each string and number,
// recordScalar for each term, recordElement more for each element of an
// array, a set, or an object, and recordObject for each set and object. A
// term that t holds more than once, as the indexes of a record hold the
// terms of its keys, counts once.
func termCost(t *ast.Term) int {
	seen := map[*ast.Term]bool{}
	var cost func(t *ast.Term) int
	cost = func(t *ast.Term) int {
		if seen[t] {
			return 0
		}
		seen[t] = true
		n := recordScalar
		switch v := t.Value.(type) {
		case ast.String:
			n += len(v)
		case ast.Number:
			n += len(v)
		case *ast.Array:
			v.Foreach(func(e *ast.Term) { n += recordElement + cost(e) })
		case ast.Set:
			n += recordObject
			v.Foreach(func(e *ast.Term) { n += recordElement + cost(e) })
		case ast.Object:
			n += recordObject
			v.Foreach(func(k, e *ast.Term) { n += recordElement + cost(k) + cost(e) })
		}
		return n
	}
	return cost(t)
}

// cost is the cost of rec, whose term is t without the field of its list.
func (rec Record) cost(t *ast.Term) int {
	n := termCost(t)
	if rec.List != nil {
		n += recordElement + termCost(strTerm(fieldList)) + termCost(ast.InternedTerm(1)) + rec.List.cost()
	}
	return n
}

// sharedAnswer is the record of an answer of a source as a term, and
// whether the source failed, which every item that reads it notes. refused
// is what the agent refused of the answer, nil for nothing. body is the text
// of the answer where the key of the record names it by its address, so that
// the address stays its own while the key is kept.
type sharedAnswer struct {
	term    *ast.Term
	failed  bool
	refused *refusal
	body    string
}

// answer shares one build and charge across all readers of key. A failed
// call already has an empty record. Only a successful source whose record
// does not fit counts as a refusal for the size of the record.
func (b *records) answer(ctx context.Context, key, call, body, pip string, failed func(),
	build func(failed func(), refuse func(refusal)) (Record, error)) (*ast.Term, error) {
	b.mu.Lock()
	get := b.answers[key]
	if get == nil {
		get = sync.OnceValues(func() (sharedAnswer, error) {
			a := sharedAnswer{body: body}
			rec, err := build(func() { a.failed = true }, func(r refusal) { a.refused = &r })
			if err != nil {
				return a, err
			}
			a.term = rec.term(nil)
			if !a.failed && !regobuiltins.Charge(ctx, rec.cost(a.term)) {
				a.failed = true
				a.refused = &refusal{reason: regobuiltins.RefusedTooBigRecord}
				rec = record(Read{Ref: &Ref{}}, Resolved{State: spectables.StateError})
				a.term = rec.term(nil)
			}
			if rec.List != nil {
				a.term.Value.(ast.Object).Insert(strTerm(fieldList), b.lists.term(rec.List))
			}
			return a, nil
		})
		if b.answers == nil {
			b.answers = make(map[string]func() (sharedAnswer, error))
		}
		b.answers[key] = get
	}
	b.mu.Unlock()
	a, err := get()
	if err != nil {
		return nil, err
	}
	if a.refused != nil && b.first(call+"\x00"+a.refused.reason) {
		a.refused.note(ctx, pip)
	}
	if a.failed {
		failed()
	}
	return a.term, nil
}

// first reports whether b has not noted the refusal named by k yet, and
// notes it.
func (b *records) first(k string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.noted[k] {
		return false
	}
	if b.noted == nil {
		b.noted = make(map[string]bool)
	}
	b.noted[k] = true
	return true
}

// itemOperand reports whether each item of a bulk request resolves r from
// its own body.
func itemOperand(r *Ref) bool {
	return r.Kind == spectables.KindOperation || r.Kind == spectables.KindResourceType || resourceOperand(r)
}

// perItem reports whether the items of a bulk request may give r different
// values.
func perItem(r *Ref) bool { return ownerOf(r) != ofRequest }

// owner is the part of a request that a value belongs to. Two places of the
// request that lie in the same part read the same value there.
type owner uint8

const (
	ofRequest   owner = iota // the whole request
	ofAnswer                 // one answer of a PIP whose call reads the resource, for every item that sends the same call
	ofResource               // one resource
	ofType                   // one resource type
	ofOperation              // one operation
	ofPass                   // one pass of the permission scope
	noOwner                  // not known: nothing may take the value for one that two places share
)

// ownerOf returns the owner of the values of r, and noOwner for a kind that it
// has no case for. Whatever depends on which parts of a request share a value
// asks it, rather than the kind of r.
func ownerOf(r *Ref) owner {
	if r.Pass {
		return ofPass
	}
	switch r.Kind {
	case spectables.KindOperation:
		return ofOperation
	case spectables.KindResourceType:
		return ofType
	case spectables.KindResource, spectables.KindResPath, spectables.KindResNested, spectables.KindResJSONPath,
		// null is the attribute resource.null where the resource has one
		spectables.KindNull:
		return ofResource
	case spectables.KindPIPGeneral, spectables.KindPIPFiltered:
		if r.pip != nil && r.plan.readsResource {
			return ofAnswer
		}
		return ofRequest
	case spectables.KindSubjID, spectables.KindSubjName, spectables.KindSubjType, spectables.KindSubjServiceAccount,
		spectables.KindSubjRoles, spectables.KindSubjScopes, spectables.KindSubjPermissions,
		spectables.KindSubjPermissionScope, spectables.KindSubjIsM2M,
		spectables.KindPIPToken, spectables.KindPIPHeader, spectables.KindPIPMapping, spectables.KindEntitled,
		spectables.KindLitStr, spectables.KindLitNum, spectables.KindLitBool, spectables.KindListStr1,
		spectables.KindListStrN, spectables.KindListNum1, spectables.KindListNumN, spectables.KindPattern:
		return ofRequest
	}
	return noOwner
}

// changesUnder reports whether the value of r can differ between two places of
// a request at which the value of l is the same. The operands decide it, not
// the items, the operations, or the passes that a request has (ADR-0083 R13).
// A resource fixes its other values, its type, and the answers of the calls
// that send it. Such an answer fixes none of these: items with different
// resources can send the same call.
func changesUnder(l, r *Ref) bool {
	if l == r {
		return false
	}
	of, under := ownerOf(r), ownerOf(l)
	switch of {
	case ofRequest:
		return false
	case noOwner:
		return true
	case ofOperation, ofPass:
		return under != of
	}
	return under != ofResource
}

// PrepareBulk checks every operation of entries before loading the shared
// permission scope, and returns one item per operation, in the order of the
// entries. req holds the resolved value of each operand the module reads that
// is not the operation, the resource type, or an operand of the resource; its
// Body is not read.
//
// PrepareBulk fails as [Project] does: on a missing value, and with a
// [badrequest.Error] on a value of the request that Project refuses, whose
// message names the entry where the value is one entry's. A value of a source
// or a defaultValue whose index is too big for the left of IS SUBSET
// ([maxLookup]) does not fail the call: the items that do not read it there
// share a separate projection. Items share source calls and successful
// records.
func PrepareBulk(m *Module, req Request, entries []Entry) (*Bulk, []*PreparedItem, error) {
	b := newBulk(m)
	b.req = req
	items, err := b.prepare(entries)
	if err != nil {
		return nil, nil, err
	}
	if err := b.project(req); err != nil {
		return nil, nil, err
	}
	return b, items, nil
}

func newBulk(m *Module) *Bulk {
	keys := m.keys
	if keys == nil {
		keys = newKeyReads(m)
	}
	b := &Bulk{m: m, keys: keys, keyRecords: map[*keyRead]*keyRecord{}, views: map[keyPair]*Module{}}
	for _, r := range m.Refs {
		if r.Ref == m.keyRefs[0] || r.Ref == m.keyRefs[1] {
			b.keyRefs = append(b.keyRefs, r)
		}
	}
	return b
}

func (b *Bulk) project(req Request) error {
	m := b.m
	shared := req
	shared.Body = Body{}
	base := *m
	base.Refs = nil
	for _, r := range m.Refs {
		if o := ownerOf(r.Ref); o == ofRequest || o == ofPass {
			base.Refs = append(base.Refs, r)
		}
	}
	in, err := Project(&base, shared)
	if err != nil {
		return err
	}
	// A replay can supply a PIP value even when the call reads the item.
	for _, r := range m.Refs {
		if ownerOf(r.Ref) == ofAnswer {
			if v, ok := shared.Values[r.Key]; ok {
				if in.pipValues == nil {
					in.pipValues = map[string]Resolved{}
				}
				in.pipValues[r.ID] = v
			}
		}
	}
	b.in, b.req, b.records = in, shared, in.records
	b.buildFields(nil)
	return nil
}

// buildFields sets b.fields and b.top. It takes the terms of a record that base
// holds too from the fields of base, which may be nil.
func (b *Bulk) buildFields(base *Bulk) {
	m, in := b.m, b.in
	built := m.Refs
	if base != nil {
		built = nil
		for _, r := range m.Refs {
			if _, ok := in.plain[r.ID]; ok {
				built = append(built, r)
			}
		}
	}
	b.fields = make(map[string]*ast.Term, len(recordFields))
	for f, o := range fieldObjects(&b.records.lists, built, recordFields, func(r Read) (Record, bool) {
		rec, ok := in.Records[r.ID]
		return rec, ok && !r.Network && !r.Pass
	}) {
		if base != nil {
			base.fields[f].Value.(ast.Object).Foreach(func(id, v *ast.Term) {
				if _, ok := in.plain[string(id.Value.(ast.String))]; !ok {
					o.Insert(id, v)
				}
			})
		}
		b.fields[f] = ast.NewTerm(o)
	}
	b.top = in.subjectMembers()
}

// forItem reuses every successful record. Only a value that the left of IS
// SUBSET refuses can make the shared subject differ between items. Cache each
// combination with its own groups and pass results, keeping the shared answer
// cache.
func (b *Bulk) forItem(refs []Read) *Bulk {
	if len(b.in.plain) == 0 {
		return b
	}
	var ids []byte
	for _, r := range refs {
		if _, ok := b.in.plain[r.ID]; ok && !r.reads(fieldSubsetLeft) {
			ids = binary.AppendUvarint(ids, uint64(r.order))
		}
	}
	if len(ids) == 0 {
		return b
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if v := b.variants[string(ids)]; v != nil {
		return v
	}
	in := *b.in
	in.Records = maps.Clone(in.Records)
	in.failed = slices.Clone(in.failed)
	for _, r := range refs {
		if rec, ok := in.plain[r.ID]; ok && !r.reads(fieldSubsetLeft) {
			in.Records[r.ID] = rec
			in.failed = slices.DeleteFunc(in.failed, func(name string) bool { return name == sourceName(r.Ref) })
		}
	}
	in.SubjectGroups = EvalGroups(b.m, &in)
	v := &Bulk{in: &in, m: b.m, req: b.req, records: b.records}
	v.buildFields(b)
	if b.passQuery != nil {
		v.enableSharedPasses(b.passQuery)
	}
	if b.variants == nil {
		b.variants = map[string]*Bulk{}
	}
	b.variants[string(ids)] = v
	return v
}

// sharedValue is the input of the part of the bulk request its items share:
// the maps of the shared records and the shared members.
func (b *Bulk) sharedValue() ast.Object {
	o := ast.NewObjectWithCapacity(len(recordFields) + len(b.top))
	for _, f := range recordFields {
		o.Insert(strTerm(f), b.fields[f])
	}
	for _, kv := range b.top {
		o.Insert(kv[0], kv[1])
	}
	return o
}

// sharedPasses are the rules of a module that search the passes of an
// iterate and read nothing that differs between the items of a bulk request,
// the answers of the PIPs whose call reads the item included: <node>_any_<flag>
// ([gen.anyPass]) and the searches for a target unknown through a failed source
// ([gen.passRule]), so that a bulk request decides each once for the items
// that read the same of its sources rather than in every item, over every pass.
type sharedPasses struct {
	names []string
	// reads holds the sources that each rule may read, and the fields of
	// their records ([gen.sourcesOf]).
	reads map[string][]Read
	// query binds held to the value of the rule that input.shared_pass
	// names. text is the module the query reads: the decision module where
	// there is one, else the module itself.
	query, text string
}

// SharedPassesQuery returns the query whose prepared form [Bulk.SharePasses]
// takes, and the text of the one module it reads; query is empty where the
// items of a bulk request share no pass of m.
func (m *Module) SharedPassesQuery() (query, text string) {
	if m.shared == nil {
		return "", ""
	}
	return m.shared.query, m.shared.text
}

// SharePasses lets the items of b share the rules over iterate passes that
// read no part of an item. q is the prepared query of
// [Module.SharedPassesQuery]. The first item that reads such a rule decides
// it with q, and the other items that read the same of its sources read its
// answer; without SharePasses each item walks the passes itself, with the same
// outcome. For a module that shares no pass SharePasses does nothing and q may
// be nil; for any other it fails on a nil q and on a second call.
func (b *Bulk) SharePasses(q *rego.PreparedEvalQuery) error {
	if b.m.shared == nil {
		return nil
	}
	if q == nil {
		return errors.New("the query of the shared passes is not prepared")
	}
	if b.passQuery != nil {
		return errors.New("the items of the bulk request already share the passes of its iterates")
	}
	b.enableSharedPasses(q)
	return nil
}

func (b *Bulk) enableSharedPasses(q *rego.PreparedEvalQuery) {
	b.passQuery, b.passInput = q, b.sharedValue()
	b.top = append(b.top, [2]*ast.Term{strTerm(memberSharedPasses), ast.BooleanTerm(true)})
}

// A successful rule can serve every item. A caller that abandons its
// evaluation releases the rule so a live caller can try again.
type sharedPass struct {
	done            chan struct{}
	holds, complete bool
}

// passHolds decides the shared pass rule name for the item in. The items that
// read the same of what the rule reads of its sources share the decision, so it
// does not depend on which of them asks first: a source of the rule that in
// does not read is undefined, and a rule that reads any other source of the
// bulk request halts, since the evaluation holds its call and not the operand
// ([answerRecord]).
func (b *Bulk) passHolds(ctx context.Context, in *Input, name string) (bool, error) {
	sources := b.m.shared.reads[name]
	var reads []Read
	key := append([]byte(name), 0)
	for _, s := range sources {
		if r, ok := readOf(in.refs, s.Ref); ok {
			// the read of in, whose record the item has built and paid for
			reads = append(reads, r)
			key = binary.AppendUvarint(binary.AppendUvarint(key, uint64(r.order)), uint64(r.read&s.read))
		}
	}
	return b.pass(ctx, string(key), func() (bool, error) {
		v := ast.NewObjectWithCapacity(b.passInput.Len() + 2)
		b.passInput.Foreach(v.Insert)
		if calls := b.in.calls; calls != nil {
			unread := ast.NewObject()
			for _, s := range sources {
				if _, ok := readOf(reads, s.Ref); !ok {
					unread.Insert(strTerm(s.ID), ast.NullTerm())
				}
			}
			v.Insert(strTerm(memberPIPRequests), ast.NewTerm(calls.Diff(unread)))
		}
		v.Insert(strTerm(memberSharedPass), strTerm(name))
		shared := *b.in
		shared.bulk, shared.refs = b, reads
		rs, err := b.passQuery.Eval(shared.Context(ctx), rego.EvalParsedInput(v))
		if err != nil {
			return false, fmt.Errorf("decide the shared pass %s: %w", name, err)
		}
		return len(rs) == 1 && rs[0].Bindings["held"] == true, nil
	})
}

func (b *Bulk) pass(ctx context.Context, name string, eval func() (bool, error)) (bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		b.mu.Lock()
		if p := b.passes[name]; p != nil {
			b.mu.Unlock()
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-p.done:
				if p.complete {
					return p.holds, nil
				}
				continue
			}
		}
		if b.passes == nil {
			b.passes = map[string]*sharedPass{}
		}
		p := &sharedPass{done: make(chan struct{})}
		b.passes[name] = p
		b.mu.Unlock()
		defer func() {
			if !p.complete {
				b.mu.Lock()
				delete(b.passes, name)
				b.mu.Unlock()
			}
			close(p.done)
		}()
		holds, err := eval()
		// OPA can end a cancelled evaluation with an answer and no error
		if err == nil {
			err = ctx.Err()
		}
		p.holds, p.complete = holds, err == nil
		return holds, err
	}
}

// BulkPassDecl declares nc.bulk.pass as generated modules call it: whether
// the rule it names, one of [sharedPasses], holds for the item.
var BulkPassDecl = &ast.Builtin{
	Name: "nc.bulk.pass",
	Decl: types.NewFunction(types.Args(types.Named("rule", types.S)), types.Named("holds", types.B)),
}

// bulkPassFunction is the implementation of nc.bulk.pass, which reads the
// answer from the [Bulk] of the item. A module calls it only where the input
// holds shared_passes, which only [Bulk.SharePasses] puts there; a call in an
// evaluation that has no Bulk halts it.
func bulkPassFunction() func(*rego.Rego) {
	return rego.Function1(&rego.Function{Name: BulkPassDecl.Name, Decl: BulkPassDecl.Decl},
		func(bctx rego.BuiltinContext, rule *ast.Term) (*ast.Term, error) {
			name, ok := rule.Value.(ast.String)
			in, _ := bctx.Context.Value(inputKey{}).(*Input)
			if !ok || in == nil || in.bulk == nil || in.bulk.passQuery == nil {
				return nil, rego.NewHaltError(fmt.Errorf("%s(%v) outside a bulk request whose items share passes",
					BulkPassDecl.Name, rule))
			}
			holds, err := in.bulk.passHolds(bctx.Context, in, string(name))
			if err != nil {
				return nil, rego.NewHaltError(err)
			}
			return ast.BooleanTerm(holds), nil
		})
}

// PreparedItem holds the checked operands of one item until a worker builds its
// input. The operations of an entry share its view, which the bulk does not
// retain.
type PreparedItem struct {
	module *Module
	bulk   *Bulk
	view   *resourceView
	keys   []*keyRecord
}

// keyRecord is the record of a type or an operation, which every item that
// holds its text reads.
type keyRecord struct {
	builtRecord
	ref   Read
	value jsonvalue.Value
}

// prepare checks all item values before a query can call a source. Drop
// each item after evaluation to release its records and their terms.
func (b *Bulk) prepare(entries []Entry) ([]*PreparedItem, error) {
	var items []*PreparedItem
	// the items share what the calls read of the subject
	subjects := map[*Ref]*pipRequest{}
	subject := func(r *Ref) *pipRequest {
		p := subjects[r]
		if p == nil {
			p = readPIPRequest(r, &b.req)
			subjects[r] = p
		}
		return p
	}
	for i, e := range entries {
		view := newResourceView(Body{ResourceType: e.Type.value, Resource: e.Resource, HasResource: e.HasResource})
		for _, op := range e.Ops {
			item := &PreparedItem{bulk: b, view: view}
			pair := keyPair{b.keys.of(0, e.Type), b.keys.of(1, op)}
			if item.module = b.views[pair]; item.module == nil {
				item.module = b.m.forPair(b.keys, pair)
				b.views[pair] = item.module
			}
			refs := item.module.Refs
			if err := view.checkPaths(refs); err != nil {
				return nil, inEntry(i, err)
			}
			if err := view.checkOperands(refs); err != nil {
				return nil, inEntry(i, err)
			}
			if ofItem, err := view.checkCalls(refs, subject); err != nil {
				if ofItem {
					err = inEntry(i, err)
				}
				return nil, err
			}
			for _, r := range b.keyRefs {
				k, read := e.Type, pair[0]
				if r.Ref == b.m.keyRefs[1] {
					k, read = op, pair[1]
				}
				rec, err := b.keyRecord(r, read)
				if err != nil && !k.whole {
					err = inEntry(i, err)
				}
				if err != nil {
					return nil, err
				}
				item.keys = append(item.keys, rec)
			}
			items = append(items, item)
		}
	}
	return items, nil
}

// keyRecord returns the record of read, the value of r, or the error of a
// value that a request may not carry.
func (b *Bulk) keyRecord(r Read, read *keyRead) (*keyRecord, error) {
	if rec := b.keyRecords[read]; rec != nil {
		return rec, nil
	}
	rec := &keyRecord{ref: r, value: read.value}
	if refused, ok := checkValue(r, Resolved{State: spectables.StateValue, Value: read.value}); !ok {
		return nil, refused.err(r.ID)
	}
	b.keyRecords[read] = rec
	return rec, nil
}

// built returns the record of k, with the entries of every field that the
// module reads. t numbers its list.
func (k *keyRecord) built(t *lists) *builtRecord {
	k.once.Do(func() {
		k.build(t, k.ref, record(k.ref, Resolved{State: spectables.StateValue, Value: k.value}))
	})
	return &k.builtRecord
}

// ApplicableParts is [Module.ApplicableParts] of the reads of item alone.
func (item *PreparedItem) ApplicableParts() ([]string, bool) {
	return item.module.ApplicableParts()
}

// Input builds the records and calls of a checked item. The operations of an
// entry share the records of its resource and the terms emitted to Rego.
func (item *PreparedItem) Input() (*Input, error) {
	refs, v := item.module.Refs, item.view
	b := item.bulk.forItem(refs)
	in := &Input{
		module:   item.module,
		Records:  map[string]Record{},
		RoleKeys: b.in.RoleKeys, M2M: b.in.M2M, SubjectGroups: b.in.SubjectGroups,
		Passes: b.in.Passes, ScopeFailed: b.in.ScopeFailed,
		failed: slices.Clip(b.in.failed), refused: b.in.refused,
		refs: refs, bulk: b, view: v,
		calls: b.sharedCalls(refs), pipValues: b.in.pipValues, records: b.records,
	}
	add := func(r *Ref, rec *builtRecord) error {
		if rec.err != nil {
			return rec.err
		}
		in.Records[r.ID] = rec.rec
		in.own = append(in.own, rec)
		return nil
	}
	for _, k := range item.keys {
		if err := add(k.ref.Ref, k.built(&b.records.lists)); err != nil {
			return nil, err
		}
	}
	for _, r := range refs {
		if resourceOperand(r.Ref) {
			if err := add(r.Ref, v.record(&b.records.lists, r)); err != nil {
				return nil, err
			}
		}
		if ownerOf(r.Ref) != ofAnswer {
			continue
		}
		if in.calls == nil {
			in.calls = ast.NewObject()
		}
		in.calls.Insert(strTerm(r.ID), v.call(b.req, r.Ref))
	}
	return in, nil
}

// sharedCalls returns the requests of the items' shared calls that refs read,
// or nil for none, so that an item reads no source that a request of its own
// would not read.
func (b *Bulk) sharedCalls(refs []Read) (calls ast.Object) {
	if b.in.calls == nil {
		return nil
	}
	for _, r := range refs {
		if r.pip == nil && r.ent == nil {
			continue
		}
		id := strTerm(r.ID)
		if q := b.in.calls.Get(id); q != nil {
			if calls == nil {
				calls = ast.NewObject()
			}
			calls.Insert(id, q)
		}
	}
	return calls
}

// value is the [Input.Value] of the item in: each map of a field joins the
// shared entries and the item's, and a map the item adds nothing to is the
// shared term itself.
func (b *Bulk) value(in *Input) ast.Value {
	own := map[string][]fieldEntry{}
	for _, rec := range in.own {
		for _, e := range rec.fields {
			own[e.field] = append(own[e.field], e)
		}
	}
	o := ast.NewObjectWithCapacity(len(recordFields) + len(b.top) + 1)
	for _, f := range recordFields {
		t := b.fields[f]
		if add := own[f]; len(add) > 0 {
			shared := t.Value.(ast.Object)
			j := ast.NewObjectWithCapacity(shared.Len() + len(add))
			shared.Foreach(j.Insert)
			for _, e := range add {
				j.Insert(e.id, e.value)
			}
			t = ast.NewTerm(j)
		}
		o.Insert(strTerm(f), t)
	}
	for _, kv := range b.top {
		o.Insert(kv[0], kv[1])
	}
	if in.calls != nil {
		o.Insert(strTerm(memberPIPRequests), ast.NewTerm(in.calls))
	}
	return o
}
