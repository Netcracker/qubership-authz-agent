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

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// Bulk shares source calls, subject values, and the permission scope across
// a bulk request. If the left of IS SUBSET refuses a value ([maxLookup]), items
// that do not read it there share a separate projection with its own subject
// groups and pass results. [Bulk.Item] adds the operation, resource type, and resource
// operands of one item. Call [Bulk.SharePasses] before building any items.
// After that the Bulk is safe for concurrent use.
type Bulk struct {
	in *Input
	// fields holds the maps of [fieldMaps] over the shared records, and top
	// the members folded_roles, m2m, subject_groups, scope_passes, and
	// scope_failed of the input.
	fields map[string]*ast.Term
	top    [][2]*ast.Term
	// m and req are the module and the shared request, which the calls of
	// its GENERAL and FILTERED PIPs read with each item's body. in.calls holds
	// the requests shared by all items.
	m   *Module
	req Request
	// views holds the [resourceView] of each resource an item has carried,
	// by [identity]; mu guards it.
	mu    sync.Mutex
	views map[any]*resourceView
	// records holds the record of each answer of a source the items have
	// read, which they share ([answerRecord]).
	records *records
	// Items that differ in whether they read a value the left of IS SUBSET
	// refuses share a projection each.
	variants map[string]*Bulk
	// passQuery decides a shared pass rule over the passInput of this
	// projection ([Bulk.SharePasses]). Under mu, passes holds the answer
	// of each rule an item of this projection has read.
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
	// the options of the record ([recordKey]).
	answers map[string]func() (sharedAnswer, error)
	// noted holds each call and reason whose refusal [records.answer]
	// counted.
	noted map[string]bool
	lists lists
}

// recordKey returns the key of [records.answers] for the record the built-in fn
// reads with opts of resp, a response of nc.http.send; the record depends on
// nothing else. An answer of status 200 with a body is named by the address
// and length of the text of its body, which the calls under one cache that
// get equal bodies share ([regobuiltins.Send]), so their readers share one
// record; body is that text, which the record keeps. Any other answer
// carries no body, since raw_body is read for status 200 only, and is named
// by its text; body is empty.
func recordKey(fn string, resp, opts *ast.Term) (key, body string) {
	if text, ok := answerBody(resp); ok {
		return fmt.Sprintf("%s\x00body %p %d\x00", fn, unsafe.StringData(text), len(text)) + opts.String(), text
	}
	return fn + "\x00answer " + resp.String() + "\x00" + opts.String(), ""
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
				a.term = record(&Ref{}, Resolved{State: spectables.StateError}).term(nil)
				rec.List = nil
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

// A resourceView shares selections and, once a worker needs them, records
// and terms across the operations that read the same resource operands.
type resourceView struct {
	paths      *pathRecords
	selections map[string]Resolved
	values     map[*Ref]Resolved
	once       sync.Once
	records    map[string]Record
	fields     []fieldEntry
	calls      ast.Object
	err        error
	// compared holds the answers of the comparisons that [lists.answersOf]
	// keeps with the resource.
	compared map[comparison]bool
}

type fieldEntry struct {
	field     string
	id, value *ast.Term
}

// listKey identifies a non-empty list by its first element and length.
type listKey struct {
	first *jsonvalue.Value
	n     int
}

// identity returns a key that two decoded values share only where they are
// the same value in memory, and ok false for a scalar or an empty list,
// whose records cost no more than the lookup.
func identity(v jsonvalue.Value) (key any, ok bool) {
	switch x := v.(type) {
	case *jsonvalue.Object:
		return x, true
	case []jsonvalue.Value:
		if len(x) > 0 {
			return listKey{&x[0], len(x)}, true
		}
	}
	return nil, false
}

// prepareView checks the resource before any worker starts. The map of
// views lives only until Prepare returns. Each pending item then holds
// just its own view.
func prepareView(views map[any]*resourceView, body Body, refs []*Ref) (*resourceView, error) {
	key, shared := identity(body.Resource)
	// Operations of one resource share a view only when they read the
	// same operands. The key lives for the duration of this bulk request.
	var ids []byte
	for _, r := range refs {
		if resourceOperand(r) || r.Path != "" || r.pip != nil && pipReadsItem(r.plan) {
			ids = binary.AppendUvarint(ids, uint64(r.order))
			ids = binary.AppendUvarint(ids, uint64(r.read))
		}
	}
	key = struct {
		resource any
		fields   string
	}{key, string(ids)}
	if shared && views[key] != nil {
		return views[key], nil
	}
	probe := Input{refs: refs}
	if err := probe.checkPaths(body.Resource); err != nil {
		return nil, err
	}
	v := &resourceView{paths: probe.paths, selections: probe.selections, values: map[*Ref]Resolved{}}
	for _, r := range refs {
		if !resourceOperand(r) {
			continue
		}
		val := body.resolve(r)
		if err := checkItemValue(r, val); err != nil {
			return nil, err
		}
		v.values[r] = val
	}
	if shared {
		views[key] = v
	}
	return v, nil
}

// checkItemValue rejects the value v of r that an item of a bulk request
// holds where [checkValue] refuses it, before any record is built.
func checkItemValue(r *Ref, v Resolved) error {
	if refused, ok := checkValue(r, v); !ok {
		return refused.err(r.ID)
	}
	return nil
}

// itemCalls returns the requests of the PIPs for an item whose body is body:
// the shared requests of the PIPs whose call reads no part of the item, which
// NewBulk built once, and a request of each other PIP built from body.
func (b *Bulk) itemCalls(body Body, refs []*Ref) ast.Object {
	req := b.req
	req.Body = body
	o := b.in.calls
	for _, r := range refs {
		if r.pip == nil || !pipReadsItem(r.plan) {
			continue
		}
		if o == b.in.calls {
			o = ast.NewObject()
			if b.in.calls != nil {
				b.in.calls.Foreach(o.Insert)
			}
		}
		o.Insert(strTerm(r.ID), pipCall(r, &req))
	}
	return o
}

// itemOperand reports whether each item of a bulk request resolves r from
// its own body.
func itemOperand(r *Ref) bool {
	return r.Kind == spectables.KindOperation || r.Kind == spectables.KindResourceType || resourceOperand(r)
}

// perItem reports whether the items of a bulk request may give r different
// values: an operand each item resolves from its body ([itemOperand]), a
// lazily read resource path, the value an iterate's pass binds, and a GENERAL
// or FILTERED PIP whose call reads the item's resource ([pipReadsItem]). Any
// other reference, the subject's attributes and every other source, is one
// value for every item.
func perItem(r *Ref) bool {
	return itemOperand(r) || r.Path != "" || r.Pass || r.itemCall || r.pip != nil && pipReadsItem(r.plan)
}

// NewBulk projects the part of a bulk request that its items share. req
// holds the resolved value of each operand the module reads that is not the
// operation, the resource type, or an operand of the resource; its Body is
// not read. NewBulk fails as [Project] does on a missing value.
func NewBulk(m *Module, req Request) (*Bulk, error) {
	b := &Bulk{m: m}
	if err := b.project(req); err != nil {
		return nil, err
	}
	return b, nil
}

// PrepareBulk checks every item before loading the shared permission scope.
// Items share source calls and successful records. If the left of IS
// SUBSET refuses a value, items that do not read it there share a separate
// projection.
func PrepareBulk(m *Module, req Request, bodies []Body) (*Bulk, []*PreparedItem, error) {
	b := &Bulk{m: m}
	items, err := b.Prepare(bodies)
	if err != nil {
		return nil, nil, err
	}
	if err := b.project(req); err != nil {
		return nil, nil, err
	}
	return b, items, nil
}

func (b *Bulk) project(req Request) error {
	m := b.m
	shared := req
	shared.Body = Body{}
	base := *m
	base.Refs = nil
	for _, r := range m.Refs {
		if !itemOperand(r) && r.Path == "" && (r.pip == nil || !pipReadsItem(r.plan)) {
			base.Refs = append(base.Refs, r)
		}
	}
	in, err := Project(&base, shared)
	if err != nil {
		return err
	}
	// A replay can supply a PIP value even when the call reads the item.
	for _, r := range m.Refs {
		if r.pip != nil && pipReadsItem(r.plan) {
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
	for f, o := range fieldObjects(&b.records.lists, built, recordFields, func(r *Ref) (Record, bool) {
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
// SUBSET refuses can make the shared subject differ between items. Cache each combination
// with its own groups and pass results, keeping the shared answer cache.
func (b *Bulk) forItem(refs []*Ref) *Bulk {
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
			in.failed = slices.DeleteFunc(in.failed, func(name string) bool { return name == sourceName(r) })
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
// the answers of the PIPs whose call reads the item included: <node>_any_<flag> ([gen.anyPass]) and the searches for a
// target unknown through a failed source ([gen.passRule]), so that a bulk
// request decides each once rather than in every item, over every pass.
type sharedPasses struct {
	names []string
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
// it with q, and the other items read its answer; without SharePasses each
// item walks the passes itself, with the same outcome. For a module that
// shares no pass SharePasses does nothing and q may be nil; for any other it
// fails on a nil q and on a second call.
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
	if b.in.calls != nil {
		b.passInput.Insert(strTerm(memberPIPRequests), ast.NewTerm(b.in.calls))
	}
	b.top = append(b.top, [2]*ast.Term{strTerm(memberSharedPasses), ast.BooleanTerm(true)})
}

// A successful rule can serve every item. A caller that abandons its
// evaluation releases the rule so a live caller can try again.
type sharedPass struct {
	done            chan struct{}
	holds, complete bool
}

func (b *Bulk) passHolds(ctx context.Context, name string) (bool, error) {
	return b.pass(ctx, name, func() (bool, error) {
		v := ast.NewObjectWithCapacity(b.passInput.Len() + 1)
		b.passInput.Foreach(v.Insert)
		v.Insert(strTerm(memberSharedPass), strTerm(name))
		shared := *b.in
		shared.bulk = b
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
		p.holds, p.complete = holds, err == nil
		return holds, err
	}
}

// BulkPassDecl declares nc.bulk.pass as generated modules call it: whether
// the rule it names, one of [sharedPasses], holds for every item of the bulk
// request.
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
			holds, err := in.bulk.passHolds(bctx.Context, string(name))
			if err != nil {
				return nil, rego.NewHaltError(err)
			}
			return ast.BooleanTerm(holds), nil
		})
}

// PreparedItem holds the checked operands of one item until a worker
// builds its input. Items can share a view without the bulk retaining it.
type PreparedItem struct {
	module *Module
	bulk   *Bulk
	refs   []*Ref
	body   Body
	view   *resourceView
}

// Prepare checks all item values before a query can call a source. Drop
// each item after evaluation to release its records and their terms.
func (b *Bulk) Prepare(bodies []Body) ([]*PreparedItem, error) {
	views := map[any]*resourceView{}
	items := make([]*PreparedItem, len(bodies))
	for i, body := range bodies {
		item, err := b.prepare(body, views)
		if err != nil {
			var bad *badrequest.Error
			if body.BulkItem != nil && errors.As(err, &bad) {
				return nil, &badrequest.Error{Message: fmt.Sprintf("bulk item %d: %s", *body.BulkItem, bad.Message), Err: err}
			}
			return nil, fmt.Errorf("project item %d of the bulk request: %w", i, err)
		}
		items[i] = item
	}
	return items, nil
}

func (b *Bulk) prepare(body Body, views map[any]*resourceView) (*PreparedItem, error) {
	m := b.m.ForBodies([]Body{body})
	refs := m.Refs
	view, err := prepareView(views, body, refs)
	if err != nil {
		return nil, err
	}
	for _, r := range refs {
		if r.Kind == spectables.KindOperation || r.Kind == spectables.KindResourceType {
			if err := checkItemValue(r, body.keyValue(r)); err != nil {
				return nil, err
			}
		}
	}
	return &PreparedItem{module: m, bulk: b, refs: refs, body: body, view: view}, nil
}

func (body Body) keyValue(r *Ref) Resolved {
	val := body.ResourceType
	if r.Kind == spectables.KindOperation {
		val = body.Operation
	}
	return Resolved{State: spectables.StateValue, Value: val}
}

// Item checks and builds one input. Repeated calls share resource views
// for the lifetime of b. Use [Bulk.Prepare] to check a whole batch first.
func (b *Bulk) Item(body Body) (*Input, error) {
	b.mu.Lock()
	if b.views == nil {
		b.views = map[any]*resourceView{}
	}
	item, err := b.prepare(body, b.views)
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return item.Input()
}

// Input builds the records and calls of a checked item. Operations on the
// same resource share both its records and the terms emitted to Rego.
func (item *PreparedItem) Input() (*Input, error) {
	b, v := item.bulk.forItem(item.refs), item.view
	v.once.Do(func() {
		v.records = make(map[string]Record, len(v.values))
		for _, r := range item.refs {
			value, ok := v.values[r]
			if !ok {
				continue
			}
			rec := record(r, value)
			if v.err = rec.err(r.ID); v.err != nil {
				return
			}
			v.records[r.ID] = rec
			id := strTerm(r.ID)
			rec.fields(&b.records.lists, r.emit, func(f string, t *ast.Term) { v.fields = append(v.fields, fieldEntry{f, id, t}) })
		}
		v.calls = b.itemCalls(item.body, item.refs)
	})
	if v.err != nil {
		return nil, v.err
	}
	in := &Input{
		module:      item.module,
		Records:     maps.Clone(v.records),
		FoldedRoles: b.in.FoldedRoles, M2M: b.in.M2M, SubjectGroups: b.in.SubjectGroups,
		Passes: b.in.Passes, ScopeFailed: b.in.ScopeFailed,
		failed: slices.Clip(b.in.failed), refused: b.in.refused,
		refs: item.refs, bulk: b, view: v, paths: v.paths, selections: v.selections,
		calls: v.calls, pipValues: b.in.pipValues, records: b.records,
	}
	for _, r := range item.refs {
		if r.Kind == spectables.KindOperation || r.Kind == spectables.KindResourceType {
			rec, err := in.projectRecord(r, item.body.keyValue(r))
			if err != nil {
				return nil, err
			}
			in.Records[r.ID] = rec
		}
	}
	return in, nil
}

// value is the [Input.Value] of the item in: each map of a field joins the
// shared entries and the item's, and a map the item adds nothing to is the
// shared term itself.
func (b *Bulk) value(in *Input) ast.Value {
	type entry struct{ id, v *ast.Term }
	own := map[string][]entry{}
	for _, e := range in.view.fields {
		own[e.field] = append(own[e.field], entry{e.id, e.value})
	}
	for _, r := range in.refs {
		if r.Kind != spectables.KindOperation && r.Kind != spectables.KindResourceType {
			continue
		}
		id := strTerm(r.ID)
		in.Records[r.ID].fields(&b.records.lists, r.emit, func(f string, v *ast.Term) { own[f] = append(own[f], entry{id, v}) })
	}
	o := ast.NewObjectWithCapacity(len(recordFields) + len(b.top) + 1)
	for _, f := range recordFields {
		t := b.fields[f]
		if add := own[f]; len(add) > 0 {
			shared := t.Value.(ast.Object)
			j := ast.NewObjectWithCapacity(shared.Len() + len(add))
			shared.Foreach(j.Insert)
			for _, e := range add {
				j.Insert(e.id, e.v)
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
