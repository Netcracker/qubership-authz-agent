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

// Bulk is the projection of what the items of a bulk request share: the
// subject, the PIPs, the permission scope, and the subject groups. Each item
// adds its operation, its resource type, and the operands of its resource
// ([Bulk.Item]). [Bulk.SharePasses] must return before the items of a Bulk
// are built; after that the Bulk is safe for concurrent use.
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
	records records
	// compared holds each result of nc.list.compare that the items have
	// called for ([Bulk.compare]); mu guards it.
	compared map[compareKey]bool
	// passQuery decides a shared pass rule over passInput, the input every
	// item starts from ([Bulk.SharePasses]); passes holds the answer of each
	// rule an item has read, and mu guards it.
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
	answers map[string]sharedAnswer
	// noted holds each call and reason whose refusal [records.answer]
	// counted.
	noted map[string]bool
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

// answer returns the term of the record of the answer key names, which build
// makes and the readers of b then share: the items of a bulk request whose
// calls receive the same answer get the same record, so it does not depend on
// the item. Items that miss key at the same time each build one, and the
// first to finish decides for all. Under b.mu it charges its record against
// the memory of the answers of the decision request of ctx
// ([regobuiltins.Charge]) and keeps it. Where the limit refuses the charge,
// it keeps instead the record that refused makes, which fails the source. A
// later run returns the kept record and keeps nothing of its own. A record of a source that already
// failed, whose call failed or whose value build refused, is kept without a
// charge: it holds no value, and the failure is the call's or build's.
// failed runs for each item that reads the answer of a failed source. build
// calls refuse with what it refused of a value of the answer. What was
// refused of the record kept, a value or the record itself, counts once for
// each call and reason, call naming the call whose answer the reader got
// ([regobuiltins.NoteRefusedAnswer]). An error of build or refused is
// returned and nothing is kept. body is kept with the record
// ([sharedAnswer]).
func (b *records) answer(ctx context.Context, key, call, body, pip string, failed func(),
	build, refused func(failed func(), refuse func(refusal)) (Record, error)) (*ast.Term, error) {
	b.mu.Lock()
	a, ok := b.answers[key]
	b.mu.Unlock()
	if !ok {
		built := sharedAnswer{body: body}
		rec, err := build(func() { built.failed = true }, func(r refusal) { built.refused = &r })
		if err != nil {
			return nil, err
		}
		built.term = rec.term()
		cost := 0
		if !built.failed {
			cost = termCost(built.term)
		}
		b.mu.Lock()
		if a, ok = b.answers[key]; !ok {
			a = built
			if !regobuiltins.Charge(ctx, cost) {
				a = sharedAnswer{body: body, refused: &refusal{reason: regobuiltins.RefusedTooBigRecord}}
				rec, err = refused(func() { a.failed = true }, func(refusal) {})
				if err != nil {
					b.mu.Unlock()
					return nil, err
				}
				a.term = rec.term()
			}
			if b.answers == nil {
				b.answers = make(map[string]sharedAnswer)
			}
			b.answers[key] = a
		}
		b.mu.Unlock()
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

// resourceView is what the items of a bulk request derive from one decoded
// resource: the records of the resource operands, the term of the member
// resource, the records of the lazily read paths, and the requests of the
// GENERAL and FILTERED PIPs and of the entitlements service. The items whose
// bodies carry the same decoded value share one view, so what it holds is
// derived once per request, not once per item.
type resourceView struct {
	resource jsonvalue.Value
	// records holds the record of each resource operand read by the item, by
	// reference ID; err is the first error a record or a lazily read path
	// gave, which fails every item that carries the resource.
	records map[string]Record
	err     error
	// term is the member resource, which [resourceView.memberTerm] builds in
	// docs at the first item evaluated, on that item's worker.
	termOnce sync.Once
	term     *ast.Term
	docs     *regobuiltins.Documents
	// paths holds the record of each lazily read path, which path builds at
	// its first nc.resource_path call. selections holds the value the view
	// selected at each path ([Input.checkPaths]). pathsMu guards paths, since the
	// items are evaluated concurrently.
	pathsMu    sync.Mutex
	paths      map[pathKey]*ast.Term
	selections map[string]Resolved
	// calls is the [Input] member of the same name, which
	// [resourceView.setCalls] builds at the first item that carries the
	// resource.
	callsOnce sync.Once
	calls     ast.Object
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

// view returns the view of res, built at its first item, or nil where res
// has no [identity].
func (b *Bulk) view(res jsonvalue.Value, refs []*Ref) *resourceView {
	key, ok := identity(res)
	if !ok {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	// Operations of one resource share a view only when they read the
	// same operands. The key lives for the duration of this bulk request.
	var ids []byte
	for _, r := range refs {
		if resourceOperand(r) || r.Path != "" || r.pip != nil && pipReadsItem(r.plan) {
			ids = binary.AppendUvarint(ids, uint64(r.order))
		}
	}
	key = struct {
		resource any
		fields   string
	}{key, string(ids)}
	if v, ok := b.views[key]; ok {
		return v
	}
	v := b.newView(res, refs)
	if b.views == nil {
		b.views = map[any]*resourceView{}
	}
	b.views[key] = v
	return v
}

func (b *Bulk) newView(res jsonvalue.Value, refs []*Ref) *resourceView {
	v := &resourceView{resource: res, docs: regobuiltins.NewDocuments(), records: map[string]Record{}}
	probe := &Input{resource: res, refs: refs, refused: b.in.refused}
	if v.err = probe.checkPaths(); v.err != nil {
		return v
	}
	v.paths, v.selections = map[pathKey]*ast.Term{}, probe.selections
	body := Body{Resource: res, HasResource: true}
	for _, r := range refs {
		if !resourceOperand(r) {
			continue
		}
		rec, err := probe.projectRecord(r, body.resolve(r))
		if err != nil {
			v.err = err
			return v
		}
		v.records[r.ID] = rec
	}
	return v
}

// memberTerm returns the term of the view's resource. Every item reads its
// docs only after this call, so no query reads them while they are built.
func (v *resourceView) memberTerm() *ast.Term {
	v.termOnce.Do(func() {
		// a jsonvalue.Value always has a term
		v.term, _ = v.docs.Term(v.resource)
	})
	return v.term
}

// path returns the record of the lazily read path p of the view's resource
// as read reads it, built at its first call.
func (v *resourceView) path(p string, read fieldSet) (*ast.Term, error) {
	v.pathsMu.Lock()
	defer v.pathsMu.Unlock()
	k := pathKey{p, read}
	if r, ok := v.paths[k]; ok {
		return r, nil
	}
	var r *ast.Term
	var err error
	if sel, ok := v.selections[p]; ok {
		r, err = selectedPathRecord(sel, p, read)
	} else {
		r, err = jsonPathRecord(v.resource, p, read)
	}
	if err == nil {
		v.paths[k] = r
	}
	return r, err
}

// setCalls sets the requests of the PIPs of in, the input of an item that
// carries the view's resource, to those of the view. A request reads the
// subject, which b.req holds, and the resource, and no other part of the
// item's body, so the view builds them from a body that holds the resource
// alone.
func (v *resourceView) setCalls(b *Bulk, in *Input) {
	v.callsOnce.Do(func() {
		v.calls = b.itemCalls(Body{Resource: v.resource, HasResource: true}, in.refs)
	})
	in.calls, in.pipValues = v.calls, b.in.pipValues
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
		o.Insert(strTerm(r.ID), pipCall(r, &req, b.m.pips))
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
// value for every item. Every template that compares lists chooses its form
// by it.
func perItem(r *Ref) bool {
	return itemOperand(r) || r.Path != "" || r.Pass || r.pip != nil && pipReadsItem(r.plan)
}

// NewBulk projects the part of a bulk request that its items share. req
// holds the resolved value of each operand the module reads that is not the
// operation, the resource type, or an operand of the resource; its Body is
// not read. NewBulk fails as [Project] does on a missing value.
func NewBulk(m *Module, req Request) (*Bulk, error) {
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
		return nil, err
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
	b := &Bulk{in: in, m: m, req: shared}
	b.fields = make(map[string]*ast.Term, len(recordFields))
	for f, o := range fieldObjects(m.Refs, recordFields, func(r *Ref) (Record, bool) {
		rec, ok := in.Records[r.ID]
		return rec, ok && !r.Network && !r.Pass
	}) {
		b.fields[f] = ast.NewTerm(o)
	}
	b.top = in.subjectMembers()
	return b, nil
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
// iterate and read nothing that differs between the items of a bulk request
// and call no source: <node>_any_<flag> ([gen.anyPass]) and the searches for a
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
	b.passQuery, b.passInput = q, b.sharedValue()
	b.top = append(b.top, [2]*ast.Term{strTerm(memberSharedPasses), ast.BooleanTerm(true)})
	return nil
}

// sharedPass is the answer of one rule of [sharedPasses] in a bulk request,
// decided once, at the first item that reads the rule.
type sharedPass struct {
	once  sync.Once
	holds bool
	err   error
}

// passHolds reports whether the rule name of [sharedPasses] holds for every
// item of b, deciding it with ctx at the first call.
func (b *Bulk) passHolds(ctx context.Context, name string) (bool, error) {
	b.mu.Lock()
	p := b.passes[name]
	if p == nil {
		if b.passes == nil {
			b.passes = map[string]*sharedPass{}
		}
		p = &sharedPass{}
		b.passes[name] = p
	}
	b.mu.Unlock()
	p.once.Do(func() {
		v := ast.NewObjectWithCapacity(b.passInput.Len() + 1)
		b.passInput.Foreach(v.Insert)
		v.Insert(strTerm(memberSharedPass), strTerm(name))
		// the query's input has no shared_passes, so the rule walks the
		// passes; it reads the comparisons of lists the items share through b
		shared := *b.in
		shared.bulk = b
		rs, err := b.passQuery.Eval(shared.Context(ctx), rego.EvalParsedInput(v))
		if err != nil {
			p.err = fmt.Errorf("decide the shared pass %s: %w", name, err)
			return
		}
		p.holds = len(rs) == 1 && rs[0].Bindings["held"] == true
	})
	return p.holds, p.err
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

// Item returns the input of one item of the bulk request, whose body is
// body. The input shares the subject's part with every other item: its
// Records hold the item's records only, and its Value reuses the shared
// terms. The items whose bodies carry the same decoded resource share what
// is derived from it ([resourceView]), the requests of the PIPs included. It fails where a value of
// the item other than the answer of a source is too big to compare
// ([Record.TooBig]).
func (b *Bulk) Item(body Body) (*Input, error) {
	refs := b.m.ForBodies([]Body{body}).Refs
	in := &Input{
		Records:       map[string]Record{},
		FoldedRoles:   b.in.FoldedRoles,
		M2M:           b.in.M2M,
		SubjectGroups: b.in.SubjectGroups,
		Passes:        b.in.Passes,
		ScopeFailed:   b.in.ScopeFailed,
		failed:        slices.Clip(b.in.failed),
		refused:       b.in.refused,
		refs:          refs,
		docs:          regobuiltins.NewDocuments(),
		bulk:          b,
	}
	if body.HasResource {
		in.resource = body.Resource
		if in.view = b.view(body.Resource, refs); in.view != nil {
			if in.view.err != nil {
				return nil, in.view.err
			}
			in.docs = in.view.docs
		} else if err := in.checkPaths(); err != nil {
			return nil, err
		}
	}
	for _, r := range in.refs {
		if !itemOperand(r) {
			continue
		}
		var v Resolved
		switch r.Kind {
		case spectables.KindOperation:
			v = Resolved{State: spectables.StateValue, Value: body.Operation}
		case spectables.KindResourceType:
			v = Resolved{State: spectables.StateValue, Value: body.ResourceType}
		default:
			if in.view != nil {
				in.Records[r.ID] = in.view.records[r.ID]
				continue
			}
			v = body.resolve(r)
		}
		rec, err := in.projectRecord(r, v)
		if err != nil {
			return nil, err
		}
		in.Records[r.ID] = rec
	}
	if in.view != nil {
		in.view.setCalls(b, in)
		return in, nil
	}
	in.calls, in.pipValues = b.itemCalls(body, refs), b.in.pipValues
	return in, nil
}

// value is the [Input.Value] of the item in: each map of a field joins the
// shared entries and the item's, and a map the item adds nothing to is the
// shared term itself.
func (b *Bulk) value(in *Input) ast.Value {
	type entry struct{ id, v *ast.Term }
	own := map[string][]entry{}
	for _, r := range in.refs {
		if !itemOperand(r) {
			continue
		}
		id := strTerm(r.ID)
		in.Records[r.ID].fields(r.emit, func(f string, v *ast.Term) { own[f] = append(own[f], entry{id, v}) })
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
	if in.resourceMember() {
		res := ast.NullTerm()
		switch {
		case in.view != nil:
			res = in.view.memberTerm()
		case in.resource != nil:
			// a jsonvalue.Value always has a term
			res, _ = in.docs.Term(in.resource)
		}
		o.Insert(strTerm(memberResource), res)
	}
	return o
}
