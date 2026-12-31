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
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// bulkAnswerModule generates the module of condition over the GENERAL PIP
// subject.g declared by pip, and prepares its allow.
func bulkAnswerModule(t *testing.T, condition, pip string) (*Module, rego.PreparedEvalQuery) {
	t.Helper()
	return allowModule(t, tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", condition, pip))
}

// allowModule returns the module of tree and the prepared query of its allow.
func allowModule(t *testing.T, tree *policyir.Tree) (*Module, rego.PreparedEvalQuery) {
	t.Helper()
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	pq, err := rego.New(append([]func(*rego.Rego){rego.Query("data." + DefaultOptions().Package + ".allow"),
		rego.Module("gen.rego", m.Text)}, Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval: %v\n%s", err, m.Text)
	}
	return m, pq
}

// userBulk returns the bulk request of the user of userClaims whose entitlements service is at ent.
func userBulk(t testing.TB, m *Module, ent string) *Bulk {
	t.Helper()
	shared := Request{Entitlements: ent}
	SubjectOf(SubjectToken{Claims: claimsOf(t, userClaims)}).Apply(&shared)
	m.ResolveSubject(&shared)
	b, err := NewBulk(m, shared)
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	return b
}

// evalBulkItem evaluates allow for the item of b whose body is body, under ctx.
func evalBulkItem(t testing.TB, pq rego.PreparedEvalQuery, b *Bulk, ctx context.Context, body string) bool {
	t.Helper()
	read, err := ReadBody([]byte(body))
	if err != nil {
		t.Fatalf("ReadBody(%s): %v", body, err)
	}
	in := bulkItem(t, b, read)
	rs, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval(%s): %v", body, err)
	}
	return len(rs) == 1 && rs[0].Expressions[0].Value == true
}

// The items of a bulk request whose PIP calls differ, because the
// requestAttributes read the resource, each read the answer to their own
// call, though the items that send the same call share its record: the PIP
// answers r1 with ["k1"] and r2 with ["k2"].
func TestTheItemsOfABulkRequestReadTheAnswerToTheirOwnCall(t *testing.T) {
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		var body struct {
			RequestAttributes struct{ R string } `json:"requestAttributes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `["k%s"]`, body.RequestAttributes.R[1:])
	}))
	t.Cleanup(srv.Close)
	m, pq := bulkAnswerModule(t, "subject.g CONTAINS resource.b",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "`+srv.URL+`", "requestAttributes": {"r": "${resource.a}"}}`)
	b := userBulk(t, m, "")
	h := &regobuiltins.HTTP{Transport: srv.Client().Transport, Token: own}
	ctx := h.Context(regobuiltins.WithCalls(context.Background()))
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"r1", "k1", true},
		{"r2", "k1", false},
		{"r2", "k2", true},
		{"r1", "k2", false},
		{"r1", "k1", true},
	} {
		body := fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": %q, "b": %q}}`, tc.a, tc.b)
		if got := evalBulkItem(t, pq, b, ctx, body); got != tc.want {
			t.Errorf("allow of the item %s = %v, want %v", body, got, tc.want)
		}
	}
	if got := sent.Load(); got != 2 {
		t.Errorf("the PIP received %d calls for the items with resource.a r1 and r2, want 2", got)
	}
}

// The pass matches only the answer to the call of the item with resource.a r1,
// so the items do not share the search of the passes.
func TestTheItemsOfABulkRequestSearchThePassesByTheAnswerToTheirOwnCall(t *testing.T) {
	pip, h := echoPIP(t, func(a string) string { return `["k` + a[1:] + `"]` })
	m, pq := allowModule(t, iterateTreeOf(t, "DENY_UNLESS_PERMIT", "ALLOW",
		"subject.permissionScope.domain CONTAINS ANY subject.g", pip))
	b, err := NewBulk(m, Request{Values: ofUser(nil), Scope: &Scope{Passes: []map[string]Resolved{
		{`["subj","permissionScope.domain"]`: resolved(t, "VALUE", `["k1"]`)}}}})
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	if err := b.SharePasses(prepareSharedPasses(t, m)); err != nil {
		t.Fatalf("SharePasses: %v", err)
	}
	ctx := h.Context(regobuiltins.WithCalls(context.Background()))
	for _, tc := range []struct {
		a    string
		want bool
	}{
		{"r1", true},
		{"r2", false},
	} {
		body := fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": %q}}`, tc.a)
		if got := evalBulkItem(t, pq, b, ctx, body); got != tc.want {
			t.Errorf("allow of the item %s = %v, want %v", body, got, tc.want)
		}
	}
}

// Each item that reads the shared answer of a failed source notes the
// source as failed, under its own cache of calls, whether or not an
// earlier item built the record: the entitlements service answers with ids
// too big to look up on the left of IS SUBSET, which the call itself does
// not report as a failure.
func TestEachItemThatReadsTheSharedAnswerOfAFailedSourceNotesIt(t *testing.T) {
	ids := make([]string, 16)
	for i := range ids {
		ids[i] = fmt.Sprintf(`{"resourceId": "0e%d"}`, i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"entitlements": [{"resourceType": "order", "references": [{"name": "owner",
			"resources": [` + strings.Join(ids, ",") + `]}]}]}`))
	}))
	t.Cleanup(srv.Close)
	m, pq := bulkAnswerModule(t, "subject.entitledResources.of('order').as('owner') IS SUBSET resource.a", "")
	b := userBulk(t, m, srv.URL)
	h := &regobuiltins.HTTP{Transport: srv.Client().Transport, Token: own}
	for i := range 3 {
		ctx := h.Context(regobuiltins.WithCalls(context.Background()))
		if evalBulkItem(t, pq, b, ctx, `{"operation": "read", "type": "doc", "resource": {"a": ["o1"]}}`) {
			t.Errorf("item %d is allowed by a failed entitlements service", i)
		}
		if got := regobuiltins.FailedPIPs(ctx); !slices.Contains(got, entitlementsPIP) {
			t.Errorf("failed PIPs of item %d = %q, want them to hold %q", i, got, entitlementsPIP)
		}
	}
}

// echoBulk returns the module of condition over the PIP of [echoPIP], and the
// bulk request of a user.
func echoBulk(t *testing.T, condition string, answer func(a string) string) (*Bulk, rego.PreparedEvalQuery, *regobuiltins.HTTP) {
	t.Helper()
	pip, h := echoPIP(t, answer)
	m, pq := bulkAnswerModule(t, condition, pip)
	return userBulk(t, m, ""), pq, h
}

// echoPIP returns the declaration of the GENERAL PIP subject.g, whose call
// sends resource.a, and the client of a server that answers each call with
// answer(resource.a).
func echoPIP(t *testing.T, answer func(a string) string) (string, *regobuiltins.HTTP) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RequestAttributes struct{ R string } `json:"requestAttributes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(answer(body.RequestAttributes.R)))
	}))
	t.Cleanup(srv.Close)
	return `{"name": "subject.g", "pipType": "GENERAL", "url": "` + srv.URL + `", "requestAttributes": {"r": "${resource.a}"}}`,
		&regobuiltins.HTTP{Transport: srv.Client().Transport, Token: own}
}

// The items of a bulk request whose calls differ but get equal bodies share
// one record of the answer, so the records the request keeps grow with the
// bodies, not with the items: five items with five calls answered ["K1"]
// keep one record. Five calls answered five bodies keep five.
func TestTheItemsOfABulkRequestShareTheRecordOfAnEqualBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(a string) string
		want   int
	}{
		{"equal bodies", func(string) string { return `["K1"]` }, 1},
		{"distinct bodies", func(a string) string { return `["K1", "` + a + `"]` }, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, pq, h := echoBulk(t, "subject.g CONTAINS resource.b", tc.answer)
			ctx := h.Context(regobuiltins.WithCalls(context.Background()))
			for i := range 5 {
				body := fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": "r%d", "b": "k1"}}`, i)
				if !evalBulkItem(t, pq, b, ctx, body) {
					t.Errorf("allow of the item %s = false, want true", body)
				}
			}
			if got := len(b.records.answers); got != tc.want {
				t.Errorf("records the bulk request keeps = %d, want %d", got, tc.want)
			}
		})
	}
}

// Items of a bulk request whose calls differ and get one refused body share
// its record, and the refusal counts once for each call: five calls answered
// a value over the element limit count five, while five items that make one
// call count one.
func TestTheItemsThatShareARefusedRecordCountItsRefusalOnceForEachCall(t *testing.T) {
	ids := make([]string, maxValueElements+1)
	for i := range ids {
		ids[i] = fmt.Sprintf(`"k%d"`, i)
	}
	refused := "[" + strings.Join(ids, ",") + "]"
	for _, tc := range []struct {
		name string
		a    func(i int) string
		want float64
	}{
		{"five calls", func(i int) string { return fmt.Sprintf("r%d", i) }, 5},
		{"one call", func(int) string { return "r0" }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, pq, h := echoBulk(t, "subject.g CONTAINS resource.b", func(string) string { return refused })
			h.Log = regobuiltins.NewPIPLog(nil)
			ctx := h.Context(regobuiltins.WithCalls(context.Background()))
			for i := range 5 {
				body := fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": %q, "b": "k1"}}`, tc.a(i))
				if evalBulkItem(t, pq, b, ctx, body) {
					t.Errorf("allow of the item %s = true, want false: its source fails", body)
				}
			}
			if got := len(b.records.answers); got != 1 {
				t.Errorf("records the bulk request keeps = %d, want 1", got)
			}
			if got := refusedCount(t, h.Log, "", "subject.g", regobuiltins.RefusedTooBigValue); got != tc.want {
				t.Errorf(`authz_agent_pip_answers_refused_total{pip="subject.g", reason="too_big_value"} = %v, want %v`,
					got, tc.want)
			}
		})
	}
}

// The records the inputs of a decision request keep count against the
// memory of its answers: once the records of large distinct answers fill
// it, the next input whose record would not fit is denied, its source noted
// as failed, with a warning, while the inputs before it stand. The refused
// record counts in authz_agent_pip_answers_refused_total under the reason
// too_big_record, and every call of the source stays counted under the
// outcome ok. This holds for the items of a bulk request and for single
// inputs ([Project]) under one cache of calls.
func TestARecordPastTheMemoryOfTheRequestFailsItsSource(t *testing.T) {
	keys := make([]string, 4000)
	for i := range keys {
		keys[i] = fmt.Sprintf(`"k%06d"`, i)
	}
	list := strings.Join(keys, ",")
	for _, tc := range []struct {
		name string
		eval func(t *testing.T, pq rego.PreparedEvalQuery, b *Bulk, ctx context.Context, body string) bool
	}{
		{"items of a bulk request", func(t *testing.T, pq rego.PreparedEvalQuery, b *Bulk, ctx context.Context, body string) bool {
			return evalBulkItem(t, pq, b, ctx, body)
		}},
		{"single inputs", evalSingle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, pq, h := echoBulk(t, "subject.g CONTAINS resource.b", func(a string) string { return `["` + a + `",` + list + `]` })
			var warned atomic.Int32
			h.Log = regobuiltins.NewPIPLog(warnCounter{&warned})
			ctx := h.Context(regobuiltins.WithCalls(context.Background()))
			denied := -1
			for i := range 400 {
				body := fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": "r%d", "b": "r%d"}}`, i, i)
				if !tc.eval(t, pq, b, ctx, body) {
					denied = i
					break
				}
			}
			if denied <= 0 {
				t.Fatalf("first input denied = %d, want an input after the first: the records fill the memory of the request", denied)
			}
			if got := regobuiltins.FailedPIPs(ctx); !slices.Contains(got, "subject.g") {
				t.Errorf("failed PIPs after input %d = %q, want them to hold subject.g", denied, got)
			}
			if warned.Load() == 0 {
				t.Errorf("warnings after input %d = 0, want one that the records do not fit", denied)
			}
			if got := refusedCount(t, h.Log, "", "subject.g", regobuiltins.RefusedTooBigRecord); got != 1 {
				t.Errorf(`authz_agent_pip_answers_refused_total{pip="subject.g", reason="too_big_record"} = %v, want 1`, got)
			}
			if got := pipCallCount(t, h.Log, "subject.g", "ok"); got != float64(denied+1) {
				t.Errorf(`authz_agent_pip_calls_total{pip="subject.g", outcome="ok"} = %v, want %d`, got, denied+1)
			}
			if got := pipCallCount(t, h.Log, "subject.g", "too_big"); got != 0 {
				t.Errorf(`authz_agent_pip_calls_total{pip="subject.g", outcome="too_big"} = %v, want 0`, got)
			}
		})
	}
}

// Two items that read one answer too big to look up count one refusal: a
// refusal counts once per call.
func TestItemsThatRefuseOneAnswerAtOnceCountOneRefusal(t *testing.T) {
	pipLog := regobuiltins.NewPIPLog(nil)
	h := &regobuiltins.HTTP{Token: own, Log: pipLog}
	ctx := h.Context(regobuiltins.WithCalls(context.Background()))
	b := &records{}
	build := func(failed func(), refuse func(refusal)) (Record, error) {
		refuse(refusal{regobuiltins.RefusedIndex, refusedIndex})
		failed()
		return Record{State: string(spectables.StateError)}, nil
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := b.answer(ctx, "k", "c", "", "subject.g", func() {}, build); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := refusedCount(t, pipLog, "", "subject.g", regobuiltins.RefusedIndex); got != 1 {
		t.Errorf(`authz_agent_pip_answers_refused_total{pip="subject.g", reason="index"} = %v, want 1`, got)
	}
}

// evalSingle evaluates allow for the single request of the subject of b
// whose body is body, as [Project] builds its input, under ctx.
func evalSingle(t *testing.T, pq rego.PreparedEvalQuery, b *Bulk, ctx context.Context, body string) bool {
	t.Helper()
	read, err := ReadBody([]byte(body))
	if err != nil {
		t.Fatalf("ReadBody(%s): %v", body, err)
	}
	req := b.req
	req.Body = read
	req.Values = maps.Clone(b.req.Values)
	b.m.Resolve(req.Body, req.Values)
	in, err := Project(b.m, req)
	if err != nil {
		t.Fatalf("Project(%s): %v", body, err)
	}
	rs, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval(%s): %v", body, err)
	}
	return len(rs) == 1 && rs[0].Expressions[0].Value == true
}

// warnCounter counts the warnings written to it.
type warnCounter struct{ n *atomic.Int32 }

func (warnCounter) Infof(string, ...any) {}
func (w warnCounter) Warnf(format string, _ ...any) {
	if strings.Contains(format, "%s: %s") {
		w.n.Add(1)
	}
}

// TestTheRecordOfAnAnswerIsKeyedByItsBodyOnlyForAStatus200Body checks which
// answers share a record by the identity of their body: an answer of status
// 200 with a body that is not empty, for the same built-in and read.
// Every other answer is keyed by its text, so equal answers share a record
// and different ones do not.
func TestTheRecordOfAnAnswerIsKeyedByItsBodyOnlyForAStatus200Body(t *testing.T) {
	body := strings.Repeat(`{"a": 1}`, 2)
	resp := func(fields string) *ast.Term {
		o := ast.MustParseTerm(`{` + fields + `}`).Value.(ast.Object)
		o.Insert(ast.StringTerm("raw_body"), ast.StringTerm(body))
		return ast.NewTerm(o)
	}
	ok := resp(`"status_code": 200`)
	fields := fieldsKnown | fieldBit(fieldElementKeys)
	g := Read{Ref: &Ref{Kind: spectables.KindPIPGeneral, pipPath: "$.g"}, read: fields}

	k1, text := recordKey("nc.pip.record", ok, g)
	if text != body {
		t.Fatalf("body of the key of a status 200 answer = %q, want %q", text, body)
	}
	if k2, _ := recordKey("nc.pip.record", resp(`"status_code": 200`), g); k2 != k1 {
		t.Errorf("keys of two answers with one status 200 body = %q and %q, want equal", k1, k2)
	}
	for _, tc := range []struct {
		name   string
		fn     string
		resp   string
		read   Read
		byBody bool
	}{
		{"another path of the answer", "nc.pip.record", `"status_code": 200`, Read{Ref: &Ref{Kind: spectables.KindPIPGeneral, pipPath: "$.h"}, read: fields}, true},
		{"other fields", "nc.pip.record", `"status_code": 200`, Read{Ref: g.Ref, read: fields | fieldBit(fieldList)}, true},
		{"the segments of a MATCH", "nc.pip.record", `"status_code": 200`, Read{Ref: g.Ref, read: fields | fieldBit(fieldSegments)}, true},
		{"a value that differs between the items", "nc.pip.record", `"status_code": 200`,
			Read{Ref: &Ref{Kind: spectables.KindSubjPermissionScope, pipPath: "$.g", Pass: true}, read: fields}, true},
		{"another builtin", "nc.ent.record", `"status_code": 200`, g, true},
		{"status 500", "nc.pip.record", `"status_code": 500`, g, false},
		{"an error member", "nc.pip.record", `"status_code": 200, "error": {"code": "x"}`, g, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, text := recordKey(tc.fn, resp(tc.resp), tc.read)
			if k == k1 {
				t.Errorf("key = %q, the key of the status 200 answer read at $.g", k)
			}
			if got := text != ""; got != tc.byBody {
				t.Errorf("keyed by body = %v, want %v (key %q)", got, tc.byBody, k)
			}
			if k2, _ := recordKey(tc.fn, resp(tc.resp), tc.read); k2 != k {
				t.Errorf("keys of two equal answers = %q and %q, want equal", k, k2)
			}
		})
	}
	empty := ast.MustParseTerm(`{"status_code": 200, "raw_body": ""}`)
	k, text := recordKey("nc.pip.record", empty, g)
	if text != "" {
		t.Errorf("an empty body is keyed by body: %q", k)
	}
	if k500, _ := recordKey("nc.pip.record", ast.MustParseTerm(`{"status_code": 500, "raw_body": ""}`), g); k500 == k {
		t.Errorf("keys of status 200 and status 500 with no body = %q, want different", k)
	}
}

// The second reader arrives while the first is still building the record.
func TestTwoReadersBuildAndChargeOneRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := regobuiltins.WithCalls(t.Context())
		b := &records{}
		var built atomic.Int32
		ready := make(chan struct{})
		build := func(func(), func(refusal)) (Record, error) {
			built.Add(1)
			<-ready
			return Record{State: string(spectables.StateValue)}, nil
		}
		var results [2]*ast.Term
		for i := range results {
			go func() {
				term, err := b.answer(ctx, "k", "c", "", "subject.g", func() { t.Error("source failed") }, build)
				if err != nil {
					t.Error(err)
				}
				results[i] = term
			}()
			if i == 0 {
				synctest.Wait()
			}
		}
		close(ready)
		synctest.Wait()
		if built.Load() != 1 || results[0] == nil || results[0] != results[1] {
			t.Fatalf("built %d records at %p and %p, want one", built.Load(), results[0], results[1])
		}
		// 128<<20 is internal/regobuiltins.maxRequestDecoded.
		left, _ := regobuiltins.RemainingAnswerBudget(ctx)
		if charged, want := 128<<20-left, termCost(results[0]); charged != want {
			t.Errorf("two readers of one record charged %d bytes, want %d, its term once", charged, want)
		}
	})
}

// TestItemsThatMissOneKeyAtOnceGetTheRecordWhereOneCopyFits checks that the
// items that build the record of one key at the same time decide on it once:
// where the memory of the request has room for exactly one copy, every item
// gets the record, none the record of a failed source, and no refusal counts.
func TestItemsThatMissOneKeyAtOnceGetTheRecordWhereOneCopyFits(t *testing.T) {
	// the limit of internal/regobuiltins.maxRequestDecoded
	const limit = 128 << 20
	value := Record{State: string(spectables.StateValue)}
	cost := recordCost(value)
	for range 50 {
		pipLog := regobuiltins.NewPIPLog(nil)
		ctx := (&regobuiltins.HTTP{Token: own, Log: pipLog}).Context(regobuiltins.WithCalls(context.Background()))
		if !regobuiltins.Charge(ctx, limit-cost) {
			t.Fatalf("Charge(%d) of an empty request refused", limit-cost)
		}
		b := &records{}
		start := make(chan struct{})
		var failed atomic.Int32
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				<-start
				_, err := b.answer(ctx, "k", fmt.Sprint("c", i), "", "subject.g", func() { failed.Add(1) },
					func(func(), func(refusal)) (Record, error) { return value, nil })
				if err != nil {
					t.Error(err)
				}
			})
		}
		close(start)
		wg.Wait()
		if got := failed.Load(); got != 0 {
			t.Fatalf("%d of 8 items got the record of a failed source, want 0: one copy fits", got)
		}
		if got := refusedCount(t, pipLog, "", "subject.g", regobuiltins.RefusedTooBigRecord); got != 0 {
			t.Fatalf(`authz_agent_pip_answers_refused_total{reason="too_big_record"} = %v, want 0`, got)
		}
	}
}

// TestARefusalCountsOnceForEachCallThatGotTheRecord checks that a record two
// calls share counts its refusal for each call whose answer it is, and once for
// a call read again: for a value refused by build, and for a record over the
// memory of the request.
func TestARefusalCountsOnceForEachCallThatGotTheRecord(t *testing.T) {
	// the limit of internal/regobuiltins.maxRequestDecoded
	const limit = 128 << 20
	failedRec := func(f func(), _ func(refusal)) (Record, error) {
		f()
		return Record{State: string(spectables.StateError)}, nil
	}
	for _, tc := range []struct {
		reason string
		full   bool
		build  func(func(), func(refusal)) (Record, error)
	}{
		{regobuiltins.RefusedIndex, false, func(f func(), refuse func(refusal)) (Record, error) {
			refuse(refusal{regobuiltins.RefusedIndex, refusedIndex})
			return failedRec(f, nil)
		}},
		{regobuiltins.RefusedTooBigRecord, true, func(func(), func(refusal)) (Record, error) {
			return Record{State: string(spectables.StateValue)}, nil
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			pipLog := regobuiltins.NewPIPLog(nil)
			ctx := (&regobuiltins.HTTP{Token: own, Log: pipLog}).Context(regobuiltins.WithCalls(context.Background()))
			if tc.full && !regobuiltins.Charge(ctx, limit) {
				t.Fatalf("Charge(%d) of an empty request refused", limit)
			}
			b := &records{}
			for _, call := range []string{"c1", "c2", "c1"} {
				if _, err := b.answer(ctx, "k", call, "", "subject.g", func() {}, tc.build); err != nil {
					t.Fatal(err)
				}
			}
			if got := refusedCount(t, pipLog, "", "subject.g", tc.reason); got != 2 {
				t.Errorf(`authz_agent_pip_answers_refused_total{reason=%q} after the calls c1, c2, c1 = %v, want 2`,
					tc.reason, got)
			}
		})
	}
}

// TestTheRecordOfAFailedCallIsNotChargedOrCountedAsRefused checks that the
// record of a source whose call failed, such as an answer of status 503, is
// kept where the memory of the request is full: the source fails as its call
// did, and no refusal of an answer counts.
func TestTheRecordOfAFailedCallIsNotChargedOrCountedAsRefused(t *testing.T) {
	// the limit of internal/regobuiltins.maxRequestDecoded
	const limit = 128 << 20
	pipLog := regobuiltins.NewPIPLog(nil)
	ctx := (&regobuiltins.HTTP{Token: own, Log: pipLog}).Context(regobuiltins.WithCalls(context.Background()))
	if !regobuiltins.Charge(ctx, limit) {
		t.Fatalf("Charge(%d) of an empty request refused", limit)
	}
	b := &records{}
	failedRec := func(f func(), _ func(refusal)) (Record, error) {
		f()
		return Record{State: string(spectables.StateError)}, nil
	}
	var failed int
	if _, err := b.answer(ctx, "k", "c", "", "subject.g", func() { failed++ }, failedRec); err != nil {
		t.Fatal(err)
	}
	if failed != 1 {
		t.Errorf("items that noted the source failed = %d, want 1", failed)
	}
	for _, reason := range []string{regobuiltins.RefusedTooBigRecord, regobuiltins.RefusedIndex,
		regobuiltins.RefusedTooBigValue} {
		if got := refusedCount(t, pipLog, "", "subject.g", reason); got != 0 {
			t.Errorf(`authz_agent_pip_answers_refused_total{reason=%q} = %v, want 0`, reason, got)
		}
	}
}

func TestTermCostCountsReferencesAndChargesTheNumberOnce(t *testing.T) {
	n := ast.NumberTerm("12345")
	// One array, two slots, one number, five text bytes.
	if got, want := termCost(ast.ArrayTerm(n, n)), 64+2*64+64+5; got != want {
		t.Errorf("shared number costs %d bytes, want %d", got, want)
	}
	if got, want := termCost(ast.ArrayTerm(n, ast.NumberTerm("12345"))), 64+2*64+2*(64+5); got != want {
		t.Errorf("two distinct terms cost %d bytes, want %d", got, want)
	}
}

func TestTheEntitlementsOfTwoTypesInOneAnswerAreTwoRecords(t *testing.T) {
	srv, calls := entServer(t)
	m, pq := bulkAnswerModule(t, "subject.entitledResources.of('order').as('owner') CONTAINS resource.id AND "+
		"subject.entitledResources.of('invoice').as('owner') NOT CONTAINS resource.id", "")
	req := Request{Entitlements: srv.URL, Tenant: "t1", Values: subjectValues(t, `"u1"`)}
	m.ResolveSubject(&req)
	b, err := NewBulk(m, req)
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	ctx := requestContext(&regobuiltins.HTTP{Token: own})
	if !evalBulkItem(t, pq, b, ctx, `{"operation": "read", "type": "doc", "resource": {"id": "o1"}}`) {
		t.Errorf("allow for o1, granted as an order and not as an invoice, = false, want true")
	}
	if got := len(calls()); got != 1 {
		t.Errorf("got %d calls, want 1", got)
	}
}

func TestAnEntitlementRecordMustFitAfterTheResponse(t *testing.T) {
	srv, calls := entServer(t)
	m, pq := bulkAnswerModule(t, "subject.entitledResources.of('order').as('owner') CONTAINS resource.id", "")
	req := Request{Entitlements: srv.URL, Tenant: "t1", Body: Body{Operation: "read", ResourceType: "doc", HasResource: true, Resource: mustDecode(t, `{"id":"o1"}`)}, Values: subjectValues(t, `"u1"`)}
	m.Resolve(req.Body, req.Values)
	m.ResolveSubject(&req)
	for i, full := range []bool{false, true} {
		h := &regobuiltins.HTTP{Token: own, Log: regobuiltins.NewPIPLog(nil)}
		ctx := requestContext(h)
		in, err := Project(m, req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = regobuiltins.Send(ctx, entCall(&req)); err != nil {
			t.Fatal(err)
		}
		if full {
			for n := 128 << 20; n > 0; n >>= 1 {
				regobuiltins.Charge(ctx, n)
			}
		}
		for range 2 {
			rs, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Fatal(err)
			}
			if allow := len(rs) == 1 && rs[0].Expressions[0].Value == true; allow == full {
				t.Errorf("full=%t, allow=%t", full, allow)
			}
		}
		if got := slices.Contains(regobuiltins.FailedPIPs(ctx), entitlementsPIP); got != full {
			t.Errorf("full=%t, failed=%t", full, got)
		}
		if got := refusedCount(t, h.Log, "t1", entitlementsPIP, regobuiltins.RefusedTooBigRecord); got != float64(i) {
			t.Errorf("full=%t, refusals=%v, want %d", full, got, i)
		}
		if got := len(calls()); got != i+1 {
			t.Errorf("got %d calls, want %d", got, i+1)
		}
	}
}
