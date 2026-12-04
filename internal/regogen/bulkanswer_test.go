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
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/regobuiltins"
)

// bulkAnswerModule generates the module of condition over the GENERAL PIP
// subject.g declared by pip, and prepares its allow.
func bulkAnswerModule(t *testing.T, condition, pip string) (*Module, rego.PreparedEvalQuery) {
	t.Helper()
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", condition, pip), table(t),
		DefaultOptions())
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

// serviceBulk returns the bulk request of the service account of
// serviceClaims whose entitlements service is at ent.
func serviceBulk(t testing.TB, m *Module, ent string) *Bulk {
	t.Helper()
	shared := Request{Entitlements: ent}
	SubjectOf(claimsOf(t, serviceClaims), false, DefaultSubjectRules).Apply(&shared)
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
	b := serviceBulk(t, m, "")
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

// Each item that reads the shared answer of a failed source notes the
// source as failed, under its own cache of calls, whether or not an
// earlier item built the record: the entitlements service answers with ids
// too big to look up, which the call itself does not report as a failure.
func TestEachItemThatReadsTheSharedAnswerOfAFailedSourceNotesIt(t *testing.T) {
	ids := make([]string, 16)
	for i := range ids {
		ids[i] = fmt.Sprintf(`{"resourceId": ["1", "2", "3", "0e%d"]}`, i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"entitlements": [{"resourceType": "order", "references": [{"name": "owner",
			"resources": [` + strings.Join(ids, ",") + `]}]}]}`))
	}))
	t.Cleanup(srv.Close)
	m, pq := bulkAnswerModule(t, "resource.a CONTAINS ANY subject.entitledResources.of('order').as('owner')", "")
	b := serviceBulk(t, m, srv.URL)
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
