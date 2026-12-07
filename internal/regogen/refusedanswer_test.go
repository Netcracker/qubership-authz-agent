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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
)

// tooBigLists is a list of 16 lists whose elements are equal and written
// differently, a value whose index is too big to look up ([maxLookup]).
func tooBigLists(item func(list string) string) string {
	elems := make([]string, 16)
	for i := range elems {
		elems[i] = item(fmt.Sprintf(`["1", "2", "3", "0e%d"]`, i))
	}
	return "[" + strings.Join(elems, ",") + "]"
}

// A value that the agent reads from a source and refuses as too big to look
// up counts in authz_agent_pip_answers_refused_total under the reason index,
// once for the decision request, while its call stays counted under the
// outcome ok, so the calls counter still shows a source that answers. This
// holds for each place the agent reads such a value: the answer of a GENERAL
// PIP, of the entitlements service, a pass of the permission scope, also
// read by the items of a bulk request, a value the request resolved before
// the projection, and the mapping tables, which make no call. The refusal is
// counted under the tenant of the request. The same source with a value it
// can look up counts no refusal.
func TestAValueTooBigToLookUpCountsARefusalAndItsCallStaysOK(t *testing.T) {
	plain := func(list string) string { return list }
	for _, tc := range []struct {
		name, pip string
		calls     float64
		decide    func(t *testing.T, tooBig bool, h *regobuiltins.HTTP)
	}{
		{"the answer of a GENERAL PIP", "subject.g", 1, func(t *testing.T, tooBig bool, h *regobuiltins.HTTP) {
			answer := `[["z"]]`
			if tooBig {
				answer = tooBigLists(plain)
			}
			b, pq, eh := echoBulk(t, "subject.g == resource.b", func(string) string { return answer })
			h.Transport = eh.Transport
			ctx := requestContext(h)
			evalSingle(t, pq, b, ctx, `{"operation": "read", "type": "doc", "resource": {"a": "r1", "b": [["z"]]}}`)
		}},
		{"an answer of the entitlements service", entitlementsPIP, 1, func(t *testing.T, tooBig bool, h *regobuiltins.HTTP) {
			ids := `[{"resourceId": "1"}]`
			if tooBig {
				ids = tooBigLists(func(list string) string { return `{"resourceId": ` + list + `}` })
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"entitlements": [{"resourceType": "order", "references": [{"name": "owner",
					"resources": ` + ids + `}]}]}`))
			}))
			t.Cleanup(srv.Close)
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW",
				"resource.a CONTAINS ANY subject.entitledResources.of('order').as('owner')", ""), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			req := Request{Entitlements: srv.URL, Body: Body{Operation: "read", ResourceType: "doc", HasResource: true,
				Resource: mustDecode(t, `{"a": [["z"]]}`)},
				Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`)}}
			m.Resolve(req.Body, req.Values)
			m.ResolveSubject(&req)
			evalAllowTwice(t, m, req, requestContext(h))
		}},
		{"a pass of the permission scope", ScopePIP, 1, func(t *testing.T, tooBig bool, h *regobuiltins.HTTP) {
			m, req, ctx := scopeRequest(t, tooBig, h)
			evalAllowTwice(t, m, req, ctx)
		}},
		{"a pass of the permission scope, read by two items of a bulk request", ScopePIP, 1,
			func(t *testing.T, tooBig bool, h *regobuiltins.HTTP) {
				m, req, ctx := scopeRequest(t, tooBig, h)
				req.Body = Body{}
				b, err := NewBulk(m, req)
				if err != nil {
					t.Fatalf("NewBulk: %v", err)
				}
				pq := allowQuery(t, m)
				for _, body := range []string{`{"operation": "read", "type": "doc", "resource": {"a": ["z"]}}`,
					`{"operation": "read", "type": "doc", "resource": {"a": ["y"]}}`} {
					evalBulkItem(t, pq, b, ctx, body)
				}
			}},
		{"a value resolved before the projection", "subject.g", 0, func(t *testing.T, tooBig bool, h *regobuiltins.HTTP) {
			g := resolved(t, "VALUE", `[["z"]]`)
			if tooBig {
				g = resolved(t, "VALUE", tooBigLists(plain))
			}
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a == subject.g",
				`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
				Values: map[string]Resolved{keyA: resolved(t, "VALUE", `[["z"]]`), `["subj","g"]`: g}}
			evalAllowTwice(t, m, req, requestContext(h))
		}},
		{"a value of the mapping tables", "subject.permissions", 0, func(t *testing.T, tooBig bool, h *regobuiltins.HTTP) {
			perms := `[["z"]]`
			if tooBig {
				perms = tooBigLists(plain)
			}
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a == subject.permissions",
				mapping(`{"subject.roles": {"admin": `+perms+`}}`, `null`)), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Claims: mustDecode(t, roles(`["admin"]`)).(*jsonvalue.Object),
				Values: map[string]Resolved{keyA: resolved(t, "VALUE", `[["z"]]`)}}
			SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
			if unread := m.ResolveSubject(&req); len(unread) != 0 {
				t.Fatalf("ResolveSubject left %v unread, want none", unread)
			}
			evalAllowTwice(t, m, req, requestContext(h))
		}},
	} {
		for _, tooBig := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, too big %t", tc.name, tooBig), func(t *testing.T) {
				pipLog := regobuiltins.NewPIPLog(nil)
				tc.decide(t, tooBig, &regobuiltins.HTTP{Token: own, Log: pipLog})
				want := 0.0
				if tooBig {
					want = 1
				}
				if got := refusedCount(t, pipLog, "t1", tc.pip, regobuiltins.RefusedIndex); got != want {
					t.Errorf("authz_agent_pip_answers_refused_total{tenant=\"t1\", pip=%q, reason=\"index\"} = %v, want %v",
						tc.pip, got, want)
				}
				for _, outcome := range []string{"ok", "status", "body", "too_big"} {
					want := 0.0
					if outcome == "ok" {
						want = tc.calls
					}
					if got := pipCallCount(t, pipLog, tc.pip, outcome); got != want {
						t.Errorf("authz_agent_pip_calls_total{pip=%q, outcome=%q} = %v, want %v",
							tc.pip, outcome, got, want)
					}
				}
			})
		}
	}
}

// scopeRequest returns the module of a tenant whose set iterates over the
// permission scope and reads its key domain, a request of the subject u1
// whose scope it read from a service under ctx, and ctx. The one pass of the
// scope holds a value too big to look up where tooBig is set, and ["z"]
// otherwise.
func scopeRequest(t *testing.T, tooBig bool, h *regobuiltins.HTTP) (*Module, Request, context.Context) {
	t.Helper()
	ids := `[{"id": "z"}]`
	if tooBig {
		ids = tooBigLists(func(list string) string { return `{"id": ` + list + `}` })
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": ` +
			ids + `}]}]}]}`))
	}))
	t.Cleanup(srv.Close)
	tree := iterateTree(t, "DENY_UNLESS_PERMIT", "resource.a CONTAINS ANY subject.permissionScope.domain")
	tree.PIPs = append(tree.PIPs, &policyir.PIP{Name: ScopePIP, Type: policyir.PIPPermissionScope, URL: srv.URL})
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	ctx := requestContext(h)
	req := Request{Tenant: "t1", Body: Body{Operation: "read", ResourceType: "doc"},
		Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`), keyA: resolved(t, "VALUE", `["z"]`)}}
	if req.Scope = m.ReadScope(ctx, &req); req.Scope.Failed {
		t.Fatalf("ReadScope failed, want a scope whose pass the projection refuses")
	}
	return m, req, ctx
}

// allowQuery prepares the query of allow of m.
func allowQuery(t *testing.T, m *Module) rego.PreparedEvalQuery {
	t.Helper()
	pq, err := rego.New(append([]func(*rego.Rego){rego.Query("data." + DefaultOptions().Package + ".allow"),
		rego.Module("gen.rego", m.Text)}, Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval: %v\n%s", err, m.Text)
	}
	return pq
}

// evalAllowTwice projects req for m and evaluates allow under ctx, twice, as the
// items of one decision request share its refusals: the second
// [Input.Context] counts none of them again.
func evalAllowTwice(t *testing.T, m *Module, req Request, ctx context.Context) {
	t.Helper()
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	pq := allowQuery(t, m)
	for range 2 {
		if _, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value())); err != nil {
			t.Fatalf("Eval: %v", err)
		}
	}
}

// requestContext returns the ctx of a decision request of the tenant t1
// whose calls h makes, with a cache of calls.
func requestContext(h *regobuiltins.HTTP) context.Context {
	return regobuiltins.WithTenant(h.Context(regobuiltins.WithCalls(context.Background())), "t1")
}

// refusedCount returns the count of authz_agent_pip_answers_refused_total
// that c collects for tenant, pip, and reason, 0 where it has none.
func refusedCount(t *testing.T, c prometheus.Collector, tenant, pip, reason string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "authz_agent_pip_answers_refused_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["tenant"] == tenant && labels["pip"] == pip && labels["reason"] == reason {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}
