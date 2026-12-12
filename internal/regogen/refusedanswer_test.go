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

// refusedValueOf returns a value the agent refuses, a JSON list whose
// elements item makes of values, such as {"id": value}.
type refusedValueOf func(item func(value string) string) string

// manyElementLists is a list of 16 lists of 700 distinct numbers, a value of
// more than maxValueElements elements whose index is small.
func manyElementLists(item func(list string) string) string {
	elems := make([]string, 16)
	for i := range elems {
		nums := make([]string, 700)
		for j := range nums {
			nums[j] = fmt.Sprint(i*1000 + j)
		}
		elems[i] = item("[" + strings.Join(nums, ",") + "]")
	}
	return "[" + strings.Join(elems, ",") + "]"
}

// tooBigSpellings is a list of 16 strings that spell 0 differently, a value
// whose index is too big to look up on the left of IS SUBSET ([maxLookup]).
func tooBigSpellings(item func(value string) string) string {
	elems := make([]string, 16)
	for i := range elems {
		elems[i] = item(fmt.Sprintf(`"0e%d"`, i))
	}
	return "[" + strings.Join(elems, ",") + "]"
}

// A value that the agent reads from a source and refuses counts in
// authz_agent_pip_answers_refused_total under its reason, once for the
// decision request: index for a value too big to look up, too_big_value for a
// value over a limit of recordLimits (here its elements), while its call stays counted under the
// outcome ok, so the calls counter still shows a source that answers. This
// holds for each place the agent reads such a value: the answer of a GENERAL
// PIP, of the entitlements service, a pass of the permission scope, also
// read by the items of a bulk request, a value the request resolved before
// the projection, and the mapping tables, which make no call, also where two
// comparisons read them. The refusal is
// counted under the tenant of the request. The same source with a value it
// can read counts no refusal. Only a value one for every item of a bulk, on
// the left of IS SUBSET, has an index that can be too big, so a PIP whose
// call sends the item's resource, and a pass of the scope, which differ per
// item, are never refused for index ([TestAValuePerItemIsNeverRefusedForItsIndex]).
func TestARefusedValueCountsARefusalByItsReasonAndItsCallStaysOK(t *testing.T) {
	plain := func(value string) string { return value }
	perItem := map[string]bool{"the answer of a GENERAL PIP": true, "a pass of the permission scope": true,
		"a pass of the permission scope, read by two items of a bulk request": true}
	for _, tc := range []struct {
		name, pip string
		calls     float64
		decide    func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP)
	}{
		{"the answer of a GENERAL PIP", "subject.g", 1, func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) {
			answer := `[["z"]]`
			if refused != nil {
				answer = refused(plain)
			}
			b, pq, eh := echoBulk(t, "subject.g == resource.b", func(string) string { return answer })
			h.Transport = eh.Transport
			ctx := requestContext(h)
			evalSingle(t, pq, b, ctx, `{"operation": "read", "type": "doc", "resource": {"a": "r1", "b": [["z"]]}}`)
		}},
		{"an answer of the entitlements service", entitlementsPIP, 1, func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) {
			ids := `[{"resourceId": "1"}]`
			if refused != nil {
				ids = refused(func(list string) string { return `{"resourceId": ` + list + `}` })
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"entitlements": [{"resourceType": "order", "references": [{"name": "owner",
					"resources": ` + ids + `}]}]}`))
			}))
			t.Cleanup(srv.Close)
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW",
				"subject.entitledResources.of('order').as('owner') IS SUBSET resource.a", ""), table(t), DefaultOptions())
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
		{"a pass of the permission scope", ScopePIP, 1, func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) {
			m, req, ctx := scopeRequest(t, refused, h)
			evalAllowTwice(t, m, req, ctx)
		}},
		{"a pass of the permission scope, read by two items of a bulk request", ScopePIP, 1,
			func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) {
				m, req, ctx := scopeRequest(t, refused, h)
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
		{"a value resolved before the projection", "subject.g", 0, func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) {
			g := resolved(t, "VALUE", `[["z"]]`)
			if refused != nil {
				g = resolved(t, "VALUE", refused(plain))
			}
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g IS SUBSET resource.a",
				`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
				Values: map[string]Resolved{keyA: resolved(t, "VALUE", `[["z"]]`), `["subj","g"]`: g}}
			evalAllowTwice(t, m, req, requestContext(h))
		}},
		{"a value of the mapping tables", "subject.permissions", 0, func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) {
			perms := `[["z"]]`
			if refused != nil {
				perms = refused(plain)
			}
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissions IS SUBSET resource.a",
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
		{"a value of the mapping tables read by two comparisons", "subject.permissions", 0,
			func(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) {
				perms := `[["z"]]`
				if refused != nil {
					perms = refused(plain)
				}
				m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW",
					"subject.permissions IS SUBSET resource.a OR resource.b CONTAINS ANY subject.permissions",
					mapping(`{"subject.roles": {"admin": `+perms+`}}`, `null`)), table(t), DefaultOptions())
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
					Claims: mustDecode(t, roles(`["admin"]`)).(*jsonvalue.Object),
					Values: map[string]Resolved{keyA: resolved(t, "VALUE", `[["z"]]`),
						`["res",".b"]`: resolved(t, "VALUE", `["z"]`)}}
				SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
				if unread := m.ResolveSubject(&req); len(unread) != 0 {
					t.Fatalf("ResolveSubject left %v unread, want none", unread)
				}
				evalAllowTwice(t, m, req, requestContext(h))
			}},
	} {
		for _, kind := range []struct {
			reason  string
			refused refusedValueOf
		}{{"", nil}, {regobuiltins.RefusedIndex, tooBigSpellings}, {regobuiltins.RefusedTooBigValue, manyElementLists}} {
			if kind.reason == regobuiltins.RefusedIndex && perItem[tc.name] {
				continue
			}
			t.Run(fmt.Sprintf("%s, refused for %q", tc.name, kind.reason), func(t *testing.T) {
				var log warnings
				pipLog := regobuiltins.NewPIPLog(&log)
				tc.decide(t, kind.refused, &regobuiltins.HTTP{Token: own, Log: pipLog})
				if kind.reason == regobuiltins.RefusedTooBigValue {
					remedy := "make the source return only the values the policies read"
					switch tc.pip {
					case "subject.permissions":
						remedy = "change the tables of the MAPPING PIP"
					case ScopePIP:
						remedy = "make the permission scope service return fewer or shorter IDs"
					}
					if strings.Count(strings.Join(log, "\n"), remedy) != 1 {
						t.Errorf("warnings = %q, want one advising %q", log, remedy)
					}
				}
				for _, reason := range []string{regobuiltins.RefusedIndex, regobuiltins.RefusedTooBigValue} {
					want := 0.0
					if reason == kind.reason {
						want = 1
					}
					if got := refusedCount(t, pipLog, "t1", tc.pip, reason); got != want {
						t.Errorf("authz_agent_pip_answers_refused_total{tenant=\"t1\", pip=%q, reason=%q} = %v, want %v",
							tc.pip, reason, got, want)
					}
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

// A value that differs per item of a bulk request is looked up by its own
// item, so no index of it is refused, also on the left of IS SUBSET with 16
// spellings of 0, where a value shared by the items would be refused: the
// answer of a GENERAL PIP whose call sends the item's resource, for a single
// request and for an item of a bulk, and a pass of the permission scope. The
// comparison holds, as 0 is in the resource's list, and no refusal is
// counted.
func TestAValuePerItemIsNeverRefusedForItsIndex(t *testing.T) {
	sixteen := tooBigSpellings(func(value string) string { return value })
	const body = `{"operation": "read", "type": "doc", "resource": {"a": "r1", "b": [0]}}`
	for _, tc := range []struct {
		name, pip string
		allow     func(t *testing.T, h *regobuiltins.HTTP) bool
	}{
		{"the answer of a GENERAL PIP, single", "subject.g", func(t *testing.T, h *regobuiltins.HTTP) bool {
			b, pq, eh := echoBulk(t, "subject.g IS SUBSET resource.b", func(string) string { return sixteen })
			h.Transport = eh.Transport
			return evalSingle(t, pq, b, requestContext(h), body)
		}},
		{"the answer of a GENERAL PIP, an item of a bulk", "subject.g", func(t *testing.T, h *regobuiltins.HTTP) bool {
			b, pq, eh := echoBulk(t, "subject.g IS SUBSET resource.b", func(string) string { return sixteen })
			h.Transport = eh.Transport
			return evalBulkItem(t, pq, b, requestContext(h), body)
		}},
		{"a pass of the permission scope", ScopePIP, func(t *testing.T, h *regobuiltins.HTTP) bool {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": ` +
					tooBigSpellings(func(id string) string { return `{"id": ` + id + `}` }) + `}]}]}]}`))
			}))
			t.Cleanup(srv.Close)
			tree := iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain IS SUBSET resource.a")
			tree.PIPs = append(tree.PIPs, &policyir.PIP{Name: ScopePIP, Type: policyir.PIPPermissionScope, URL: srv.URL})
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			ctx := requestContext(h)
			req := Request{Tenant: "t1", Body: Body{Operation: "read", ResourceType: "doc"},
				Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`), keyA: resolved(t, "VALUE", `[0]`)}}
			if req.Scope = m.ReadScope(ctx, &req); req.Scope.Failed {
				t.Fatalf("ReadScope failed, want the scope the service answered")
			}
			in, err := Project(m, req)
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			rs, err := allowQuery(t, m).Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Fatalf("Eval: %v", err)
			}
			return len(rs) == 1 && rs[0].Expressions[0].Value == true
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipLog := regobuiltins.NewPIPLog(nil)
			if !tc.allow(t, &regobuiltins.HTTP{Token: own, Log: pipLog}) {
				t.Errorf("allow over 16 spellings of 0 IS SUBSET [0] = false, want true")
			}
			if got := refusedCount(t, pipLog, "t1", tc.pip, regobuiltins.RefusedIndex); got != 0 {
				t.Errorf("authz_agent_pip_answers_refused_total{tenant=\"t1\", pip=%q, reason=%q} = %v, want 0",
					tc.pip, regobuiltins.RefusedIndex, got)
			}
		})
	}
}

// scopeRequest returns the module of a tenant whose set iterates over the
// permission scope and reads its key domain, a request of the subject u1
// whose scope it read from a service under ctx, and ctx. The one pass of the
// scope holds the value refused makes where refused is not nil, and ["z"]
// otherwise.
func scopeRequest(t *testing.T, refused refusedValueOf, h *regobuiltins.HTTP) (*Module, Request, context.Context) {
	t.Helper()
	ids := `[{"id": "z"}]`
	if refused != nil {
		ids = refused(func(list string) string { return `{"id": ` + list + `}` })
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

// A value of a source over each limit of the size of a value is refused for
// too_big_value, with a warning that names the limit; a value at every limit
// is not refused.
func TestASourceValueOverEachSizeLimitIsRefusedAsATooBigValue(t *testing.T) {
	ints := func(n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = fmt.Sprint(i)
		}
		return "[" + strings.Join(elems, ",") + "]"
	}
	long := func(n int) string { return `["` + strings.Repeat("x", n) + `"]` }
	for _, tc := range []struct {
		name, value, limit string
	}{
		{"within every limit", ints(maxValueElements - 1), ""},
		{"a string at the text limit", long(maxTextBytes), ""},
		{"text at the total limit", textList("x", maxValueText), ""},
		{"elements over the limit", ints(maxValueElements + 1), fmt.Sprint(maxValueElements)},
		{"a string over the text limit", long(maxTextBytes + 1), fmt.Sprint(maxTextBytes)},
		{"text over the total limit", textList("x", maxValueText+1), fmt.Sprint(maxValueText)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []refusal
			failed := false
			sourceRecord(&Ref{}, resolved(t, "VALUE", tc.value), func() { failed = true }, func(r refusal) { got = append(got, r) })
			if tc.limit == "" {
				if len(got) != 0 || failed {
					t.Fatalf("refusals = %v, failed = %v; want none and a source that does not fail", got, failed)
				}
				return
			}
			if len(got) != 1 || got[0].reason != regobuiltins.RefusedTooBigValue || !strings.Contains(got[0].why, tc.limit) || !failed {
				t.Fatalf("refusals = %+v, failed = %v; want one %q whose warning names %s, and a failed source",
					got, failed, regobuiltins.RefusedTooBigValue, tc.limit)
			}
		})
	}
}
