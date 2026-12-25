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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/internal/badrequest"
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
	return crowdedOf(16, item)
}

// crowdedOf is a list of n strings that spell 0 differently, each made an
// element by item.
func crowdedOf(n int, item func(value string) string) string {
	elems := make([]string, n)
	for i := range elems {
		elems[i] = item(fmt.Sprintf(`"0e%d"`, i))
	}
	return "[" + strings.Join(elems, ",") + "]"
}

func asItIs(value string) string { return value }

// A value refused after a successful call counts once per decision request
// in authz_agent_pip_answers_refused_total for the tenant. The reason is
// index for a value too big to look up and too_big_value for a value over
// a size limit. The call still counts as ok. A value within both limits
// counts no refusal. A pass or an answer per resource takes no reason index
// under the operators here.
func TestARefusedValueCountsARefusalByItsReasonAndItsCallStaysOK(t *testing.T) {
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
				answer = refused(asItIs)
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
				g = resolved(t, "VALUE", refused(asItIs))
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
				perms = refused(asItIs)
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
					perms = refused(asItIs)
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
				if kind.reason == regobuiltins.RefusedIndex {
					remedy := "make the source write equal elements the same way"
					if tc.pip == "subject.permissions" {
						remedy = "write equal permissions the same way in the tables of the MAPPING PIP"
					}
					want := "a value of the source " + indexWords + ", so the source fails for each decision that needs this " +
						"lookup, which a list on the left of IS SUBSET " +
						"or IS NOT SUBSET can need; " + remedy
					if strings.Count(strings.Join(log, "\n"), want) != 1 {
						t.Errorf("warnings = %q, want one with %q", log, want)
					}
				}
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
					if cause := limitWords[overElements] + refusedValueEnd; !strings.Contains(strings.Join(log, "\n"), cause) {
						t.Errorf("warnings = %q, want one that says %q", log, cause)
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

// scopeOf is a permission scope of one pass per element of texts, whose
// key domain holds that JSON list of ids.
func scopeOf(t *testing.T, texts ...string) *Scope {
	t.Helper()
	s := &Scope{}
	for _, text := range texts {
		s.Passes = append(s.Passes, map[string]Resolved{`["subj","permissionScope.domain"]`: resolved(t, "VALUE", text)})
	}
	return s
}

// The left of IS SUBSET is refused only where one value of it is compared
// with several values of the right.
func TestACrowdedListIsReadWhereItsOwnResourceAloneComparesIt(t *testing.T) {
	sixteen := tooBigSpellings(asItIs)
	const body = `{"operation": "read", "type": "doc", "resource": {"a": "r1", "b": [0]}}`
	for _, tc := range []struct {
		name string
		eval func(t *testing.T, pq rego.PreparedEvalQuery, b *Bulk, ctx context.Context, body string) bool
	}{{"a single request", evalSingle}, {"an item of a bulk request", func(t *testing.T, pq rego.PreparedEvalQuery, b *Bulk, ctx context.Context, body string) bool {
		return evalBulkItem(t, pq, b, ctx, body)
	}}} {
		t.Run(tc.name, func(t *testing.T) {
			b, pq, h := echoBulk(t, "subject.g IS SUBSET resource.b", func(string) string { return sixteen })
			h.Log = regobuiltins.NewPIPLog(nil)
			if !tc.eval(t, pq, b, requestContext(h), body) {
				t.Errorf("allow over 16 spellings of 0 IS SUBSET [0] = false, want true")
			}
			if got := refusedCount(t, h.Log, "t1", "subject.g", regobuiltins.RefusedIndex); got != 0 {
				t.Errorf("authz_agent_pip_answers_refused_total{reason=%q} = %v, want 0", regobuiltins.RefusedIndex, got)
			}
		})
	}
}

func TestAResourceListThatManyValuesAreComparedWithIsABadRequestWhereItIsCrowded(t *testing.T) {
	repeated := strings.TrimSuffix(crowdedOf(15, asItIs), "]") + `,"0e1","0E1","0E2"]`
	for _, tc := range []struct {
		name, condition, value string
		bad                    bool
	}{
		{"16 spellings and the passes of the scope", "resource.a IS SUBSET subject.permissionScope.domain", crowdedOf(16, asItIs), true},
		{"16 spellings and IS NOT SUBSET", "resource.a IS NOT SUBSET subject.permissionScope.domain", crowdedOf(16, asItIs), true},
		{"16 spellings and the operations", "resource.a IS SUBSET operation", crowdedOf(16, asItIs), true},
		{"15 spellings and the passes of the scope", "resource.a IS SUBSET subject.permissionScope.domain", crowdedOf(15, asItIs), false},
		{"15 spellings, some repeated or in the other case", "resource.a IS SUBSET subject.permissionScope.domain", repeated, false},
		{"16 spellings and another value of the resource", "resource.a IS SUBSET resource.b", crowdedOf(16, asItIs), false},
		{"16 spellings and a value the request holds once", "resource.a IS SUBSET subject.id", crowdedOf(16, asItIs), false},
		{"16 spellings on the right", "subject.permissionScope.domain IS SUBSET resource.a", crowdedOf(16, asItIs), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			body := Body{Operation: "read", ResourceType: "doc", HasResource: true,
				Resource: mustDecode(t, `{"a": `+tc.value+`, "b": [0]}`)}
			req := Request{Scope: scopeOf(t, `["0"]`, `["1"]`),
				Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`)}}
			b, err := NewBulk(m, req)
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			_, bulkErr := b.Item(body)
			req.Body = body
			m.Resolve(body, req.Values)
			_, err = Project(m, req)
			for path, err := range map[string]error{"a single request": err, "an item of a bulk request": bulkErr} {
				var bad *badrequest.Error
				if got := errors.As(err, &bad); got != tc.bad || !tc.bad && err != nil {
					t.Errorf("%s with resource.a = %s: err = %v, want a bad request = %t", path, tc.value, err, tc.bad)
				}
			}
		})
	}
}

func TestAPassThatManyResourcesAreComparedWithFailsTheScopeWhereItIsCrowded(t *testing.T) {
	for _, tc := range []struct {
		name, condition string
		spellings       int
		fails           bool
	}{
		{"16 spellings on the left of a value of the resource", "subject.permissionScope.domain IS SUBSET resource.a", 16, true},
		{"15 spellings on the left of a value of the resource", "subject.permissionScope.domain IS SUBSET resource.a", 15, false},
		{"16 spellings on the left of a subject attribute", "subject.permissionScope.domain IS SUBSET subject.id", 16, false},
		{"16 spellings and CONTAINS ANY", "subject.permissionScope.domain CONTAINS ANY resource.a", 16, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
				Scope:  scopeOf(t, crowdedOf(tc.spellings, asItIs)),
				Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`), keyA: resolved(t, "VALUE", `[0]`)}})
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			if in.ScopeFailed != tc.fails {
				t.Errorf("ScopeFailed = %t, want %t", in.ScopeFailed, tc.fails)
			}
		})
	}
}

func TestAnAnswerPerResourceThatManyPassesAreComparedWithIsRefusedWhereItIsCrowded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		spellings int
		allow     bool
		refused   float64
	}{{"16 spellings", 16, false, 1}, {"15 spellings", 15, true, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(crowdedOf(tc.spellings, asItIs)))
			}))
			t.Cleanup(srv.Close)
			tree := iterateTreeOf(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g IS SUBSET subject.permissionScope.domain",
				`{"name": "subject.g", "pipType": "GENERAL", "url": "`+srv.URL+`", "requestAttributes": {"r": "${resource.a}"}}`)
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			pipLog := regobuiltins.NewPIPLog(nil)
			ctx := requestContext(&regobuiltins.HTTP{Token: own, Log: pipLog})
			b, err := NewBulk(m, Request{Tenant: "t1", Scope: scopeOf(t, `[1]`, `[0]`)})
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if got := evalBulkItem(t, allowQuery(t, m), b, ctx, `{"operation": "read", "type": "doc", "resource": {"a": "r1"}}`); got != tc.allow {
				t.Errorf("allow = %t, want %t", got, tc.allow)
			}
			if got := refusedCount(t, pipLog, "t1", "subject.g", regobuiltins.RefusedIndex); got != tc.refused {
				t.Errorf("authz_agent_pip_answers_refused_total{reason=%q} = %v, want %v", regobuiltins.RefusedIndex, got, tc.refused)
			}
		})
	}
}

func TestAPassTooBigToLookUpWarnsThatThePermissionScopeFailsForTheRequest(t *testing.T) {
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain IS SUBSET resource.a"), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var log warnings
	pipLog := regobuiltins.NewPIPLog(&log)
	b, err := NewBulk(m, Request{Tenant: "t1", Scope: scopeOf(t, crowdedOf(16, asItIs))})
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	evalBulkItem(t, allowQuery(t, m), b, requestContext(&regobuiltins.HTTP{Token: own, Log: pipLog}),
		`{"operation": "read", "type": "doc", "resource": {"a": ["x"]}}`)
	want := "a value of the source " + indexWords + ", so the permission scope fails for this decision request; " +
		"make the permission scope service write equal IDs the same way"
	if len(log) != 1 || !strings.Contains(log[0], want) {
		t.Errorf("warnings = %q, want one with %q", log, want)
	}
	if got := refusedCount(t, pipLog, "t1", ScopePIP, regobuiltins.RefusedIndex); got != 1 {
		t.Errorf("authz_agent_pip_answers_refused_total{pip=%q, reason=%q} = %v, want 1", ScopePIP, regobuiltins.RefusedIndex, got)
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
	read := func(t *testing.T, value string) ([]refusal, bool) {
		t.Helper()
		var got []refusal
		failed := false
		sourceRecord((&Ref{}).whole(), resolved(t, "VALUE", value), func() { failed = true }, func(r refusal) { got = append(got, r) })
		return got, failed
	}
	for _, tc := range []struct{ name, value string }{
		{"elements at the limit", ints(maxValueElements)},
		{"a string at the text limit", long(maxTextBytes)},
		{"text at the total limit", textList("x", maxValueText)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, failed := read(t, tc.value); len(got) != 0 || failed {
				t.Fatalf("refusals = %v, failed = %v; want none and a source that does not fail", got, failed)
			}
		})
	}
	for _, tc := range []struct{ name, value, limit string }{
		{"elements over the limit", ints(maxValueElements + 1), fmt.Sprint(maxValueElements)},
		{"a string over the text limit", long(maxTextBytes + 1), fmt.Sprint(maxTextBytes)},
		{"text over the total limit", textList("x", maxValueText+1), fmt.Sprint(maxValueText)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, failed := read(t, tc.value)
			if len(got) != 1 || got[0].reason != regobuiltins.RefusedTooBigValue || !strings.Contains(got[0].why, tc.limit) || !failed {
				t.Fatalf("refusals = %+v, failed = %v; want one %q whose warning names %s, and a failed source",
					got, failed, regobuiltins.RefusedTooBigValue, tc.limit)
			}
		})
	}
}
