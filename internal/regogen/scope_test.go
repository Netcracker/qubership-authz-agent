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
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
)

func TestScopeAnswer_ReadsOneGrantPerPolicy(t *testing.T) {
	ids := func(s ...string) []jsonvalue.Value {
		out := make([]jsonvalue.Value, len(s))
		for i, x := range s {
			out[i] = x
		}
		return out
	}
	// withRegion is the answer of one grant that holds the key fields of
	// keys with the value d1, and the key region with the value eu
	withRegion := func(keys string) *ast.Term {
		item := strings.TrimSuffix(keys, "}")
		if item != "{" {
			item += ", "
		}
		return entAnswer(200, `{"permissionScope": [{"policies": [{"scopeItems": [`+item+`"values": [{"id": "d1"}]},
			{"key": "region", "values": [{"id": "eu"}]}]}]}]}`)
	}
	region := []map[string][]jsonvalue.Value{{"region": ids("eu")}}
	for _, tc := range []struct {
		name string
		resp *ast.Term
		want []map[string][]jsonvalue.Value
		ok   bool
	}{
		{"each policy one grant, keys by key, name, or scopeKey", entAnswer(200, `{"permissionScope": [
			{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "d1"}, {"id": "d2"}]}]},
				{"scopeItems": [{"name": "region", "value": [{"id": "eu"}]}, {"scopeKey": "team", "values": []}]}]}]}`),
			[]map[string][]jsonvalue.Value{{"domain": ids("d1", "d2")}, {"region": ids("eu"), "team": {}}}, true},
		{"an empty list", entAnswer(200, `{"permissionScope": []}`), nil, true},
		// a Python for loop takes the member names of an object and the
		// characters of a string, so an empty one has no elements: no
		// grants at the permissionScope and policies levels, and a grant
		// of no keys at the scopeItems level
		{"permissionScope an empty object", entAnswer(200, `{"permissionScope": {}}`), nil, true},
		{"permissionScope an empty string", entAnswer(200, `{"permissionScope": ""}`), nil, true},
		{"policies an empty object", entAnswer(200, `{"permissionScope": [{"policies": {}}]}`), nil, true},
		{"policies an empty string", entAnswer(200, `{"permissionScope": [{"policies": ""}]}`), nil, true},
		{"scopeItems an empty object", entAnswer(200, `{"permissionScope": [{"policies": [{"scopeItems": {}}]}]}`),
			[]map[string][]jsonvalue.Value{{}}, true},
		{"scopeItems an empty string", entAnswer(200, `{"permissionScope": [{"policies": [{"scopeItems": ""}]}]}`),
			[]map[string][]jsonvalue.Value{{}}, true},
		{"permissionScope an object with a member", entAnswer(200, `{"permissionScope": {"p": []}}`), nil, false},
		{"permissionScope a string", entAnswer(200, `{"permissionScope": "p"}`), nil, false},
		{"the body null", entAnswer(200, `null`), nil, true},
		{"404", entAnswer(404, `{"error": "x"}`), nil, false},
		{"no body", entAnswer(200, ``), nil, false},
		{"permissionScope null", entAnswer(200, `{"permissionScope": null}`), nil, false},
		{"no permissionScope", entAnswer(200, `{}`), nil, false},
		{"values that are not a list", entAnswer(200,
			`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": 5}]}]}]}`), nil, false},
		{"a scope item that is not an object", entAnswer(200,
			`{"permissionScope": [{"policies": [{"scopeItems": ["domain"]}]}]}`), nil, false},
		{"a policy without scopeItems", entAnswer(200, `{"permissionScope": [{"policies": [{}]}]}`), nil, false},
		{"a permission scope without policies", entAnswer(200, `{"permissionScope": [{}]}`), nil, false},
		{"a value that is not an object", entAnswer(200,
			`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": ["d1"]}]}]}]}`), nil, false},
		{"a key that is a list", entAnswer(200,
			`{"permissionScope": [{"policies": [{"scopeItems": [{"key": ["domain"], "values": [{"id": "d1"}]},
				{"key": "region", "values": [{"id": "eu"}]}]}]}]}`), nil, false},
		{"a key that is an object", entAnswer(200,
			`{"permissionScope": [{"policies": [{"scopeItems": [{"key": {"a": 1}, "values": [{"id": "d1"}]},
				{"key": "region", "values": [{"id": "eu"}]}]}]}]}`), nil, false},
		// a number is a key Python stores and no condition names
		{"a key that is a number", entAnswer(200,
			`{"permissionScope": [{"policies": [{"scopeItems": [{"key": 5, "values": [{"id": "d1"}]},
				{"key": "region", "values": [{"id": "eu"}]}]}]}]}`),
			[]map[string][]jsonvalue.Value{{"region": ids("eu")}}, true},
		// the key is the value of key or name or scopeKey under Python's or:
		// the first operand Python counts true, else scopeKey as it stands,
		// and a list or an object there, empty or not, fails the scope
		{"scopeKey an empty list after a false key and name", withRegion(`{"key": false, "name": 0, "scopeKey": []}`), nil, false},
		{"scopeKey an empty object after an empty key and a null name", withRegion(`{"key": "", "name": null, "scopeKey": {}}`), nil, false},
		{"name a list", withRegion(`{"name": ["k"]}`), nil, false},
		{"name an object", withRegion(`{"name": {"a": 1}}`), nil, false},
		{"scopeKey a list", withRegion(`{"scopeKey": ["k"]}`), nil, false},
		{"scopeKey an object", withRegion(`{"scopeKey": {"a": 1}}`), nil, false},
		{"scopeKey an empty string", withRegion(`{"scopeKey": ""}`),
			[]map[string][]jsonvalue.Value{{"": ids("d1"), "region": ids("eu")}}, true},
		{"name a string", withRegion(`{"name": "s"}`),
			[]map[string][]jsonvalue.Value{{"s": ids("d1"), "region": ids("eu")}}, true},
		{"scopeKey null", withRegion(`{"scopeKey": null}`), region, true},
		{"scopeKey false", withRegion(`{"scopeKey": false}`), region, true},
		{"scopeKey zero", withRegion(`{"scopeKey": 0}`), region, true},
		{"key an empty list alone", withRegion(`{"key": []}`), region, true},
		{"key an empty object alone", withRegion(`{"key": {}}`), region, true},
		{"name an empty list alone", withRegion(`{"name": []}`), region, true},
		{"name an empty object before a zero scopeKey", withRegion(`{"name": {}, "scopeKey": 0}`), region, true},
		{"key an empty list before a string scopeKey", withRegion(`{"key": [], "scopeKey": "s"}`),
			[]map[string][]jsonvalue.Value{{"s": ids("d1"), "region": ids("eu")}}, true},
		{"key a string before an empty list scopeKey", withRegion(`{"key": "s", "scopeKey": []}`),
			[]map[string][]jsonvalue.Value{{"s": ids("d1"), "region": ids("eu")}}, true},
		{"a value without an id", entAnswer(200,
			`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"x": 1}]}]}]}]}`), nil, false},
		{"400", entAnswer(400, `{}`), nil, false},
		{"403", entAnswer(403, `{"permissionScope": []}`), nil, false},
		{"405", entAnswer(405, `{"permissionScope": []}`), nil, false},
		{"204", entAnswer(204, `{"permissionScope": []}`), nil, false},
		{"204 without a body", entAnswer(204, ``), nil, false},
		{"201", entAnswer(201, `{"permissionScope": []}`), nil, false},
		{"203", entAnswer(203, `{"permissionScope": []}`), nil, false},
		{"302", entAnswer(302, `{"permissionScope": []}`), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, _ := scopeAnswer(rego.BuiltinContext{}, tc.resp)
			if ok != tc.ok || ok && !reflect.DeepEqual(got, tc.want) {
				t.Errorf("scopeAnswer = %v, %t; want %v, %t", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestScopeAnswer_NamesThePartOfTheGrantItCannotRead(t *testing.T) {
	grant := func(items string) string {
		return `{"permissionScope":[{"policies":[{"scopeItems":` + items + `}]}]}`
	}
	for _, tc := range []struct{ body, want string }{
		{"", "no body"},
		{`{}`, "a body with no member permissionScope"},
		{`{"permissionScope":5}`, "a permissionScope that is not a list"},
		{`{"permissionScope":[{}]}`, "an entry of permissionScope with no member policies"},
		{`{"permissionScope":[{"policies":5}]}`, "policies that are not a list"},
		{`{"permissionScope":[{"policies":[{}]}]}`, "a policy with no member scopeItems"},
		{grant("5"), "scopeItems that are not a list"},
		{grant(`["a"]`), "a scope item that is not an object"},
		{grant(`[{"values":5}]`), "values of a scope item that are not a list"},
		{grant(`[{"values":[5]}]`), "a value of a scope item that is not an object"},
		{grant(`[{"values":[{}]}]`), "a value of a scope item with no member id"},
		{grant(`[{"key":["a"]}]`), "a scope item whose key is a list or an object"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			_, ok, fault := scopeAnswer(rego.BuiltinContext{}, entAnswer(200, tc.body))
			if ok || fault.way != "shape" || fault.what != tc.want {
				t.Errorf("scopeAnswer(%s) = ok %t, fault %+v, want a shape failure naming %q", tc.body, ok, fault, tc.want)
			}
		})
	}
}

// An answer of the scope service holds at most maxScopePasses policies,
// counted over all of its permission scopes.
func TestScopeAnswer_FailsOverTheLimitOfPolicies(t *testing.T) {
	// answer holds one permission scope of n policies for each n of perScope
	answer := func(perScope ...int) *ast.Term {
		var scopes []string
		for _, n := range perScope {
			scopes = append(scopes, `{"policies": [`+strings.Repeat(`{"scopeItems": []},`, n-1)+`{"scopeItems": []}]}`)
		}
		return entAnswer(200, `{"permissionScope": [`+strings.Join(scopes, ",")+`]}`)
	}
	for _, tc := range []struct {
		name     string
		perScope []int
		passes   int
	}{
		{"10000 policies in one scope", []int{10000}, 10000},
		{"10000 policies over two scopes", []int{5000, 5000}, 10000},
		{"10001 policies in one scope", []int{10001}, -1},
		{"10001 policies over two scopes", []int{5000, 5001}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, _ := scopeAnswer(rego.BuiltinContext{}, answer(tc.perScope...))
			passes := len(got)
			if !ok {
				passes = -1
			}
			if passes != tc.passes {
				t.Errorf("scopeAnswer gives %d passes, want %d (-1 for a failed scope)", passes, tc.passes)
			}
		})
	}
}

// scopeModule is the module of a tenant whose set iterates over the
// permission scope, with the PERMISSION_SCOPE PIP of url, or none for "".
func scopeModule(t *testing.T, url string) *Module {
	t.Helper()
	tree := iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain CONTAINS resource.domain")
	if url != "" {
		tree.PIPs = append(tree.PIPs, &policyir.PIP{Name: "subject.permissionScope", Type: policyir.PIPPermissionScope, URL: url})
	}
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return m
}

// readScope reads the permission scope of the user u1 with the agent's
// token given by token.
func readScope(t *testing.T, m *Module, token func() (string, error)) *Scope {
	t.Helper()
	return readScopeOf(t, m, token, `"u1"`)
}

// readScopeOf reads the permission scope of the user whose subject.id is
// the JSON id.
func readScopeOf(t *testing.T, m *Module, token func() (string, error), id string) *Scope {
	t.Helper()
	h := &regobuiltins.HTTP{Token: token}
	req := Request{Tenant: "t1", Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", id)}}
	return m.ReadScope(regobuiltins.WithCalls(h.Context(context.Background())), &req)
}

// The scope service is called with a GET under the url of the
// PERMISSION_SCOPE PIP, the agent's token, and the tenant of the request,
// and each pass reads its grant's values of the key the condition names:
// ABSENT where the grant has no such key, and EMPTY_COLL where the key has
// no values.
func TestReadScope_CallsTheServiceAndReadsAPassPerGrant(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = fmt.Sprintf("%s %s Tenant=%q Content-Type=%q body=%q %s", r.Method, r.URL.RequestURI(),
			r.Header.Get("Tenant"), r.Header.Get("Content-Type"), body, r.Header.Get("Authorization"))
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "d1"}]}]},
			{"scopeItems": [{"key": "other", "values": [{"id": "x"}]}]},
			{"scopeItems": [{"key": "domain", "values": []}]}]}]}`))
	}))
	t.Cleanup(srv.Close)

	s := readScope(t, scopeModule(t, srv.URL+"/scope/"), own)

	if want := `GET /scope/api/v1/permission-scope/user/u1/policies Tenant="t1" Content-Type="" body="" Bearer own`; got != want {
		t.Errorf("request = %q, want %q", got, want)
	}
	const domain = `["subj","permissionScope.domain"]`
	want := &Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", `["d1"]`)},
		{domain: {State: "ABSENT"}}, {domain: {State: "EMPTY_COLL"}}}}
	if s.Failed || !reflect.DeepEqual(s.Passes, want.Passes) {
		t.Errorf("ReadScope = %+v, want %+v", s, want)
	}
}

// Without a PERMISSION_SCOPE PIP, the agent's token, or a subject.id that
// can stand as a segment of the path, the scope is not read, and fails.
func TestReadScope_FailsWithoutAPIPOrAToken(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"permissionScope": []}`))
	}))
	t.Cleanup(srv.Close)

	if s := readScope(t, scopeModule(t, ""), own); !s.Failed {
		t.Errorf("without a PERMISSION_SCOPE PIP: %+v, want failed", s)
	}
	noToken := func() (string, error) { return "", errors.New("no token") }
	if s := readScope(t, scopeModule(t, srv.URL), noToken); !s.Failed {
		t.Errorf("without the agent's token: %+v, want failed", s)
	}
	for _, id := range []string{`""`, `".."`, `[]`, `"a/b"`, `"a?b"`, `"a b"`} {
		if s := readScopeOf(t, scopeModule(t, srv.URL), own, id); !s.Failed {
			t.Errorf("for subject.id %s, which a url may not hold: %+v, want failed", id, s)
		}
	}
	if calls != 0 {
		t.Errorf("calls = %d, want 0", calls)
	}
	if s := readScope(t, scopeModule(t, srv.URL), own); s.Failed || len(s.Passes) != 0 || calls != 1 {
		t.Errorf("with the PIP and a token: %+v after %d calls, want no passes after 1", s, calls)
	}
}

// A url of the PERMISSION_SCOPE PIP that the agent refuses fails the scope,
// and the refusal is counted under the outcome url, warned of, and names the
// PIP as failed, as for any call refused for its url. A request without a
// subject.id makes no call, so its refused url counts nothing. A PIP without
// a url fails the scope with no call to count, and a url the agent takes is
// not refused.
func TestReadScope_CountsARefusedURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"permissionScope": []}`))
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		name, url, id string
		failed        bool
		refused       float64
	}{
		{"a url with the scheme ftp", "ftp://scope", `"u1"`, true, 1},
		{"a url with the scheme ftp, without a subject.id", "ftp://scope", "", true, 0},
		{"a url with a fragment", srv.URL + "/#f", `"u1"`, true, 1},
		{"a url with a query", srv.URL + "/?q=1", `"u1"`, true, 1},
		{"a refused url and a refused id", "ftp://scope", `".."`, true, 1},
		{"no url", "", `"u1"`, true, 0},
		{"a url the agent takes", srv.URL, `"u1"`, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log warnings
			pipLog := regobuiltins.NewPIPLog(&log)
			h := &regobuiltins.HTTP{Token: own, Log: pipLog}
			req := Request{Tenant: "t1", Values: map[string]Resolved{}}
			if tc.id != "" {
				req.Values[keySubjID] = resolved(t, "VALUE", tc.id)
			}
			tree := iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain CONTAINS resource.domain")
			tree.PIPs = append(tree.PIPs, &policyir.PIP{Name: ScopePIP, Type: policyir.PIPPermissionScope, URL: tc.url})
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			ctx := regobuiltins.WithCalls(h.Context(context.Background()))
			s := m.ReadScope(ctx, &req)
			if s.Failed != tc.failed {
				t.Errorf("ReadScope = %+v, want failed %t", s, tc.failed)
			}
			var wantFailed []string
			if tc.refused > 0 {
				wantFailed = []string{ScopePIP}
			}
			if got := regobuiltins.FailedPIPs(ctx); !slices.Equal(got, wantFailed) {
				t.Errorf("FailedPIPs = %q, want %q", got, wantFailed)
			}
			if got := pipCallCount(t, pipLog, ScopePIP, "url"); got != tc.refused {
				t.Errorf("authz_agent_pip_calls_total{pip=%q, outcome=\"url\"} = %v, want %v", ScopePIP, got, tc.refused)
			}
			if got := len(log) > 0; got != (tc.refused > 0) {
				t.Errorf("warnings = %q, want some %t", log, tc.refused > 0)
			}
		})
	}
}

// A condition that reads a PERMISSION_SCOPE PIP by its name, whatever the
// name, fails its leaf as a failed PIP does, and so does one that reads
// subject.permissionScope where no PIP of that name is declared. An ALLOW rule
// under PERMIT_UNLESS_DENY permits where its leaf is true or false, so only a
// failed leaf makes allow false.
func TestAConditionOverAPermissionScopePIPByItsNameFailsItsLeaf(t *testing.T) {
	const scope = `{"name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}`
	for _, tc := range []struct {
		name, condition, pips string
		want                  bool
	}{
		{"IS EMPTY", "subject.permissionScope IS EMPTY", scope, false},
		{"IS NOT EMPTY", "subject.permissionScope IS NOT EMPTY", scope, false},
		{"a comparison with a string", "subject.permissionScope == 'x'", scope, false},
		{"under another name", "subject.grants IS EMPTY",
			`{"name": "subject.grants", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}`, false},
		{"with no PIP declared", "subject.permissionScope IS EMPTY", ``, false},
		{"a TOKEN PIP, which answers", "subject.tok IS EMPTY",
			`{"name": "subject.tok", "pipType": "TOKEN", "claim": "c"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "ALLOW", tc.condition, tc.pips),
				table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}}
			m.ResolveSubject(&req)
			if got := evalModule(t, m, req); got != tc.want {
				t.Errorf("allow for %q = %t, want %t", tc.condition, got, tc.want)
			}
		})
	}
}

// An unreadable permission scope with status 200 counts as body, and one
// with more than maxScopePasses policies counts as too_big (ADR-0098 R14).
// Each writes one warning that names the fault. A second request with
// the same answer writes no second warning. A failed status writes only
// the warning from nc.http.send. A readable scope counts as ok without
// a warning. A second read of the cached answer keeps the same outcome
// without running the check or counting the call again.
func TestReadScope_CountsAndWarnsOfAnAnswerOfStatus200ItCannotRead(t *testing.T) {
	policies := func(n int) string {
		return `{"permissionScope": [{"policies": [` + strings.Repeat(`{"scopeItems": []},`, n-1) +
			`{"scopeItems": []}]}]}`
	}
	keys := func(n int) string {
		var ors []string
		for k := range n {
			ors = append(ors, fmt.Sprintf("subject.permissionScope.k%d CONTAINS 'd'", k))
		}
		return strings.Join(ors, " OR ")
	}
	for _, tc := range []struct {
		name, condition, body string
		status                int
		failed                bool
		warning, outcome      string
	}{
		{"no body", keys(1), "", http.StatusOK, true, "answered 200 with no body", "body"},
		{"a body with no permissionScope", keys(1), `{}`, http.StatusOK, true,
			"with a body with no member permissionScope", "body"},
		{"one policy more than the limit", keys(1), policies(maxScopePasses + 1), http.StatusOK, true,
			fmt.Sprintf("with more than %d policies", maxScopePasses), "too_big"},
		{"as many policies as allowed, each read for 11 scope keys", keys(11), policies(maxScopePasses),
			http.StatusOK, false, "", "ok"},
		{"as many policies as allowed and no scope key read", "resource.domain == 'd'", policies(maxScopePasses),
			http.StatusOK, false, "", "ok"},
		{"status 503", keys(1), `{}`, http.StatusServiceUnavailable, true, "", "status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			var log warnings
			pipLog := regobuiltins.NewPIPLog(&log)
			tree := iterateTree(t, "DENY_UNLESS_PERMIT", tc.condition)
			tree.PIPs = append(tree.PIPs, &policyir.PIP{Name: ScopePIP, Type: policyir.PIPPermissionScope, URL: srv.URL})
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			for i := range 2 {
				h := &regobuiltins.HTTP{Token: own, Log: pipLog}
				req := Request{Tenant: "t1", Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`)}}
				ctx := regobuiltins.WithCalls(h.Context(context.Background()))
				if s := m.ReadScope(ctx, &req); s.Failed != tc.failed {
					t.Fatalf("request %d: ReadScope failed = %t, want %t", i+1, s.Failed, tc.failed)
				}
				if s := m.ReadScope(ctx, &req); s.Failed != tc.failed {
					t.Fatalf("request %d, the read of the kept answer: ReadScope failed = %t, want %t",
						i+1, s.Failed, tc.failed)
				}
			}
			var unread []string
			for _, w := range log {
				if strings.Contains(w, "answered 200 with") {
					unread = append(unread, w)
				}
			}
			switch {
			case tc.warning == "" && len(unread) != 0:
				t.Errorf("warnings = %q, want none of an answer of status 200", unread)
			case tc.warning != "" && (len(unread) != 1 || !strings.Contains(unread[0], tc.warning)):
				t.Errorf("warnings = %q, want one that holds %q", unread, tc.warning)
			}
			for _, outcome := range []string{"ok", "status", "body", "too_big"} {
				want := 0.0
				if outcome == tc.outcome {
					want = 2
				}
				if got := pipCallCount(t, pipLog, ScopePIP, outcome); got != want {
					t.Errorf("authz_agent_pip_calls_total{pip=%q, outcome=%q} = %v, want %v", ScopePIP, outcome, got, want)
				}
			}
		})
	}
}

// scopeAnswer returns the grants of the scope service's response resp as
// [scopeGrants] does, and false for a failed answer. It reads the answer that
// nc.http.send kept under the calls of bctx rather than decoding the body
// again ([regobuiltins.ReadAnswer]).
func scopeAnswer(bctx rego.BuiltinContext, resp *ast.Term) (_ []map[string][]jsonvalue.Value, ok bool, unread scopeUnread) {
	ans, err := regobuiltins.ReadAnswer(bctx, resp)
	if err != nil || ans.Failed {
		// nc.http.send counted the failed call and warned about it
		return nil, false, scopeUnread{}
	}
	return scopeGrants(ans)
}

func TestReadScope_ReusesTheDecodedIDOfACachedCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"permissionScope":[{"policies":[{"scopeItems":[{"key":"domain","values":[{"id":{"k":"v"}}]}]}]}]}`)
	}))
	t.Cleanup(srv.Close)
	h := &regobuiltins.HTTP{Token: own}
	ctx := regobuiltins.WithCalls(h.Context(t.Context()))
	m := scopeModule(t, srv.URL)
	req := Request{Tenant: "t1", Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`)}}
	read := func() *jsonvalue.Object {
		s := m.ReadScope(ctx, &req)
		if len(s.Passes) != 1 || len(s.Passes[0]) != 1 {
			t.Fatalf("Passes = %v, want one pass of one key", s.Passes)
		}
		var ids []jsonvalue.Value
		for _, v := range s.Passes[0] {
			ids, _ = v.Value.([]jsonvalue.Value)
		}
		if len(ids) != 1 {
			t.Fatalf("Passes = %v, want one domain ID", s.Passes)
		}
		id, ok := ids[0].(*jsonvalue.Object)
		if !ok {
			t.Fatalf("domain ID = %T, want a JSON object", ids[0])
		}
		return id
	}
	first := read()
	if read() != first {
		t.Error("the cached call decoded its domain ID again")
	}
}
