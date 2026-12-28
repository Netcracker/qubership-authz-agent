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
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
)

// hostAnswers answers each request by the host of its url and counts the
// requests of each host. A host it has no answer for gets 404, and one whose
// answer has status 0 a transport error.
type hostAnswers struct {
	answers map[string]fixedAnswer
	mu      sync.Mutex
	hits    map[string]int
}

func (h *hostAnswers) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.hits[r.URL.Host]++
	h.mu.Unlock()
	a, ok := h.answers[r.URL.Host]
	switch {
	case !ok:
		a = fixedAnswer{http.StatusNotFound, ""}
	case a.status == 0:
		return nil, errors.New("connection refused")
	}
	return &http.Response{StatusCode: a.status, Body: io.NopCloser(strings.NewReader(a.body)),
		Header: http.Header{}, Request: r}, nil
}

// pipsAtHosts declares a GENERAL PIP subject.<host> at http://<host> of
// tenant t1 for each host.
func pipsAtHosts(hosts ...string) string {
	var ds []string
	for _, h := range hosts {
		ds = append(ds, `{"tenantId": "t1", "name": "subject.`+h+`", "pipType": "GENERAL", "url": "http://`+h+
			`", "requestAttributes": {}}`)
	}
	return `{"pips": [` + strings.Join(ds, ", ") + `]}`
}

// filterCalls answers check/filter of operation on resourceType over the
// policy sets sets and the PIPs pips of tenant t1, for a subject of id u1
// in role R whose GENERAL PIPs answer as answers gives by host. It returns the answer
// and the requests each host got, from the module and from the
// substitution of the predicates together.
func filterCalls(t *testing.T, sets, pips, resourceType, operation string,
	answers map[string]fixedAnswer) (FilterAnswer, map[string]int) {
	t.Helper()
	return filterCallsIn(t, sets, pips, resourceType, operation, answers, nil)
}

// filterCallsIn is [filterCalls] for a subject whose permission scope is
// scope (nil for none).
func filterCallsIn(t *testing.T, sets, pips, resourceType, operation string,
	answers map[string]fixedAnswer, scope *Scope) (FilterAnswer, map[string]int) {
	t.Helper()
	fa, hits, _ := filterCallsOf(t, sets, pips, Request{Body: Body{Operation: operation, ResourceType: resourceType},
		Roles: []string{"R"}, Values: map[string]Resolved{`["subj","id"]`: resolved(t, "VALUE", `"u1"`)}, Scope: scope},
		answers)
	return fa, hits
}

// filterCallsOf is [filterCalls] for the request req. It also returns the PIPs
// that failed and the warnings of the calls, in one list.
func filterCallsOf(t *testing.T, sets, pips string, req Request,
	answers map[string]fixedAnswer) (FilterAnswer, map[string]int, []string) {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+sets+`]}`), []byte(pips))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	tr := &hostAnswers{answers: answers, hits: map[string]int{}}
	var log warnings
	h := &regobuiltins.HTTP{Transport: tr, Token: func() (string, error) { return "own", nil },
		Log: regobuiltins.NewPIPLog(&log)}
	ctx := regobuiltins.WithCalls(h.Context(context.Background()))
	rs, err := prepareFilter(t, m).Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	st, err := ReadStatuses(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatalf("ReadStatuses: %v", err)
	}
	fa, err := m.Filter(ctx, st, &req)
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	return fa, maps.Clone(tr.hits), append(regobuiltins.FailedPIPs(ctx), log...)
}

// A GENERAL PIP that only the conditions of policies of another resource
// type or operation read is not called by check/filter, as check/resource
// does not call it: a leaf's status is recorded under the targets above it.
func TestTheFilterCallsNoPIPOfAPolicyTheRequestDoesNotReach(t *testing.T) {
	simplified := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "type": "SIMPLIFIED", "tenantId": "t1",
		"target": "resourceType == 'customer'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [
		{"policyId": "q", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'R'", "condition": "%s", "effect": "ALLOW",
		"tenantId": "t1", "rsqlPredicate": "customerId==1"}]}]}`
	regular := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "t1",
		"target": "resourceType == '%s'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [
		{"policyId": "q", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"rules": [{"ruleId": "r", "target": "operation == 'read'", "condition": "%s", "effect": "ALLOW",
		"tenantId": "t1", "rsqlPredicate": "customerId==1"}]}]}`
	answers := map[string]fixedAnswer{"g": {http.StatusOK, `["x"]`}}
	for _, cond := range []string{"resource.customerId IN subject.g", "subject.g == 'x'",
		"subject.g == 'x' AND resource.a == 'y'"} {
		for _, tc := range []struct {
			name, sets, resourceType, operation string
			calls                               int
		}{
			{"a simplified policy of another resource type", fmt.Sprintf(simplified, cond), "doc", "read", 0},
			{"a set whose target names another resource type", fmt.Sprintf(regular, "customer", cond), "doc", "read", 0},
			{"a rule whose target names another operation", fmt.Sprintf(regular, "doc", cond), "doc", "write", 0},
			// controls: the request the policy is for calls the PIP
			{"a simplified policy of the resource type", fmt.Sprintf(simplified, cond), "customer", "read", 1},
			{"a rule of the operation", fmt.Sprintf(regular, "doc", cond), "doc", "read", 1},
		} {
			t.Run(cond+"/"+tc.name, func(t *testing.T) {
				_, hits := filterCalls(t, tc.sets, pipsAtHosts("g"), tc.resourceType, tc.operation, answers)
				if hits["g"] != tc.calls {
					t.Errorf("check/filter(%s, %s) called subject.g %d times, want %d", tc.resourceType, tc.operation,
						hits["g"], tc.calls)
				}
			})
		}
	}
}

// Once a condition over a failed PIP has vetoed every row, check/filter
// answers DENY without calling the PIPs that the placeholders of other
// predicates name.
func TestAVetoedFilterCallsNoPIPOfAPlaceholder(t *testing.T) {
	sets := `{"policySetId": "s1", "name": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p1",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r1",
		"target": "true", "condition": "subject.a == 'x'", "effect": "ALLOW", "tenantId": "t1"}]}]},
		{"policySetId": "s2", "name": "s2", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p2",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r2",
		"target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "c=in=(${subject.g})"}]}]}`
	g := fixedAnswer{http.StatusOK, `["x"]`}
	fa, hits := filterCalls(t, sets, pipsAtHosts("a", "g"), "doc", "read",
		map[string]fixedAnswer{"a": {http.StatusServiceUnavailable, ""}, "g": g})
	if fa.Result != FilterDeny || hits["g"] != 0 {
		t.Errorf("with subject.a failed, check/filter(read) = %s and called subject.g %d times, want %s and 0",
			filterText(fa, policyir.DialectRSQL), hits["g"], FilterDeny)
	}
	// control: where subject.a answers, the predicate of s2 is the answer
	fa, hits = filterCalls(t, sets, pipsAtHosts("a", "g"), "doc", "read",
		map[string]fixedAnswer{"a": {http.StatusOK, `"y"`}, "g": g})
	if got, want := filterText(fa, policyir.DialectRSQL), FilterCondition+` "c=in=(\"x\")"`; got != want ||
		hits["g"] != 1 {
		t.Errorf("with subject.a answering, check/filter(read) = %s and called subject.g %d times, want %s and 1",
			got, hits["g"], want)
	}
}

// A placeholder no source renders denies the filter whatever the order of
// the simplified policies: the predicate of each policy whose resource type,
// operation, and roles match is substituted before another policy that
// allows every row decides.
func TestAnUnrenderablePlaceholderDeniesWhateverTheOrderOfSimplifiedPolicies(t *testing.T) {
	allows := `{"policyId": "p", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"tenantId": "t1", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'R'", "effect": "ALLOW",
		"tenantId": "t1"}]}`
	bad := `{"policyId": "q", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"tenantId": "t1", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'R'", "effect": "ALLOW",
		"tenantId": "t1", "rsqlPredicate": "b==${subject.g}"}]}`
	for name, pols := range map[string]string{"allow first": allows + ", " + bad, "bad first": bad + ", " + allows} {
		t.Run(name, func(t *testing.T) {
			sets := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "type": "SIMPLIFIED", "tenantId": "t1",
				"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [` + pols + `]}`
			fa, _ := filterCalls(t, sets, pipsAtHosts("g"), "doc", "read",
				map[string]fixedAnswer{"g": {http.StatusServiceUnavailable, ""}})
			if fa.Result != FilterDeny {
				t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), FilterDeny)
			}
		})
	}
}

// A number beyond the range of a double in the list a customPredicate
// parameter reads goes into customFilterCondition as the text Java's Double
// gives it, Infinity or -Infinity; a fraction, an exponent within the range,
// and an integer beyond it go in as the PIP wrote them.
func TestACustomPredicateParameterWritesANumberBeyondADoubleAsInfinity(t *testing.T) {
	sets := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r",
		"target": "true", "effect": "ALLOW", "tenantId": "t1",
		"customPredicate": {"predicate": "owner", "params": {"p": "subject.g"}}}]}]}`
	pips := `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g",
		"type": "JSON", "jsonPath": "$.value"}]}`
	for _, tc := range []struct{ answer, want string }{
		{`1e400`, `["Infinity"]`},
		{`-1e400`, `["-Infinity"]`},
		{`1.5E+400`, `["Infinity"]`},
		// controls: numbers a double holds, and an integer, which has no such limit
		{`0.1`, `[0.1]`},
		{`1e3`, `[1e3]`},
		{`1` + strings.Repeat("0", 400), `[1` + strings.Repeat("0", 400) + `]`},
	} {
		t.Run(tc.answer[:min(len(tc.answer), 12)], func(t *testing.T) {
			fa, _ := filterCalls(t, sets, pips, "doc", "read",
				map[string]fixedAnswer{"g": {http.StatusOK, `{"value": [` + tc.answer + `]}`}})
			want := `{"logic": {"path": "r"}, "data": {"r": {"predicate": "owner", "params": {"p": ` + tc.want + `}}}}`
			if fa.Custom == nil || jsonvalue.Encode(fa.Custom) != jsonvalue.Encode(mustDecode(t, want)) {
				t.Errorf("customFilterCondition for a PIP answering [%s] = %s, want %s", tc.answer,
					customText(fa), want)
			}
		})
	}
}

// customText is the customFilterCondition of fa, or "none".
func customText(fa FilterAnswer) string {
	if fa.Custom == nil {
		return "none"
	}
	return jsonvalue.Encode(fa.Custom)
}

// A GENERAL PIP's answer goes into a predicate by its return type and its
// shape. An answer of returnType REGULAR or JSON goes into MongoDB as quoted
// strings, any other as {"$uuid": …}; an object and an empty list put in no
// value, which RSQL writes as nothing; a string a jsonPath selects is one item.
func TestAGeneralAnswerIsWrittenByItsReturnTypeAndShape(t *testing.T) {
	sets := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r",
		"target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "c=in=(${subject.g})",
		"mongodbPredicate": "{\"c\": {\"$in\": ${subject.g}}}"}]}]}`
	pip := func(fields string) string {
		return `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"` + fields + `}]}`
	}
	for _, tc := range []struct {
		name, pips, answer, rsql, mongo string
	}{
		{"type REGULAR", pip(`, "type": "REGULAR"`), `["x"]`, `c=in=("x")`, `{ {"c": {"$in": [ "x" ]}} }`},
		{"type JSON", pip(`, "type": "JSON"`), `["x"]`, `c=in=("x")`, `{ {"c": {"$in": [ "x" ]}} }`},
		{"type UUID", pip(`, "type": "UUID"`), `["x"]`, `c=in=("x")`, `{ {"c": {"$in": [ { "$uuid": "x" } ]}} }`},
		{"no type", pip(``), `["x"]`, `c=in=("x")`, `{ {"c": {"$in": [ { "$uuid": "x" } ]}} }`},
		{"an object", pip(`, "type": "JSON", "jsonPath": "$.v"`), `{"v": {"a": "x"}}`, `c=in=()`, `{ {"c": {"$in": [  ]}} }`},
		{"an empty list", pip(``), `[]`, `c=in=()`, `{ {"c": {"$in": [  ]}} }`},
		{"a string a jsonPath selects", pip(`, "type": "JSON", "jsonPath": "$.v"`), `{"v": "x"}`, `c=in=("x")`, `{ {"c": {"$in": [ "x" ]}} }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa, _ := filterCalls(t, sets, tc.pips, "doc", "read", map[string]fixedAnswer{"g": {http.StatusOK, tc.answer}})
			if rsql, mongo := fa.Text[policyir.DialectRSQL], fa.Text[policyir.DialectMongoDB]; fa.Result != FilterCondition ||
				rsql != tc.rsql || mongo != tc.mongo {
				t.Errorf("check/filter(read) for a PIP answering %s = %s, rsql %q, mongodb %q; want %s, %q, %q",
					tc.answer, fa.Result, rsql, mongo, FilterCondition, tc.rsql, tc.mongo)
			}
		})
	}
}

// A placeholder whose source cannot give a value on this request denies the
// whole filter, whatever the reason; the rows are keyed by the reason, not by
// a state of the specification's table. The control, a placeholder of the
// subject's id, answers a condition, so a row cannot pass on its setup alone.
func TestAPlaceholderOfASourceThatGivesNoValueDeniesTheFilter(t *testing.T) {
	sets := func(predicate string) string {
		return `{"policySetId": "s", "name": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
			"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r",
			"target": "true", "effect": "ALLOW", "tenantId": "t1", ` + predicate + `}]}]}`
	}
	rsql := func(text string) string { return sets(`"rsqlPredicate": "` + text + `"`) }
	custom := func(param string) string {
		return sets(`"customPredicate": {"predicate": "owner", "params": {"x": ` + param + `}}`)
	}
	general := pipsAtHosts("g")
	for _, tc := range []struct {
		name, sets, pips string
		answer           fixedAnswer
		want             string
	}{
		{"the resource", rsql("c==${resource.x}"), general, fixedAnswer{}, FilterDeny},
		{"an undeclared PIP", rsql("c==${subject.nope}"), general, fixedAnswer{}, FilterDeny},
		{"a permission scope key outside an iterate", rsql("c==${subject.permissionScope.k}"), general,
			fixedAnswer{}, FilterDeny},
		{"the permissions of a tenant with no MAPPING PIP", rsql("c=in=(${subject.permissions})"), general,
			fixedAnswer{}, FilterDeny},
		{"a MAPPING PIP by its own name", rsql("c==${subject.m}"),
			`{"pips": [{"tenantId": "t1", "name": "subject.m", "pipType": "MAPPING", "customMapping": {}}]}`,
			fixedAnswer{}, FilterDeny},
		{"a GENERAL PIP whose call fails in transport", rsql("c==${subject.g}"), general, fixedAnswer{}, FilterDeny},
		{"a GENERAL PIP that answers 503", rsql("c==${subject.g}"), general,
			fixedAnswer{http.StatusServiceUnavailable, ""}, FilterDeny},
		{"a GENERAL PIP whose body is not JSON", rsql("c==${subject.g}"), general,
			fixedAnswer{http.StatusOK, "<html>"}, FilterDeny},
		{"a customPredicate parameter that is a list", custom(`["subject.id"]`), general, fixedAnswer{}, FilterDeny},
		{"a customPredicate parameter that is an object", custom(`{"a": "subject.id"}`), general, fixedAnswer{},
			FilterDeny},
		{"a customPredicate parameter whose first word is empty", custom(`" subject.id"`), general, fixedAnswer{},
			FilterDeny},
		// controls: a source that gives a value
		{"the subject's id", rsql("c==${subject.id}"), general, fixedAnswer{}, FilterCondition},
		{"a GENERAL PIP that answers", rsql("c==${subject.g}"), general, fixedAnswer{http.StatusOK, `["x"]`},
			FilterCondition},
		{"a customPredicate parameter that names the subject's id", custom(`"subject.id"`), general, fixedAnswer{},
			FilterCondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa, _ := filterCalls(t, tc.sets, tc.pips, "doc", "read", map[string]fixedAnswer{"g": tc.answer})
			if fa.Result != tc.want {
				t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), tc.want)
			}
		})
	}
}

// A customPredicate parameter whose source fails denies the filter even where
// the condition of its rule is false and the rule gives no rows, as a failed
// placeholder of a text predicate does; a sibling rule's rows come back only
// where the source answers.
func TestACustomPredicateParameterOverAFailedSourceDeniesWhereItsRuleIsFalse(t *testing.T) {
	sets := func(cond string) string {
		return `{"policySetId": "s", "name": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [
		{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "a==\"y\""},
		{"ruleId": "r2", "target": "true", "condition": "` + cond + `", "effect": "ALLOW", "tenantId": "t1",
			"customPredicate": {"predicate": "owner", "params": {"x": "subject.g"}}}]}]}`
	}
	failed := fixedAnswer{http.StatusServiceUnavailable, ""}
	for _, tc := range []struct {
		name, cond string
		g          fixedAnswer
		want, rsql string
	}{
		{"a false condition", "subject.id == 'other'", failed, FilterDeny, ""},
		{"a false condition and a source that answers", "subject.id == 'other'", fixedAnswer{http.StatusOK, `["x"]`},
			FilterCondition, `a=="y"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa, _ := filterCalls(t, sets(tc.cond), pipsAtHosts("g"), "doc", "read",
				map[string]fixedAnswer{"g": tc.g})
			if fa.Result != tc.want || fa.Text[policyir.DialectRSQL] != tc.rsql || fa.Custom != nil {
				t.Errorf("check/filter(read) = %s %q custom %s, want %s %q custom none", fa.Result,
					fa.Text[policyir.DialectRSQL], customText(fa), tc.want, tc.rsql)
			}
		})
	}
}

// A GENERAL PIP whose whole body is a number or a boolean keeps its
// placeholder in the predicate only where its declaration has no jsonPath
// and a type other than JSON; a declaration of type JSON, or one of another
// type with a jsonPath, which reads the whole body too, writes the value.
func TestANumberBodyKeepsThePlaceholderOnlyForAnUntypedPIPWithoutJSONPath(t *testing.T) {
	sets := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [
		{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "c=in=(${subject.g})"}]}]}`
	for _, tc := range []struct{ name, fields, body, want string }{
		{"no type, no jsonPath", ``, `5`, `c=in=(${subject.g})`},
		{"type REGULAR, no jsonPath", `"type": "REGULAR", `, `5`, `c=in=(${subject.g})`},
		{"type JSON, no jsonPath", `"type": "JSON", `, `5`, `c=in=("5")`},
		{"type JSON, no jsonPath, a boolean", `"type": "JSON", `, `true`, `c=in=("true")`},
		{"type REGULAR with a jsonPath", `"type": "REGULAR", "jsonPath": "$.a", `, `5`, `c=in=("5")`},
		{"type UUID with a jsonPath", `"type": "UUID", "jsonPath": "$.a", `, `5`, `c=in=("5")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pips := `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", ` + tc.fields +
				`"url": "http://g", "requestAttributes": {}}]}`
			fa, _ := filterCalls(t, sets, pips, "doc", "read", map[string]fixedAnswer{"g": {http.StatusOK, tc.body}})
			if got := fa.Text[policyir.DialectRSQL]; got != tc.want {
				t.Errorf("rsql = %q, want %q", got, tc.want)
			}
		})
	}
}

// bodyRecorder answers every request with 200 and the body answer, and keeps
// the body of each request.
type bodyRecorder struct {
	answer string
	mu     sync.Mutex
	bodies []string
}

func (b *bodyRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	b.mu.Lock()
	b.bodies = append(b.bodies, string(body))
	b.mu.Unlock()
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(b.answer)),
		Header: http.Header{}, Request: r}, nil
}

// A PIP that only a filter predicate reads puts ${subject.permissions} into
// its body as the mapping tables give it, as a PIP a condition reads does.
// The control is a GET of the same declaration, which sends no body.
func TestAPredicateOnlyPIPSendsTheMappedPermissions(t *testing.T) {
	const sets = `{"policySetId": "s", "name": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r",
		"target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "c=in=(${subject.f})"}]}]}`
	pips := func(method string) string {
		return `{"pips": [{"tenantId": "t1", "name": "subject.permissions", "pipType": "MAPPING",
			"customMapping": {"subject.roles": {"R": ["PARITY_PERM"]}}},
			{"tenantId": "t1", "name": "subject.f", "pipType": "GENERAL", "url": "http://f", "httpMethod": "` + method + `",
			"requestAttributes": {"perms": "${subject.permissions}"}}]}`
	}
	for _, tc := range []struct {
		method, want string
	}{
		{"POST", `{"requestAttributes":{"perms":["PARITY_PERM"]}}`},
		{"GET", ``},
	} {
		t.Run(tc.method, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+sets+`]}`), []byte(pips(tc.method)))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := GenerateFilter(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("GenerateFilter: %v", err)
			}
			req := Request{Body: Body{Operation: "READ", ResourceType: "doc"},
				Claims: mustDecode(t, `{"sub": "u1", "realm_access": {"roles": ["R"]}}`).(*jsonvalue.Object)}
			SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
			m.ResolveSubject(&req)
			in, err := Project(m, req)
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			tr := &bodyRecorder{answer: `["x"]`}
			h := &regobuiltins.HTTP{Transport: tr, Token: func() (string, error) { return "own", nil }}
			ctx := regobuiltins.WithCalls(h.Context(context.Background()))
			rs, err := prepareFilter(t, m).Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Fatalf("Eval: %v", err)
			}
			st, err := ReadStatuses(rs[0].Expressions[0].Value)
			if err != nil {
				t.Fatalf("ReadStatuses: %v", err)
			}
			if _, err := m.Filter(ctx, st, &req); err != nil {
				t.Fatalf("Filter: %v", err)
			}
			if len(tr.bodies) != 1 || tr.bodies[0] != tc.want {
				t.Errorf("bodies sent = %q, want one: %q", tr.bodies, tc.want)
			}
		})
	}
}

// Project and Module.Filter run here without ResolveSubject.
func TestAPredicateCallThatReadsARefusedDefaultNeedsNoResolveSubject(t *testing.T) {
	sets := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r",
		"target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "c=in=(${subject.g})"}]}]}`
	for _, tc := range []struct {
		name, fallback string
		calls          int
		result         string
	}{
		{"a default within the limit", "v", 1, FilterCondition},
		{"a default over the limit", strings.Repeat("v", 70<<10), 0, FilterDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pips := `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g",
				"requestAttributes": {"p": "${subject.k}"}},
				{"tenantId": "t1", "name": "subject.k", "pipType": "TOKEN", "claim": "k",
				"defaultValue": "` + tc.fallback + `"}]}`
			fa, hits := filterCalls(t, sets, pips, "doc", "read",
				map[string]fixedAnswer{"g": {http.StatusOK, `["x"]`}})
			if fa.Result != tc.result || hits["g"] != tc.calls {
				t.Errorf("check/filter(read) = %s with %d calls of subject.g, want %s with %d", fa.Result, hits["g"],
					tc.result, tc.calls)
			}
		})
	}
}
