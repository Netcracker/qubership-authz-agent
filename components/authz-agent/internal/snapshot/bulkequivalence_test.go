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

package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/internal/badrequest"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
	"authz-agent/internal/regogen/spectables"
)

// This file compares every bulk form of check/resource with check/resource
// asked about each element alone. The bodies go through the parsers of
// package legacy, so what the operations of an entry share is what a request
// over HTTP makes them share.

// bulkElement is one decision: a resource type, an operation, and a resource,
// each as JSON text; resource is empty where the body leaves it out.
type bulkElement struct{ typ, op, resource string }

func (e bulkElement) String() string {
	return fmt.Sprintf("type %s, operation %s, resource %s", e.typ, e.op, e.resource)
}

func (e bulkElement) member() string {
	if e.resource == "" {
		return ""
	}
	return `,"resource":` + e.resource
}

// checkAlone parses e as the body of check/resource. The request has no
// subject.
func checkAlone(t *testing.T, e bulkElement) Request {
	t.Helper()
	body := `{"type":` + e.typ + `,"operation":` + e.op + e.member() + `}`
	got, err := legacy.CheckResource([]byte(body))
	if err != nil {
		t.Fatalf("CheckResource(%s): %v", body, err)
	}
	return Request{Entries: got}
}

// bulkForm writes elements as the body of one bulk route and parses it to a
// request with no subject.
type bulkForm struct {
	name  string
	parse func(t *testing.T, elements []bulkElement) Request
}

var bulkForms = []bulkForm{
	{"bulk", func(t *testing.T, elements []bulkElement) Request {
		t.Helper()
		var items []string
		for _, e := range elements {
			items = append(items, `{"type":`+e.typ+`,"operation":`+e.op+e.member()+`}`)
		}
		got, _, err := legacy.CheckResourceBulk([]byte("[" + strings.Join(items, ",") + "]"))
		if err != nil {
			t.Fatalf("CheckResourceBulk: %v", err)
		}
		return Request{Entries: got, Bulk: true}
	}},
	{"v1 bulk/operations", func(t *testing.T, elements []bulkElement) Request {
		t.Helper()
		got, _, err := legacy.CheckResourceBulkOperations([]byte("[" + entriesOf(elements, true) + "]"))
		if err != nil {
			t.Fatalf("CheckResourceBulkOperations: %v", err)
		}
		return Request{Entries: got, Bulk: true}
	}},
	{"v2 bulk/operations", func(t *testing.T, elements []bulkElement) Request {
		t.Helper()
		body := `{"type":` + elements[0].typ + `,"entries":[` + entriesOf(elements, false) + "]}"
		got, _, err := legacy.CheckResourceBulkOperationsV2([]byte(body))
		if err != nil {
			t.Fatalf("CheckResourceBulkOperationsV2: %v", err)
		}
		return Request{Entries: got, Bulk: true}
	}},
}

// entriesOf writes elements as entries of a bulk/operations body, one per run
// of elements that differ in the operation alone.
func entriesOf(elements []bulkElement, typed bool) string {
	var entries []string
	for len(elements) > 0 {
		first := elements[0]
		var ops []string
		for len(elements) > 0 && elements[0].typ == first.typ && elements[0].resource == first.resource {
			ops = append(ops, elements[0].op)
			elements = elements[1:]
		}
		typ := ""
		if typed {
			typ = `"type":` + first.typ + `,`
		}
		entries = append(entries, `{`+typ+`"operations":[`+strings.Join(ops, ",")+`]`+first.member()+`}`)
	}
	return strings.Join(entries, ",")
}

// bulkSources is the network of a decision request: it answers the sources of
// bulkPIPs from memory and counts each call by its method, url, headers, and
// body.
type bulkSources struct {
	// answer, where it is set, replaces the answers of bulkPIPs. path is that
	// of the url with the text of the header X-H, which one PIP forwards,
	// after it.
	answer func(path, body string) (int, string)

	mu    sync.Mutex
	calls map[string]int
	ctx   context.Context
}

func (s *bulkSources) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[fmt.Sprintf("%s %s %v %s", r.Method, r.URL, r.Header, body)]++
	s.ctx = r.Context()
	s.mu.Unlock()
	answer := s.answer
	if answer == nil {
		answer = answerOfSource
	}
	status, text := answer(r.URL.Path+r.Header.Get("X-H"), string(body))
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: int64(len(text)),
		Body: io.NopCloser(strings.NewReader(text)), Request: r}, nil
}

// held returns the memory of the answers and records the last request holds,
// from the context its calls carried.
func (s *bulkSources) held(t *testing.T) int {
	t.Helper()
	if s.ctx == nil {
		t.Fatal("the request called no source, so its memory is not known")
	}
	free, settled := regobuiltins.RemainingAnswerBudget(s.ctx)
	if !settled {
		t.Error("a decode of the request is not over, though Decide returned")
	}
	return requestMemory - free
}

// requestMemory is the memory the agent keeps for the answers and records of
// one decision request, as the Limits section of its README states it.
const requestMemory = 128 << 20

const bulkScope = `{"permissionScope": [{"policies": [
	{"scopeItems": [{"key": "domain", "values": [{"id": "z"}]}]},
	{"scopeItems": [{"key": "domain", "values": [{"id": "x"}, {"id": "y"}]}, {"key": "empty", "values": []}]}]}]}`

// answerOfSource answers a source of bulkPIPs: the sources that read the
// resource answer by the text of it in the body.
func answerOfSource(path, body string) (int, string) {
	switch {
	case path == "/g":
		return http.StatusOK, `["x","y"]`
	case path == "/gx":
		return http.StatusOK, `["y","z"]`
	case path == "/failing":
		return http.StatusInternalServerError, `{}`
	case path == "/failing-by-resource" && strings.Contains(body, `"x"`):
		return http.StatusServiceUnavailable, `{}`
	case strings.HasPrefix(path, "/scope/"):
		return http.StatusOK, bulkScope
	case strings.HasPrefix(path, "/ent"):
		return http.StatusOK, `{"entitlements": [{"resourceType": "order", "references": [{"name": "owner",
			"resources": [{"resourceId": "x"}]}]}]}`
	case strings.Contains(body, `"x"`):
		return http.StatusOK, `["x","z"]`
	case strings.Contains(body, `null`):
		return http.StatusOK, `null`
	}
	return http.StatusOK, `"z"`
}

const bulkPIPs = `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://pip/g", "httpMethod": "GET"},
	{"tenantId": "a", "name": "subject.forwarding", "pipType": "GENERAL", "url": "http://pip/g", "httpMethod": "GET",
		"headers": "X-H"},
	{"tenantId": "a", "name": "subject.r", "pipType": "GENERAL", "url": "http://pip/r", "httpMethod": "POST",
		"requestAttributes": {"a": "${resource.a}"}},
	{"tenantId": "a", "name": "subject.f", "pipType": "FILTERED", "url": "http://pip/f", "httpMethod": "POST",
		"requestAttributes": {"whole": "${resource}", "id": "${subject.id}"}},
	{"tenantId": "a", "name": "subject.failing", "pipType": "GENERAL", "url": "http://pip/failing", "httpMethod": "GET"},
	{"tenantId": "a", "name": "subject.failingByResource", "pipType": "GENERAL", "url": "http://pip/failing-by-resource",
		"httpMethod": "POST", "requestAttributes": {"a": "${resource.a}"}},
	{"tenantId": "a", "name": "subject.header", "pipType": "HEADER", "header": "X-H"},
	{"tenantId": "a", "name": "subject.token", "pipType": "TOKEN", "claim": "preferred_username"},
	{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://pip/scope"},
	{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.roles": {"none": ["p"]}}}`

// itemOperands writes, for each operand kind whose value an item decides, one
// operand of that kind.
var itemOperands = map[spectables.Kind]string{
	spectables.KindOperation:    "operation",
	spectables.KindResourceType: "resourceType",
	spectables.KindResource:     "resource",
	spectables.KindResPath:      "resource.a",
	spectables.KindResNested:    "resource.n.a",
	spectables.KindResJSONPath:  "resource.a[0]",
	spectables.KindPIPGeneral:   "subject.r",
	spectables.KindPIPFiltered:  "subject.f",
}

// bulkConditions compares each operand of itemOperands under every operator,
// over the kinds and the operators of the specification table, and adds the
// conditions whose sources fail or that read the subject's own values.
func bulkConditions() []string {
	var out []string
	for _, k := range spectables.Kinds {
		left, ok := itemOperands[k]
		if !ok {
			continue
		}
		for _, op := range spectables.Operators {
			word := strings.ReplaceAll(string(op), "_", " ")
			if sign, ok := map[spectables.Operator]string{spectables.OpEQ: "==", spectables.OpNE: "!=", spectables.OpLT: "<",
				spectables.OpLE: "<=", spectables.OpGT: ">", spectables.OpGE: ">="}[op]; ok {
				word = sign
			}
			switch {
			case op.Unary():
				out = append(out, left+" "+word)
			case op == spectables.OpMatch || op == spectables.OpNotMatch:
				out = append(out, left+" "+word+" x*")
			default:
				out = append(out, left+" "+word+" 'x'", left+" "+word+" resource.b", left+" "+word+" subject.g")
			}
		}
	}
	return append(out,
		"subject.failing == 'x' OR resource.a == 'x'",
		"subject.failingByResource CONTAINS 'x'",
		"subject.failingByResource IS NULL OR resource IS NULL",
		"subject.header == resource.a",
		"subject.token != resource.a",
		"subject.g CONTAINS 'x' AND subject.forwarding CONTAINS 'z'",
		"subject.forwarding CONTAINS resource.a",
		"subject.roles CONTAINS resource.a",
		"subject.entitledResources.of('order').as('owner') CONTAINS resource.a",
		"subject.permissions IS EMPTY OR resource.a == 'x'",
	)
}

// scopeConditions stand under an iterate over the permission scope.
var scopeConditions = []string{
	"subject.permissionScope.domain CONTAINS 'x'",
	"subject.permissionScope.domain CONTAINS resource.a",
	"resource.a IS SUBSET subject.permissionScope.domain",
	"subject.permissionScope.domain CONTAINS ANY subject.r",
	"subject.permissionScope.empty IS EMPTY AND resource IS NOT NULL",
	"subject.permissionScope.domain CONTAINS 'x' AND subject.failing == 'x'",
	"operation == resource.a OR subject.permissionScope.domain CONTAINS ANY 'z', 'q'",
}

// operationOf is the operation the policy of condition i applies to, as JSON.
func operationOf(i int) string { return fmt.Sprintf(`"op%d"`, i) }

// conditionsSet is the policy set id of tenant a for the resource type typ
// with a policy per condition, each under the operation of its index.
func conditionsSet(id, typ, algorithm, effect, extra string, conditions []string) string {
	var policies []string
	for i, c := range conditions {
		op, _ := json.Marshal("operation == 'op" + fmt.Sprint(i) + "'")
		policies = append(policies, fmt.Sprintf(`{"policyId": "%[1]s-p%[2]d", "tenantId": "a", "target": %[3]s,
			"combiningAlgorithm": %[4]q, "rules": [{"ruleId": "%[1]s-r%[2]d", "tenantId": "a", "target": "true",
			"condition": %[5]q, "effect": %[6]q}]}`, id, i, op, algorithm, c, effect))
	}
	return fmt.Sprintf(`{"policySetId": %q, "name": %[1]q, "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == '%s'", "combiningAlgorithm": %q%s, "policies": [%s]}`,
		id, typ, algorithm, extra, strings.Join(policies, ","))
}

const iterateScope = `, "iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`

// inapplicableSet reads the operands of bulkConditions for another resource
// type, through comparisons that need other fields of their records.
var inapplicableSet = conditionsSet("other", "user", "DENY_UNLESS_PERMIT", "ALLOW", "", []string{
	"resource.a IS SUBSET resource.b AND resource.a CONTAINS ANY resource.b AND resource.a MATCH q* AND resource.a < resource.b",
	"resource.b IS SUBSET resource.a AND resource.b == resource.a AND resource.n.a IS SUBSET resource.b",
	"resource IS SUBSET resource.b AND resource == resource.b AND resource.a[0] IS SUBSET resource.b",
	"subject.g IS SUBSET resource.a AND subject.r IS SUBSET resource.a AND subject.f IS SUBSET resource.a",
	"subject.header IS SUBSET resource.a AND subject.g == subject.r AND subject.token IS SUBSET resource.a",
})

// decision is what a request alone, or the bulk request, did: its results,
// how often it sent each call, and the sources that failed with their causes.
type decision struct {
	results        []Result
	calls          map[string]int
	failed, causes []string
}

// bulkRegistry is a registry of tenant a over sets and pips whose bulk
// requests run on workers, with the sources src.
func bulkRegistry(t *testing.T, src *bulkSources, workers int, pips string, sets ...string) *Registry {
	t.Helper()
	r := New(Config{BulkWorkers: workers, Entitlements: "http://pip/ent", HTTP: &regobuiltins.HTTP{Transport: src,
		Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	load(t, r, pips, sets...)
	return r
}

// checkOnlyRegistry is bulkRegistry without generating or compiling the filter
// module, for tests that call Decide alone.
func checkOnlyRegistry(t *testing.T, src *bulkSources, workers int, pips string, sets ...string) *Registry {
	t.Helper()
	r := New(Config{BulkWorkers: workers, Entitlements: "http://pip/ent", HTTP: &regobuiltins.HTTP{Transport: src,
		Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	r.generateFilter = func(*policyir.Tree, *spectables.Table, regogen.Options) (*regogen.Module, error) {
		return &regogen.Module{}, nil
	}
	r.prepareQuery = func(ctx context.Context, query, file, text string) (rego.PreparedEvalQuery, error) {
		if file == "filter.rego" {
			return rego.PreparedEvalQuery{}, nil
		}
		return prepareQuery(ctx, query, file, text)
	}
	load(t, r, pips, sets...)
	return r
}

// withBulkWorkers returns a registry sharing r's published snapshots with
// another BulkWorkers count.
func withBulkWorkers(r *Registry, workers int) *Registry {
	cfg := r.cfg
	cfg.BulkWorkers = workers
	out := New(cfg, r.tab, r.log)
	out.cur.Store(r.cur.Load())
	return out
}

// decideAs decides what req asks for the subject u1 of tenant a.
func decideAs(t *testing.T, r *Registry, src *bulkSources, req Request) decision {
	t.Helper()
	src.mu.Lock()
	src.calls, src.ctx = nil, nil
	src.mu.Unlock()
	req.Subject = readDoc(t, "a", "", 0).Subject
	req.Headers["x-h"] = "x"
	got, err := r.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("Decide(%d items): %v", req.Items(), err)
	}
	d := decision{results: got, calls: src.calls}
	if src.ctx != nil {
		d.failed, d.causes = regobuiltins.FailedPIPs(src.ctx), regobuiltins.FailureCauses(src.ctx)
	}
	return d
}

// bulkReason is the reason of a denial in a bulk request that is alone in the
// request of its element alone. [unknownReason] names every call of the
// request that failed, whichever element made it, so failed and causes, those
// of every element of the bulk, join the names of the element's own.
func bulkReason(alone string, failed, causes []string) string {
	rest, unknown := strings.CutPrefix(alone, ReasonUnknown)
	if !unknown {
		return alone
	}
	own, _, _ := strings.Cut(strings.TrimPrefix(rest, ": "), "; ")
	distinct := func(s []string) []string {
		slices.Sort(s)
		return slices.Compact(s)
	}
	names := slices.Clone(failed)
	if own != "" {
		names = append(names, strings.Split(own, ", ")...)
	}
	if names = distinct(names); len(names) == 0 {
		return ReasonUnknown
	}
	return ReasonUnknown + ": " + strings.Join(append([]string{strings.Join(names, ", ")}, distinct(slices.Clone(causes))...), "; ")
}

// checkBulkAgainstAlone decides elements as one bulk request of form on r and
// compares the results and the calls with alone, the decisions of each
// element alone. It prints the first element that differs.
func checkBulkAgainstAlone(t *testing.T, r *Registry, src *bulkSources, form bulkForm, elements []bulkElement,
	alone map[bulkElement]decision, conditions []string) {
	t.Helper()
	got := decideAs(t, r, src, form.parse(t, elements))
	if len(got.results) != len(elements) {
		t.Fatalf("%s: %d results for %d elements", form.name, len(got.results), len(elements))
	}
	want := map[string]int{}
	var failed, causes []string
	for _, e := range elements {
		for k := range alone[e].calls {
			want[k] = 1
		}
		failed, causes = append(failed, alone[e].failed...), append(causes, alone[e].causes...)
	}
	for i, e := range elements {
		w := alone[e].results[0]
		w.Reason = bulkReason(w.Reason, failed, causes)
		if got.results[i] != w {
			var op int
			_, _ = fmt.Sscanf(e.op, `"op%d"`, &op)
			t.Errorf("%s of %d elements: element %d (%s), condition %s\n  in the bulk: %+v\n  alone:       %+v",
				form.name, len(elements), i, e, conditions[op], got.results[i], w)
			break
		}
	}
	if !maps.Equal(got.calls, want) {
		for _, k := range slices.Sorted(maps.Keys(want)) {
			if got.calls[k] == 0 {
				t.Errorf("%s of %d elements makes no call %s, which one of them alone makes", form.name, len(elements), k)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(got.calls)) {
			if got.calls[k] > 1 || want[k] == 0 {
				t.Errorf("%s of %d elements makes the call %s %d times, want %d", form.name, len(elements), k, got.calls[k], want[k])
			}
		}
	}
}

// bulkResources are the resources of the entries: each kind of JSON value, an
// absent resource, one resource in two entries, and lists that spell one number
// in several ways, beside the same lists with the spellings of the operands
// swapped.
var bulkResources = []string{
	`{"a":"x","b":["x","y"],"n":{"a":"x"}}`,
	`{"a":["x","y"],"b":"x","n":{"a":["y"]}}`,
	`{"a":null,"b":[]}`,
	`"x"`, `5`, `true`, `null`, `[]`, `["x","y"]`, "",
	`{"a":"x","b":["x","y"],"n":{"a":"x"}}`,
	`{"a":[1,2.50],"b":[1.0,25e-1],"n":{"a":1e0}}`,
	`{"a":[1.0,25e-1],"b":[1,2.50],"n":{"a":1}}`,
	`{"a":1.0,"b":[1,"1.0",100e-2],"n":{"a":[1,1.0]}}`,
	`{"a":["1","1.0",1],"b":1e0,"n":{"a":"1"}}`,
}

func TestABulkRequestDecidesEachElementAsItsRequestAlone(t *testing.T) {
	tab(t)                // before the subtests, which run in parallel and share the table
	const operations = 33 // twice with each of bulkResources, within the 1000 decisions of one request
	for _, tree := range []struct {
		name, extra string
		conditions  []string
	}{
		{"conditions of a rule", "", bulkConditions()},
		{"conditions under an iterate", iterateScope, scopeConditions},
	} {
		for _, rule := range []struct {
			algorithm policyir.Algorithm
			effect    string
		}{
			{policyir.AlgorithmDenyUnlessPermit, "ALLOW"},
			{policyir.AlgorithmPermitUnlessDeny, "DENY"},
		} {
			t.Run(tree.name+"/"+rule.effect, func(t *testing.T) {
				t.Parallel()
				set := conditionsSet("s", "doc", string(rule.algorithm), rule.effect, tree.extra, tree.conditions)
				src := &bulkSources{}
				lone := checkOnlyRegistry(t, src, 1, bulkPIPs, set)
				beside := checkOnlyRegistry(t, src, 1, bulkPIPs, set, inapplicableSet)
				parallel := withBulkWorkers(beside, 4)
				alone := map[bulkElement]decision{}
				rng := rand.New(rand.NewPCG(1, 2))
				for first := 0; first < len(tree.conditions); first += operations {
					var elements []bulkElement
					for _, res := range bulkResources {
						for op := first; op < min(first+operations, len(tree.conditions)); op++ {
							e := bulkElement{`"doc"`, operationOf(op), res}
							elements = append(elements, e)
							if _, ok := alone[e]; !ok {
								alone[e] = decideAs(t, lone, src, checkAlone(t, e))
							}
						}
					}
					reversed := slices.Clone(elements)
					slices.Reverse(reversed)
					shuffled := slices.Clone(elements)
					var repeated []bulkElement
					for _, e := range elements {
						repeated = append(repeated, e, e)
					}
					rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
					bulk, v1, v2 := bulkForms[0], bulkForms[1], bulkForms[2]
					checkBulkAgainstAlone(t, lone, src, v1, shuffled, alone, tree.conditions)
					checkBulkAgainstAlone(t, beside, src, v2, reversed, alone, tree.conditions)
					checkBulkAgainstAlone(t, beside, src, v1, repeated, alone, tree.conditions)
					checkBulkAgainstAlone(t, parallel, src, bulk, shuffled, alone, tree.conditions)
					checkBulkAgainstAlone(t, parallel, src, v1, elements, alone, tree.conditions)
					checkBulkAgainstAlone(t, parallel, src, v2, reversed, alone, tree.conditions)
				}
			})
		}
	}
}

// Four workers decide the operations of one entry side by side.
func TestABulkRequestDecidesTheOperationsOfAnEntrySideBySideAsAlone(t *testing.T) {
	subset, equal, match := "resource.a IS SUBSET resource.b", "resource.a == resource.b OR resource.b CONTAINS 'x'",
		"resource.a MATCH x* AND resource.b CONTAINS resource.a"
	for _, tc := range []struct {
		name       string
		conditions []string
	}{
		{"comparisons of attributes", []string{subset + " OR resource.n.a == 'x'"}},
		{"the whole resource and two PIPs that read it", []string{"resource == subject.f OR subject.r CONTAINS ANY resource.b"}},
		{"a path read lazily and a PIP that fails",
			[]string{"resource.a[0] == 'x' OR subject.failingByResource == 'x' OR subject.g CONTAINS resource.a"}},
		{"operators that read other fields of the same operands", []string{subset, "resource.a CONTAINS ANY resource.b", equal, match,
			"resource.a IS NOT NULL", "subject.f CONTAINS ANY resource.a", "resource.a IS SUBSET subject.f", "subject.f IS NOT EMPTY"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var conditions []string
			for len(conditions) < 20 {
				conditions = append(conditions, tc.conditions...)
			}
			src := &bulkSources{}
			set := conditionsSet("s", "doc", "DENY_UNLESS_PERMIT", "ALLOW", "", conditions)
			lone := checkOnlyRegistry(t, src, 1, bulkPIPs, set)
			parallel := withBulkWorkers(lone, 4)
			alone := map[bulkElement]decision{}
			var elements []bulkElement
			for _, res := range bulkResources {
				for op := range conditions {
					e := bulkElement{`"doc"`, operationOf(op), res}
					elements = append(elements, e)
					alone[e] = decideAs(t, lone, src, checkAlone(t, e))
				}
			}
			for _, form := range bulkForms {
				checkBulkAgainstAlone(t, parallel, src, form, elements, alone, conditions)
			}
		})
	}
}

// A body may write one type in several ways: in another case, or as a number
// or a boolean, which the routes read as its text.
func TestABulkRequestReadsEachTypeAndOperationAsTheRequestAlone(t *testing.T) {
	conditions := []string{"resourceType == 'DOC'", "resourceType MATCH 7*", "resourceType == resource.a", "operation == 'op3'",
		"resource.a CONTAINS resourceType OR resourceType IS SUBSET resource.b", "resourceType != 'true'"}
	sets := []string{inapplicableSet}
	for _, typ := range []string{"doc", "75", "true"} {
		sets = append(sets, conditionsSet("s"+typ, typ, "DENY_UNLESS_PERMIT", "ALLOW", "", conditions))
	}
	src := &bulkSources{}
	lone := checkOnlyRegistry(t, src, 1, bulkPIPs, sets...)
	parallel := withBulkWorkers(lone, 4)
	alone := map[bulkElement]decision{}
	var all []bulkElement
	for _, typ := range []string{`"doc"`, `"DOC"`, `75`, `"75"`, `7.5e1`, `true`, `"True"`} {
		var elements []bulkElement
		for _, res := range []string{`{"a":"doc","b":["DOC"]}`, `{"a":75,"b":["true"]}`, `null`} {
			for op := range conditions {
				for _, name := range []string{operationOf(op), strings.ToUpper(operationOf(op))} {
					e := bulkElement{typ, name, res}
					elements = append(elements, e)
					alone[e] = decideAs(t, lone, src, checkAlone(t, e))
				}
			}
		}
		all = append(all, elements...)
		checkBulkAgainstAlone(t, parallel, src, bulkForms[2], elements, alone, conditions)
	}
	allowed := 0
	for _, d := range alone {
		if d.results[0].Allowed {
			allowed++
		}
	}
	if allowed == 0 || allowed == len(alone) {
		t.Fatalf("%d of %d elements are allowed alone, want some of them", allowed, len(alone))
	}
	checkBulkAgainstAlone(t, parallel, src, bulkForms[0], all, alone, conditions)
	checkBulkAgainstAlone(t, parallel, src, bulkForms[1], all, alone, conditions)
}

// checkMessage decides req on r and returns the text of the 400 it answers
// with.
func checkMessage(t *testing.T, r *Registry, req Request) string {
	t.Helper()
	req.Subject = readDoc(t, "a", "", 0).Subject
	_, err := r.Decide(context.Background(), req)
	var bad *badrequest.Error
	if !errors.As(err, &bad) {
		t.Fatalf("Decide(%d items) = %v, want a refused value", req.Items(), err)
	}
	return bad.Message
}

func TestARefusedValueOfABulkRequestNamesTheEntryThatHoldsIt(t *testing.T) {
	src := &bulkSources{}
	r := bulkRegistry(t, src, 1, bulkPIPs, conditionsSet("s", "doc", "DENY_UNLESS_PERMIT", "ALLOW", "", []string{"resource.b == 'x'"}))
	long := `"` + strings.Repeat("T", 1<<16+1) + `"`
	plain := bulkElement{`"doc"`, operationOf(0), `{"b":"x"}`}
	longType := bulkElement{long, operationOf(0), `{"b":"x"}`}
	longOperation := bulkElement{`"doc"`, long, `{"b":"y"}`}
	longValue := bulkElement{`"doc"`, operationOf(0), `{"b":` + long + `}`}
	for _, tc := range []struct {
		name     string
		form     bulkForm
		elements []bulkElement
		refused  bulkElement
		entry    string
	}{
		{"the type of the second entry of a v1 body", bulkForms[1], []bulkElement{plain, longType}, longType, "bulk item 1: "},
		{"a value of the second entry of a v2 body", bulkForms[2], []bulkElement{plain, longValue}, longValue, "bulk item 1: "},
		{"an operation of the second entry of a v2 body", bulkForms[2], []bulkElement{plain, longOperation}, longOperation, "bulk item 1: "},
		{"the one type of a v2 body", bulkForms[2], []bulkElement{longType, longType}, longType, ""},
		{"the one type of a v2 body of one entry", bulkForms[2], []bulkElement{longType}, longType, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.entry + checkMessage(t, r, checkAlone(t, tc.refused))
			failure := ""
			if got := checkMessage(t, r, tc.form.parse(t, tc.elements)); got != want {
				failure = fmt.Sprintf("%s refuses the body with %q, want %q", tc.form.name, got, want)
			}
			reportFailure(t, "refusal/"+tc.name, failure)
		})
	}
}

func TestABulkBodyDecodesEachTypeItHoldsOnce(t *testing.T) {
	// the parser interns a short string
	name := strings.Repeat("doc", 100)
	typ, x, y := `"`+name+`"`, `{"b":"x"}`, `{"b":"y"}`
	for _, tc := range []struct {
		name     string
		form     bulkForm
		elements []bulkElement
	}{
		{"the operations of one v1 entry", bulkForms[1], []bulkElement{{typ, `"a"`, x}, {typ, `"b"`, x}}},
		{"the operations of one v2 entry", bulkForms[2], []bulkElement{{typ, `"a"`, x}, {typ, `"b"`, x}}},
		{"the entries of a v2 body", bulkForms[2], []bulkElement{{typ, `"a"`, x}, {typ, `"a"`, y}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := map[*byte]bool{}
			for _, e := range tc.form.parse(t, tc.elements).Entries {
				typ, ok := e.Type.Value().(string)
				if !ok || typ != name {
					t.Fatalf("resource type = %v, want %q", e.Type.Value(), name)
				}
				texts[unsafe.StringData(typ)] = true
			}
			failure := ""
			if len(texts) != 1 {
				failure = fmt.Sprintf("%d resources hold %d copies of the type, want 1", len(tc.elements), len(texts))
			}
			reportFailure(t, "type/"+tc.name, failure)
		})
	}
}

func TestABulkRequestHoldsTheMemoryOfItsDistinctAnswers(t *testing.T) {
	pips := `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://pip/g", "httpMethod": "GET"},
		{"tenantId": "a", "name": "subject.h", "pipType": "GENERAL", "url": "http://pip/h", "httpMethod": "GET"}`
	op := operationOf(0)
	set := func(typ, condition string) string {
		return conditionsSet(typ, typ, "DENY_UNLESS_PERMIT", "ALLOW", "", []string{condition})
	}
	doc := set("doc", "subject.g CONTAINS resource.b AND subject.h CONTAINS 'x'")
	user := set("user", "subject.g CONTAINS resource.b")
	third := set("third", "subject.h IS EMPTY")
	docX, userX := bulkElement{`"doc"`, op, `{"b":"x"}`}, bulkElement{`"user"`, op, `{"b":"x"}`}
	for _, tc := range []struct {
		name     string
		sets     []string
		elements []bulkElement
	}{
		{"two types that read one answer alike", []string{doc, user}, []bulkElement{docX, userX}},
		{"two types that read one answer alike, beside a type that reads another answer in another way",
			[]string{doc, user, third}, []bulkElement{docX, userX}},
		{"one element many times", []string{doc, user, third}, []bulkElement{docX, docX, docX, docX}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &bulkSources{answer: func(string, string) (int, string) { return http.StatusOK, `["x","y"]` }}
			r := bulkRegistry(t, src, 1, pips, tc.sets...)
			// docX reads every answer that the other elements read
			decideAs(t, r, src, checkAlone(t, docX))
			want := src.held(t)
			failure := ""
			got := decideAs(t, r, src, bulkForms[0].parse(t, tc.elements))
			for i, res := range got.results {
				if !res.Allowed {
					t.Errorf("element %d is denied (%s), want it allowed", i, res.Reason)
				}
			}
			if held := src.held(t); held != want {
				failure = fmt.Sprintf("the bulk request holds %d bytes of answers and records, want the %d bytes of the "+
					"element that reads them all", held, want)
			}
			reportFailure(t, "memory/"+tc.name, failure)
		})
	}
}

// The cache of calls keeps the text of an answer it cannot decode, so such an
// answer counts as its length.
func TestARequestWhoseSourceFailsHoldsNoRecord(t *testing.T) {
	const pip, scope = "subject.g CONTAINS 'x'", "subject.permissionScope.domain CONTAINS 'x'"
	for _, tc := range []struct {
		name, condition, extra string
		status                 int
		answer                 string
		held                   int
	}{
		{"a GENERAL PIP that answers 500", pip, "", http.StatusInternalServerError, `["x"]`, 0},
		{"a GENERAL PIP whose answer is cut short", pip, "", http.StatusOK, `["x"`, len(`["x"`)},
		{"a permission scope that answers 500", scope, iterateScope, http.StatusInternalServerError, bulkScope, 0},
		{"a permission scope whose answer is cut short", scope, iterateScope, http.StatusOK, `{"permissionScope": [`,
			len(`{"permissionScope": [`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &bulkSources{answer: func(string, string) (int, string) { return tc.status, tc.answer }}
			r := bulkRegistry(t, src, 1, bulkPIPs,
				conditionsSet("s", "doc", "DENY_UNLESS_PERMIT", "ALLOW", tc.extra, []string{tc.condition}))
			e := bulkElement{`"doc"`, operationOf(0), `{"b":"x"}`}
			for _, req := range []Request{checkAlone(t, e), bulkForms[0].parse(t, []bulkElement{e, e, e})} {
				got := decideAs(t, r, src, req)
				for i, res := range got.results {
					if res.Allowed || !strings.HasPrefix(res.Reason, ReasonUnknown) {
						t.Errorf("result %d of %d = %+v, want a denial for the failed source", i, req.Items(), res)
					}
				}
				if held := src.held(t); held != tc.held {
					t.Errorf("a request of %d items holds %d bytes after it, want %d", req.Items(), held, tc.held)
				}
			}
		})
	}
}

func TestARequestCanceledDuringACallHoldsNoMemory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &bulkSources{answer: func(string, string) (int, string) {
		cancel()
		return http.StatusOK, `["x","y"]`
	}}
	r := bulkRegistry(t, src, 1, bulkPIPs,
		conditionsSet("s", "doc", "DENY_UNLESS_PERMIT", "ALLOW", "", []string{"subject.g CONTAINS 'x'"}))
	e := bulkElement{`"doc"`, operationOf(0), `{"b":"x"}`}
	req := bulkForms[0].parse(t, []bulkElement{e, e})
	req.Subject = readDoc(t, "a", "", 0).Subject
	got, err := r.Decide(ctx, req)
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Decide = %+v, %v; want a denial or context.Canceled", got, err)
	}
	for i, res := range got {
		if res.Allowed {
			t.Errorf("element %d is allowed after the request was canceled, want it denied", i)
		}
	}
	if held := src.held(t); held != 0 {
		t.Errorf("the canceled request holds %d bytes after it, want 0", held)
	}
}
