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
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// inappSources answers the calls of the sources that inappPIPs declares and
// counts them by URI.
type inappSources struct {
	mu    sync.Mutex
	calls map[string]int
	// entitled is the body of the entitlements answer.
	entitled string
}

func (s *inappSources) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		n += c
	}
	return n
}

func (s *inappSources) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.calls[r.URL.RequestURI()]++
	s.mu.Unlock()
	status, body := http.StatusOK, `["x"]`
	switch {
	case r.URL.Path == "/bad":
		status, body = http.StatusInternalServerError, ""
	case strings.Contains(r.URL.Path, "permission-scope"):
		body = `{"permissionScope": [{"policies": [{"scopeItems": [{"key": "k", "values": [{"id": "v1"}]}]}]},
			{"policies": [{"scopeItems": [{"key": "k", "values": [{"id": "v2"}]}]}]}]}`
	case strings.Contains(r.URL.Path, "entitlements"):
		body = s.entitled
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)),
		Header: http.Header{}, Request: r}, nil
}

// inappPIPs declares one source of each [policyir.PIPType] a policy may name,
// two more GENERAL ones, and subject.bad, whose call fails.
const inappPIPs = `{"pips": [
	{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/g"},
	{"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/h"},
	{"tenantId": "t1", "name": "subject.bad", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/bad"},
	{"tenantId": "t1", "name": "subject.f", "pipType": "FILTERED", "url": "http://s/f/${resource.id}"},
	{"tenantId": "t1", "name": "subject.tok", "pipType": "TOKEN", "claim": "c"},
	{"tenantId": "t1", "name": "subject.hdr", "pipType": "HEADER", "header": "X-H"},
	{"tenantId": "t1", "name": "subject.map", "pipType": "MAPPING", "customMapping": {"subject.id": {"u1": ["p1", "p2"]}}},
	{"tenantId": "t1", "name": "subject.permissions", "pipType": "MAPPING",
		"customMapping": {"subject.id": {"u1": ["p1", "p2"]}}},
	{"tenantId": "t1", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://s"}]}`

// inappWork counts the expressions OPA evaluates: all of them, those that
// read a member of the input other than the type and the operation, and those
// that go over the passes of an iterate. A selection by the type and the
// operation alone is in the first count only.
type inappWork struct{ all, reads, passes int }

func (*inappWork) Enabled() bool               { return true }
func (*inappWork) Config() topdown.TraceConfig { return topdown.TraceConfig{} }

func (w *inappWork) TraceEvent(e topdown.Event) {
	x, ok := e.Node.(*ast.Expr)
	if !ok || e.Op != topdown.EvalOp && e.Op != topdown.RedoOp {
		return
	}
	w.all++
	reads, passes := false, false
	ast.WalkRefs(x, func(r ast.Ref) bool {
		if len(r) < 2 || !r[0].Equal(ast.InputRootDocument) {
			return false
		}
		passes = passes || r[1].Equal(strTerm(memberScopePasses))
		reads = reads || len(r) == 2 || !inappKeyOperand(r[2])
		return false
	})
	if reads {
		w.reads++
	}
	if passes {
		w.passes++
	}
}

func inappKeyOperand(t *ast.Term) bool {
	return t.Equal(strTerm("operation")) || t.Equal(strTerm("resourceType"))
}

// inappSeen is what a request made the agent answer and do.
type inappSeen struct {
	answers  []string
	calls    map[string]int
	prepared []map[string]string // the members of the input of each item, by member and operand
	inAllow  int                 // the calls before maybe is evaluated
	budget   int                 // the bytes left of the memory for the answers of sources
	statuses int                 // the statuses the module of a filter answers
	work     inappWork
}

// inappInput is the input in by member and operand. It leaves out the records
// of the type and the operation, which the selection of policies itself
// reads, and the mark that the items share the passes, which a module has or
// has not whatever the request.
func inappInput(in *Input) map[string]string {
	out := map[string]string{}
	in.Value().(ast.Object).Foreach(func(k, v *ast.Term) {
		member := string(k.Value.(ast.String))
		o, ok := v.Value.(ast.Object)
		switch {
		case member == memberSharedPasses:
		case !ok:
			out[member] = v.String()
		default:
			o.Foreach(func(operand, v *ast.Term) {
				if !inappKeyOperand(operand) {
					out[member+"["+operand.String()+"]"] = v.String()
				}
			})
		}
	})
	return out
}

// inappModule holds the modules of one policy set, ready to answer.
type inappModule struct {
	check, filter        *Module
	allow, maybe, status rego.PreparedEvalQuery
	shared               *rego.PreparedEvalQuery
}

func inappLoad(t *testing.T, sets []string) *inappModule {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",\n")+`]}`), []byte(inappPIPs))
	if err != nil {
		t.Fatalf("FromRegular: %v\n%s", err, strings.Join(sets, "\n"))
	}
	tree := exp.Trees["t1"]
	if tree == nil {
		t.Fatalf("no tree: %v\n%s", exp.Failed["t1"], strings.Join(sets, "\n"))
	}
	generated := func(m *Module, err error) *Module {
		if err != nil {
			t.Fatalf("Generate: %v\n%s", err, strings.Join(sets, "\n"))
		}
		return m
	}
	prepared := func(query, text string) rego.PreparedEvalQuery {
		q, err := rego.New(append([]func(*rego.Rego){rego.Query(query), rego.Module("gen.rego", text)},
			Builtins()...)...).PrepareForEval(context.Background())
		if err != nil {
			t.Fatalf("PrepareForEval(%s): %v", query, err)
		}
		return q
	}
	opt := agentOptions()
	m := &inappModule{check: generated(Generate(tree, table(t), opt)), filter: generated(GenerateFilter(tree, table(t), opt))}
	m.allow = prepared("data."+opt.Package+".allow", m.check.Text)
	m.maybe = prepared("data."+opt.Package+"_decision.maybe", m.check.DecisionText)
	m.status = prepared(FilterQuery(opt.Package), m.filter.Text)
	m.shared = prepareSharedPasses(t, m.check)
	return m
}

// inappRequest is a request for the items; a check asks for the first item
// alone, and a filter for the type and the operation of the first item.
type inappRequest struct {
	claims   string
	items    []Body
	entitled string // the entitlements answer, and "" for one with no entitlement
}

func inappItem(t *testing.T, operation, resource string) Body {
	t.Helper()
	return Body{Operation: operation, ResourceType: "doc", HasResource: true, Resource: mustDecode(t, resource)}
}

// The kinds of a request. A check and a bulk request share the module and the
// selection of reads, and a filter has its own module.
const (
	inappCheck  = "check"
	inappBulk   = "bulk"
	inappFilter = "filter"
)

var inappModes = []string{inappCheck, inappBulk, inappFilter}

// answer answers r in the steps of the agent: the reads are selected, the
// subject is resolved, the input is projected, and maybe is evaluated only
// for a denial.
func (m *inappModule) answer(t *testing.T, mode string, r inappRequest) inappSeen {
	t.Helper()
	mod, items := m.check, r.items
	switch mode {
	case inappCheck:
		items = items[:1]
	case inappFilter:
		mod, items = m.filter, []Body{{Operation: items[0].Operation, ResourceType: items[0].ResourceType}}
	}
	src := &inappSources{calls: map[string]int{}, entitled: cmp.Or(r.entitled, `{"entitlements": []}`)}
	ctx := regobuiltins.WithCalls((&regobuiltins.HTTP{Transport: src, Token: own}).Context(t.Context()))
	view := mod.ForBodies(items)
	req := Request{Tenant: "t1", Claims: mustDecode(t, r.claims).(*jsonvalue.Object),
		Headers: map[string]string{"x-h": "hh"}, Entitlements: "http://s"}
	SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
	view.ResolveSubject(&req)
	req.LoadScope = func() *Scope {
		s := view.ReadScope(ctx, &req)
		if mode == inappFilter {
			req.Scope = s
		}
		return s
	}
	var seen inappSeen
	eval := func(q rego.PreparedEvalQuery, in *Input) any {
		rs, err := q.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()), rego.EvalQueryTracer(&seen.work))
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		return rs[0].Expressions[0].Value
	}
	decide := func(in *Input) {
		seen.prepared = append(seen.prepared, inappInput(in))
		allowed := eval(m.allow, in)
		seen.inAllow = src.count()
		switch {
		case allowed == true:
			seen.answers = append(seen.answers, "allow")
		case eval(m.maybe, in) == true:
			seen.answers = append(seen.answers, fmt.Sprintf("unknown, sources %q", in.FailedSources()))
		default:
			seen.answers = append(seen.answers, "deny")
		}
	}
	project := func() (*Input, error) {
		req.Body = items[0]
		view.Resolve(req.Body, req.Values)
		return Project(view, req)
	}
	err := func() error {
		switch mode {
		case inappBulk:
			b, prepared, err := PrepareBulk(view, req, items)
			if err != nil {
				return err
			}
			if err := b.SharePasses(m.shared); err != nil {
				return err
			}
			for _, p := range prepared {
				in, err := p.Input()
				if err != nil {
					return err
				}
				decide(in)
			}
		case inappFilter:
			in, err := project()
			if err != nil {
				return err
			}
			seen.prepared = append(seen.prepared, inappInput(in))
			v := eval(m.status, in)
			for _, keys := range v.(map[string]any) {
				seen.statuses += len(keys.([]any))
			}
			st, err := ReadStatuses(v)
			if err != nil {
				return err
			}
			a, err := view.Filter(ctx, st, &req)
			if err != nil {
				return err
			}
			seen.answers = append(seen.answers, fmt.Sprintf("%+v", a))
		default:
			in, err := project()
			if err != nil {
				return err
			}
			decide(in)
		}
		return nil
	}()
	if err != nil {
		seen.answers = append(seen.answers, "error: "+err.Error())
	}
	seen.answers = append(seen.answers, fmt.Sprintf("failed %q, causes %q", regobuiltins.FailedPIPs(ctx), regobuiltins.FailureCauses(ctx)))
	seen.budget, _ = regobuiltins.RemainingAnswerBudget(ctx)
	seen.calls = src.calls
	return seen
}

// inappChanges names what differs from base, the request without the added
// policies, in one, the request with one of them, and what differs from one in
// three, with three of them. The answer, the calls, the input, and the memory
// have to stay as they are without the policy. The reads and the statuses have
// to be the same for one policy as for three, since one more set may change how
// the rules over the others are combined.
func inappChanges(base, one, three inappSeen) map[string]string {
	out := inappDiffer(base, one)
	for k, v := range inappDiffer(one, three) {
		out[k+" of three"] = v
	}
	if three.work.reads > one.work.reads {
		out["reads"] = fmt.Sprintf("%d with three added policies, want %d as with one", three.work.reads, one.work.reads)
	}
	if three.statuses > one.statuses {
		out["statuses"] = fmt.Sprintf("%d with three added policies, want %d as with one", three.statuses, one.statuses)
	}
	return out
}

// inappDiffer names what an added policy may not change and is not the same in
// got as in want.
func inappDiffer(want, got inappSeen) map[string]string {
	out := map[string]string{}
	if !slices.Equal(want.answers, got.answers) {
		out["answer"] = fmt.Sprintf("%.300q, want %.300q", got.answers, want.answers)
	}
	if !maps.Equal(want.calls, got.calls) {
		out["calls"] = fmt.Sprintf("%v, want %v", got.calls, want.calls)
	}
	var fields []string
	for i := range min(len(want.prepared), len(got.prepared)) {
		was, is := want.prepared[i], got.prepared[i]
		for _, k := range slices.Sorted(mapKeys(is)) {
			if w, ok := was[k]; !ok || w != is[k] {
				fields = append(fields, fmt.Sprintf("item %d: %s = %.120s, want %.120q", i, k, is[k], w))
			}
		}
		for _, k := range slices.Sorted(mapKeys(was)) {
			if _, ok := is[k]; !ok {
				fields = append(fields, fmt.Sprintf("item %d: no %s", i, k))
			}
		}
	}
	if len(want.prepared) != len(got.prepared) {
		fields = append(fields, fmt.Sprintf("%d inputs, want %d", len(got.prepared), len(want.prepared)))
	}
	if len(fields) > 0 {
		out["input"] = strings.Join(fields, "; ")
	}
	if want.budget != got.budget {
		out["memory"] = fmt.Sprintf("%d bytes left, want %d", got.budget, want.budget)
	}
	return out
}

func inappCompare(t *testing.T, base, one, three []string, r inappRequest) map[string]string {
	t.Helper()
	b, o, th := inappLoad(t, base), inappLoad(t, one), inappLoad(t, three)
	out := map[string]string{}
	for _, mode := range inappModes {
		for k, v := range inappChanges(b.answer(t, mode, r), o.answer(t, mode, r), th.answer(t, mode, r)) {
			out[mode+" | "+k] = v
		}
	}
	return out
}

const inappDoc = "resourceType == 'doc'"

const (
	inappDO  = string(policyir.AlgorithmDenyOverrides)
	inappPO  = string(policyir.AlgorithmPermitOverrides)
	inappDUP = string(policyir.AlgorithmDenyUnlessPermit)
	inappPUD = string(policyir.AlgorithmPermitUnlessDeny)
)

func inappSet(id, target, alg string, policies ...string) string {
	return fmt.Sprintf(`{"policySetId": %q, "name": %[1]q, "status": "ACTIVE", "tenantId": "t1", "target": %s,
		"combiningAlgorithm": %q, "policies": [%s]}`, id, genJSON(target), alg, strings.Join(policies, ", "))
}

func inappNested(set string, sets ...string) string {
	return strings.Replace(set, `"policies"`, `"policySets": [`+strings.Join(sets, ", ")+`], "policies"`, 1)
}

func inappIterate(set string) string {
	return strings.Replace(set, `"policies"`,
		`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}, "policies"`, 1)
}

func inappPolicy(id, target, alg string, rules ...string) string {
	return fmt.Sprintf(`{"policyId": %q, "tenantId": "t1", "target": %s, "combiningAlgorithm": %q, "rules": [%s]}`,
		id, genJSON(target), alg, strings.Join(rules, ", "))
}

func inappRule(id, target, condition, effect string) string {
	return fmt.Sprintf(`{"ruleId": %q, "tenantId": "t1", "target": %s, "condition": %s, "effect": %q}`,
		id, genJSON(target), genJSON(condition), effect)
}

const inappClaims = `{"sub": "u1", "c": "t", "preferred_username": "n", "realm_access": {"roles": ["r1"]}}`

// inappRequests are a bulk request over two operations and one over a single
// operation, which alone a target such as operation != 'read' excludes.
func inappRequests(t *testing.T) []inappRequest {
	t.Helper()
	const (
		full   = `{"id": "i", "a": "x", "b": "y", "n": {"b": "y"}, "l": [{"b": "y"}]}`
		absent = `{"id": "j", "a": "n", "b": "y"}`
		lists  = `{"id": "k", "a": ["x"], "b": ["y", "x"]}`
	)
	return []inappRequest{
		{claims: inappClaims, items: []Body{inappItem(t, "read", full), inappItem(t, "write", absent), inappItem(t, "read", lists)}},
		{claims: inappClaims, items: []Body{inappItem(t, "read", full), inappItem(t, "read", absent), inappItem(t, "read", lists)}},
	}
}

// inappExclusion is a target over the type or the operation that is false for
// every item of the request.
type inappExclusion struct {
	target      string
	byOperation bool
	request     inappRequest
}

// inappExclusions returns one exclusion for each operator over the type and
// over the operation. A target counts as false where a policy under it that
// always permits denies every item and the filter.
func inappExclusions(t *testing.T) []inappExclusion {
	t.Helper()
	rights := []string{"", "'zzz'", "'doc', 'read', 'write'", "'doc'", "'read'", "zz*", "*"}
	excludes := func(target string, r inappRequest) bool {
		m := inappLoad(t, []string{inappSet("s1", target, inappDO,
			inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "true", "ALLOW")))})
		var answers []string
		for _, mode := range inappModes {
			answers = append(answers, m.answer(t, mode, r).answers...)
		}
		return !slices.ContainsFunc(answers, func(a string) bool {
			return a != "deny" && !strings.HasPrefix(a, "{Result:DENY") && a != `failed [], causes []`
		})
	}
	var out []inappExclusion
	var none []string
	for _, key := range []string{"resourceType", "operation"} {
		for _, op := range policyir.Operators() {
			found := false
			for _, r := range inappRequests(t) {
				for _, right := range rights {
					target := strings.TrimSpace(key + " " + operatorSpelling(op) + " " + right)
					pattern := op == policyir.OpMatch || op == policyir.OpNotMatch
					if found || op.Unary() != (right == "") || pattern != strings.HasSuffix(right, "*") ||
						!inappParses(target) || !excludes(target, r) {
						continue
					}
					out, found = append(out, inappExclusion{target, key == "operation", r}), true
				}
			}
			if !found {
				none = append(none, key+" "+operatorSpelling(op))
			}
		}
	}
	// the type and the operation of a request are never null or empty
	want := []string{"resourceType IS NOT NULL", "resourceType IS NOT EMPTY", "operation IS NOT NULL", "operation IS NOT EMPTY"}
	if !slices.Equal(none, want) {
		t.Fatalf("operators no right operand of which excludes the request = %q, want %q: add a right operand", none, want)
	}
	return out
}

func inappParses(condition string) bool {
	_, err := policyir.ParseCondition(condition, policyir.PlaceRuleCondition, "")
	return err == nil
}

// inappOperands spells an operand of each kind that reads the request, the
// subject, or a source, and "" for a kind of a literal.
var inappOperands = map[spectables.Kind]string{
	spectables.KindOperation: "operation", spectables.KindResourceType: "resourceType",
	spectables.KindResource: "resource", spectables.KindResPath: "resource.b", spectables.KindResNested: "resource.n.b",
	spectables.KindResJSONPath: "resource.l[*].b",
	spectables.KindSubjID:      "subject.id", spectables.KindSubjName: "subject.name", spectables.KindSubjType: "subject.type",
	spectables.KindSubjServiceAccount: "subject.serviceAccount", spectables.KindSubjRoles: "subject.roles",
	spectables.KindSubjScopes: "subject.scopes", spectables.KindSubjPermissions: "subject.permissions",
	spectables.KindSubjPermissionScope: "subject.permissionScope.k", spectables.KindSubjIsM2M: "subject.isM2M",
	spectables.KindPIPToken: "subject.tok", spectables.KindPIPHeader: "subject.hdr", spectables.KindPIPGeneral: "subject.g",
	spectables.KindPIPFiltered: "subject.f", spectables.KindPIPMapping: "subject.map",
	spectables.KindEntitled: "subject.entitledResources.of('doc').as('owner')",
	spectables.KindLitStr:   "", spectables.KindLitNum: "", spectables.KindLitBool: "", spectables.KindNull: "",
	spectables.KindListStr1: "", spectables.KindListStrN: "", spectables.KindListNum1: "", spectables.KindListNumN: "",
	spectables.KindPattern: "",
}

// inappReads returns a condition for each kind of operand and each operator
// its grammar admits, and the decisions for another operation.
func inappReads(t *testing.T) []string {
	t.Helper()
	out := []string{"subject.isM2M", "subject allowed 'other' on resource", "subject denied 'other' on resource"}
	for _, kind := range spectables.Kinds {
		left, ok := inappOperands[kind]
		if !ok {
			t.Fatalf("no operand of kind %s: add it to inappOperands", kind)
		}
		if left == "" || kind == spectables.KindSubjIsM2M {
			continue
		}
		for _, op := range policyir.Operators() {
			rights := []string{"'x'", "'x', 'y'", "resource.a", "x*", "5"}
			if op.Unary() {
				rights = []string{""}
			}
			for _, right := range rights {
				if c := strings.TrimSpace(left + " " + operatorSpelling(op) + " " + right); inappParses(c) {
					out = append(out, c)
				}
			}
		}
	}
	return out
}

// inappAdded holds the parts to add to a base: rules of its first policy,
// policies and nested sets of its first set, and sets before and after its
// own.
type inappAdded struct{ rules, policies, nested, before, after []string }

func (a inappAdded) with(b inappAdded) inappAdded {
	return inappAdded{append(a.rules, b.rules...), append(a.policies, b.policies...), append(a.nested, b.nested...),
		append(a.before, b.before...), append(a.after, b.after...)}
}

// The groups of inappWays.
const (
	inappAlone         = "a target of its own"
	inappAndOr         = "a target with AND or OR"
	inappIterateTarget = "the target of an iterate"
	inappEachPolicy    = "the target of each policy of a set"
)

// inappWays are the places of a target e that excludes the request, each with
// the condition r where only the excluded part reads it. A part whose own
// decision without an applicable child is a permit or a denial, such as a
// policy with DENY_UNLESS_PERMIT, applies to the request although its rules
// do not, so a way puts e above every such part it adds.
//
// group merges the ways that inappKnown does not tell apart.
var inappWays = []struct {
	name, group string
	build       func(id, e, r, alg string) inappAdded
}{
	{"the target of a set", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "DENY")))}}
	}},
	{"the target of a set over a policy target", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e, alg, inappPolicy("p"+id, r, alg, inappRule("r"+id, "true", "true", "ALLOW")))}}
	}},
	{"the target of a set over a nested set", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappNested(inappSet(id, e, alg),
			inappSet(id+"n", r, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW"))))}}
	}},
	{"the target of a set before the others", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{before: []string{inappSet(id, e, alg, inappPolicy("p"+id, r, alg, inappRule("r"+id, "true", "true", "ALLOW")))}}
	}},
	{"the target of a nested set", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{nested: []string{inappSet(id, e, alg, inappPolicy("p"+id, r, alg, inappRule("r"+id, "true", "true", "ALLOW")))}}
	}},
	{"the target of each policy of a set", inappEachPolicy, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, r, inappDO, inappPolicy("p"+id, e, alg, inappRule("r"+id, r, "true", "ALLOW")))}}
	}},
	{"the target of a policy", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{policies: []string{inappPolicy("p"+id, e, alg, inappRule("r"+id, "true", r, "DENY"))}}
	}},
	{"the target of a rule", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{rules: []string{inappRule("r"+id, e, r, "DENY")}}
	}},
	{"an AND, first", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e+" AND "+r, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"an AND, last", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, r+" AND "+e, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"an OR, first", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e+" OR resourceType == 'zzz' AND "+r, alg,
			inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"an OR, last", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, "resourceType == 'zzz' AND "+r+" OR "+e, alg,
			inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"the target of an iterate", inappIterateTarget, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappIterate(inappSet(id, e, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW"))))}}
	}},
}

// inappBases are the policies that apply to the request, each with the
// condition r that the added policy reads too.
var inappBases = []struct {
	name string
	// iterates is set where the first set is an iterate, which holds no
	// nested set.
	iterates bool
	build    func(r string, a inappAdded) []string
}{
	{"r under a false target", false, func(r string, a inappAdded) []string {
		return inappBase(a, inappDoc, inappDO, "true", inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW"),
			inappSet("s2", inappDoc, inappDO, inappPolicy("p2", "resource.a == 'q'", inappDUP, inappRule("r2", "true", r, "ALLOW"))))
	}},
	{"r decides", false, func(r string, a inappAdded) []string {
		return inappBase(a, "true", inappDO, "true", inappDUP, inappRule("r1", "true", r, "ALLOW"))
	}},
	{"a failed source", false, func(r string, a inappAdded) []string {
		return inappBase(a, "true", inappDO, "subject.bad == 'x'", inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW"),
			inappSet("s2", "true", inappDO, inappPolicy("p2", r, inappDUP, inappRule("r2", "true", "resource.a == 'x'", "ALLOW"))))
	}},
	{"an iterate", true, func(r string, a inappAdded) []string {
		sets := inappBase(inappAdded{rules: a.rules, policies: a.policies}, "true", inappDO, "true", inappDUP,
			inappRule("r1", "true", "subject.permissionScope.k == resource.a", "ALLOW"))
		return slices.Concat(a.before, []string{inappIterate(sets[0])}, a.after)
	}},
	{"a denial", false, func(r string, a inappAdded) []string {
		return inappBase(a, "true", inappPO, "resource.a == 'x'", inappPUD, inappRule("r1", "true", r, "DENY"))
	}},
}

func inappBase(a inappAdded, target, alg, policyTarget, policyAlg, rule string, others ...string) []string {
	policy := inappPolicy("p1", policyTarget, policyAlg, append([]string{rule}, a.rules...)...)
	set := inappSet("s1", target, alg, append([]string{policy}, a.policies...)...)
	if len(a.nested) > 0 {
		set = inappNested(set, a.nested...)
	}
	return slices.Concat(a.before, []string{set}, others, a.after)
}

// inappKnown lists the changes an inapplicable policy makes today, by the
// request, what changes, and the place of the excluding target.
var inappKnown = map[string]string{
	"check | input | a target of its own":                    "the fields of an operand two policies compare come from the comparisons of both",
	"check | input | a target with AND or OR":                "the fields of an operand two policies compare come from the comparisons of both",
	"check | input | the target of each policy of a set":     "the target of the set is read although no policy under it applies",
	"bulk | input | a target of its own":                     "the fields of an operand two policies compare come from the comparisons of both",
	"bulk | input | a target with AND or OR":                 "the fields of an operand two policies compare come from the comparisons of both",
	"bulk | input | the target of each policy of a set":      "the target of the set is read although no policy under it applies",
	"bulk | calls of three | a target with AND or OR":        "the rule over the other operands of the target calls the source before the test of the type",
	"bulk | memory of three | a target with AND or OR":       "the call takes memory for its answer",
	"bulk | reads | a target with AND or OR":                 "the rule over the other operands of the target is evaluated before the test of the type",
	"check | reads | the target of each policy of a set":     "the target of the set is evaluated although no policy under it applies",
	"bulk | reads | the target of each policy of a set":      "the target of the set is evaluated although no policy under it applies",
	"filter | answer | the target of each policy of a set":   "the source in the target of the set is prepared, and its missing ${resource.id} counts as a failure",
	"filter | input | a target of its own":                   "the fields of an operand two policies compare come from the comparisons of both",
	"filter | input | a target with AND or OR":               "the fields of an operand two policies compare come from the comparisons of both",
	"filter | input | the target of an iterate":              "the fields of a value of a pass come from the comparisons of every iterate",
	"filter | input | the target of each policy of a set":    "the target of the set is read although no policy under it applies",
	"filter | memory | a target of its own":                  "the fields of a value of a pass come from the comparisons of both policies",
	"filter | memory | the target of an iterate":             "the fields of a value of a pass come from the comparisons of every iterate",
	"filter | reads | a target of its own":                   "the state of each excluded part of an iterate is evaluated once per pass",
	"filter | reads | a target with AND or OR":               "the status of the excluded set is evaluated",
	"filter | reads | the target of an iterate":              "the status of the excluded iterate tests the passes before the type",
	"filter | reads | the target of each policy of a set":    "the status of each excluded policy is evaluated",
	"filter | statuses | a target with AND or OR":            "the filter answers a status for the excluded set",
	"filter | statuses | the target of each policy of a set": "the filter answers a status for each excluded policy",
}

// inappExample is a case that shows a change: the policies of the base, the
// added ones, and what changed.
type inappExample struct {
	policies, change string
	cases            int
}

// The cases are drawn with a fixed seed from the places of the excluding
// target, the policies that apply, and, for the added policy, the operators
// of the exclusion and the kinds of operands it reads. A failure prints the
// shortest policies that show it.
func TestAPolicyTheTypeOrTheOperationExcludesLeavesARequestUnchanged(t *testing.T) {
	const rounds, workers = 10, 8
	type example struct {
		group      string
		base       []string
		one, three []string
		request    inappRequest
	}
	exclusions, reads := inappExclusions(t), inappReads(t)
	algorithms := []string{inappDO, inappPO, inappDUP, inappPUD}
	rnd := rand.New(rand.NewPCG(1, 2))
	var cases []example
	for range rounds {
		for _, way := range inappWays {
			for _, base := range inappBases {
				if base.iterates && len(way.build("s", "", "", "").nested) > 0 {
					continue
				}
				e, r := exclusions[rnd.IntN(len(exclusions))], reads[rnd.IntN(len(reads))]
				if e.byOperation && strings.Contains(r, "'other'") {
					// the decision for another operation reads the policies of
					// that operation, which e may not exclude
					e = exclusions[0]
				}
				alg := algorithms[rnd.IntN(len(algorithms))]
				add := func(id string) inappAdded { return way.build(id, e.target, r, alg) }
				cases = append(cases, example{way.group, base.build(r, inappAdded{}), base.build(r, add("s8")),
					base.build(r, add("s7").with(add("s8")).with(add("s9"))), e.request})
			}
		}
	}
	var mu sync.Mutex
	found := map[string]inappExample{}
	t.Run("cases", func(t *testing.T) {
		for w := range workers {
			t.Run(fmt.Sprint(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(cases); i += workers {
					c := cases[i]
					for change, detail := range inappCompare(t, c.base, c.one, c.three, c.request) {
						key := change + " | " + c.group
						text := "without:\n" + strings.Join(c.base, "\n") + "\nwith:\n" + strings.Join(c.one, "\n")
						mu.Lock()
						was, ok := found[key]
						if !ok || len(text) < len(was.policies) || len(text) == len(was.policies) && text < was.policies {
							was.policies, was.change = text, detail
						}
						was.cases++
						found[key] = was
						mu.Unlock()
					}
				}
			})
		}
	})
	t.Logf("%d cases of %d exclusions and %d conditions", len(cases), len(exclusions), len(reads))
	seen := map[string][]string{}
	for key, e := range found {
		seen[key] = []string{fmt.Sprintf("%d cases, such as %s", e.cases, e.change), e.policies}
	}
	checkKnown(t, "inappKnown", inappKnown, seen)
}

// inappMany returns n sets that build builds, each with an id of its own.
func inappMany(n int, build func(id string) string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = build(fmt.Sprintf("m%d", i))
	}
	return out
}

// inappAllow returns a set of one policy that allows where condition holds.
func inappAllow(id, target, condition string) string {
	return inappSet(id, target, inappDO, inappPolicy("p"+id, "true", inappDUP, inappRule("r"+id, "true", condition, "ALLOW")))
}

// inappBeside returns a set that allows and, under the target
// resource.a == 'q', a policy with the condition: the module compares its
// operands, and no request with another value of resource.a reads them.
func inappBeside(condition string) []string {
	return []string{inappAllow("s1", inappDoc, "resource.a == 'x'"),
		inappSet("s2", inappDoc, inappDO, inappPolicy("p2", "resource.a == 'q'", inappDUP, inappRule("r2", "true", condition, "ALLOW")))}
}

// inappReportedKnown lists what the rows of
// TestAnExcludedSetLeavesARequestUnchanged change today, by the row, the
// request, and what changes.
var inappReportedKnown = map[string]string{
	"the type on a policy, a source in the target of its set | check | calls":            "the target of the set calls the source",
	"the type on a policy, a source in the target of its set | check | memory":           "the call takes memory for its answer",
	"the type on a policy, a source in the target of its set | bulk | calls":             "the target of the set calls the source",
	"the type on a policy, a source in the target of its set | bulk | memory":            "the call takes memory for its answer",
	"the type on a policy, a source in the target of its set | filter | statuses":        "the filter answers a status for the set and the policy",
	"a list of types on a policy, a source in the target of its set | check | calls":     "the target of the set calls the source",
	"a list of types on a policy, a source in the target of its set | check | memory":    "the call takes memory for its answer",
	"a list of types on a policy, a source in the target of its set | bulk | calls":      "the target of the set calls the source",
	"a list of types on a policy, a source in the target of its set | bulk | memory":     "the call takes memory for its answer",
	"a list of types on a policy, a source in the target of its set | filter | statuses": "the filter answers a status for the set and the policy",
	"a target that never holds on an iterate | check | calls":                            "the scope is called for a set the generator leaves out",
	"a target that never holds on an iterate | check | input":                            "the passes are prepared for a set the generator leaves out",
	"a target that never holds on an iterate | check | memory":                           "the call takes memory for its answer",
	"a target that never holds on an iterate | bulk | calls":                             "the scope is called for a set the generator leaves out",
	"a target that never holds on an iterate | bulk | input":                             "the passes are prepared for a set the generator leaves out",
	"a target that never holds on an iterate | bulk | memory":                            "the call takes memory for its answer",
	"a target that never holds on an iterate | filter | calls":                           "the scope is called for a set the generator leaves out",
	"a target that never holds on an iterate | filter | input":                           "the passes are prepared for a set the generator leaves out",
	"a target that never holds on an iterate | filter | memory":                          "the call takes memory for its answer",
	"a target that never holds on a set, a source in its rule | check | input":           "the source is prepared for a set the generator leaves out",
	"a target that never holds on a set, a source in its rule | bulk | input":            "the source is prepared for a set the generator leaves out",
	"a target that never holds on a set, a source in its rule | filter | input":          "the source is prepared for a set the generator leaves out",
	"a target that never holds on a policy, a source in its rule | check | input":        "the source is prepared for a policy the generator leaves out",
	"a target that never holds on a policy, a source in its rule | bulk | input":         "the source is prepared for a policy the generator leaves out",
	"a target that never holds on a policy, a source in its rule | filter | input":       "the source is prepared for a policy the generator leaves out",
	"a target that never holds on a policy, a source in its rule | filter | statuses":    "the filter answers a status for each policy the generator leaves out",
	"the type, a subset the decision does not depend on | check | input":                 "the index of the subset is built for a comparison no rule makes",
	"the type, a subset the decision does not depend on | bulk | input":                  "the index of the subset is built for a comparison no rule makes",
	"the type, a list the decision does not depend on | check | input":                   "the key is built for a comparison no rule makes",
	"the type, a list the decision does not depend on | bulk | input":                    "the key is built for a comparison no rule makes",
	"the type beside two attributes, a source in the rule | check | calls":               "the rule of the policy calls the source before the target tests the type",
	"the type beside two attributes, a source in the rule | check | memory":              "the call takes memory for its answer",
	"the type beside two attributes, a source in the rule | bulk | calls":                "the rule of the policy calls the source before the target tests the type",
	"the type beside two attributes, a source in the rule | bulk | memory":               "the call takes memory for its answer",
	"the type beside two attributes, a source in the rule | filter | statuses":           "the filter answers a status for the set",
	"the operation beside two attributes, a source in the rule | check | calls":          "the rule of the policy calls the source before the target tests the operation",
	"the operation beside two attributes, a source in the rule | check | memory":         "the call takes memory for its answer",
	"the operation beside two attributes, a source in the rule | bulk | calls":           "the rule of the policy calls the source before the target tests the operation",
	"the operation beside two attributes, a source in the rule | bulk | memory":          "the call takes memory for its answer",
	"the operation beside two attributes, a source in the rule | filter | statuses":      "the filter answers a status for the set",
	"the type beside an attribute | filter | statuses":                                   "the filter answers a status for the set",
	"an access check over an attribute, beside a pattern with an error | check | answer": "the attribute is read for a policy the generator replaces by a denial",
	"an access check over an attribute, beside a pattern with an error | check | calls":  "the attribute fails the request before the scope is read",
	"an access check over an attribute, beside a pattern with an error | check | input":  "the attribute fails the request before an input is ready",
	"an access check over an attribute, beside a pattern with an error | check | memory": "the attribute fails the request before the scope is read",
	"an access check over an attribute, beside a pattern with an error | bulk | answer":  "the attribute is read for a policy the generator replaces by a denial",
	"an access check over an attribute, beside a pattern with an error | bulk | calls":   "the attribute fails the request before the scope is read",
	"an access check over an attribute, beside a pattern with an error | bulk | input":   "the attribute fails the request before an input is ready",
	"an access check over an attribute, beside a pattern with an error | bulk | memory":  "the attribute fails the request before the scope is read",
}

func TestAnExcludedSetLeavesARequestUnchanged(t *testing.T) {
	const never = "subject.permissionScope.k CONTAINS 'x'"
	onPolicy := func(id, target, policyTarget string) string {
		return inappSet(id, target, inappDO,
			inappPolicy("p"+id, policyTarget, inappPUD, inappRule("r"+id, "resource.b == resource.c", "true", "DENY")))
	}
	decides := func(alg, condition string) []string {
		return []string{inappSet("s1", inappDoc, inappDUP, inappPolicy("p1", "true", alg, inappRule("r1", "true", condition, "ALLOW")))}
	}
	// beside returns base with n of the sets that added builds.
	beside := func(base []string, added func(id string) string) func(n int) []string {
		return func(n int) []string { return slices.Concat(base, inappMany(n, added)) }
	}
	a, g, eu := inappBeside("true")[:1], inappBeside("subject.g CONTAINS 'x'"), inappBeside("subject.g == 'eu'")
	long := `["` + strings.Repeat(`0", "`, 10000) + `0"]` // one element over the limit of a value of the resource
	seen := map[string][]string{}
	for _, tc := range []struct {
		name string
		b    string // the value of resource.b
		sets func(n int) []string
	}{
		{"the type on a set, a source in the target of its policy", `"y"`, beside(g, func(id string) string {
			return onPolicy(id, "resourceType == 'zzz'", "subject.g CONTAINS 'x'")
		})},
		{"the type on a policy, a source in the target of its set", `"y"`, beside(g, func(id string) string {
			return onPolicy(id, "subject.g CONTAINS 'x'", "resourceType == 'zzz'")
		})},
		{"a list of types on a policy, a source in the target of its set", `"y"`, beside(g, func(id string) string {
			return onPolicy(id, "subject.g CONTAINS 'x'", "resourceType IN 'zzz', 'yyy'")
		})},
		{"a list of types on a set, a source in a nested set", `"y"`, beside(g, func(id string) string {
			return inappNested(inappSet(id, "resourceType IN 'zzz', 'yyy'", inappDO), onPolicy(id+"n", "subject.g CONTAINS 'x'", "true"))
		})},
		{"the type on an iterate", `"y"`, beside(g, func(id string) string {
			return inappIterate(inappAllow(id, "resourceType == 'zzz'", "resource.b == 'y'"))
		})},
		{"a target that never holds on an iterate", `"y"`, beside(g, func(id string) string {
			return inappIterate(inappAllow(id, never, "resource.b == 'y'"))
		})},
		{"a target that never holds on a set, a source in its rule", `"y"`, beside(a, func(id string) string {
			return inappAllow(id, never, "subject.g == 'x'")
		})},
		{"a target that never holds on a policy, a source in its rule", `"y"`, beside(a, func(id string) string {
			return inappSet(id, "true", inappDO, inappPolicy("p"+id, never, inappDUP, inappRule("r"+id, "true", "subject.g == 'x'", "ALLOW")))
		})},
		{"the type, a subset the decision does not depend on", `"y"`, beside(decides(inappPUD, "subject.permissions IS SUBSET resource.a"), func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "subject.permissions IS SUBSET resource.a")
		})},
		{"the type, a list the decision does not depend on", `"y"`, beside(decides(inappPUD, "resource.a IN 'R', 'p1'"), func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "resource.a IN 'R', 'p1'")
		})},
		{"the type, a subset the decision depends on", `"y"`, beside(decides(inappDUP, "subject.permissions IS SUBSET resource.a"), func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "subject.permissions IS SUBSET resource.a")
		})},
		{"the type beside two attributes, a source in the rule", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "resourceType == 'zzz' AND resource.b == resource.c", "subject.g != 'us'")
		})},
		{"the operation beside two attributes, a source in the rule", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "operation == 'pay' AND resource.b == resource.c", "subject.g != 'us'")
		})},
		{"the type beside an attribute", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "resourceType == 'zzz' AND resource.b == 'x'", "resource.b == 'y'")
		})},
		{"the type alone", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "resource.b == 'y'")
		})},
		// The pattern does not compile, so the policy denies whatever its
		// target, and 'write' alone reads resource.b.
		{"an access check over an attribute, beside a pattern with an error", long, func(n int) []string {
			target := "true"
			if n > 0 {
				target = "subject allowed 'write' on resource"
			}
			return []string{inappAllow("s1", "operation == 'write'", "resource.b == 'z'"),
				inappIterate(inappSet("s2", "true", inappDO,
					inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "subject.permissionScope.k == resource.a", "ALLOW")),
					inappPolicy("p2", target, inappDUP, inappRule("r2", "true", railBadPattern, "ALLOW"))))}
		}},
	} {
		changes := map[string]string{}
		for _, a := range []string{"x", "n"} {
			items := []Body{inappItem(t, "read", `{"id": "i", "a": "`+a+`", "b": `+tc.b+`, "c": "z"}`),
				inappItem(t, "read", `{"id": "j", "a": "n", "b": "y", "c": "z"}`)}
			maps.Copy(changes, inappCompare(t, tc.sets(0), tc.sets(1), tc.sets(3), inappRequest{claims: inappClaims, items: items}))
		}
		for _, k := range slices.Sorted(mapKeys(changes)) {
			seen[tc.name+" | "+k] = []string{changes[k]}
		}
	}
	checkKnown(t, "inappReportedKnown", inappReportedKnown, seen)
}

// inappGrowthKnown lists the rows of
// TestPoliciesThatDoNotApplyAddNoEvaluatedExpressions that fail today, by the
// row and the request.
var inappGrowthKnown = map[string]string{
	"sets of other types over a source | check":                            "a denial goes through the targets of the sets before its own, whatever their type",
	"sets of other types over a source | bulk":                             "a denial goes through the targets of the sets before its own, whatever their type",
	"iterates with a false target of nine branches | check":                "the rule of the iterate goes over the passes before its target",
	"iterates with a false target of nine branches | bulk":                 "the rule of the iterate goes over the passes before its target",
	"iterates with a false target of nine branches | filter":               "the rules of the filter go over the passes before the target of the iterate",
	"iterates with a false target of one attribute | filter":               "the rules of the filter go over the passes before the target of the iterate",
	"iterates with a false target over the subject | filter":               "the rules of the filter go over the passes before the target of the iterate",
	"policies of other types in an iterate | filter":                       "the target of each policy is tested in every pass",
	"policies with a false target of one attribute in an iterate | filter": "the target of each policy is tested in every pass",
	"policies with a false target over the subject in an iterate | filter": "the target of each policy is tested in every pass",
}

// The rows over an iterate count only the expressions that go over its
// passes, since a target over an attribute or the subject has to be tested
// once.
func TestPoliciesThatDoNotApplyAddNoEvaluatedExpressions(t *testing.T) {
	const n = 20
	all := func(w inappWork) int { return w.all }
	passes := func(w inappWork) int { return w.passes }
	const ofPass = "subject.permissionScope.k == resource.b"
	// denied returns n sets of other types and one of the request's type that
	// denies, whose policies have the target.
	denied := func(target string) func(n int) []string {
		return func(n int) []string {
			set := func(id, typ, condition string) string {
				return inappSet(id, "resourceType == '"+typ+"'", inappDO,
					inappPolicy("p"+id, target, inappDUP, inappRule("r"+id, "true", condition, "ALLOW")))
			}
			return append(inappMany(n, func(id string) string { return set(id, "t"+id, "true") }), set("s1", "doc", "resource.a == 'q'"))
		}
	}
	applies := inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "subject.permissionScope.k == resource.a", "ALLOW"))
	iterates := func(target string) func(n int) []string {
		return func(n int) []string {
			return append(inappMany(n, func(id string) string { return inappIterate(inappAllow(id, target, ofPass)) }),
				inappIterate(inappSet("s1", inappDoc, inappDO, applies)))
		}
	}
	policies := func(target string) func(n int) []string {
		return func(n int) []string {
			return []string{inappIterate(inappSet("s1", inappDoc, inappDO, append(inappMany(n, func(id string) string {
				return inappPolicy(id, target, inappDUP, inappRule("r"+id, "true", ofPass, "ALLOW"))
			}), applies)...))}
		}
	}
	branches := make([]string, 9)
	for i := range branches {
		branches[i] = fmt.Sprintf("resource.b == 'k%d'", i)
	}
	seen := map[string][]string{}
	for _, tc := range []struct {
		name  string
		count func(inappWork) int
		sets  func(n int) []string
	}{
		{"sets of other types over a source", all, denied("subject.g == 'x'")},
		{"sets of other types over a failed source", all, denied("subject.bad == 'x'")},
		{"sets of other types over an attribute", all, denied("resource.b == 'y'")},
		{"iterates of other types", passes, iterates("resourceType == 'zzz'")},
		{"iterates with a false target of nine branches", passes, iterates(strings.Join(branches, " OR "))},
		{"iterates with a false target of one attribute", passes, iterates("resource.b == 'k0'")},
		{"iterates with a false target over the subject", passes, iterates("subject.id != 'u1'")},
		{"policies of other types in an iterate", passes, policies("resourceType == 'zzz'")},
		{"policies with a false target of one attribute in an iterate", passes, policies("resource.b == 'k0'")},
		{"policies with a false target over the subject in an iterate", passes, policies("subject.id != 'u1'")},
	} {
		one, two := inappLoad(t, tc.sets(n)), inappLoad(t, tc.sets(2*n))
		r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"id": "i", "a": "n", "b": "y"}`),
			inappItem(t, "read", `{"id": "j", "a": "n", "b": "y"}`)}}
		for _, mode := range inappModes {
			want, got := tc.count(one.answer(t, mode, r).work), tc.count(two.answer(t, mode, r).work)
			if want == 0 {
				t.Errorf("%s | %s: no expression counted", tc.name, mode)
			}
			if got > want {
				seen[tc.name+" | "+mode] = []string{fmt.Sprintf("%d expressions with %d of them, want %d as with %d", got, 2*n, want, n)}
			}
		}
	}
	checkKnown(t, "inappGrowthKnown", inappGrowthKnown, seen)
}

func TestAPolicyForAServiceAppliesByTheTokenAndTheOperation(t *testing.T) {
	const user, service = inappClaims, `{"sub": "u1", "level": "m2m"}`
	for _, tc := range []struct{ target, claims, want string }{
		{"subject.isM2M", user, "deny"},
		{"subject.isM2M", service, "allow"},
		{"subject.isM2M OR operation == 'read'", user, "allow"},
		{"subject.isM2M OR operation == 'write'", user, "deny"},
		{"subject.isM2M OR operation == 'write'", service, "allow"},
	} {
		m := inappLoad(t, []string{inappAllow("s1", tc.target, "resource.a == 'x'")})
		r := inappRequest{claims: tc.claims, items: []Body{inappItem(t, "read", `{"a": "x"}`)}}
		if got := m.answer(t, inappCheck, r).answers[0]; got != tc.want {
			t.Errorf("check of read under %s with the claims %s = %s, want %s", tc.target, tc.claims, got, tc.want)
		}
	}
}

// The ids are 16 spellings of the number 0, which the index of IS SUBSET
// refuses and CONTAINS compares as texts.
func TestAnIndexRefusedForOneItemOfABulkRequestDecidesNoOtherItem(t *testing.T) {
	const entitled = "subject.entitledResources.of('doc').as('owner')"
	ids := make([]string, 16)
	for i := range ids {
		ids[i] = fmt.Sprintf(`{"resourceId": "0e%d"}`, i)
	}
	answer := `{"entitlements": [{"resourceType": "doc", "references": [{"name": "owner", "resources": [` +
		strings.Join(ids, ", ") + `]}]}]}`
	m := inappLoad(t, []string{inappAllow("s1", "operation == 'write'", entitled+" CONTAINS '0e1'"),
		inappAllow("s2", "operation == 'read'", entitled+" IS SUBSET resource.a")})
	want := map[string]string{"write": "allow", "read": "unknown, sources []"}
	for _, operations := range [][]string{{"write"}, {"write", "read"}, {"read", "write"}} {
		r := inappRequest{claims: inappClaims, entitled: answer}
		for _, op := range operations {
			r.items = append(r.items, inappItem(t, op, `{"id": "i", "a": ["x"]}`))
		}
		got := m.answer(t, inappBulk, r).answers
		for i, op := range operations {
			if got[i] != want[op] {
				t.Errorf("item %d of the bulk request %q = %s, want %s", i, operations, got[i], want[op])
			}
		}
	}
}
