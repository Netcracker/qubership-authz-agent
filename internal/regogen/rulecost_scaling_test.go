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

//go:build unix && complexity

package regogen

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/policyir"
)

// A request that no rule decides costs allow and maybe linearly in the rules
// its targets admit, whatever the rules' conditions read: a resource
// attribute, a subject attribute, whose groups the subject satisfies one per
// rule, both, or a subject attribute beside two GENERAL PIPs whose answers
// match no rule. Every condition is three-valued, so maybe reads where each
// ALLOW rule is not false. allow reads where each DENY rule under
// DENY_OVERRIDES is not false, once the policy all has permitted the request;
// that policy permits every request. The subject holds the role rx alone,
// which no rule names, so no rule's condition holds or fails on it.
func TestRequestCostIsLinearInTheThreeValuedRulesItsTargetsAdmit(t *testing.T) {
	table(t)
	conds := []struct {
		name string
		cond func(i int) string
	}{
		{"resource", func(i int) string { return fmt.Sprintf("resource.a == 'v%d'", i) }},
		{"subject", func(i int) string { return fmt.Sprintf("subject.roles CONTAINS 'r%d'", i) }},
		{"resource and subject", func(i int) string {
			return fmt.Sprintf("resource.a == 'v%d' AND subject.roles CONTAINS 'r%d'", i, i)
		}},
		{"two PIPs and subject", func(i int) string {
			return fmt.Sprintf("subject.g == 'x' AND subject.h == 'y' AND subject.roles CONTAINS 'r%d'", i)
		}},
		{"two attributes and subject", func(i int) string {
			return fmt.Sprintf("resource.a == subject.g AND subject.roles CONTAINS 'r%d'", i)
		}},
	}
	for _, c := range conds {
		for _, e := range []struct{ effect, algorithm string }{{"ALLOW", "DENY_UNLESS_PERMIT"}, {"DENY", "DENY_OVERRIDES"}} {
			t.Run(e.effect+" rules over "+c.name, func(t *testing.T) {
				checkRuleCostGrowth(t, ruleSets(e.effect, e.algorithm, false, c.cond))
			})
		}
	}
	for _, c := range targetCases {
		t.Run(c.name, func(t *testing.T) {
			checkGrowth(t, c.maxN, 3, requestBudget, true, func(n int) func() {
				m, allow, maybe, req := targetRequest(t, c.sets(n), c.g, "q")
				return func() { evalRequest(t, m, allow, maybe, req) }
			})
		})
	}
	t.Run("simplified policies over the subject's roles", func(t *testing.T) {
		checkRuleCostGrowth(t, ruleSets("ALLOW", "DENY_UNLESS_PERMIT", true,
			func(i int) string { return fmt.Sprintf("resource.a == 'v%d'", i) }))
	})
}

// checkRuleCostGrowth runs checkGrowth over the cost of one request of the
// subject with the role rx alone and the answer "q" of the GENERAL PIPs
// subject.g and subject.h, for a resource whose attribute a matches no rule,
// under the policies sets(n) of n rules.
func checkRuleCostGrowth(t *testing.T, sets func(n int) string) {
	t.Helper()
	checkGrowth(t, 2048, 3, requestBudget, true, func(n int) func() {
		exp, err := policyir.FromRegular([]byte(sets(n)), []byte(`{"pips": [
			{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
			{"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "url": "http://h"}]}`))
		if err != nil {
			t.Fatalf("FromRegular: %v", err)
		}
		tree, ok := exp.Trees["t1"]
		if !ok {
			t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
		}
		m, err := Generate(tree, table(t), agentOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		allow, maybe := prepareModule(t, m)
		b, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"a": "zz"}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: b, Values: ofUser(map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", `["rx"]`),
			`["subj","g"]`: resolved(t, "VALUE", `"q"`), `["subj","h"]`: resolved(t, "VALUE", `"q"`)})}
		m.Resolve(b, req.Values)
		return func() {
			evalRequest(t, m, allow, maybe, req)
		}
	})
}

// ruleSets returns the policy sets of n rules of effect, each the only rule
// of its policy under algorithm, in one set of resource type doc, and each
// with the condition cond(i); after DENY rules, a policy that permits every
// request.
// simplified writes the policies as simplified ones whose rule i targets the
// role ri.
func ruleSets(effect, algorithm string, simplified bool, cond func(i int) string) func(n int) string {
	return func(n int) string {
		kind := ""
		if simplified {
			kind = `"type": "SIMPLIFIED", `
		}
		ps := make([]string, n, n+1)
		all := `{"policyId": "all", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "rules": [{"ruleId": "all", "target": "operation == 'read'", "effect": "ALLOW",
			"tenantId": "t1"}]}`
		for i := range n {
			target := "operation == 'read'"
			if simplified {
				target = fmt.Sprintf("subject.roles CONTAINS ANY 'r%d'", i)
			}
			ps[i] = fmt.Sprintf(`{"policyId": "p%d", "target": "operation == 'read'", "combiningAlgorithm": %q,
				"tenantId": "t1", "rules": [{"ruleId": "r%d", "target": %q, "condition": %q, "effect": %q,
				"tenantId": "t1"}]}`, i, algorithm, i, target, cond(i), effect)
		}
		if effect == "DENY" {
			ps = append(ps, all)
		}
		return fmt.Sprintf(`{"policySets": [{"policySetId": "s0", "name": "s0", "status": "ACTIVE", %s
			"target": "resourceType == 'doc'", "combiningAlgorithm": %q, "tenantId": "t1",
			"policies": [%s]}]}`, kind, algorithm, strings.Join(ps, ","))
	}
}

// targetPolicySets returns one set of resource type doc under algorithm with
// n policies of the target target(i), each of one rule of effect and no
// condition; after DENY rules, a policy that permits every request; and,
// where write is set, a set that permits write where subject.g is 'w'.
func targetPolicySets(effect, algorithm string, write bool, target func(i int) string) func(n int) string {
	return func(n int) string {
		ps := make([]string, n, n+1)
		for i := range n {
			ps[i] = fmt.Sprintf(`{"policyId": "p%d", "target": %q, "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "r%d", "target": "true", "effect": %q, "tenantId": "t1"}]}`,
				i, target(i), i, effect)
		}
		if effect == "DENY" {
			ps = append(ps, `{"policyId": "all", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "all", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}`)
		}
		sets := []string{fmt.Sprintf(`{"policySetId": "s0", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": %q, "tenantId": "t1", "policies": [%s]}`, algorithm, strings.Join(ps, ","))}
		if write {
			sets = append(sets, `{"policySetId": "w", "status": "ACTIVE", "target": "operation == 'write'",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "w",
				"target": "subject.g == 'w'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
				"rules": [{"ruleId": "w", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}]}`)
		}
		return `{"policySets": [` + strings.Join(sets, ",") + `]}`
	}
}

// targetCases are the trees of policies whose targets read a source that can
// fail, with the state of the GENERAL PIP subject.g each request gets: a
// value no target names, or a failure.
var targetCases = []struct {
	name  string
	sets  func(n int) string
	g     string // VALUE or ERROR
	allow bool   // what the request gets
	// decision is the decision of a request at 8 policies where an
	// answering subject.g is x0
	decision string
	// sizes are the numbers of policies maybe is compared with allow at, and
	// ratio bounds the CPU time of maybe over that of allow there
	sizes []int
	ratio float64
	maxN  int // the largest size the growth of a request's cost is checked at
}{
	{"DENY_UNLESS_PERMIT policies whose targets read an answering PIP",
		targetPolicySets("ALLOW", "DENY_UNLESS_PERMIT", false, func(i int) string {
			return fmt.Sprintf("operation == 'read' AND subject.g == 'x%d'", i)
		}), "VALUE", false, "permit", []int{1024, 4096}, 8, 2048},
	{"DENY_UNLESS_PERMIT policies whose targets read a failing PIP",
		targetPolicySets("ALLOW", "DENY_UNLESS_PERMIT", false, func(i int) string {
			return fmt.Sprintf("operation == 'read' AND subject.g == 'x%d'", i)
		}), "ERROR", false, "deny", []int{1024, 4096}, 8, 2048},
	{"DENY_OVERRIDES policies of DENY rules whose targets read a failing PIP",
		targetPolicySets("DENY", "DENY_OVERRIDES", false, func(i int) string {
			return fmt.Sprintf("operation == 'read' AND subject.g == 'x%d'", i)
		}), "ERROR", false, "unknown", []int{1024, 4096}, 35, 2048},
	{"DENY_UNLESS_PERMIT policies whose targets read subject allowed over a decision a failing PIP leaves unknown",
		targetPolicySets("ALLOW", "DENY_UNLESS_PERMIT", true, func(i int) string {
			return fmt.Sprintf("subject.roles CONTAINS 'r%d' AND subject allowed 'write' on resource", i)
		}), "ERROR", false, "deny", []int{1024}, 200, 512},
	{"DENY_UNLESS_PERMIT policies whose targets read subject denied over a decision a failing PIP leaves unknown",
		targetPolicySets("ALLOW", "DENY_UNLESS_PERMIT", true, func(i int) string {
			return fmt.Sprintf("subject.roles CONTAINS 'r%d' AND subject denied 'write' on resource", i)
		}), "ERROR", false, "deny", []int{1024}, 200, 512},
}

// targetRequest builds the module of sets and the request of the subject
// with the role rx alone, whose GENERAL PIP subject.g answers the string
// value where g is VALUE and fails where it is ERROR, for a resource of type
// doc.
func targetRequest(t *testing.T, sets string, g, value string) (m *Module, allow, maybe rego.PreparedEvalQuery,
	req Request) {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": [
		{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"}]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	m, err = Generate(tree, table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	allow, maybe = prepareModule(t, m)
	b, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"a": "zz"}}`))
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	gv := resolved(t, "VALUE", strconv.Quote(value))
	if g == "ERROR" {
		gv = resolved(t, "ERROR", "")
	}
	req = Request{Body: b, Values: ofUser(map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", `["rx"]`),
		`["subj","g"]`: gv})}
	m.Resolve(b, req.Values)
	return m, allow, maybe, req
}

// maybeSlack is added to the bound of the CPU time of maybe, so that a pause
// of the runner fails no size whose maybe is still that short.
const maybeSlack = 5 * time.Millisecond

// maybe of a request whose policies' targets read a source that can fail
// costs at most the case's ratio times allow of the same request, with the
// source answering and failing: maybe reads where each target is not false
// from the rails of its leaves, which the rule index uses, as allow reads
// where it is true. The ratios are the costs measured at 1024 and 4096
// policies with a margin: maybe of DENY_UNLESS_PERMIT policies over a GENERAL
// PIP takes four to six times allow, and maybe of DENY_OVERRIDES policies of
// DENY rules four to fourteen times on arm64 and up to 31 times on amd64, where
// it took 40 to 85 times when it negated the false rail of each target. At
// 1024 policies whose targets read subject allowed or denied, maybe takes 110
// to 165 times allow.
//
// Those two cases are measured at 1024 policies only, and
// TestRequestCostIsLinearInTheThreeValuedRulesItsTargetsAdmit checks their
// growth up to 512 policies. Their decision module holds about 400 clauses
// per policy: at 4096 policies it takes two minutes to compile and about
// 9 GB of heap, and collecting that heap during the measurement more than
// doubles the CPU time maybe takes there. Checking their growth up to
// 2048 policies takes 3 to 11 minutes, too long beside the 18 minutes that the
// tests of the package take in CI under make complexity-tests.
func TestMaybeOfTargetsOverAFailingSourceCostsABoundedMultipleOfAllow(t *testing.T) {
	table(t)
	for _, c := range targetCases {
		t.Run(c.name, func(t *testing.T) {
			// at a few policies, an answer that the target of p0 names
			// decides the request, so the measured requests reach the
			// source in the state the case names
			m, _, _, req := targetRequest(t, c.sets(8), c.g, "x0")
			if got := evalRule(t, m, req, "decision"); got != c.decision {
				t.Fatalf("decision at 8 policies = %v, want %s", got, c.decision)
			}
			for _, n := range c.sizes {
				m, allow, maybe, req := targetRequest(t, c.sets(n), c.g, "q")
				in, err := Project(m, req)
				if err != nil {
					t.Fatalf("Project: %v", err)
				}
				ctx, v := in.Context(replayContext(t, in)), in.Value()
				eval := func(q rego.PreparedEvalQuery) func() {
					return func() {
						if _, err := q.Eval(ctx, rego.EvalParsedInput(v)); err != nil {
							t.Fatalf("Eval: %v", err)
						}
					}
				}
				if got := evalRequest(t, m, allow, maybe, req); got != c.allow {
					t.Fatalf("allow(read) at %d policies = %v, want %v", n, got, c.allow)
				}

				a, mb := measureInTurns(eval(allow), eval(maybe), 5)
				t.Logf("%d policies: allow %v, maybe %v", n, a.time, mb.time)
				if limit := time.Duration(c.ratio*float64(a.time)) + maybeSlack; mb.time > limit {
					t.Errorf("maybe at %d policies takes %v of CPU, allow %v: %.1f times, want at most %.1f",
						n, mb.time, a.time, float64(mb.time)/float64(a.time), c.ratio)
				}
			}
		})
	}
}

// A check over one policy set whose policies each compare another pair of
// input references grows linearly in the number of policies rather than with
// their square (#527).
func TestRequestCostIsLinearInPoliciesComparingTwoAttributes(t *testing.T) {
	table(t)
	cases := []struct {
		name     string
		cond     func(i int) string
		contains bool
		subjPIPs bool
	}{
		{"resource eq resource", func(i int) string { return fmt.Sprintf("resource.a%d == resource.b%d", i, i) }, false, false},
		{"resource contains resource", func(i int) string { return fmt.Sprintf("resource.a%d CONTAINS resource.b%d", i, i) }, true, false},
		{"resource eq subject PIP", func(i int) string { return fmt.Sprintf("resource.a%d == subject.b%d", i, i) }, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkGrowth(t, 256, 3, requestBudget, true, func(n int) func() {
				var pips []string
				if tc.subjPIPs {
					pips = make([]string, n)
					for i := range n {
						pips[i] = fmt.Sprintf(`{"tenantId": "t1", "name": "subject.b%d", "pipType": "GENERAL", "url": "http://pip/b%d"}`, i, i)
					}
				}
				sets := ruleSets("ALLOW", "DENY_UNLESS_PERMIT", false, tc.cond)(n)
				exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": [`+strings.Join(pips, ",")+`]}`))
				if err != nil {
					t.Fatalf("FromRegular: %v", err)
				}
				tree, ok := exp.Trees["t1"]
				if !ok {
					t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
				}
				m, err := Generate(tree, table(t), agentOptions())
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				allow, maybe := prepareModule(t, m)
				var res strings.Builder
				res.WriteString(`{"operation": "read", "type": "doc", "resource": {`)
				for i := range n {
					if i > 0 {
						res.WriteByte(',')
					}
					switch {
					case tc.subjPIPs:
						fmt.Fprintf(&res, `"a%d": "x"`, i)
					case tc.contains:
						fmt.Fprintf(&res, `"a%d": ["x"], "b%d": "y"`, i, i)
					default:
						fmt.Fprintf(&res, `"a%d": "x", "b%d": "y"`, i, i)
					}
				}
				res.WriteString(`}}`)
				b, err := ReadBody([]byte(res.String()))
				if err != nil {
					t.Fatalf("ReadBody: %v", err)
				}
				vals := ofUser(nil)
				if tc.subjPIPs {
					for i := range n {
						vals[fmt.Sprintf(`["subj","b%d"]`, i)] = resolved(t, "VALUE", `"y"`)
					}
				}
				req := Request{Body: b, Values: vals}
				m.Resolve(b, req.Values)
				return func() {
					evalRequest(t, m, allow, maybe, req)
				}
			})
		})
	}
}
