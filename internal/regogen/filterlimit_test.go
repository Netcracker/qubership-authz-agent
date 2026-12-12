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
	"fmt"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// The total may exceed 1 MiB. Only the size of each dialect matters.
func TestAFilterAllowsOneMiBPerDialect(t *testing.T) {
	for _, tc := range []struct {
		d       policyir.Dialect
		pattern string
	}{
		{policyir.DialectQueryDSL, "(%s).or(x)"},
		{policyir.DialectMongoDB, `{ "$or": [ {%s},{x} ] }`},
		{policyir.DialectRSQL, "(%s),(x)"},
		{policyir.DialectSQL, "(%s) or (x)"},
	} {
		t.Run(string(tc.d), func(t *testing.T) {
			bytes := (1 << 20) - len(fmt.Sprintf(tc.pattern, ""))
			text := strings.Repeat("\u044e", bytes/2) + strings.Repeat("y", bytes%2)
			answer := func(s string) FilterAnswer {
				other := policyir.DialectSQL
				if tc.d == other {
					other = policyir.DialectRSQL
				}
				left := &fterm{text: map[policyir.Dialect][]string{tc.d: {s}, other: {strings.Repeat("a", 1<<20)}}}
				right := &fterm{text: map[policyir.Dialect][]string{tc.d: {"x"}}}
				return filterAnswer(rows{kind: rowsSome, groups: []*fexpr{
					{kind: "leaf", term: left}, {kind: "leaf", term: right},
				}})
			}
			if got := answer(text); got.Result != FilterCondition || len(got.Text) != 2 || got.Text[tc.d] != fmt.Sprintf(tc.pattern, text) {
				t.Errorf("filter with two 1 MiB dialects = %s, %d dialects, %d bytes of %s, want both texts", got.Result, len(got.Text), len(got.Text[tc.d]), tc.d)
			}
			if got := answer(text + "x"); got.Result != FilterDeny || len(got.Text) != 0 || got.Custom != nil {
				t.Errorf("filter with 1 MiB + 1 byte of %s = %s, %d dialects, want DENY without text", tc.d, got.Result, len(got.Text))
			}
		})
	}
}

func TestAFilterCountsTheCompactJSONOfTheCustomCondition(t *testing.T) {
	const empty = `{"logic":{"path":"r"},"data":{"r":{"predicate":"p","params":{"v":""}}}}`
	const escaped = "<&>\\n\\\""
	pad := strings.Repeat("a", (1<<20)-len(empty)-len(escaped))
	answer := func(s string) FilterAnswer {
		c := &customTerm{Predicate: "p", Params: map[string]jsonvalue.Value{"v": "<&>\n\"" + s}}
		leaf := &fexpr{kind: "leaf", term: &fterm{key: "r", text: map[policyir.Dialect][]string{policyir.DialectSQL: {"x"}}, custom: c}}
		return filterAnswer(rows{kind: rowsSome, groups: []*fexpr{leaf}})
	}
	if got := answer(pad); got.Result != FilterCondition || got.Custom == nil || len(jsonvalue.Encode(got.Custom)) != 1<<20 {
		t.Errorf("filter with 1 MiB of compact JSON = %s, want USE_FILTER_CONDITION with 1 MiB of JSON", got.Result)
	}
	if got := answer(pad + "x"); got.Result != FilterDeny || len(got.Text) != 0 || got.Custom != nil {
		t.Errorf("filter with 1 MiB + 1 byte of compact JSON = %s, want DENY without text", got.Result)
	}
}

func TestTheFilterStopsSubstitutionWhenAPredicateExceedsOneMiB(t *testing.T) {
	const set = `{"policySetId":"s","status":"ACTIVE","tenantId":"t1","target":"resourceType == 'doc'",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p","target":"true","tenantId":"t1",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[
		{"ruleId":"r","target":"true","effect":"ALLOW","tenantId":"t1","rsqlPredicate":"${subject.p}${subject.q}"},
		{"ruleId":"all","target":"true","effect":"ALLOW","tenantId":"t1"}]}]}`
	for _, tc := range []struct {
		bytes int
		want  string
		q     int
	}{
		{1 << 20, FilterAllow, 1},
		{1<<20 + 1, FilterDeny, 0},
	} {
		answers := map[string]fixedAnswer{
			"p": {200, `["` + strings.Repeat("x", tc.bytes-2) + `"]`},
			"q": {200, `[]`},
		}
		got, calls := filterCalls(t, set, pipsAtHosts("p", "q"), "doc", "read", answers)
		if got.Result != tc.want || calls["p"] != 1 || calls["q"] != tc.q {
			t.Errorf("filter with %d bytes from p = %s, calls %v, want %s, p once and q %d times", tc.bytes, got.Result, calls, tc.want, tc.q)
		}
	}
}

func TestAFilterLimitsTheTextOfAllPassesTogether(t *testing.T) {
	const set = `{"policySetId":"s","status":"ACTIVE","tenantId":"t1","target":"resourceType == 'doc'",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT",
		"iterate":{"foreach":"subject.permissionScope","combiningAlgorithm":"DENY_UNLESS_PERMIT"},
		"policies":[{"policyId":"p","target":"true","tenantId":"t1","combiningAlgorithm":"DENY_UNLESS_PERMIT",
		"rules":[{"ruleId":"r","target":"true","effect":"ALLOW","tenantId":"t1","condition":"subject.id == 'u1'",
		"rsqlPredicate":"t==${subject.permissionScope.k};o=in=(${subject.p})"}]}]}`
	items := make([]string, 1200)
	for i := range items {
		items[i] = fmt.Sprintf(`"%08d-0000-0000-0000-000000000000"`, i)
	}
	answers := map[string]fixedAnswer{"p": {200, "[" + strings.Join(items, ",") + "]"}}
	for _, tc := range []struct {
		n     int
		want  string
		bytes int
	}{
		{1, FilterCondition, 48013},
		{24, FilterDeny, 0},
	} {
		sc := &Scope{}
		for i := range tc.n {
			sc.Passes = append(sc.Passes, map[string]Resolved{})
			sc.grants = append(sc.grants, map[string][]jsonvalue.Value{"k": {fmt.Sprintf("v%d", i)}})
		}
		got, hits := filterCallsIn(t, set, pipsAtHosts("p"), "doc", "read", answers, sc)
		if size := len(got.Text[policyir.DialectRSQL]); got.Result != tc.want || size != tc.bytes || hits["p"] != 1 {
			t.Errorf("filter over %d passes = %s, %d bytes, %d calls, want %s, %d bytes, one call", tc.n, got.Result, size, hits["p"], tc.want, tc.bytes)
		}
	}
}

// A dialect missing from one operand of an AND has no output to limit.
// Its other operands can together exceed 1 MiB in that dialect.
func TestAFilterLimitsOnlyTheDialectsTheAnswerCanExpress(t *testing.T) {
	large := strings.Repeat("a", 1<<19+1)
	leaf := func(text string, rsql bool) *fexpr {
		parts := map[policyir.Dialect][]string{policyir.DialectSQL: {text}}
		if rsql {
			parts[policyir.DialectRSQL] = []string{large}
		}
		return &fexpr{kind: "leaf", term: &fterm{text: parts}}
	}
	for _, tc := range []struct {
		last bool
		want string
		sql  string
	}{
		{false, FilterCondition, "a AND b AND c"},
		{true, FilterDeny, ""},
	} {
		x := &fexpr{kind: "and", parts: []*fexpr{leaf("a", true), leaf("b", true), leaf("c", tc.last)}}
		got := filterAnswer(rows{kind: rowsSome, groups: []*fexpr{x}})
		if got.Result != tc.want || got.Text[policyir.DialectSQL] != tc.sql || len(got.Text[policyir.DialectRSQL]) != 0 {
			t.Errorf("filter with RSQL in last operand = %t: %s, SQL %q, %d RSQL bytes, want %s, SQL %q and no RSQL", tc.last, got.Result, got.Text[policyir.DialectSQL], len(got.Text[policyir.DialectRSQL]), tc.want, tc.sql)
		}
	}
}

func TestAFilterCombinesEqualTextsUnderOneRuleIDOnce(t *testing.T) {
	s := &substituter{req: &Request{Body: Body{ResourceType: "doc"}}, m: &Module{}}
	var groups []*fexpr
	for _, tmpl := range []string{"a==${resourceType}", "a==doc", "a==other", "a==other"} {
		x, err := s.term(policyir.Predicates{Text: map[policyir.Dialect]string{policyir.DialectRSQL: tmpl}}, "r", -1)
		if err != nil {
			t.Fatal(err)
		}
		groups = append(groups, x)
	}
	got := filterAnswer(unionRows(rows{kind: rowsSome, groups: groups}))
	const want = "(a==doc),(a==other)"
	if text := got.Text[policyir.DialectRSQL]; text != want {
		t.Errorf("RSQL for two copies each of two predicates under r = %q, want %q", text, want)
	}
}
