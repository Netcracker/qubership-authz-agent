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
				return filterAnswer(rows{kind: rowsSome, groups: []*fexpr{
					textLeaf("", policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{tc.d: s, other: strings.Repeat("a", 1<<20)})}),
					textLeaf("", policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{tc.d: "x"})}),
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
		param, err := policyir.NewParam(`"subject.v"`)
		if err != nil {
			t.Fatal(err)
		}
		leaf := textLeaf("r", policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{policyir.DialectSQL: "x"}),
			Custom: &policyir.CustomPredicate{Predicate: "p", Params: map[string]policyir.Param{"v": param}}})
		leaf.term.sub.params = map[string]jsonvalue.Value{"subject.v": "<&>\n\"" + s}
		return filterAnswer(rows{kind: rowsSome, groups: []*fexpr{leaf}})
	}
	if got := answer(pad); got.Result != FilterCondition || got.Custom == nil || len(jsonvalue.Encode(got.Custom)) != 1<<20 {
		t.Errorf("filter with 1 MiB of compact JSON = %s, want USE_FILTER_CONDITION with 1 MiB of JSON", got.Result)
	}
	if got := answer(pad + "x"); got.Result != FilterDeny || len(got.Text) != 0 || got.Custom != nil {
		t.Errorf("filter with 1 MiB + 1 byte of compact JSON = %s, want DENY without text", got.Result)
	}
}

func TestAFilterReadsTheSourcesOfAPredicateItDoesNotWrite(t *testing.T) {
	const set = `{"policySetId":"s","status":"ACTIVE","tenantId":"t1","target":"resourceType == 'doc'",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p","target":"true","tenantId":"t1",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[
		{"ruleId":"r","target":"true","effect":"ALLOW","tenantId":"t1","rsqlPredicate":"${subject.p}${subject.q}"},
		{"ruleId":"all","target":"true","effect":"ALLOW","tenantId":"t1"}]}]}`
	for _, bytes := range []int{1 << 20, 1<<20 + 1} {
		answers := map[string]fixedAnswer{
			"p": {200, `["` + strings.Repeat("x", bytes-2) + `"]`},
			"q": {200, `[]`},
		}
		got, calls := filterCalls(t, set, pipsAtHosts("p", "q"), "doc", "read", answers)
		if got.Result != FilterAllow || calls["p"] != 1 || calls["q"] != 1 {
			t.Errorf("filter with %d bytes from p = %s, calls %v, want ALLOW, p and q once each", bytes, got.Result, calls)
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
		parts := map[policyir.Dialect]string{policyir.DialectSQL: text}
		if rsql {
			parts[policyir.DialectRSQL] = large
		}
		return textLeaf("", policyir.Predicates{Text: templatesOf(parts)})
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

func TestAFilterWritesEachPredicateOfOneRuleIDEvenWhereTheTextsAreEqual(t *testing.T) {
	s := &substituter{req: &Request{Body: Body{ResourceType: "doc"}}, m: &Module{}}
	ts := templates{}
	var groups []*fexpr
	for _, tmpl := range []string{"a==${resourceType}", "a==doc", "a==other", "a==other"} {
		groups = append(groups, s.term(ts.of(policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{policyir.DialectRSQL: tmpl})}), "r", -1))
	}
	got := filterAnswer(unionRows(rows{kind: rowsSome, groups: groups}))
	const want = "(a==doc),(a==doc),(a==other)"
	if text := got.Text[policyir.DialectRSQL]; text != want {
		t.Errorf("RSQL for two copies each of two predicates under r = %q, want %q", text, want)
	}
}

func TestAFilterDoesNotLimitADialectANegationCannotBeWrittenIn(t *testing.T) {
	large := strings.Repeat("a", 1<<19+1)
	leaf := func(sql, rsql string) *fexpr {
		return textLeaf("", policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{
			policyir.DialectSQL: sql, policyir.DialectRSQL: rsql})})
	}
	for _, tc := range []struct{ name, rsql, want string }{
		{"an RSQL text with no negation", "c=like=x", FilterCondition},
		{"an RSQL text with a negation", "c==x", FilterDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := &fexpr{kind: "and", parts: []*fexpr{leaf("a", large), leaf("b", large),
				{kind: "not", parts: []*fexpr{leaf("c", tc.rsql)}}}}
			if got := filterAnswer(rows{kind: rowsSome, groups: []*fexpr{x}}); got.Result != tc.want {
				t.Errorf("filter = %s, SQL %q, want %s", got.Result, got.Text[policyir.DialectSQL], tc.want)
			}
		})
	}
}

func TestTheDataOfACustomConditionHoldsAnEqualEntryOnce(t *testing.T) {
	big := strings.Repeat("a", 600<<10)
	for _, tc := range []struct{ name, a, b, want, custom string }{
		{"equal values", big, big, FilterCondition, `{"logic":{"op":"OR","apply":[{"path":"r"},{"path":"r"}]},` +
			`"data":{"r":{"predicate":"p","params":{"v":"` + big + `"}}}}`},
		{"different values", "x", "y", FilterCondition, `{"logic":{"op":"OR","apply":[{"path":"r"},{"path":"r#2"}]},` +
			`"data":{"r":{"predicate":"p","params":{"v":"x"}},"r#2":{"predicate":"p","params":{"v":"y"}}}}`},
		{"different values over 1 MiB together", big + "x", big + "y", FilterDeny, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &substituter{req: &Request{}, m: &Module{}, params: map[string]jsonvalue.Value{"subject.a": tc.a, "subject.b": tc.b}}
			var groups []*fexpr
			for _, source := range []string{"subject.a", "subject.b"} {
				param, err := policyir.NewParam(`"` + source + `"`)
				if err != nil {
					t.Fatal(err)
				}
				groups = append(groups, s.term(templates{}.of(policyir.Predicates{
					Text:   templatesOf(map[policyir.Dialect]string{policyir.DialectSQL: source}),
					Custom: &policyir.CustomPredicate{Predicate: "p", Params: map[string]policyir.Param{"v": param}}}), "r", -1))
			}
			got := filterAnswer(rows{kind: rowsSome, groups: groups})
			if text := customText(got); got.Result != tc.want || text != tc.custom {
				t.Errorf("filter = %s, custom condition of %d bytes %.150s, want %s, %d bytes %.150s",
					got.Result, len(text), text, tc.want, len(tc.custom), tc.custom)
			}
		})
	}
}

func TestAFilterDeniesAPredicateOverAPIPListLongerThanOneMiB(t *testing.T) {
	for _, tc := range []struct{ name, predicate string }{
		{"a text", `"rsqlPredicate": "o=in=(${subject.p})"`},
		{"a custom parameter", `"customPredicate": {"predicate": "q", "params": {"v": "subject.p"}}`},
	} {
		for _, list := range []struct {
			bytes        int
			want, reason string
		}{{500 << 10, FilterCondition, ""}, {600 << 10, FilterDeny, "the filter text exceeds 1 MiB (1048576 bytes)"}} {
			t.Run(fmt.Sprintf("%s over two items of %d bytes", tc.name, list.bytes), func(t *testing.T) {
				set := docSet("s", "DENY_UNLESS_PERMIT", "", []string{onePolicy("p", "DENY_UNLESS_PERMIT",
					`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", `+tc.predicate+`}`)})
				answers := map[string]fixedAnswer{"p": {200, `["` + strings.Repeat("b", list.bytes) + `", "` + strings.Repeat("a", list.bytes) + `"]`}}
				got, _ := filterCalls(t, set, pipsAtHosts("p"), "doc", "read", answers)
				if got.Result != list.want {
					t.Errorf("filter = %s, RSQL %.60q, custom condition %.100s, want %s",
						got.Result, got.Text[policyir.DialectRSQL], customText(got), list.want)
				}
				if got.Reason != list.reason {
					t.Errorf("Reason = %q, want %q", got.Reason, list.reason)
				}
			})
		}
	}
}

func TestAFilterDeniedForAFailedSourceOfAPredicateNamesTheSource(t *testing.T) {
	for _, tc := range []struct{ name, predicate string }{
		{"a text", `"rsqlPredicate": "o=in=(${subject.p})"`},
		{"a custom parameter", `"customPredicate": {"predicate": "q", "params": {"v": "subject.p"}}`},
	} {
		for _, answer := range []struct {
			status       int
			want, reason string
		}{{200, FilterCondition, ""}, {500, FilterDeny, "PIP resolution failed: subject.p"}} {
			t.Run(fmt.Sprintf("%s, status %d", tc.name, answer.status), func(t *testing.T) {
				set := docSet("s", "DENY_UNLESS_PERMIT", "", []string{onePolicy("p", "DENY_UNLESS_PERMIT",
					`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", `+tc.predicate+`}`)})
				got, _ := filterCalls(t, set, pipsAtHosts("p"), "doc", "read",
					map[string]fixedAnswer{"p": {answer.status, `["x"]`}})
				if got.Result != answer.want || got.Reason != answer.reason || got.OverLimit() {
					t.Errorf("filter = %s, reason %q, over limit %t, want %s, reason %q, over limit false",
						got.Result, got.Reason, got.OverLimit(), answer.want, answer.reason)
				}
			})
		}
	}
}
