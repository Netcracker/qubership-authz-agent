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
	"net/http"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// uncalledPIPs declares subject.p, whose call sends an attribute of the
// resource, and subject.g, whose call sends none.
const uncalledPIPs = `{"pips": [` + uncalledPIPList + `]}`

const uncalledPIPList = `
	{"tenantId": "t1", "name": "subject.p", "pipType": "GENERAL", "url": "http://p",
		"requestAttributes": {"id": "${resource.id}"}},
	{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {}}`

var uncalledAnswers = map[string]fixedAnswer{"p": {http.StatusOK, `["v"]`}, "g": {http.StatusOK, `["v"]`}}

// withRSQL is rule with an rsqlPredicate.
func withRSQL(rule, predicate string) string {
	return strings.Replace(rule, `"effect"`, `"rsqlPredicate": `+genJSON(predicate)+`, "effect"`, 1)
}

func uncalledRequest(t *testing.T) Request {
	t.Helper()
	return Request{Body: Body{Operation: "read", ResourceType: "doc"}, Roles: []string{"R"},
		Values: subjectValues(t, `"u1"`)}
}

// The answers follow the rows that ADR-0099 R3 and R9 give for a value of
// item 11 of the unknown values of ADR-0098.
func TestTheFilterReadsAPIPThatSendsTheResourceAsUnknownWithoutACall(t *testing.T) {
	t.Parallel()
	const none, base = FilterDeny, FilterCondition + ` "base==1"`
	allow := func(condition string) string { return inappRule("a", "true", condition, "ALLOW") }
	allowed := withRSQL(allow("true"), "base==1")
	deny := func(target, condition string) string { return inappRule("d", target, condition, "DENY") }
	in := func(alg string, rules ...string) string {
		return inappSet("s", "true", alg, inappPolicy("p", "true", alg, rules...))
	}
	for _, tc := range []struct{ name, sets, want string }{
		{"an ALLOW rule", in(inappDUP, allow("subject.p == 'v'")), none},
		{"an ALLOW rule with a predicate", in(inappDUP, withRSQL(allow("subject.p == 'v'"), "x==1")), none},
		{"an ALLOW rule beside an attribute of the resource",
			in(inappDUP, withRSQL(allow("subject.p == 'v' AND resource.a == 'y'"), "x==1")), none},
		{"an ALLOW rule that compares it with the resource", in(inappDUP, withRSQL(allow("resource.a IN subject.p"), "x==1")), none},
		{"an ALLOW rule that compares it with a called PIP", in(inappDUP, withRSQL(allow("subject.p == subject.g"), "x==1")), none},
		{"an ALLOW rule that compares it with itself", in(inappDUP, withRSQL(allow("subject.p == subject.p"), "x==1")), none},
		{"IS NULL", in(inappDUP, withRSQL(allow("subject.p IS NULL"), "x==1")), none},
		{"a NOT operator", in(inappDUP, withRSQL(allow("subject.p != 'v'"), "x==1")), none},
		{"beside an ALLOW rule that does not read it",
			in(inappDUP, withRSQL(inappRule("r", "true", "subject.p == 'v'", "ALLOW"), "x==1"), allowed), base},
		{"a true operand of an OR", in(inappDUP, withRSQL(allow("subject.p == 'v' OR subject.id == 'u1'"), "x==1")),
			FilterCondition + ` "x==1"`},
		{"a false operand of an AND", in(inappDO, allowed, deny("true", "subject.p == 'v' AND subject.id == 'u2'")), base},
		{"a simplified policy", strings.Replace(inappSimplified("s", "subject.p == 'v'"), "'r1'", "'R'", 1), none},
		{"a DENY rule", in(inappDO, allowed, deny("true", "subject.p == 'w'")), none},
		{"a DENY rule with a predicate", in(inappDO, allowed, withRSQL(deny("true", "subject.p == 'w'"), "d==1")), none},
		{"a DENY rule under PERMIT_UNLESS_DENY", in(inappPUD, deny("true", "subject.p == 'w'")), none},
		{"the target of a DENY rule with a predicate",
			in(inappDO, allowed, withRSQL(deny("subject.p == 'w'", "true"), "d==1")), FilterCondition + ` "(base==1);d!=1"`},
		{"the target of an ALLOW rule", in(inappDUP, withRSQL(inappRule("r", "subject.p == 'v'", "true", "ALLOW"), "x==1"), allowed), base},
		{"the target of a policy that denies", inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDUP, allowed),
			inappPolicy("q", "subject.p == 'w'", inappPUD, deny("true", "true"))), none},
		{"the target of a policy that allows only", inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDUP, allowed),
			inappPolicy("q", "subject.p == 'v'", inappPO, allow("true"))), base},
		{"the target of a DENY rule that compares it with the permission scope",
			in(inappDO, allowed, withRSQL(deny("subject.p != subject.permissionScope.k", "true"), "d==1")), base},
		{"subject denied over a DENY rule that reads it", in(inappDO, withRSQL(inappRule("a", "operation == 'read'",
			"subject denied 'write' on resource", "ALLOW"), "x==1"), inappRule("w", "operation == 'write'", "true", "ALLOW"),
			deny("operation == 'write'", "subject.p == 'v'")), none},
		{"subject denied over it", in(inappDO, withRSQL(inappRule("a", "operation == 'read'", "true", "ALLOW"), "base==1"),
			deny("operation == 'read'", "subject denied 'write' on resource"),
			inappRule("w", "operation == 'write'", "subject.p == 'v'", "ALLOW")), none},
		{"subject allowed over it", in(inappDUP, withRSQL(inappRule("a", "operation == 'read'",
			"subject allowed 'write' on resource", "ALLOW"), "x==1"),
			inappRule("w", "operation == 'write'", "subject.p == 'v'", "ALLOW")), none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fa, hits, failed := filterCallsOf(t, tc.sets, uncalledPIPs, uncalledRequest(t), uncalledAnswers)
			if got := filterText(fa, policyir.DialectRSQL); got != tc.want {
				t.Errorf("check/filter = %s, want %s", got, tc.want)
			}
			if fa.Reason != "" {
				t.Errorf("reason = %q, want none, since no source failed", fa.Reason)
			}
			if hits["p"] != 0 || len(failed) != 0 {
				t.Errorf("subject.p: %d calls, failures and warnings %q; want none", hits["p"], failed)
			}
		})
	}
}

// Each PIP answers a value for which the ALLOW rule gives its rows, so the
// filter holds them only where the agent calls the PIP.
func TestTheDeclarationDecidesWhetherTheFilterCallsAPIP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, pip string
		calls     int
	}{
		{"a GENERAL PIP that sends an attribute of the resource",
			`"pipType": "GENERAL", "requestAttributes": {"id": "${resource.id}", "user": "${subject.id}"}`, 0},
		{"a FILTERED PIP that sends one inside an object",
			`"pipType": "FILTERED", "requestAttributes": {"q": {"id": "${resource.owner.id}"}}`, 0},
		{"the whole resource", `"pipType": "GENERAL", "requestAttributes": {"r": "${resource}"}`, 0},
		{"one inside a list, which the call sends as written",
			`"pipType": "GENERAL", "requestAttributes": {"ids": ["${resource.id}"]}`, 1},
		{"the resource type", `"pipType": "GENERAL", "requestAttributes": {"type": "${resourceType}"}`, 1},
		{"an attribute of the subject", `"pipType": "GENERAL", "requestAttributes": {"id": "${subject.id}"}`, 1},
		{"a GET", `"pipType": "GENERAL", "httpMethod": "GET", "requestAttributes": {"id": "${resource.id}"}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pips := `{"pips": [{"tenantId": "t1", "name": "subject.p", "url": "http://p", ` + tc.pip + `}]}`
			for _, rule := range []string{
				withRSQL(inappRule("r", "true", "subject.p == 'v'", "ALLOW"), "x==v"),
				withRSQL(inappRule("r", "subject.p == 'v'", "true", "ALLOW"), "x==v"),
				withRSQL(inappRule("r", "true", "true", "ALLOW"), "x==${subject.p}"),
			} {
				want := FilterDeny
				if tc.calls > 0 {
					want = FilterCondition
				}
				fa, hits, _ := filterCallsOf(t, inappSet("s", "true", inappDUP, inappPolicy("p", "true", inappDUP, rule)),
					pips, uncalledRequest(t), uncalledAnswers)
				if fa.Result != want || hits["p"] != tc.calls {
					t.Errorf("check/filter of %s = %s after %d calls, want %s after %d", rule, fa.Result, hits["p"], want, tc.calls)
				}
			}
		})
	}
}

// ADR-0099 R6: such a placeholder denies the filter, except in a rule or
// below a node whose target is false or unknown.
func TestAPlaceholderOfAPIPTheFilterDoesNotCallDeniesWithoutASourceFailure(t *testing.T) {
	t.Parallel()
	allowed := withRSQL(inappRule("a", "true", "true", "ALLOW"), "base==1")
	reading := func(target string) string {
		return withRSQL(inappRule("r", target, "true", "ALLOW"), "x==${subject.p}")
	}
	for _, tc := range []struct{ name, sets, want, reason string }{
		{"a rule that applies", inappPolicy("q", "true", inappDUP, reading("true")), FilterDeny,
			"${subject.p} reads a PIP that depends on the resource, which check/filter does not have"},
		{"two rules that apply", inappPolicy("q", "true", inappDUP, reading("true"),
			strings.Replace(reading("true"), `"r"`, `"r2"`, 1)), FilterDeny,
			"${subject.p} reads a PIP that depends on the resource, which check/filter does not have"},
		{"a rule whose target is false", inappPolicy("q", "true", inappPO, reading("operation == 'write'")),
			FilterCondition + ` "base==1"`, ""},
		{"below a target over the PIP", inappPolicy("q", "subject.p == 'v'", inappDUP, reading("true")), FilterDeny, ""},
		{"below a target over the PIP that cannot deny", inappPolicy("q", "subject.p == 'v'", inappPO, reading("true")),
			FilterCondition + ` "base==1"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fa, hits, failed := filterCallsOf(t, inappSet("s", "true", inappDO,
				inappPolicy("p", "true", inappPO, allowed), tc.sets), uncalledPIPs, uncalledRequest(t), uncalledAnswers)
			if got := filterText(fa, policyir.DialectRSQL); got != tc.want || fa.Reason != tc.reason {
				t.Errorf("check/filter = %s, reason %q; want %s, reason %q", got, fa.Reason, tc.want, tc.reason)
			}
			if hits["p"] != 0 || len(failed) != 0 {
				t.Errorf("subject.p: %d calls, failures and warnings %q; want none", hits["p"], failed)
			}
		})
	}
}

// ADR-0098 R16, R20, R27, and R28 rule the call out before R31. IS NULL tells
// an absent value from an unknown one.
func TestARuleThatKeepsAPIPUncalledForTheSubjectDecidesBeforeTheResource(t *testing.T) {
	t.Parallel()
	const isNull = FilterCondition + ` "x==1"`
	pip := func(url, attributes string) string {
		return `{"pips": [{"tenantId": "t1", "name": "subject.p", "pipType": "GENERAL", "url": "` + url +
			`", "requestAttributes": {"id": "${resource.id}"` + attributes + `}}, {"tenantId": "t1", "name": "subject.big",
			"pipType": "TOKEN", "claim": "absent", "defaultValue": "` + strings.Repeat("v", maxTextBytes+1) + `"}]}`
	}
	for _, tc := range []struct {
		name, pips string
		edit       func(*Request)
		want       string
		failed     bool
	}{
		{"a user", pip("http://p", ""), func(*Request) {}, FilterDeny, false},
		{"an anonymous subject", pip("http://p", ""), func(r *Request) { r.Anonymous = true }, isNull, false},
		{"a subject of the type SERVICE", pip("http://p", ""),
			func(r *Request) { r.Claims = object(t, `{"level": "external"}`) }, FilterDeny, true},
		{"a refused url", pip("http://p/${subject.id}", ""),
			func(r *Request) { r.Values = subjectValues(t, `"bad?"`) }, FilterDeny, true},
		{"requestAttributes the agent cannot read", pip("http://p", `, "b": "${subject.big}"`),
			func(*Request) {}, FilterDeny, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := uncalledRequest(t)
			tc.edit(&req)
			fa, hits, failed := filterCallsOf(t, inappSet("s", "true", inappDUP, inappPolicy("p", "true", inappDUP,
				withRSQL(inappRule("r", "true", "subject.p IS NULL", "ALLOW"), "x==1"))), tc.pips, req, uncalledAnswers)
			if got := filterText(fa, policyir.DialectRSQL); got != tc.want {
				t.Errorf("check/filter = %s, want %s", got, tc.want)
			}
			if got := slices.Contains(failed, "subject.p"); got != tc.failed || hits["p"] != 0 {
				t.Errorf("subject.p failed = %t after %d calls (failures and warnings %q), want %t after 0", got, hits["p"],
					failed, tc.failed)
			}
		})
	}
}

// For these subjects a rule other than ADR-0098 R31 keeps the agent from
// calling subject.p, so what its call would send does not change the filter.
func TestAPIPKeptUncalledForTheSubjectIsComparedAlikeWhateverItSends(t *testing.T) {
	t.Parallel()
	pip := func(attributes string) string {
		return `{"pips": [{"tenantId": "t1", "name": "subject.p", "pipType": "GENERAL", "url": "http://p/${subject.id}",
			"requestAttributes": {` + attributes + `}}, {"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL",
			"url": "http://g", "requestAttributes": {}}]}`
	}
	answers := map[string]fixedAnswer{"p": {http.StatusOK, `["v"]`}, "g": {http.StatusOK, `["v", "w"]`}}
	for _, subject := range []struct {
		name string
		edit func(*Request)
	}{
		{"an anonymous subject", func(r *Request) { r.Anonymous = true }},
		{"a subject whose id the url refuses", func(r *Request) { r.Values = subjectValues(t, `"bad?"`) }},
	} {
		for _, condition := range []string{"subject.p == 'v'", "subject.p != 'v'", "subject.p NOT IN 'v', 'w'",
			"subject.p IS NOT NULL", "subject.p == subject.g", "subject.g NOT CONTAINS subject.p", "subject.p != resource.a",
			"resource.a IN subject.p"} {
			for _, effect := range []string{"ALLOW", "DENY"} {
				t.Run(subject.name+"/"+effect+" where "+condition, func(t *testing.T) {
					t.Parallel()
					req := uncalledRequest(t)
					subject.edit(&req)
					sets := inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDO,
						withRSQL(inappRule("a", "true", "true", "ALLOW"), "base==1"),
						withRSQL(inappRule("r", "true", condition, effect), "r==1")))
					got, _, _ := filterCallsOf(t, sets, pip(`"id": "${resource.id}"`), req, answers)
					want, _, _ := filterCallsOf(t, sets, pip(""), req, answers)
					if g, w := filterText(got, policyir.DialectRSQL), filterText(want, policyir.DialectRSQL); g != w {
						t.Errorf("check/filter = %s where the call would send the resource, and %s where it would not", g, w)
					}
				})
			}
		}
	}
}
