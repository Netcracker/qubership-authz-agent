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
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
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
	return Request{Body: Body{Operation: "read", ResourceType: "doc"}, Roles: []jsonvalue.Value{"R"},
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
		{"one inside a longer text, which the call sends as written",
			`"pipType": "GENERAL", "requestAttributes": {"id": "id-${resource.id}"}`, 1},
		{"two of them in one text", `"pipType": "FILTERED", "requestAttributes": {"id": "${resource.id}${resource.id}"}`, 1},
		{"one inside a longer text beside a whole one",
			`"pipType": "GENERAL", "requestAttributes": {"id": "id-${resource.id}", "owner": "${resource.owner}"}`, 0},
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
		{"an anonymous subject", pip("http://p", ""), func(r *Request) { maps.Copy(r.Values, anonymousType()) }, isNull, false},
		{"a subject of the type SERVICE", pip("http://p", ""),
			func(r *Request) { SubjectOf(SubjectToken{Claims: object(t, `{"level": "external"}`)}).Apply(r) }, FilterDeny, true},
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
		{"an anonymous subject", func(r *Request) { maps.Copy(r.Values, anonymousType()) }},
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

// A comparison of subject.p with an operand that fails it denies beside an
// ALLOW rule for every row, and one that only some answer of subject.p would
// fail does not.
func TestOnlyTheKnownOperandFailsAComparisonWithAPIPTheFilterDoesNotCall(t *testing.T) {
	t.Parallel()
	both := func(first, second string) string {
		return inappSet("s", "true", inappPO, inappPolicy("p", "true", inappPO, first, second))
	}
	all := inappRule("all", "true", "true", "ALLOW")
	reads := func(effect, condition string) string { return inappRule("r", "true", condition, effect) }
	null := map[string]fixedAnswer{"g": {http.StatusOK, `[null]`}}
	for _, tc := range []struct {
		name, sets string
		answers    map[string]fixedAnswer
		want       string
	}{
		{"a key of the permission scope outside an iterate",
			both(all, reads("ALLOW", "subject.p == subject.permissionScope.k")), uncalledAnswers, FilterDeny},
		{"the same key before the rule for every row",
			both(reads("ALLOW", "subject.p == subject.permissionScope.k"), all), uncalledAnswers, FilterDeny},
		{"the same key in a DENY rule",
			both(all, reads("DENY", "subject.p != subject.permissionScope.k")), uncalledAnswers, FilterDeny},
		{"a list of one null from a called PIP", both(all, reads("ALLOW", "subject.g == subject.p")), null, FilterDeny},
		{"the roles beside an answer null", both(all, reads("ALLOW", "subject.roles CONTAINS ANY subject.p")),
			uncalledAnswers, FilterAllow},
		{"the roles beside an answer null in a DENY rule",
			both(all, reads("DENY", "subject.roles NOT CONTAINS ANY subject.p")), uncalledAnswers, FilterAllow},
		{"the roles beside a list of one null", both(all, reads("ALLOW", "subject.roles CONTAINS subject.p")),
			uncalledAnswers, FilterAllow},
		{"a called PIP beside an answer null", both(all, reads("ALLOW", "subject.g CONTAINS ANY subject.p")),
			uncalledAnswers, FilterAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := uncalledRequest(t)
			req.Values[`["subj","roles"]`] = resolved(t, "VALUE", `["R"]`)
			fa, _, _ := filterCallsOf(t, tc.sets, uncalledPIPs, req, tc.answers)
			if fa.Result != tc.want {
				t.Errorf("check/filter = %s, want %s", fa.Result, tc.want)
			}
		})
	}
}

// uncalledAnswer is an answer of a PIP that check/filter does not call. fails
// is set where the answer by itself can fail a comparison: null, an empty
// list, a list that holds null, and a list of one element that is no string
// (ADR-0083 R11, item 8 of the unknown values of ADR-0098).
type uncalledAnswer struct {
	specOperand
	fails bool
}

// uncalledAnswersOf returns the answers of the GENERAL PIP of the side given.
func uncalledAnswersOf(t *testing.T, side string) []uncalledAnswer {
	t.Helper()
	var out []uncalledAnswer
	for _, o := range specOperands(t, spectables.KindPIPGeneral, side) {
		if o.State == spectables.StateError || o.State == spectables.StateAbsent {
			continue // a call that fails, and an anonymous subject
		}
		var list []any
		if err := json.Unmarshal([]byte(o.json), &list); err != nil {
			list = nil // no list
		}
		out = append(out, uncalledAnswer{o, slices.Contains(list, nil) || o.State != spectables.StateValue ||
			o.Class == spectables.ClassNullElement})
	}
	return out
}

// The expected answer of the filter comes from what check/resource decides
// for each answer of the PIP: an ALLOW rule on the comparison alone allows
// where every answer makes it true, a DENY rule where every answer makes it
// false (ADR-0098 R2), and an ALLOW rule beside one for every row unless the
// comparison fails with an answer that fails nothing by itself (ADR-0098 R11).
func TestTheFilterAnswersAComparisonWithAPIPItDoesNotCallByTheAnswersOfTheCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("a search over many generated policies, which a run without -short makes")
	}
	t.Parallel()
	for _, kind := range spectables.Kinds {
		if slices.Contains(specResourceKinds, kind) || kind == spectables.KindNull || kind == spectables.KindPIPGeneral {
			continue // the filter knows no row, and it calls no GENERAL PIP of these tests
		}
		for _, side := range []string{"l", "r"} {
			if kind == spectables.KindPattern && side == "l" {
				continue
			}
			t.Run(fmt.Sprintf("%s on side %s", kind, side), func(t *testing.T) {
				t.Parallel()
				checkUncalledPair(t, kind, side)
			})
		}
	}
}

// checkUncalledPair asks about every binary operator between each operand of
// kind, which stands on the side given, and a PIP that the filter does not call.
func checkUncalledPair(t *testing.T, kind spectables.Kind, side string) {
	t.Helper()
	selector, pipSide := "operation", "r"
	if kind == spectables.KindOperation {
		selector = "resourceType"
	}
	if side == "r" {
		pipSide = "l"
	}
	answers := uncalledAnswersOf(t, pipSide)
	var known []specOperand
	points := map[string]bool{}
	for _, o := range specOperands(t, kind, side) {
		if !points[o.point()] {
			points[o.point()], known = true, append(known, o)
		}
	}
	var cases []specCase
	index := map[specCase]int{}
	settled := map[spectables.Key]specCell{}
	var examples []specExample
	var fails []bool // by example
	for _, k := range known {
		for _, a := range answers {
			l, r := k, a.specOperand
			if side == "r" {
				l, r = r, l
			}
			if !specTogether(l, r) {
				continue
			}
			e := specExample{l: l, r: &r}
			for _, op := range spectables.Operators {
				if op.Unary() || (op == spectables.OpMatch || op == spectables.OpNotMatch) != (kind == spectables.KindPattern) ||
					specOutcome(t, op, l, &r, settled).cell.Outcome == spectables.OutcomeUnsupported {
					continue
				}
				c := specCase{op: op, l: l.text, r: r.text, unknown: true,
					iterate: kind == spectables.KindSubjPermissionScope && k.State != spectables.StateScopeOutside}
				i, ok := index[c]
				if !ok {
					i = len(cases)
					index[c], cases = i, append(cases, c)
				}
				e.cases = append(e.cases, i)
			}
			examples, fails = append(examples, e), append(fails, a.fails)
		}
	}
	if len(cases) == 0 {
		return
	}
	checks := specAnswers(t, specTree(t, cases, true, specSelector), cases, examples)
	type question struct {
		known string
		c     int
	}
	type outcomes struct {
		known              specOperand
		notT, notF, failed string // an answer that gives the outcome, "" for none
	}
	seen := map[question]*outcomes{}
	var order []question
	for x, e := range examples {
		k, a := e.l, *e.r
		if side == "r" {
			k, a = a, k
		}
		for y, c := range e.cases {
			q := question{k.point(), c}
			if seen[q] == nil {
				seen[q], order = &outcomes{known: k}, append(order, q)
			}
			o, got := seen[q], checks[x][y]
			if !got.t {
				o.notT = a.json + " " + string(a.State)
			}
			if !got.f {
				o.notF = a.json + " " + string(a.State)
			}
			if got.cause && !fails[x] {
				o.failed = a.json + " " + string(a.State)
			}
		}
	}
	m, err := GenerateFilter(specTree(t, cases, true, selector), table(t), agentOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	pq := prepareFilter(t, m)
	for _, x := range order {
		o := seen[x]
		for _, way := range []struct{ id, rule, deniedBy string }{
			{"t", "an ALLOW rule on it", o.notT}, {"f", "a DENY rule on it", o.notF},
			{"c", "an ALLOW rule on it beside one for every row", o.failed},
		} {
			q := specAsk(m, o.known, nil)
			if name := fmt.Sprintf("%d%s", x.c, way.id); selector == "operation" {
				q.req.Body.Operation = name
			} else {
				q.req.Body.ResourceType = name
			}
			q.req.Body.HasResource, q.req.Body.Resource = false, nil
			want := FilterAllow
			if way.deniedBy != "" {
				want = FilterDeny
			}
			if got := specFilter(t, m, pq, q); got != want {
				t.Errorf("%s with %s: check/filter of %s = %s, want %s; check/resource denies with the answer %q",
					cases[x.c], o.known, way.rule, got, want, way.deniedBy)
			}
		}
	}
}

// The target of the rule for write leaves its decision unknown, not failed, and
// the decision of read that depends on it is as unknown.
func TestADecisionOverAPIPTheFilterDoesNotCallIsUnknownToTheRuleThatReadsIt(t *testing.T) {
	t.Parallel()
	set := func(id, target, rule string) string {
		return inappSet(id, "true", inappDO, inappPolicy("p"+id, target, inappDO, rule))
	}
	sets := set("read", "operation == 'read'", inappRule("r1", "true", "subject denied 'write' on resource", "ALLOW")) +
		"," + set("write", "operation == 'write'", inappRule("r2", "subject.p == 'x'", "true", "ALLOW"))
	fa, _, _ := filterCallsOf(t, sets, uncalledPIPs, uncalledRequest(t), uncalledAnswers)
	if fa.Result != FilterDeny {
		t.Errorf("check/filter of read = %s, want %s", fa.Result, FilterDeny)
	}
}
