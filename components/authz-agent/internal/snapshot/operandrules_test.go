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
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen"
)

// operand is an operand of the comparisons whose outcomes ADR-0083 and
// ADR-0098 settle before the values are compared.
type operand struct {
	text string
	// missing is set for a resource attribute whose path finds nothing
	// (ADR-0083 R14), for a remote PIP of an anonymous subject (ADR-0098
	// R27), and for a key that the grant of the pass lacks (ADR-0083 R18).
	missing bool
	// scope is set for a key of the permission scope, which the comparisons
	// read outside an iterate (ADR-0098 R21).
	scope bool
	// odd is the list of one value that is not a string that a PIP answers or
	// a claim holds (ADR-0083 R11).
	odd string
	// several is set for a PIP that has several values (ADR-0083 R16).
	several bool
	// subjectList is set for a multi-valued attribute of the subject with
	// several values, which CONTAINS and NOT CONTAINS alone read as one value, on
	// their right (ADR-0083 R16).
	subjectList bool
	// failed is set for an operand that is a failed value (ADR-0098 R1).
	failed bool
	// literal is set for the literal null over a resource whose attribute null
	// is null, [], or not there (ADR-0083 R17).
	literal bool
}

// readsRow reports whether the operand is an attribute of the resource, which
// check/filter does not have.
func (o operand) readsRow() bool { return strings.HasPrefix(o.text, "resource.") || o.literal }

// comparison is a comparison of left with right, or with the text that op
// ends in where right is empty.
type comparison struct {
	left  operand
	op    string
	right operand
}

func (c comparison) String() string {
	return strings.TrimSpace(c.left.text + " " + c.op + " " + c.right.text)
}

// binaryOperators take an operand on each side.
var binaryOperators = []string{"==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN", "CONTAINS", "NOT CONTAINS",
	"CONTAINS ANY", "NOT CONTAINS ANY", "IS SUBSET", "IS NOT SUBSET"}

// unaryOperators compare their left operand with nothing or with a literal.
var unaryOperators = []string{"IS NULL", "IS NOT NULL", "IS EMPTY", "IS NOT EMPTY", "MATCH x*", "NOT MATCH x*",
	"== 'x'", "!= 'x'", "!= 5", "< 7", ">= 7", "IN 'x', 'y'", "NOT IN 'x', 'y'", "CONTAINS 'x'", "NOT CONTAINS 'x'",
	"CONTAINS ANY 'x', 'y'", "NOT CONTAINS ANY 'x', 'y'", "IS SUBSET 'x', 'y'", "IS NOT SUBSET 'x', 'y'"}

// readsOneValue are the operators that read one value from the operand on their
// left and on their right (ADR-0083 R11).
var readsOneValue = struct{ left, right []string }{
	left: []string{"==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN", "IS NULL", "IS NOT NULL", "MATCH x*", "NOT MATCH x*",
		"== 'x'", "!= 'x'", "!= 5", "< 7", ">= 7", "IN 'x', 'y'", "NOT IN 'x', 'y'"},
	right: []string{"==", "!=", "<", "<=", ">", ">=", "CONTAINS", "NOT CONTAINS"},
}

// settled is the outcome that the rules on the operands alone give c, in the
// order in which they apply, or "" where the values decide it. The tables of
// the generator take no part in it.
func settled(c comparison, inTarget bool) string {
	switch {
	case c.left.missing || c.right.missing:
		if c.op == "IS NULL" {
			return "T"
		}
		return "F"
	case c.left.several && slices.Contains(readsOneValue.left, c.op),
		c.right.several && slices.Contains(readsOneValue.right, c.op),
		c.right.subjectList && (c.op == "CONTAINS" || c.op == "NOT CONTAINS"):
		return "F"
	case c.left.scope || c.right.scope:
		if inTarget {
			return "F"
		}
		return "U"
	case c.left.failed || c.right.failed:
		return "U"
	case c.left.odd != "" && slices.Contains(readsOneValue.left, c.op),
		c.right.odd != "" && slices.Contains(readsOneValue.right, c.op):
		return "U"
	case c.left.literal || c.right.literal:
		switch {
		case c.op == "IS NULL":
			return "T"
		case c.op != "IS EMPTY" && c.op != "IS NOT EMPTY":
			return "F"
		}
	case c.left.odd == "[null]" && strings.HasPrefix(c.op, "CONTAINS"), c.right.odd == "[null]" && c.op == "IN":
		return "F"
	case c.left.odd == "[null]" && strings.HasPrefix(c.op, "NOT CONTAINS"), c.right.odd == "[null]" && c.op == "NOT IN":
		return "T"
	}
	return ""
}

// failedPIPs are the PIPs without a readable value: one whose source answers
// 500, and one that the tenant does not declare.
var failedPIPs = []operand{{text: "subject.failed", failed: true}, {text: "subject.nosuch", failed: true}}

// operandBodies are the answers of the PIPs, by the path of their url. The
// PIP failed answers 500, and so does the entitlements service for the user
// u500.
var operandBodies = map[string]string{
	"/string": `["x"]`, "/strings": `["x", "5"]`, "/odd5": `[5]`, "/oddtrue": `[true]`, "/oddnull": `[null]`,
	"/oddobject": `[{"k": "v"}]`, "/ent": grantOf(`"x", "5"`), "/emptylist": `[]`,
	"/scope":     `{"permissionScope": [{"policies": [{"scopeItems": [{"key": "k", "values": [{"id": "x"}]}]}]}]}`,
	"/onestring": `["x", "x"]`, "/onelist": `[["x", "y"], ["x", "y"]]`,
	"/onefraction": `[0.300000000000000010, 0.3]`, "/oddnulls": `[null, null]`, "/withnull": `["v", null]`, "/onerole": `["r1"]`, "/stringv": `["v"]`, "/none": `null`,
}

// oddClaims are the claims of severalValuesUser that hold a list of one value
// that is not a string, by the name of the TOKEN PIP that reads them.
var oddClaims = map[string]string{"claim5": `[5]`, "claimnull": `[null]`, "claimnulls": `[null, null]`,
	"claimobject": `[{"k": "v"}]`}

// scalarTexts are the numbers and booleans that a PIP returns, by the name of
// the resource attribute that holds the same value.
var scalarTexts = map[string]string{"zero": `0`, "five": `5`, "minus": `-1`, "fraction": `5.0`, "huge": `1e400`,
	"yes": `true`, "no": `false`}

// operandPIPs declares a GENERAL PIP per path of operandBodies, one that
// fails, a FILTERED, a HEADER, and a TOKEN one of several values
// ([severalValues]), a TOKEN one per claim of oddClaims, and three PIPs per scalar: a GENERAL one that answers it, a GENERAL
// one whose jsonPath selects it, and a FILTERED one that answers it.
func operandPIPs() string {
	pip := func(name, pipType, path, extra string) string {
		return fmt.Sprintf(`{"tenantId": "a", "name": "subject.%s", "pipType": %q, "url": "http://pip/%s",
			"httpMethod": "GET"%s}`, name, pipType, path, extra)
	}
	pips := []string{pip("failed", "GENERAL", "failed", ""), pip("filteredstrings", "FILTERED", "strings", ""),
		`{"tenantId": "a", "name": "subject.header", "pipType": "HEADER", "header": "x-operand"}`,
		`{"tenantId": "a", "name": "subject.token", "pipType": "TOKEN", "claim": "operand"}`,
		`{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING",
			"customMapping": {"subject.id": {"u1": ["x", "5"]}}}`}
	for _, path := range slices.Sorted(maps.Keys(operandBodies)) {
		if path != "/ent" && path != "/scope" {
			pips = append(pips, pip(path[1:], "GENERAL", path[1:], ""))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(oddClaims)) {
		pips = append(pips, fmt.Sprintf(`{"tenantId": "a", "name": "subject.%[1]s", "pipType": "TOKEN", "claim": %[1]q}`, name))
	}
	for _, name := range slices.Sorted(maps.Keys(scalarTexts)) {
		pips = append(pips, pip("whole"+name, "GENERAL", "whole/"+name, ""),
			pip("path"+name, "GENERAL", "path/"+name, `, "type": "JSON", "jsonPath": "$.k"`),
			pip("filtered"+name, "FILTERED", "whole/"+name, ""))
	}
	return strings.Join(pips, ",")
}

func answerOfOperand(path, _ string) (int, string) {
	if name, ok := strings.CutPrefix(path, "/whole/"); ok {
		return http.StatusOK, scalarTexts[name]
	}
	if name, ok := strings.CutPrefix(path, "/path/"); ok {
		return http.StatusOK, `{"k": ` + scalarTexts[name] + `}`
	}
	if strings.HasPrefix(path, "/ent/") && !strings.HasSuffix(path, "/u500") {
		return http.StatusOK, operandBodies["/ent"]
	}
	if body, ok := operandBodies[path]; ok {
		return http.StatusOK, body
	}
	if strings.HasPrefix(path, "/scope") {
		return http.StatusOK, operandBodies["/scope"]
	}
	return http.StatusInternalServerError, "oops"
}

// operandRow is the resource of the comparisons, with the scalars of
// scalarTexts beside values of the other types.
func operandRow() string {
	attrs := []string{`"text": "x"`, `"digits": "5"`, `"infinity": "Infinity"`, `"list": ["x", 5, true]`, `"nulls": [null]`, `"null": null`,
		`"empty": []`, `"object": {"k": "v"}`}
	for _, name := range slices.Sorted(maps.Keys(scalarTexts)) {
		attrs = append(attrs, fmt.Sprintf(`%q: %s`, name, scalarTexts[name]))
	}
	return "{" + strings.Join(attrs, ",") + "}"
}

// operandOutcomes evaluates each comparison for the subject over the resource
// row, which check/filter does not get, and returns its
// outcome in a rule condition or, inTarget, in a policy target: T, F, or U for
// an unknown one. With filter it returns F or "T or U", all that the answer
// ALLOW or DENY of check/filter tells of a DENY rule without a predicate.
func operandOutcomes(t *testing.T, src *bulkSources, subject Subject, row string, cs []comparison, inTarget, filter bool) []string {
	t.Helper()
	return outcomesInSet(t, src, subject, row, cs, inTarget, filter, operandPIPs(), "")
}

// scopePIP answers one grant, which holds the key k alone.
const scopePIP = `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://pip/scope"}`

// outcomesInSet is operandOutcomes for a policy set with the further members
// extra, over the PIPs pips.
func outcomesInSet(t *testing.T, src *bulkSources, subject Subject, row string, cs []comparison, inTarget, filter bool, pips, extra string) []string {
	t.Helper()
	set := loadComparisons(t, src, cs, inTarget, filter, pips, extra)
	if filter {
		return set.filtered(t, subject)
	}
	return set.checked(t, subject, row)
}

// comparisonSet is a policy set with a DENY rule per comparison of cs, each
// under an operation of its own.
type comparisonSet struct {
	r   *Registry
	src *bulkSources
	cs  []comparison
}

func loadComparisons(t *testing.T, src *bulkSources, cs []comparison, inTarget, withFilter bool, pips, extra string) comparisonSet {
	t.Helper()
	policies := []string{`{"policyId": "allow", "tenantId": "a", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES",
		"rules": [{"ruleId": "allow", "tenantId": "a", "target": "true", "effect": "ALLOW"}]}`}
	for i, c := range cs {
		target, condition := fmt.Sprintf("operation == 'op%d'", i), c.String()
		if inTarget {
			target, condition = target+" AND "+condition, "true"
		}
		policies = append(policies, fmt.Sprintf(`{"policyId": "p%[1]d", "tenantId": "a", "target": %[2]q,
			"combiningAlgorithm": "DENY_OVERRIDES", "rules": [{"ruleId": "r%[1]d", "tenantId": "a", "target": "true",
			"condition": %[3]q, "effect": "DENY"}]}`, i, target, condition))
	}
	setJSON := `{"policySetId": "s", "name": "s",
		"status": "ACTIVE", "tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES"` + extra + `,
		"policies": [` + strings.Join(policies, ",") + `]}`
	var r *Registry
	if withFilter {
		r = bulkRegistry(t, src, 4, pips, setJSON)
	} else {
		r = checkOnlyRegistry(t, src, 4, pips, setJSON)
	}
	return comparisonSet{r: r, src: src, cs: cs}
}

// filtered returns the outcomes that check/filter tells ([operandOutcomes]).
func (s comparisonSet) filtered(t *testing.T, subject Subject) []string {
	t.Helper()
	return s.filteredSelected(t, subject, nil)
}

// filteredSelected is filtered restricted to the comparisons for which ask is
// nil or returns true.
func (s comparisonSet) filteredSelected(t *testing.T, subject Subject, ask func(int, comparison) bool) []string {
	t.Helper()
	out := make([]string, len(s.cs))
	for i, c := range s.cs {
		if ask != nil && !ask(i, c) {
			continue
		}
		op := fmt.Sprintf("op%d", i)
		got, err := s.r.Filter(context.Background(), FilterRequest{Subject: subject, ResourceType: "doc", Operation: &op})
		if err != nil {
			t.Fatalf("Filter(%s): %v", c, err)
		}
		out[i] = map[string]string{regogen.FilterAllow: "F", regogen.FilterDeny: "T or U"}[got.Result]
	}
	return out
}

func outcomeOf(t *testing.T, c comparison, got Result) string {
	t.Helper()
	switch {
	case got.Allowed:
		return "F"
	case got.Reason == ReasonDenied:
		return "T"
	case strings.HasPrefix(got.Reason, ReasonUnknown):
		return "U"
	}
	t.Fatalf("Decide(%s) = %+v", c, got)
	return ""
}

// checkedOne returns the outcome for comparison i over row in a single request
// and in a bulk request of one item, clearing src.calls after the single
// request.
func (s comparisonSet) checkedOne(t *testing.T, subject Subject, row string, i int) string {
	t.Helper()
	entry := readEntry(t, row)
	entry.Ops = []*regogen.Key{regogen.NewKey(fmt.Sprintf("op%d", i))}
	single := outcomeOf(t, s.cs[i], decide(t, s.r, Request{Subject: subject, Entries: []regogen.Entry{entry}})[0])
	clear(s.src.calls)
	bulk := outcomeOf(t, s.cs[i], decide(t, s.r, Request{Subject: subject, Entries: []regogen.Entry{entry}, Bulk: true})[0])
	if single != bulk {
		t.Errorf("%s = %s in a single request, %s in a bulk one", s.cs[i], single, bulk)
	}
	return bulk
}

// checkedEach returns checkedOne for every comparison of s.
func (s comparisonSet) checkedEach(t *testing.T, subject Subject, row string) []string {
	t.Helper()
	out := make([]string, len(s.cs))
	for i := range s.cs {
		out[i] = s.checkedOne(t, subject, row, i)
	}
	return out
}

// checked returns the outcomes for the resource row in one bulk request. A
// single comparison is also asked in a request that is not a bulk, which has to
// give the same outcome and whose calls src does not count.
func (s comparisonSet) checked(t *testing.T, subject Subject, row string) []string {
	t.Helper()
	if len(s.cs) == 1 {
		return []string{s.checkedOne(t, subject, row, 0)}
	}
	out := make([]string, len(s.cs))
	entry := readEntry(t, row)
	entry.Ops = make([]*regogen.Key, len(s.cs))
	for i := range s.cs {
		entry.Ops[i] = regogen.NewKey(fmt.Sprintf("op%d", i))
	}
	for i, got := range decide(t, s.r, Request{Subject: subject, Entries: []regogen.Entry{entry}, Bulk: true}) {
		out[i] = outcomeOf(t, s.cs[i], got)
	}
	return out
}

// severalValues are the PIPs of severalValuesUser that have several values, one
// of each type.
var severalValues = []operand{{text: "subject.strings", several: true}, {text: "subject.filteredstrings", several: true},
	{text: "subject.header", several: true}, {text: "subject.token", several: true}}

// subjectLists are the lists of the subject that severalValuesUser has several
// values of.
var subjectLists = []operand{{text: "subject.roles", subjectList: true}, {text: "subject.scopes", subjectList: true},
	{text: "subject.permissions", subjectList: true}, {text: entitledPairs, subjectList: true}}

func severalValuesUser(t *testing.T) Subject {
	t.Helper()
	claims := `{"sub": "u1", "preferred_username": "alice", "operand": ["x", "5"], "scope": "x 5",
		"realm_access": {"roles": ["x", "5"]}`
	for name, claim := range oddClaims {
		claims += fmt.Sprintf(`, %q: %s`, name, claim)
	}
	user := subjectOfClaims(t, claims+"}")
	user.Headers["x-operand"] = "x,5"
	return user
}

func subjectOfClaims(t *testing.T, claims string) Subject {
	t.Helper()
	return Subject{Tenant: "a", Claims: mustObject(t, claims).(*jsonvalue.Object), Headers: map[string]string{}}
}

// The other operators and operands are in the tests of this file that ask every
// combination; these rows hold the outcomes as literals.
func TestDecideAndFilterApplyTheRuleOfAnOperand(t *testing.T) {
	user := severalValuesUser(t)
	anonymous := Subject{Tenant: "a", Anonymous: true, Headers: map[string]string{}}
	cases := []struct {
		name                      string
		subject                   Subject
		comparison                string
		condition, target, filter string
		calls                     int
	}{
		{"a number of a PIP is ordered", user, "subject.wholefive > 3", "T", "T", "T or U", 1},
		{"a selected number is ordered", user, "subject.pathfive <= 3", "F", "F", "F", 1},
		{"a number of a PIP is in a list that holds its text", user, "subject.wholefive NOT IN '5', 'x'", "F", "F", "F", 1},
		{"a number of a PIP is not in a list without its text", user, "subject.wholefive NOT IN '6', 'x'", "T", "T", "T or U", 1},
		{"a number of a PIP matches no pattern", user, "subject.wholefive NOT MATCH x*", "F", "F", "F", 1},
		{"a string of a PIP matches a pattern", user, "subject.string MATCH x*", "T", "T", "T or U", 1},
		{"a list of one number is not ordered", user, "subject.odd5 > 7", "U", "U", "T or U", 1},
		{"a list of one number is a list", user, "subject.odd5 CONTAINS '7'", "F", "F", "F", 1},
		{"an absent attribute beside a failed source", user, "resource.none NOT IN subject.failed", "F", "F", "T or U", 1},
		{"an attribute beside a failed source", user, "resource.text NOT IN subject.failed", "U", "U", "T or U", 1},
		{"a key of the permission scope", user, "subject.permissionScope.k != 'x'", "U", "F", "T or U", 0},
		{"entitlements of a user", user, entitledDocs + " NOT CONTAINS 'x'", "T", "T", "T or U", 1},
		{"several values of a claim", user, "subject.token != 5", "F", "F", "F", 0},
		{"several values beside a failed source", user, "subject.failed != subject.header", "F", "F", "F", 1},
		{"several values before a failed source", user, "subject.filteredstrings NOT IN subject.failed", "F", "F", "F", 2},
		{"several values read as a list", user, "subject.token NOT CONTAINS '7'", "T", "T", "T or U", 0},
		{"an answer that repeats a string", user, "subject.onestring == 'x'", "T", "T", "T or U", 1},
		{"an answer that spells one number in two ways", user, "subject.onefraction == 0.3", "T", "T", "T or U", 1},
		{"a claim of one number is a list", user, "subject.claim5 NOT IN '7', 'x'", "U", "U", "T or U", 0},
		{"a claim of one number read as a list", user, "subject.claim5 CONTAINS 5", "T", "T", "T or U", 0},
		{"the id of the subject", user, "subject.id NOT IN '7', 'x'", "T", "T", "T or U", 0},
		{"a claim of nulls without the string", user, "subject.claimnulls NOT CONTAINS 'x'", "T", "T", "T or U", 0},
		{"a claim of nulls holds no text null", user, "subject.claimnulls CONTAINS 'null'", "F", "F", "F", 0},
		{"a null beside the string looked for", user, "subject.withnull CONTAINS 'v'", "T", "T", "T or U", 1},
		{"a null beside another string", user, "subject.withnull NOT CONTAINS 'x'", "T", "T", "T or U", 1},
		{"a null beside the string that NOT CONTAINS rules out", user, "subject.withnull NOT CONTAINS 'v'", "F", "F", "F", 1},
		{"a null on the right of NOT IN", user, "subject.string NOT IN subject.withnull", "T", "T", "T or U", 2},
		{"a null on the right of IN beside the string", user, "subject.stringv IN subject.withnull", "T", "T", "T or U", 2},
		{"a null on both sides", user, "subject.oddnull CONTAINS ANY subject.withnull", "F", "F", "F", 2},
		{"a null on both sides under a negation", user, "subject.oddnull NOT CONTAINS ANY subject.withnull", "T", "T", "T or U", 2},
		{"a null on the left of IS SUBSET", user, "subject.withnull IS SUBSET subject.withnull", "F", "F", "F", 1},
		{"a null on the right of IS SUBSET", user, "subject.stringv IS SUBSET subject.withnull", "T", "T", "T or U", 2},
		{"a list of null is not empty", user, "subject.oddnull IS EMPTY", "F", "F", "F", 1},
		{"a null beside a string is another value", user, "subject.withnull == 'v'", "F", "F", "F", 1},
		{"an answer that repeats null", user, "subject.oddnulls IS NULL", "U", "U", "T or U", 1},
		{"a source that the tenant does not declare, before an absent attribute", user, "subject.nosuch == resource.none", "F", "F", "T or U", 0},
		{"a source that the tenant does not declare, after several values", user, "subject.token != subject.nosuch", "F", "F", "F", 0},
		{"an answer that repeats a list", user, "subject.onelist == '[x, y]'", "T", "T", "T or U", 1},
		{"the literal null", user, "resource.null != null", "F", "F", "T or U", 0},
		{"the literal null before a failed source", user, "null NOT IN subject.failed", "U", "U", "T or U", 1},
		{"the literal null as a pattern", user, "subject.string NOT MATCH null", "T", "T", "T or U", 1},
		{"a PIP of an anonymous subject", anonymous, "subject.strings NOT CONTAINS 'y'", "F", "F", "F", 0},
		{"a PIP of a user", user, "subject.strings NOT CONTAINS 'y'", "T", "T", "T or U", 1},
	}
	cs := make([]comparison, len(cases))
	for i, tc := range cases {
		cs[i] = comparison{left: operand{text: tc.comparison}}
	}
	condSrc := &bulkSources{answer: answerOfOperand}
	condSet := loadComparisons(t, condSrc, cs, false, true, operandPIPs(), "")
	targetSrc := &bulkSources{answer: answerOfOperand}
	targetSet := loadComparisons(t, targetSrc, cs, true, false, operandPIPs(), "")
	row := operandRow()
	for i, tc := range cases {
		for _, place := range []struct {
			name             string
			want             string
			inTarget, filter bool
		}{{"condition", tc.condition, false, false}, {"target", tc.target, true, false}, {"filter", tc.filter, false, true}} {
			t.Run(tc.name+"/"+place.name, func(t *testing.T) {
				set, src := condSet, condSrc
				if place.inTarget {
					set, src = targetSet, targetSrc
				}
				clear(src.calls)
				var got string
				if place.filter {
					got = set.filteredSelected(t, tc.subject, func(idx int, _ comparison) bool { return idx == i })[i]
				} else {
					got = set.checkedOne(t, tc.subject, row, i)
				}
				calls := 0
				for _, n := range src.calls {
					calls += n
				}
				if got != place.want || calls != tc.calls {
					t.Errorf("%s = %s after %d calls, want %s after %d", tc.comparison, got, calls, place.want, tc.calls)
				}
			})
		}
	}
}

func TestAComparisonWithAKeyThatTheGrantLacksIsFalse(t *testing.T) {
	user := severalValuesUser(t)
	cases := []struct{ comparison, check, filter string }{
		{"subject.none NOT CONTAINS subject.permissionScope.nokey", "F", "F"},
		{"subject.none NOT CONTAINS subject.permissionScope.k", "T", "T or U"},
		{"subject.failed != subject.permissionScope.nokey", "F", "F"},
		{"subject.failed != subject.permissionScope.k", "U", "T or U"},
		{"subject.permissionScope.nokey NOT IN 'y'", "F", "F"},
		{"subject.permissionScope.nokey IS NULL", "T", "T or U"},
	}
	cs := make([]comparison, len(cases))
	for i, tc := range cases {
		cs[i] = comparison{left: operand{text: tc.comparison}}
	}
	pips := operandPIPs() + "," + scopePIP
	condSet := loadComparisons(t, &bulkSources{answer: answerOfOperand}, cs, false, true, pips, iterateScope)
	targetSet := loadComparisons(t, &bulkSources{answer: answerOfOperand}, cs, true, false, pips, iterateScope)
	condGot := condSet.checkedEach(t, user, operandRow())
	targetGot := targetSet.checkedEach(t, user, operandRow())
	filterGot := condSet.filtered(t, user)
	for i, tc := range cases {
		for _, place := range []struct{ name, got, want string }{
			{"condition", condGot[i], tc.check}, {"target", targetGot[i], tc.check}, {"filter", filterGot[i], tc.filter},
		} {
			t.Run(tc.comparison+"/"+place.name, func(t *testing.T) {
				if place.got != place.want {
					t.Errorf("%s = %s, want %s", tc.comparison, place.got, place.want)
				}
			})
		}
	}
}

// The lists of the subject are given the same values in turn, and each has to
// answer as the others do.
func TestContainsReadsAListOfTheSubjectOnItsRightAsItsDistinctValues(t *testing.T) {
	type tcRow struct{ name, left, values, op, check, filter string }
	cases := []tcRow{
		{"two values that the attribute holds", "resource.both", `"r1", "r2"`, "CONTAINS", "F", "F"},
		{"two values that the attribute holds", "resource.both", `"r1", "r2"`, "NOT CONTAINS", "F", "F"},
		{"two values beside an empty list", "resource.empty", `"r1", "r2"`, "CONTAINS", "F", "F"},
		{"two values beside an empty list", "resource.empty", `"r1", "r2"`, "NOT CONTAINS", "F", "F"},
		{"two values beside null", "resource.null", `"r1", "r2"`, "CONTAINS", "F", "F"},
		{"two values beside null", "resource.null", `"r1", "r2"`, "NOT CONTAINS", "F", "F"},
		{"two values beside a failed source", "subject.failed", `"r1", "r2"`, "CONTAINS", "F", "F"},
		{"two values beside a failed source", "subject.failed", `"r1", "r2"`, "NOT CONTAINS", "F", "F"},
		{"a repeated value among two", "resource.empty", `"r1", "r2", "r1"`, "NOT CONTAINS", "F", "F"},
		{"one value that the attribute holds", "resource.tags", `"r1"`, "CONTAINS", "T", "T or U"},
		{"one value that the attribute holds", "resource.tags", `"r1"`, "NOT CONTAINS", "F", "T or U"},
		{"one value that the attribute lacks", "resource.tags", `"r3"`, "CONTAINS", "F", "T or U"},
		{"one value that the attribute lacks", "resource.tags", `"r3"`, "NOT CONTAINS", "T", "T or U"},
		{"one value beside a failed source", "subject.failed", `"r1"`, "NOT CONTAINS", "U", "T or U"},
		{"one value given twice", "resource.tags", `"r1", "r1"`, "CONTAINS", "T", "T or U"},
		{"one value given twice", "resource.tags", `"r1", "r1"`, "NOT CONTAINS", "F", "T or U"},
		{"one value given twice that a source holds", "subject.onerole", `"r1", "r1"`, "CONTAINS", "T", "T or U"},
		{"one value given twice that a source holds", "subject.onerole", `"r1", "r1"`, "NOT CONTAINS", "F", "F"},
		{"no value", "subject.onerole", ``, "CONTAINS", "F", "F"},
		{"no value", "subject.onerole", ``, "NOT CONTAINS", "T", "T or U"},
	}
	var order []string
	groups := map[string][]tcRow{}
	for _, tc := range cases {
		if _, ok := groups[tc.values]; !ok {
			order = append(order, tc.values)
		}
		groups[tc.values] = append(groups[tc.values], tc)
	}
	row := `{"both": ["r1", "r2"], "tags": ["r1"], "empty": [], "null": null}`
	for _, values := range order {
		answer := func(path, body string) (int, string) {
			if strings.HasPrefix(path, "/ent/") {
				return http.StatusOK, grantOf(values)
			}
			return answerOfOperand(path, body)
		}
		scopes := strings.NewReplacer(`"`, "", ",", "").Replace(values)
		subject := subjectOfClaims(t, `{"sub": "u1", "preferred_username": "alice", "scope": "`+scopes+`",
			"realm_access": {"roles": [`+values+`]}}`)
		pips := `{"tenantId": "a", "name": "subject.failed", "pipType": "GENERAL", "url": "http://pip/failed", "httpMethod": "GET"},
			{"tenantId": "a", "name": "subject.onerole", "pipType": "GENERAL", "url": "http://pip/onerole", "httpMethod": "GET"},
			{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING",
				"customMapping": {"subject.id": {"u1": [` + values + `]}}}`
		type entry struct {
			tc tcRow
			c  comparison
		}
		var entries []entry
		var cs []comparison
		for _, tc := range groups[values] {
			for _, list := range subjectLists {
				c := comparison{operand{text: tc.left}, tc.op, list}
				entries = append(entries, entry{tc, c})
				cs = append(cs, c)
			}
		}
		condSet := loadComparisons(t, &bulkSources{answer: answer}, cs, false, true, pips, "")
		targetSet := loadComparisons(t, &bulkSources{answer: answer}, cs, true, false, pips, "")
		condGot := condSet.checkedEach(t, subject, row)
		targetGot := targetSet.checkedEach(t, subject, row)
		filterGot := condSet.filtered(t, subject)
		for i, e := range entries {
			for _, place := range []struct{ name, got, want string }{
				{"condition", condGot[i], e.tc.check}, {"target", targetGot[i], e.tc.check}, {"filter", filterGot[i], e.tc.filter},
			} {
				t.Run(e.tc.name+"/"+e.c.String()+"/"+place.name, func(t *testing.T) {
					if place.got != place.want {
						t.Errorf("%s with the values [%s] = %s, want %s", e.c, values, place.got, place.want)
					}
				})
			}
		}
	}
}

func TestAFailedListOfTheSubjectOnTheRightIsUnknownBesideAnEmptyListAndNull(t *testing.T) {
	overLimit := `"r0"`
	for i := range 10000 {
		overLimit += fmt.Sprintf(`, "r%d"`, i+1)
	}
	nullPIP := `{"tenantId": "a", "name": "subject.none", "pipType": "GENERAL", "url": "http://pip/none", "httpMethod": "GET"}`
	row := `{"tags": ["r1"], "empty": [], "null": null}`
	for _, tc := range []struct{ name, id, pips, list string }{
		{"no MAPPING PIP", "u1", nullPIP, "subject.permissions"},
		{"more elements than a value may hold", "u1", nullPIP + `, {"tenantId": "a", "name": "subject.permissions",
			"pipType": "MAPPING", "customMapping": {"subject.id": {"u1": [` + overLimit + `]}}}`, "subject.permissions"},
		{"a failed call of the entitlements service", "u500", nullPIP, entitledPairs},
	} {
		user := subjectOfClaims(t, `{"sub": "`+tc.id+`", "realm_access": {"roles": []}}`)
		var cs []comparison
		for _, left := range []string{"resource.tags", "resource.empty", "resource.null", "subject.roles", "subject.none"} {
			for _, op := range []string{"IN", "NOT IN", "CONTAINS", "NOT CONTAINS", "CONTAINS ANY", "NOT CONTAINS ANY",
				"IS SUBSET", "IS NOT SUBSET"} {
				cs = append(cs, comparison{operand{text: left}, op, operand{text: tc.list}})
			}
		}
		condSet := loadComparisons(t, &bulkSources{answer: answerOfOperand}, cs, false, true, tc.pips, "")
		targetSet := loadComparisons(t, &bulkSources{answer: answerOfOperand}, cs, true, false, tc.pips, "")
		condGot := condSet.checkedEach(t, user, row)
		targetGot := targetSet.checkedEach(t, user, row)
		filterGot := condSet.filtered(t, user)
		for i, c := range cs {
			t.Run(tc.name+"/"+c.String(), func(t *testing.T) {
				for _, place := range []struct{ name, got, want string }{
					{"condition", condGot[i], "U"}, {"target", targetGot[i], "U"}, {"filter", filterGot[i], "T or U"},
				} {
					if place.got != place.want {
						t.Errorf("%s in a %s = %s, want %s", c, place.name, place.got, place.want)
					}
				}
			})
		}
	}
}

// entitledDocs are the entitlements of a type that [grantOf] does not grant, and
// entitledPairs those of the type that it grants.
const (
	entitledDocs  = "subject.entitledResources.of('doc').as('owner')"
	entitledPairs = "subject.entitledResources.of('pair').as('owner')"
)

// grantOf returns an answer of the entitlements service that grants the
// resources ids, the elements of a JSON list, of the type pair.
func grantOf(ids string) string {
	resources := []string{}
	for id := range strings.SplitSeq(ids, ", ") {
		if id != "" {
			resources = append(resources, `{"resourceId": `+id+`}`)
		}
	}
	return `{"entitlements": [{"resourceType": "pair", "references": [{"name": "owner", "resources": [` +
		strings.Join(resources, ",") + `]}]}]}`
}

// The outcome of a comparison that an operand settles whatever the other
// operand holds: one without a value, several values where the operator reads
// one, a key of the permission scope outside an iterate, a failed value, a list
// of one value that is not a string, and the literal null, in this order.
func TestAnOperandSettlesItsComparisonByRule(t *testing.T) {
	if testing.Short() {
		t.Skip("a search over many generated policies, which a run without -short makes")
	}
	attributes := []operand{{text: "resource.text"}, {text: "resource.five"}, {text: "resource.list"}, {text: "resource.null"},
		{text: "resource.empty"}}
	absent := []operand{{text: "resource.none", missing: true}, {text: "resource.list[9]", missing: true}}
	scope := operand{text: "subject.permissionScope.k", scope: true}
	answering := append([]operand{{text: "subject.wholefive"}}, failedPIPs...)
	literal := operand{text: "null", literal: true}
	withoutNull := strings.Replace(operandRow(), `"null": null,`, "", 1)
	emptyNull := strings.Replace(operandRow(), `"null": null,`, `"null": [],`, 1)
	odd := []operand{{text: "subject.odd5", odd: "[5]"}, {text: "subject.oddnull", odd: "[null]"},
		{text: "subject.oddnulls", odd: "[null]"}, {text: "subject.oddobject", odd: "[object]"},
		{text: "subject.claim5", odd: "[5]"}, {text: "subject.claimnull", odd: "[null]"},
		{text: "subject.claimnulls", odd: "[null]"}, {text: "subject.claimobject", odd: "[object]"}}
	const chunkSize = 250
	for _, tc := range []struct {
		name    string
		subject Subject
		row     string
		// each of settling stands on either side of each of others
		settling, others []operand
		pips, extra      string
	}{
		{"a key that the grant lacks", severalValuesUser(t), operandRow(),
			[]operand{{text: "subject.permissionScope.nokey", missing: true}},
			slices.Concat(attributes, absent, severalValues, answering, odd,
				[]operand{literal, {text: "subject.none"}, {text: "subject.permissionScope.k"}}), operandPIPs() + "," + scopePIP, iterateScope},
		{"a user", severalValuesUser(t), operandRow(),
			slices.Concat(absent, severalValues, []operand{scope}, odd, []operand{literal}),
			slices.Concat(attributes, absent, severalValues, []operand{scope}, answering, odd, []operand{literal}), operandPIPs(), ""},
		{"a list of the subject", severalValuesUser(t), operandRow(), subjectLists,
			slices.Concat(attributes, absent, severalValues, []operand{scope}, answering, odd, subjectLists,
				[]operand{literal, {text: "subject.none"}}), operandPIPs(), ""},
		{"a failed value", subjectOfClaims(t, `{"sub": "u500", "preferred_username": "alice", "operand": ["x", "5"]}`), operandRow(),
			append([]operand{{text: "subject.permissions", failed: true}, {text: entitledDocs, failed: true}}, failedPIPs...),
			slices.Concat(attributes, absent, failedPIPs, odd[:4], []operand{scope, literal, {text: "resource"},
				{text: "resource.nulls"}, {text: "subject.none"}, {text: "subject.emptylist"},
				{text: "subject.roles"}, {text: "subject.name"}, {text: "subject.withnull", several: true}, {text: "subject.strings", several: true},
				{text: "subject.token", several: true}}),
			strings.Replace(operandPIPs(), `"customMapping": {"subject.id"`, `"customMapping": {"subject.failed"`, 1), ""},
		{"the literal null over a resource without null", severalValuesUser(t), withoutNull,
			[]operand{literal}, slices.Concat(absent, severalValues, []operand{scope, {text: "resource.text"}, literal}, answering, odd), operandPIPs(), ""},
		{"the literal null over a resource whose null is an empty list", severalValuesUser(t), emptyNull,
			[]operand{literal}, slices.Concat(absent, severalValues,
				[]operand{scope, {text: "resource.text"}, {text: "resource.empty"}, literal}, answering, odd), operandPIPs(), ""},
		{"an anonymous subject", Subject{Tenant: "a", Anonymous: true, Headers: map[string]string{}}, operandRow(),
			[]operand{{text: "subject.string", missing: true}, {text: "subject.pathfive", missing: true},
				{text: "subject.filteredfive", missing: true}},
			slices.Concat(attributes, absent, []operand{scope}, answering[1:]), operandPIPs(), ""},
	} {
		// inFilter is the outcome that check/filter tells for c, where an
		// attribute of the row is unknown and not absent.
		inFilter := func(c comparison) string {
			c.left.missing = c.left.missing && !c.left.readsRow()
			c.right.missing = c.right.missing && !c.right.readsRow()
			c.left.literal, c.right.literal = false, false
			w := settled(c, false)
			if w == "T" || w == "U" {
				return "T or U"
			}
			return w
		}
		var cs, condFilter, condOnly []comparison
		seen := map[string]bool{}
		add := func(c comparison) {
			// two operands that both settle a comparison meet twice
			if seen[c.String()] {
				return
			}
			seen[c.String()] = true
			if settled(c, false) == "" && settled(c, true) == "" && inFilter(c) == "" {
				return
			}
			cs = append(cs, c)
			if inFilter(c) != "" {
				condFilter = append(condFilter, c)
			} else {
				condOnly = append(condOnly, c)
			}
		}
		for _, o := range tc.settling {
			for _, op := range unaryOperators {
				add(comparison{left: o, op: op})
			}
			for _, other := range tc.others {
				for _, op := range binaryOperators {
					add(comparison{o, op, other})
					add(comparison{other, op, o})
				}
			}
		}
		verify := func(t *testing.T, where string, asked []comparison, got []string, want func(comparison) string) {
			t.Helper()
			for i, c := range asked {
				if w := want(c); w != "" && got[i] != w {
					t.Errorf("%s = %s in %s, want %s", c, got[i], where, w)
				}
			}
		}
		for _, place := range []struct {
			name                 string
			list                 []comparison
			inTarget, withFilter bool
		}{
			{"condition and filter", condFilter, false, true},
			{"condition", condOnly, false, false},
			{"target", cs, true, false},
		} {
			for asked := range slices.Chunk(place.list, chunkSize) {
				t.Run(tc.name+"/"+place.name, func(t *testing.T) {
					t.Parallel()
					set := loadComparisons(t, &bulkSources{answer: answerOfOperand}, asked, place.inTarget, place.withFilter, tc.pips, tc.extra)
					verify(t, "a "+strings.Fields(place.name)[0], asked, set.checked(t, tc.subject, tc.row),
						func(c comparison) string { return settled(c, place.inTarget) })
					if place.withFilter {
						verify(t, "check/filter", asked, set.filtered(t, tc.subject), inFilter)
					}
				})
			}
		}
	}
}

// The entitlements service answers x and 5 here, so an outcome that came from it
// would differ from F under one of the two operators of each pair.
func TestAComparisonWithTheEntitlementsOnTheRightIsFalseForASubjectThatIsNotAUser(t *testing.T) {
	const service = `{"sub": "c1", "client_id": "c1", "preferred_username": "svc"`
	subject := func(claims string, set func(*Subject)) Subject {
		s := subjectOfClaims(t, claims)
		set(&s)
		return s
	}
	subjects := []struct {
		name string
		Subject
	}{
		{"a user", subjectOfClaims(t, `{"sub": "u1", "preferred_username": "alice"}`)},
		{"a service with an M2M token", subject(service+`, "level": "m2m"}`, func(s *Subject) { s.M2M = true })},
		{"a service with the level external", subjectOfClaims(t, service+`, "level": "external"}`)},
		{"an anonymous subject", subject(service+`, "level": "m2m"}`, func(s *Subject) { s.M2M, s.Anonymous = true, true })},
	}
	var cs []comparison
	var ofUser [][2]string // the outcomes for the user in a check and in check/filter
	for _, row := range []struct {
		left          string
		op            string
		check, filter string
	}{
		{"resource.text", "IN", "T", "T or U"},
		{"resource.text", "NOT IN", "F", "T or U"},
		{"resource.list", "CONTAINS ANY", "T", "T or U"},
		{"resource.list", "NOT CONTAINS ANY", "F", "T or U"},
		{"resource.text", "IS SUBSET", "T", "T or U"},
		{"resource.text", "IS NOT SUBSET", "F", "T or U"},
		{"subject.string", "IN", "T", "T or U"},
		{"subject.string", "NOT IN", "F", "F"},
		{"subject.string", "CONTAINS ANY", "T", "T or U"},
		{"subject.string", "NOT CONTAINS ANY", "F", "F"},
		{"subject.string", "IS SUBSET", "T", "T or U"},
		{"subject.string", "IS NOT SUBSET", "F", "F"},
		{"subject.stringv", "IN", "F", "F"},
		{"subject.stringv", "NOT IN", "T", "T or U"},
		{"subject.stringv", "IS NOT SUBSET", "T", "T or U"},
		{"subject.failed", "IN", "U", "T or U"},
		{"subject.failed", "NOT IN", "U", "T or U"},
	} {
		cs = append(cs, comparison{operand{text: row.left}, row.op, operand{text: entitledPairs}})
		ofUser = append(ofUser, [2]string{row.check, row.filter})
	}
	inCondition := loadComparisons(t, &bulkSources{answer: answerOfOperand}, cs, false, true, operandPIPs(), "")
	inTarget := loadComparisons(t, &bulkSources{answer: answerOfOperand}, cs, true, true, operandPIPs(), "")
	for _, s := range subjects {
		for _, place := range []struct {
			name string
			set  comparisonSet
		}{{"condition", inCondition}, {"target", inTarget}} {
			checked, filtered := place.set.checkedEach(t, s.Subject, operandRow()), place.set.filtered(t, s.Subject)
			for i, c := range cs {
				t.Run(s.name+"/"+place.name+"/"+c.String(), func(t *testing.T) {
					want := [2]string{"F", "F"}
					if s.name == "a user" {
						want = ofUser[i]
					}
					if got := [2]string{checked[i], filtered[i]}; got != want {
						t.Errorf("%s = %q in a check and in check/filter, want %q", c, got, want)
					}
				})
			}
		}
	}
}

// Every value that the entitlements or the permissions can have is a list, and a
// pattern gives F for a list; the F does not extend to a source that failed.
func TestMATCHAndNOTMATCHAreUnknownOverAFailedSource(t *testing.T) {
	const (
		allowed = "allowed"
		unknown = "unknown"
	)
	withID, withoutID := `{"sub": "u1", "preferred_username": "alice"}`, `{"preferred_username": "alice"}`
	brokenKey := `{"tenantId": "a", "name": "subject.blank", "pipType": "TOKEN"},
		{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.blank": {"r": ["p1"]}}}`
	goodKey := `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.id": {"u1": ["p1"]}}}`
	for _, tc := range []struct{ name, claims, pips, operand, want string }{
		{"entitlements of a user without an id", withoutID, "", entitledDocs, unknown},
		{"entitlements of a user with an id", withID, "", entitledDocs, allowed},
		{"permissions whose mapping key fails", withID, brokenKey, "subject.permissions", unknown},
		{"permissions whose mapping key is read", withID, goodKey, "subject.permissions", allowed},
	} {
		for _, op := range []string{"MATCH x*", "NOT MATCH x*"} {
			t.Run(tc.name+" "+op, func(t *testing.T) {
				condition := tc.operand + " " + op
				r := bulkRegistry(t, &bulkSources{answer: answerOfOperand}, 4, tc.pips, `{"policySetId": "s", "name": "s",
					"status": "ACTIVE", "tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
					"policies": [{"policyId": "p", "tenantId": "a", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES",
					"rules": [{"ruleId": "allow", "tenantId": "a", "target": "true", "effect": "ALLOW"},
						{"ruleId": "deny", "tenantId": "a", "target": "true", "condition": "`+condition+`", "effect": "DENY"}]}]}`)
				subject := subjectOfClaims(t, tc.claims)
				entry := readEntry(t, `{"id": "1"}`)
				for _, req := range []Request{
					{Subject: subject, Entries: []regogen.Entry{entry}},
					{Subject: subject, Entries: []regogen.Entry{entry, entry}, Bulk: true},
				} {
					for i, got := range decide(t, r, req) {
						outcome := got.Reason
						if got.Allowed {
							outcome = allowed
						} else if strings.HasPrefix(got.Reason, ReasonUnknown) {
							outcome = unknown
						}
						if outcome != tc.want {
							t.Errorf("DENY on %s, bulk = %t, item %d: %s, want %s", condition, req.Bulk, i, outcome, tc.want)
						}
					}
				}
				wantFilter := map[string]string{allowed: regogen.FilterAllow, unknown: regogen.FilterDeny}[tc.want]
				read := "read"
				got, err := r.Filter(context.Background(), FilterRequest{Subject: subject, ResourceType: "doc", Operation: &read})
				if err != nil || got.Result != wantFilter {
					t.Errorf("Filter with DENY on %s = %q (%v), want %q", condition, got.Result, err, wantFilter)
				}
			})
		}
	}
}

// A number or a boolean of a PIP compares as the same value of a resource
// attribute (ADR-0083 R12), and check/filter gives a comparison that reads no
// attribute the outcome of the check.
func TestAScalarOfAPIPComparesAsTheAttributeThatHoldsIt(t *testing.T) {
	if testing.Short() {
		t.Skip("a search over many generated policies, which a run without -short makes")
	}
	others := []string{"resource.digits", "resource.infinity", "resource.list", "subject.strings", "subject.failed"}
	var fromPIP, fromResource []comparison
	for _, name := range slices.Sorted(maps.Keys(scalarTexts)) {
		attribute := operand{text: "resource." + name}
		for _, source := range []string{"whole", "path", "filtered"} {
			if source != "path" && name != "five" && name != "yes" {
				continue
			}
			scalar := operand{text: "subject." + source + name}
			for _, op := range unaryOperators {
				fromPIP = append(fromPIP, comparison{left: scalar, op: op})
				fromResource = append(fromResource, comparison{left: attribute, op: op})
			}
			for _, other := range others {
				for _, op := range binaryOperators {
					o := operand{text: other}
					fromPIP = append(fromPIP, comparison{scalar, op, o}, comparison{o, op, scalar})
					fromResource = append(fromResource, comparison{attribute, op, o}, comparison{o, op, attribute})
				}
			}
		}
	}
	var uniqueResource []comparison
	resIndex := map[string]int{}
	resMap := make([]int, len(fromResource))
	for i, c := range fromResource {
		text := c.String()
		idx, ok := resIndex[text]
		if !ok {
			idx = len(uniqueResource)
			resIndex[text] = idx
			uniqueResource = append(uniqueResource, c)
		}
		resMap[i] = idx
	}
	user := subjectOfClaims(t, `{"sub": "u1", "preferred_username": "alice"}`)
	row := operandRow()
	pips := operandPIPs()
	const chunkSize = 250
	checkedChunked := func(t *testing.T, cs []comparison, inTarget, withFilter bool) (checked, filtered []string) {
		t.Helper()
		checked = make([]string, len(cs))
		if withFilter {
			filtered = make([]string, len(cs))
		}
		for start := 0; start < len(cs); start += chunkSize {
			end := min(start+chunkSize, len(cs))
			set := loadComparisons(t, &bulkSources{answer: answerOfOperand}, cs[start:end], inTarget, withFilter, pips, "")
			copy(checked[start:end], set.checked(t, user, row))
			if withFilter {
				copy(filtered[start:end], set.filtered(t, user))
			}
		}
		return checked, filtered
	}
	var pipFilterIdx, pipCheckOnlyIdx []int
	for i, c := range fromPIP {
		if !c.left.readsRow() && !c.right.readsRow() {
			pipFilterIdx = append(pipFilterIdx, i)
		} else {
			pipCheckOnlyIdx = append(pipCheckOnlyIdx, i)
		}
	}
	for _, place := range []struct {
		name     string
		inTarget bool
	}{{"condition and filter", false}, {"target", true}} {
		t.Run(place.name, func(t *testing.T) {
			t.Parallel()
			got := make([]string, len(fromPIP))
			var filtered []string
			if place.inTarget {
				got, _ = checkedChunked(t, fromPIP, true, false)
			} else {
				filtered = make([]string, len(fromPIP))
				for _, part := range []struct {
					indices    []int
					withFilter bool
				}{{pipFilterIdx, true}, {pipCheckOnlyIdx, false}} {
					sub := make([]comparison, len(part.indices))
					for i, idx := range part.indices {
						sub[i] = fromPIP[idx]
					}
					cGot, fGot := checkedChunked(t, sub, false, part.withFilter)
					for i, idx := range part.indices {
						got[idx] = cGot[i]
						if part.withFilter {
							filtered[idx] = fGot[i]
						}
					}
				}
			}
			wantUnique, _ := checkedChunked(t, uniqueResource, place.inTarget, false)
			for i := range got {
				want := wantUnique[resMap[i]]
				if got[i] != want {
					t.Errorf("%s = %s, want %s as %s gives", fromPIP[i], got[i], want, fromResource[i])
				}
			}
			if place.inTarget {
				return
			}
			for _, i := range pipFilterIdx {
				if (filtered[i] == "F") != (got[i] == "F") {
					t.Errorf("%s = %s in check/filter, want %s as in check/resource", fromPIP[i], filtered[i], got[i])
				}
			}
		})
	}
}

func TestEqualityGivesOneOutcomeInBothOrdersOfItsOperands(t *testing.T) {
	texts := []string{"resource.none", "resource.text", "resource.five", "resource.list", "resource.null", "resource.empty",
		"resource.object", "subject.permissionScope.k", "subject.string", "subject.wholefive",
		"subject.odd5", "subject.oddnull", "subject.failed", entitledDocs, "subject.filteredstrings", "null"}
	var forward, backward []comparison
	for i, l := range texts {
		for _, r := range texts[i+1:] {
			for _, op := range []string{"==", "!="} {
				forward = append(forward, comparison{operand{text: l}, op, operand{text: r}})
				backward = append(backward, comparison{operand{text: r}, op, operand{text: l}})
			}
		}
	}
	user := subjectOfClaims(t, `{"sub": "u1", "preferred_username": "alice"}`)
	got, want := operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), forward, false, false), operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), backward, false, false)
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("%s = %s, but %s = %s", forward[i], got[i], backward[i], want[i])
		}
	}
}
