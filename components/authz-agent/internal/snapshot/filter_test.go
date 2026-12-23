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
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// denySet is a DENY_OVERRIDES set of tenant t on the resource type doc: one
// rule allows every operation without a predicate, and one denies the
// operation read where the predicate holds. predicate is the predicate
// fields of the DENY rule, such as "mongodbPredicate": "…".
func denySet(id, predicate string) string {
	return fmt.Sprintf(`{"policySetId": %q, "name": "s", "status": "ACTIVE", "tenantId": "t",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "t"},
				{"ruleId": "deny", "target": "operation == 'read'", "effect": "DENY", "tenantId": "t", %s}]}]}`,
		id, predicate)
}

// filter loads sets into a registry of tenant t, with the first
// approximation of the algebra where first is set, and returns the answer to
// a filter of doc for the operation op, as the service writes it.
func filter(t *testing.T, first bool, op string, sets ...string) string {
	t.Helper()
	r := New(Config{FilterFirstApproximation: first}, tab(t), quiet{})
	load(t, r, "", sets...)
	return filterOf(t, r, "t", op)
}

// filterOf is the answer of r to a filter of doc in tenant for the
// operation op, as the service writes it.
func filterOf(t *testing.T, r *Registry, tenant, op string) string {
	t.Helper()
	return filterOfClaims(t, r, nil, tenant, op)
}

// filterOfClaims is filterOf for the subject of claims.
func filterOfClaims(t *testing.T, r *Registry, claims *jsonvalue.Object, tenant, op string) string {
	t.Helper()
	a, err := r.Filter(context.Background(), FilterRequest{Subject: Subject{Tenant: tenant, Claims: claims}, ResourceType: "doc", Operation: &op})
	if err != nil {
		t.Fatalf("Filter(doc, %s): %v", op, err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// condition is the answer USE_FILTER_CONDITION with text in the field of
// one dialect and null in the others.
func condition(field, text string) string {
	fields := map[string]string{"filterCondition": "null", "mongodbFilterCondition": "null",
		"rsqlFilterCondition": "null", "sqlFilterCondition": "null"}
	quoted, _ := json.Marshal(text)
	fields[field] = string(quoted)
	return fmt.Sprintf(`{"calculationResult":"USE_FILTER_CONDITION","filterCondition":%s,"mongodbFilterCondition":%s,`+
		`"rsqlFilterCondition":%s,"sqlFilterCondition":%s,"customFilterCondition":null}`,
		fields["filterCondition"], fields["mongodbFilterCondition"], fields["rsqlFilterCondition"],
		fields["sqlFilterCondition"])
}

const allow = `{"calculationResult":"ALLOW","filterCondition":null,"mongodbFilterCondition":null,` +
	`"rsqlFilterCondition":null,"sqlFilterCondition":null,"customFilterCondition":null}`

const deny = `{"calculationResult":"DENY","filterCondition":null,"mongodbFilterCondition":null,` +
	`"rsqlFilterCondition":null,"sqlFilterCondition":null,"customFilterCondition":null}`

// A DENY rule with a predicate leaves the rows where the predicate does not
// hold: its negation, in the dialect of the predicate. The pairs legacy
// negates correctly stay as legacy writes them; $gt and <= get their true
// opposites. In MongoDB $and and $or swap and negate each element, and what
// has no opposite operator, such as a field matched by a bare value, is
// wrapped in $nor.
func TestADenyPredicateIsNegatedInItsDialect(t *testing.T) {
	for _, tc := range []struct {
		name, predicate, field, want string
	}{
		{"mongodb $lt becomes $gte", `"mongodbPredicate": "{\"a\": {\"$lt\": 5}}"`,
			"mongodbFilterCondition", `{{"a": {"$gte": 5}}}`},
		{"mongodb $in becomes $nin", `"mongodbPredicate": "{\"a\": {\"$in\": [1, 2]}}"`,
			"mongodbFilterCondition", `{{"a": {"$nin": [1, 2]}}}`},
		{"mongodb $eq becomes $ne", `"mongodbPredicate": "{\"a\": {\"$eq\": 1}}"`,
			"mongodbFilterCondition", `{{"a": {"$ne": 1}}}`},
		{"mongodb $gt becomes $lte", `"mongodbPredicate": "{\"a\": {\"$gt\": 5}}"`,
			"mongodbFilterCondition", `{{"a": {"$lte": 5}}}`},
		{"a mongodb bare value is wrapped in $nor", `"mongodbPredicate": "{\"a\": 5}"`,
			"mongodbFilterCondition", `{{ "$nor": [ {"a": 5} ] }}`},
		{"a mongodb fragment is wrapped in $nor inside its braces", `"mongodbPredicate": "\"a\": 5"`,
			"mongodbFilterCondition", `{ "$nor": [ {"a": 5} ] }`},
		{"a mongodb $or becomes an $and of each negated element", `"mongodbPredicate": "{\"$or\": [{\"a\": 5}, {\"b\": {\"$lt\": 1}}]}"`,
			"mongodbFilterCondition", `{{"$and": [{ "$nor": [ {"a": 5} ] }, {"b": {"$gte": 1}}]}}`},
		{"a mongodb operand that reads as an operator stays", `"mongodbPredicate": "{\"a\": {\"$eq\": \"$lt\"}}"`,
			"mongodbFilterCondition", `{{"a": {"$ne": "$lt"}}}`},
		{"a mongodb field with two operators is wrapped in $nor", `"mongodbPredicate": "{\"a\": {\"$gt\": 0, \"$lt\": 5}}"`,
			"mongodbFilterCondition", `{{ "$nor": [ {"a": {"$gt": 0, "$lt": 5}} ] }}`},
		{"a mongodb $and becomes an $or of each negated element", `"mongodbPredicate": "{\"$and\": [{\"a\": {\"$gt\": 1}}, {\"b\": 2}]}"`,
			"mongodbFilterCondition", `{{"$or": [{"a": {"$lte": 1}}, { "$nor": [ {"b": 2} ] }]}}`},
		{"a mongodb $uuid operand stays", `"mongodbPredicate": "{\"a\": {\"$in\": [{\"$uuid\": \"x\"}]}}"`,
			"mongodbFilterCondition", `{{"a": {"$nin": [{"$uuid": "x"}]}}}`},
		{"a mongodb operator without an opposite is wrapped in $nor", `"mongodbPredicate": "{\"a\": {\"$regex\": \"x\"}}"`,
			"mongodbFilterCondition", `{{ "$nor": [ {"a": {"$regex": "x"}} ] }}`},
		{"a mongodb $and over a non-object is wrapped in $nor", `"mongodbPredicate": "{\"$and\": [1]}"`,
			"mongodbFilterCondition", `{{ "$nor": [ {"$and": [1]} ] }}`},
		{"a mongodb $and over an object is wrapped in $nor", `"mongodbPredicate": "{\"$and\": {\"a\": 1}}"`,
			"mongodbFilterCondition", `{{ "$nor": [ {"$and": {"a": 1}} ] }}`},
		{"an unquoted mongodb operand keeps its operator flipped", `"mongodbPredicate": "{\"a\": {\"$lt\": x}}"`,
			"mongodbFilterCondition", `{{"a": {"$gte": x}}}`},
		{"an empty mongodb $and is wrapped in $nor", `"mongodbPredicate": "{\"$and\": []}"`,
			"mongodbFilterCondition", `{{ "$nor": [ {"$and": []} ] }}`},
		{"mongodb text whose brackets do not pair is wrapped in $nor whole", `"mongodbPredicate": "{\"a\": [1}"`,
			"mongodbFilterCondition", `{ "$nor": [ {{"a": [1}} ] }`},
		{"a no-break space between mongodb tokens is white space", `"mongodbPredicate": "{\"a\"\u00a0: {\"$lt\": 1}}"`,
			"mongodbFilterCondition", "{{\"a\"\u00a0: {\"$gte\": 1}}}"},
		{"rsql =in= becomes =out=", `"rsqlPredicate": "a=in=(1,2)"`, "rsqlFilterCondition", `a=out=(1,2)`},
		{"rsql < becomes >=", `"rsqlPredicate": "a<5"`, "rsqlFilterCondition", `a>=5`},
		{"rsql <= becomes >", `"rsqlPredicate": "a<=5"`, "rsqlFilterCondition", `a>5`},
		{"rsql =gt= becomes =le=", `"rsqlPredicate": "a=gt=5"`, "rsqlFilterCondition", `a=le=5`},
		{"an rsql OR becomes an AND of the opposites", `"rsqlPredicate": "a==1,b==2"`,
			"rsqlFilterCondition", `a!=1;b!=2`},
		{"sql is wrapped in NOT", `"sqlPredicate": "a = 1"`, "sqlFilterCondition", `NOT (a = 1)`},
		{"querydsl is wrapped in not()", `"predicate": "doc.a.eq(1)"`, "filterCondition", `(doc.a.eq(1)).not()`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, want := filter(t, false, "read", denySet("s", tc.predicate)), condition(tc.field, tc.want); got != want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, want)
			}
		})
	}
}

// A MongoDB predicate whose template substitutes a value keeps the braces
// legacy puts around such a template, "{ " and " }", outside the $nor that
// negates it. The template is negated before the value goes in: a field
// named by a placeholder starts with $ and has no opposite operator, whatever
// name it becomes.
func TestANegatedMongoDBPredicateWithAPlaceholderKeepsItsBracesOutsideNor(t *testing.T) {
	for _, tc := range []struct{ name, predicate, want string }{
		{"a value", `{\"a\": \"${subject.name}\"}`, `{ { "$nor": [ {"a": "PARITY_N"} ] } }`},
		{"a field name", `{\"${subject.name}\": {\"$lt\": 1}}`, `{ { "$nor": [ {"PARITY_N": {"$lt": 1}} ] } }`},
		{"an unquoted operand", `{\"a\": {\"$lt\": ${subject.name}}}`, `{ {"a": {"$gte": PARITY_N}} }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, "", denySet("s", `"mongodbPredicate": "`+tc.predicate+`"`))
			claims, err := jsonvalue.Decode([]byte(`{"sub": "u1", "preferred_username": "PARITY_N", "realm_access": {"roles": ["R"]}}`))
			if err != nil {
				t.Fatal(err)
			}
			op := "read"
			a, err := r.Filter(context.Background(), FilterRequest{Subject: Subject{Tenant: "t", Claims: claims.(*jsonvalue.Object)},
				ResourceType: "doc", Operation: &op})
			if err != nil {
				t.Fatalf("Filter(doc, read): %v", err)
			}
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := string(raw), condition("mongodbFilterCondition", tc.want); got != want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, want)
			}
		})
	}
}

// The DENY rule names the operation read alone, so a filter of write meets
// the ALLOW rule only and allows every row: the negation of the predicate
// comes from the DENY rule and not from the set around it.
func TestAnOperationTheDenyRuleDoesNotNameIsAllowed(t *testing.T) {
	if got := filter(t, false, "write", denySet("s", `"mongodbPredicate": "{\"a\": {\"$lt\": 5}}"`)); got != allow {
		t.Errorf("Filter(doc, write) = %s, want %s", got, allow)
	}
}

// The first approximation of the algebra writes no negation: a DENY
// predicate subtracted from the rows leaves none.
func TestTheFirstApproximationDeniesWhereADenyPredicateIsSubtracted(t *testing.T) {
	if got := filter(t, true, "read", denySet("s", `"rsqlPredicate": "a<5"`)); got != deny {
		t.Errorf("Filter(doc, read) with the first approximation = %s, want %s", got, deny)
	}
}

func TestTheFirstApproximationAllowsWhereNoDenyRuleApplies(t *testing.T) {
	if got := filter(t, true, "write", denySet("s", `"rsqlPredicate": "a<5"`)); got != allow {
		t.Errorf("Filter(doc, write) with the first approximation = %s, want %s", got, allow)
	}
}

// Two DENY predicates of one set are both subtracted, so the rows are where
// neither holds: in MongoDB the negations join by $and (LI-5).
func TestTheDenyPredicatesOfOneSetJoinByAnd(t *testing.T) {
	set := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "t",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "t"},
				{"ruleId": "d1", "target": "true", "effect": "DENY", "tenantId": "t",
					"mongodbPredicate": "{\"a\": {\"$lt\": 5}}"},
				{"ruleId": "d2", "target": "true", "effect": "DENY", "tenantId": "t",
					"mongodbPredicate": "{\"b\": {\"$in\": [1]}}"}]}]}`
	want := condition("mongodbFilterCondition", `{ "$and": [ {{"a": {"$gte": 5}}}, {{"b": {"$nin": [1]}}} ] }`)
	if got := filter(t, false, "read", set); got != want {
		t.Errorf("Filter(doc, read) = %s, want %s", got, want)
	}
}

// Two top-level sets each allow the rows outside their own DENY predicate,
// and the filter returns the rows either allows: where the two predicates
// do not both hold, each set's rows in their own parentheses.
func TestTheRowsOfTwoSetsWithDenyPredicatesAreTheirUnion(t *testing.T) {
	got := filter(t, false, "read", denySet("s1", `"rsqlPredicate": "a==1"`), denySet("s2", `"rsqlPredicate": "b==2"`))
	if want := condition("rsqlFilterCondition", `(a!=1),(b!=2)`); got != want {
		t.Errorf("Filter(doc, read) = %s, want %s", got, want)
	}
}

// pairSet is a set of tenant t on doc whose set and policy both combine by
// alg: one rule allows read where allowPredicate holds, and one denies read
// where denyPredicate holds. Each predicate is rule fields, such as
// "rsqlPredicate": "…".
func pairSet(id, alg, allowPredicate, denyPredicate string) string {
	return fmt.Sprintf(`{"policySetId": %q, "name": "s", "status": "ACTIVE", "tenantId": "t",
		"target": "resourceType == 'doc'", "combiningAlgorithm": %q,
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": %q, "tenantId": "t",
			"rules": [{"ruleId": "allow", "target": "operation == 'read'", "effect": "ALLOW", "tenantId": "t", %s},
				{"ruleId": "deny", "target": "operation == 'read'", "effect": "DENY", "tenantId": "t", %s}]}]}`,
		id, alg, alg, allowPredicate, denyPredicate)
}

// Each algorithm combines the rows the ALLOW rule allows, a==1, with the
// rows the DENY rule denies, b==2. Only DENY_OVERRIDES subtracts the DENY
// rows from the ALLOW rows; PERMIT_UNLESS_DENY allows every row outside the
// DENY rows, whatever the ALLOW rule says.
func TestEachAlgorithmCombinesTheAllowAndDenyRows(t *testing.T) {
	for _, tc := range []struct{ alg, want string }{
		{"DENY_OVERRIDES", `(a==1);b!=2`},
		{"PERMIT_OVERRIDES", `a==1`},
		{"DENY_UNLESS_PERMIT", `a==1`},
		{"PERMIT_UNLESS_DENY", `b!=2`},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			set := pairSet("s", tc.alg, `"rsqlPredicate": "a==1"`, `"rsqlPredicate": "b==2"`)
			if got, want := filter(t, false, "read", set), condition("rsqlFilterCondition", tc.want); got != want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, want)
			}
		})
	}
}

// An ALLOW rule whose target reads the resource is left out of the filter,
// predicate and all, as the target of a rule over the resource drops the
// rule in the specification. Its predicate used to be the answer, and the
// filter returned rows whose target was false, which the check denies. The
// same rule with a target true for every row is the control that the
// predicate is the answer.
func TestAnAllowRuleWhoseTargetReadsTheResourceIsLeftOut(t *testing.T) {
	for _, tc := range []struct{ target, want string }{
		{"resource.secret == 0", deny},
		{"true", condition("rsqlFilterCondition", "a==1")},
	} {
		t.Run(tc.target, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
				"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "allow", "target": %q, "effect": "ALLOW", "tenantId": "a",
						"rsqlPredicate": "a==1"}]}]}`, tc.target))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// The negation of a DENY predicate that is an AND is an OR, which RSQL
// puts in parentheses inside the AND with the ALLOW rows, since ; binds
// tighter than ,. It used to be written bare, and (a==1);a!=2,c!=2 selected
// rows with a==2 and c!=2, which the check denies. The negation of an OR
// is an AND and needs none.
func TestAnRSQLNegationThatIsAnOrIsParenthesized(t *testing.T) {
	for _, tc := range []struct{ deny, want string }{
		{"a==2;c==2", `(a==1);(a!=2,c!=2)`},
		{"a==2,c==2", `(a==1);a!=2;c!=2`},
	} {
		t.Run(tc.deny, func(t *testing.T) {
			set := pairSet("s", "DENY_OVERRIDES", `"rsqlPredicate": "a==1"`, `"rsqlPredicate": "`+tc.deny+`"`)
			if got, want := filter(t, false, "read", set), condition("rsqlFilterCondition", tc.want); got != want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, want)
			}
		})
	}
}

// A dialect the DENY predicate does not write cannot subtract its rows, so
// that dialect gets no condition rather than the ALLOW predicate alone, which
// would return rows the check denies.
func TestADialectWithoutTheDenyPredicateGetsNoCondition(t *testing.T) {
	set := pairSet("s", "DENY_OVERRIDES", `"rsqlPredicate": "a==1", "mongodbPredicate": "{\"a\": {\"$eq\": 1}}"`,
		`"rsqlPredicate": "b==2"`)
	if got, want := filter(t, false, "read", set), condition("rsqlFilterCondition", `(a==1);b!=2`); got != want {
		t.Errorf("Filter(doc, read) = %s, want %s", got, want)
	}
}

// =like= has no opposite in RSQL, so the DENY rows cannot be subtracted in
// any dialect, and the filter denies rather than drop the subtraction.
func TestADenyPredicateWithoutANegationDenies(t *testing.T) {
	if got := filter(t, false, "read", denySet("s", `"rsqlPredicate": "a=like=x*"`)); got != deny {
		t.Errorf("Filter(doc, read) = %s, want %s", got, deny)
	}
}

// A filter that names no operation filters read; the operation ALL is never
// filtered.
func TestTheOperationOfAFilter(t *testing.T) {
	readOnly := pairSet("s", "DENY_OVERRIDES", `"rsqlPredicate": "a==1"`, `"rsqlPredicate": "b==2"`)
	anyOperation := `{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "t",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "t", "rsqlPredicate": "a==1"}]}]}`
	for _, tc := range []struct{ name, op, set, want string }{
		{"no operation is read", "", readOnly, condition("rsqlFilterCondition", `(a==1);b!=2`)},
		{"ALL is denied where a rule allows every operation", "ALL", anyOperation, deny},
		{"another operation takes the rule that allows every operation", "write", anyOperation,
			condition("rsqlFilterCondition", `a==1`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := filter(t, false, tc.op, tc.set); got != tc.want {
				t.Errorf("Filter(doc, %q) = %s, want %s", tc.op, got, tc.want)
			}
		})
	}
}

// Two top-level sets each allow the rows of their own ALLOW predicate, and
// each dialect writes the union in its own form.
func TestEachDialectJoinsTheRowsOfTwoSets(t *testing.T) {
	allow := func(id, predicate string) string {
		return fmt.Sprintf(`{"policySetId": %q, "name": "s", "status": "ACTIVE", "tenantId": "t",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t",
				"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "t", %s}]}]}`, id, predicate)
	}
	for _, tc := range []struct{ name, p1, p2, field, want string }{
		{"mongodb", `"mongodbPredicate": "{\"a\": 1}"`, `"mongodbPredicate": "{\"b\": 2}"`,
			"mongodbFilterCondition", `{ "$or": [ {{"a": 1}},{{"b": 2}} ] }`},
		{"sql", `"sqlPredicate": "a = 1"`, `"sqlPredicate": "b = 2"`, "sqlFilterCondition", `(a = 1) or (b = 2)`},
		{"querydsl", `"predicate": "doc.a.eq(1)"`, `"predicate": "doc.b.eq(2)"`, "filterCondition",
			`(doc.a.eq(1)).or(doc.b.eq(2))`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filter(t, false, "read", allow("s1", tc.p1), allow("s2", tc.p2))
			if want := condition(tc.field, tc.want); got != want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, want)
			}
		})
	}
}

// A DENY customPredicate is subtracted as a NOT over its path, with its
// predicate and parameters under data.
func TestACustomDenyPredicateIsNegated(t *testing.T) {
	got := filter(t, false, "read", denySet("s", `"customPredicate": {"predicate": "owner", "params": {"x": 1}}`))
	if want := `"customFilterCondition":{"logic":{"op":"NOT"`; !strings.Contains(got, want) ||
		!strings.Contains(got, `"predicate":"owner"`) {
		t.Errorf("Filter(doc, read) = %s, want a customFilterCondition with %s and the predicate owner", got, want)
	}
}

// Two DENY customPredicates of rules with one ruleId, in two sets, are both
// subtracted, each under a path of its own; one predicate written twice is
// subtracted once.
func TestCustomDenyPredicatesOfOneRuleIdAreKeptApart(t *testing.T) {
	const owner = `"customPredicate": {"predicate": "owner", "params": {"x": 1}}`
	for _, tc := range []struct {
		name, second string
		want         []string
	}{
		{"two predicates", `"customPredicate": {"predicate": "country", "params": {"x": 2}}`, []string{"country", "owner"}},
		{"one predicate twice", owner, []string{"owner"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filter(t, false, "read", denySet("s1", owner), denySet("s2", tc.second))
			var a struct {
				Custom struct {
					Logic json.RawMessage            `json:"logic"`
					Data  map[string]json.RawMessage `json:"data"`
				} `json:"customFilterCondition"`
			}
			if err := json.Unmarshal([]byte(got), &a); err != nil {
				t.Fatalf("Filter(doc, read) = %s: %v", got, err)
			}
			var predicates []string
			for path, d := range a.Custom.Data {
				if !strings.Contains(string(a.Custom.Logic), `"path":"`+path+`"`) {
					t.Errorf("logic %s does not read the path %s of data", a.Custom.Logic, path)
				}
				var p struct{ Predicate string }
				if err := json.Unmarshal(d, &p); err != nil {
					t.Fatalf("data %s of Filter(doc, read) = %s: %v", path, d, err)
				}
				predicates = append(predicates, p.Predicate)
			}
			slices.Sort(predicates)
			if !slices.Equal(predicates, tc.want) {
				t.Errorf("Filter(doc, read) = %s, want the predicates %v under data", got, tc.want)
			}
		})
	}
}

// policySetBeside is a DENY_OVERRIDES set of tenant a on doc with two
// policies: one allows every row, and one under policyTarget holds a rule of
// effect under ruleTarget with condition.
func policySetBeside(policyTarget, ruleTarget, condition, effect string) string {
	return fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]},
			{"policyId": "q", "target": %q, "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "r", "target": %q, "condition": %q, "effect": %q, "tenantId": "a"}]}]}`,
		policyTarget, ruleTarget, condition, effect)
}

// A DENY rule under a target the filter cannot evaluate denies, as the check
// does: under a policy target that reads the resource it denies rows the
// filter cannot name, and under a policy or a rule target that reads a PIP
// whose call failed it denies every row. An ALLOW rule under such a target
// does not apply, as in the check, and the policy beside it allows; so does a
// DENY rule whose condition is false. Each such node used to be left out,
// and later to deny whatever it held. A DENY policy whose target is false
// for the operation is the control that the ALLOW policy allows.
func TestATargetTheFilterCannotEvaluateDeniesWhereItsNodeDenies(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	for _, tc := range []struct {
		name, policyTarget, ruleTarget, condition, effect, want string
	}{
		{"a policy target over the resource and a DENY rule", "resource.secret == 1", "true", "true", "DENY", deny},
		{"a policy target over a failed PIP and a DENY rule", "subject.g == 'blocked'", "true", "true", "DENY", deny},
		{"a rule target over a failed PIP and a DENY rule", "true", "subject.g == 'blocked'", "true", "DENY", deny},
		{"a policy target over a failed PIP and an ALLOW rule", "subject.g == 'blocked'", "true", "true", "ALLOW", allow},
		{"a rule target over a failed PIP and an ALLOW rule", "true", "subject.g == 'blocked'", "true", "ALLOW", allow},
		{"a policy target over the resource and a DENY rule whose condition is false", "resource.secret == 1", "true",
			"operation == 'write'", "DENY", allow},
		{"a rule target over a failed PIP and a DENY rule whose condition is false", "true", "subject.g == 'blocked'",
			"operation == 'write'", "DENY", allow},
		{"a policy target false for the operation", "operation == 'write'", "true", "true", "DENY", allow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), policySetBeside(tc.policyTarget, tc.ruleTarget, tc.condition, tc.effect))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A policy whose MATCH pattern package regexp does not compile fails as a
// source does, and under DENY_OVERRIDES the filter denies every row, as the
// check does, whatever the effect of its rule.
func TestAPolicyWithAPatternRegexpRefusesDeniesEveryRow(t *testing.T) {
	for _, tc := range []struct{ pattern, want string }{
		{"a)|(b", deny},
		{"y|z", allow},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			loadUnchecked(t, r, ``, policySetBeside("true", "true", "resource.a MATCH "+tc.pattern, "ALLOW"))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A policy whose target reads the resource denies rows the filter cannot
// name only where it denies some row once its target holds. One that denies
// none does not apply, and the policy beside it allows. A policy of ALLOW
// rules alone used to deny too, and the filter answered DENY where the check
// allows every row. DENY_UNLESS_PERMIT denies where its ALLOW rule does not
// apply, and a DENY rule whose target is false denies nothing. A target over
// a selection that can stop as too large, which the check may leave
// undefined on a row, follows the same rule.
func TestAPolicyOverTheResourceThatDeniesNoRowDoesNotApply(t *testing.T) {
	for _, tc := range []struct{ setAlg, target, alg, effect, ruleTarget, want string }{
		{"DENY_OVERRIDES", "resource.secret == 1", "PERMIT_OVERRIDES", "ALLOW", "true", allow},
		{"DENY_OVERRIDES", "resource.secret == 1", "DENY_OVERRIDES", "DENY", "true", deny},
		{"DENY_OVERRIDES", "resource.secret == 1", "DENY_UNLESS_PERMIT", "ALLOW", "true", allow},
		{"DENY_OVERRIDES", "resource.secret == 1", "DENY_UNLESS_PERMIT", "ALLOW", "operation == 'read'", allow},
		{"DENY_OVERRIDES", "resource.secret == 1", "DENY_UNLESS_PERMIT", "ALLOW", "operation == 'write'", deny},
		{"PERMIT_UNLESS_DENY", "resource.secret == 1", "PERMIT_OVERRIDES", "ALLOW", "true", allow},
		{"PERMIT_UNLESS_DENY", "resource.secret == 1", "DENY_OVERRIDES", "DENY", "true", deny},
		{"DENY_OVERRIDES", "resource.secret == 1", "DENY_OVERRIDES", "DENY", "operation == 'write'", allow},
		{"DENY_OVERRIDES", "resource.items[*].id == 1", "PERMIT_OVERRIDES", "ALLOW", "true", allow},
		{"DENY_OVERRIDES", "resource.items[*].id == 1", "DENY_OVERRIDES", "DENY", "true", deny},
	} {
		t.Run(tc.setAlg+" "+tc.target+" "+tc.alg+" "+tc.effect+" "+tc.ruleTarget, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
				"target": "resourceType == 'doc'", "combiningAlgorithm": %q,
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]},
					{"policyId": "q", "target": %q, "combiningAlgorithm": %q, "tenantId": "a",
					"rules": [{"ruleId": "r", "target": %q, "effect": %q, "tenantId": "a"}]}]}`,
				tc.setAlg, tc.target, tc.alg, tc.ruleTarget, tc.effect))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A rule whose target the check may leave undefined on a row, such as a
// path with a trailing dot, denies in the filter only when it is a DENY
// rule, as in the check, and an ALLOW rule over such a target does not
// apply: the policy beside it allows. A target over a path of keys is the
// control.
func TestARuleTargetTheCheckMayLeaveUndefinedDeniesOnlyForADenyRule(t *testing.T) {
	for _, tc := range []struct{ policyTarget, ruleTarget, effect, want string }{
		{"true", "resource.a. == 1", "ALLOW", allow},
		{"resource.secret == 1", "resource.a. == 1", "ALLOW", allow},
		{"true", "resource.a. == 1", "DENY", deny},
		{"true", "resource.a == 1", "ALLOW", allow},
		{"resource.secret == 1", "resource.a == 1", "ALLOW", allow},
	} {
		t.Run(tc.policyTarget+" "+tc.ruleTarget+" "+tc.effect, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
				"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]},
					{"policyId": "q", "target": %q, "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "r", "target": %q, "effect": %q, "tenantId": "a"}]}]}`,
				tc.policyTarget, tc.ruleTarget, tc.effect))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A policy whose target reads the resource and whose rule reads a PIP whose
// call failed denies every row, whatever the rule's effect and whatever the
// policy beside it gives: the check denies the rows where the target holds,
// and the filter writes no text derived from a target.
func TestAFailedSourceBelowATargetOverTheResourceDeniesEveryRow(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	for _, tc := range []struct{ name, setAlg, target, effect, setTarget, want string }{
		{"a DENY rule under PERMIT_OVERRIDES", "PERMIT_OVERRIDES", "resource.secret == 1", "DENY", "", deny},
		{"a DENY rule under DENY_OVERRIDES", "DENY_OVERRIDES", "resource.secret == 1", "DENY", "", deny},
		{"an ALLOW rule under PERMIT_OVERRIDES", "PERMIT_OVERRIDES", "resource.secret == 1", "ALLOW", "", deny},
		{"a target of a nested set", "PERMIT_OVERRIDES", "true", "ALLOW", "resource.secret == 1", deny},
		{"a comparison by >", "PERMIT_OVERRIDES", "resource.secret > 1", "ALLOW", "", deny},
		{"a target false on the request", "PERMIT_OVERRIDES", "operation == 'write'", "ALLOW", "", allow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := fmt.Sprintf(`{"policyId": "q", "target": %q, "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
				"rules": [{"ruleId": "r", "target": "true", "condition": "subject.g == 'blocked'", "effect": %q,
				"tenantId": "a"}]}`, tc.target, tc.effect)
			policies, sets := ", "+q, ""
			if tc.setTarget != "" {
				policies = ""
				sets = fmt.Sprintf(`, "policySets": [{"policySetId": "n", "name": "n", "status": "ACTIVE", "tenantId": "a",
					"target": %q, "combiningAlgorithm": "DENY_OVERRIDES", "policies": [%s]}]`, tc.setTarget, q)
			}
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": %q,
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]}%s]%s}`,
				tc.setAlg, policies, sets))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A policy of ALLOW rules under a target the filter cannot evaluate does not
// apply, so the set's algorithm decides as over no child: PERMIT_UNLESS_DENY
// allows every row, as legacy does, and DENY_UNLESS_PERMIT denies.
func TestAnAllowPolicyUnderAnUnknownTargetLeavesTheSetToItsAlgorithm(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	for _, tc := range []struct{ setAlg, policyTarget, ruleTarget, want string }{
		{"PERMIT_UNLESS_DENY", "subject.g == 'x'", "true", allow},
		{"PERMIT_UNLESS_DENY", "true", "subject.g == 'x'", allow},
		{"PERMIT_UNLESS_DENY", "resource.secret == 1", "true", allow},
		{"DENY_UNLESS_PERMIT", "subject.g == 'x'", "true", deny},
		{"DENY_UNLESS_PERMIT", "true", "subject.g == 'x'", deny},
		{"DENY_UNLESS_PERMIT", "resource.secret == 1", "true", deny},
	} {
		t.Run(tc.setAlg+" "+tc.policyTarget+" "+tc.ruleTarget, func(t *testing.T) {
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), loneAllowPolicySet(tc.setAlg, tc.policyTarget, tc.ruleTarget))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A policy of ALLOW rules whose target reads the entitlements service, which
// fails, does not apply, and PERMIT_UNLESS_DENY allows every row, as legacy
// does; DENY_UNLESS_PERMIT denies.
func TestAnAllowPolicyUnderAFailedEntitlementsReadLeavesTheSetToItsAlgorithm(t *testing.T) {
	for _, tc := range []struct{ setAlg, policyTarget, ruleTarget, want string }{
		{"PERMIT_UNLESS_DENY", entitled, "true", allow},
		{"PERMIT_UNLESS_DENY", "true", entitled, allow},
		{"DENY_UNLESS_PERMIT", entitled, "true", deny},
	} {
		t.Run(tc.setAlg+" "+tc.policyTarget+" "+tc.ruleTarget, func(t *testing.T) {
			r := failedEntitlementsRegistry(t)
			load(t, r, ``, loneAllowPolicySet(tc.setAlg, tc.policyTarget, tc.ruleTarget))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A DENY rule with a predicate under a target the filter cannot evaluate
// keeps its predicate, so the filter subtracts the rows it names from those
// the ALLOW rule beside it allows, rather than denying every row.
func TestADenyRuleWithAPredicateUnderAnUnknownTargetKeepsItsPredicate(t *testing.T) {
	got := filter(t, false, "read", `{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "t",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "t"},
				{"ruleId": "deny", "target": "resource.a. == 1", "effect": "DENY", "tenantId": "t",
					"sqlPredicate": "b = 2"}]}]}`)
	if want := condition("sqlFilterCondition", `NOT (b = 2)`); got != want {
		t.Errorf("Filter(doc, read) = %s, want %s", got, want)
	}
}

// A rule target over a PIP that the answer of the PIP leaves undefined, such
// as a list with a null element, makes a DENY rule deny every row, in the
// check and in the filter, and leaves an ALLOW rule out, so the policy beside
// it allows. An ALLOW rule whose target compares the resource and a PIP
// answering ["x"] does not apply either.
func TestARuleTargetOverAPIPTheCheckMayLeaveUndefinedDeniesOnlyForADenyRule(t *testing.T) {
	for _, tc := range []struct{ answer, ruleTarget, effect, want string }{
		{`[null]`, "subject.g == 'x'", "ALLOW", allow},
		{`[null]`, "subject.g == 'x'", "DENY", deny},
		{`["x"]`, "resource.a == '1' AND subject.g == 'x'", "ALLOW", allow},
	} {
		t.Run(tc.answer+" "+tc.ruleTarget+" "+tc.effect, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusOK, tc.answer)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]},
					{"policyId": "q", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "r", "target": %q, "effect": %q, "tenantId": "a"}]}]}`, tc.ruleTarget, tc.effect))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A filter with a DENY rule over a PIP whose answer has a body that is not
// JSON denies every row, as over a PIP whose call failed; an empty body reads
// as null and lets the ALLOW rule beside it allow.
func TestAFilterWithADenyOverAPIPWhoseBodyIsNotJSONDenies(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"an HTML page", `<html>down</html>`, deny},
		{"an empty body", ``, allow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusOK, tc.body)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), denyWhere("subject.g == 'x'"))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) with the PIP answering %q = %s, want %s", tc.body, got, tc.want)
			}
		})
	}
}

// A set inside a set follows the same rule as a policy: under a target over
// the resource it does not apply where it denies no row once its target
// holds, and denies rows the filter cannot name where it does.
func TestANestedSetOverTheResourceThatDeniesNoRowDoesNotApply(t *testing.T) {
	for _, tc := range []struct{ effect, want string }{
		{"ALLOW", allow},
		{"DENY", deny},
	} {
		t.Run(tc.effect, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
				"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]}],
				"policySets": [{"policySetId": "t", "name": "t", "status": "ACTIVE", "tenantId": "a",
					"target": "resource.secret == 1", "combiningAlgorithm": "PERMIT_OVERRIDES",
					"policies": [{"policyId": "q", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
						"rules": [{"ruleId": "r", "target": "true", "effect": %q, "tenantId": "a"}]}]}]}`, tc.effect))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// subject allowed 'write' reads the decision for write, which a rule over a
// PIP whose call failed fails as a whole. A read rule that requires it reads
// an unknown value that is not a failed one (ADR-0098 item 4): the read is
// denied where nothing else permits it, and a policy beside it that allows
// decides it, in the check and in the filter alike.
func TestARuleThatReadsADecisionFailedOverAFailedSourceDeniesOnlyWhereNothingElsePermits(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	for _, tc := range []struct {
		name, beside string
		allowed      bool
		want         string
	}{
		{"beside a policy that allows", `{"policyId": "p", "target": "operation == 'read'",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]},`, true, allow},
		{"alone", ``, false, deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), `{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "PERMIT_OVERRIDES",
				"policies": [{"policyId": "w", "target": "operation == 'write'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
					"tenantId": "a", "rules": [{"ruleId": "w1", "target": "true", "effect": "ALLOW", "tenantId": "a"},
					{"ruleId": "w2", "target": "true", "condition": "subject.g == 'x'", "effect": "ALLOW", "tenantId": "a"}]},
					`+tc.beside+`
					{"policyId": "q", "target": "operation == 'read'", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "r", "target": "true", "condition": "subject allowed 'write' on resource",
					"effect": "ALLOW", "tenantId": "a"}]}]}`)
			if got := decide(t, r, readDoc(t, "a", "x", 1)); got[0].Allowed != tc.allowed {
				t.Errorf("Decide(read doc) = %+v, want allowed %t", got[0], tc.allowed)
			}
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// Under PERMIT_OVERRIDES the rows a node denies are those its children deny
// less those they allow, so a set above under DENY_OVERRIDES keeps the rows
// the nested set both allows and denies. Those rows used to be removed. A
// child that allows every row leaves no row denied.
func TestAPermitOverridesSetDeniesOnlyTheRowsItDoesNotAllow(t *testing.T) {
	cases := []struct {
		name, allow, want string
	}{
		{"a predicate", `"sqlPredicate": "b = 1", "rsqlPredicate": "b==1"`, answerOf("", "", "a!=1,b==1", "NOT (a = 1) OR b = 1")},
		{"every row", ``, allow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allow := `"ruleId": "y", "target": "true", "effect": "ALLOW", "tenantId": "a"`
			if tc.allow != "" {
				allow += ", " + tc.allow
			}
			r := pipRegistry(t)
			load(t, r, ``, `{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]}],
		"policySets": [{"policySetId": "n", "name": "n", "status": "ACTIVE", "tenantId": "a",
			"target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES",
			"policies": [{"policyId": "q", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
				"rules": [{`+allow+`}]},
				{"policyId": "w", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
				"rules": [{"ruleId": "d", "target": "true", "effect": "DENY", "tenantId": "a",
				"sqlPredicate": "a = 1", "rsqlPredicate": "a==1"}]}]}]}`)
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// answerOf is the answer USE_FILTER_CONDITION with the text of each dialect,
// null where it is empty.
func answerOf(querydsl, mongodb, rsql, sql string) string {
	field := func(t string) string {
		if t == "" {
			return "null"
		}
		quoted, _ := json.Marshal(t)
		return string(quoted)
	}
	return fmt.Sprintf(`{"calculationResult":"USE_FILTER_CONDITION","filterCondition":%s,"mongodbFilterCondition":%s,`+
		`"rsqlFilterCondition":%s,"sqlFilterCondition":%s,"customFilterCondition":null}`,
		field(querydsl), field(mongodb), field(rsql), field(sql))
}

// openRule is an ALLOW rule whose predicate allows the rows with allowed = 1.
const openRule = `{"ruleId": "open", "target": "true", "effect": "ALLOW", "tenantId": "a",
	"predicate": "doc.allowed.eq(1)", "mongodbPredicate": "\"allowed\": 1", "rsqlPredicate": "allowed==1",
	"sqlPredicate": "allowed=1"}`

// A condition that a PIP whose call failed leaves unknown on some row denies
// every row, whatever the rule's effect and whatever the rule beside it
// allows: the check denies such a resource whole, and the filter writes no
// text derived from a condition or a target, so it cannot name the rows where
// a leaf over the resource leaves the condition unknown. A known operand that
// settles the condition leaves the rule as it is without the failure, in
// either order and beside a leaf over the resource. A PIP that is not
// declared counts as one whose call failed.
func TestAFailedConditionDeniesEveryRowUnlessAKnownOperandSettlesIt(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	open := answerOf("doc.allowed.eq(1)", `{"allowed": 1}`, "allowed==1", "allowed=1")
	for _, tc := range []struct {
		name, setAlg, ruleTarget, condition, effect, predicate string
		beside                                                 bool
		want                                                   string
	}{
		{"an ALLOW rule over the failed PIP alone", "DENY_OVERRIDES", "true", "subject.g == 'v'", "ALLOW", ``, true,
			deny},
		{"an ALLOW rule with a predicate over the failed PIP alone", "DENY_OVERRIDES", "true", "subject.g == 'v'",
			"ALLOW", `, "sqlPredicate": "owner=1"`, true, deny},
		{"a DENY rule with a predicate over the failed PIP alone", "PERMIT_UNLESS_DENY", "true", "subject.g == 'v'",
			"DENY", `, "sqlPredicate": "owner=1"`, false, deny},
		{"a false operand AND the failed PIP", "DENY_OVERRIDES", "true", "operation == 'write' AND subject.g == 'v'",
			"ALLOW", ``, true, open},
		{"the failed PIP AND a false operand", "DENY_OVERRIDES", "true", "subject.g == 'v' AND operation == 'write'",
			"ALLOW", ``, true, open},
		{"the failed PIP OR a true operand", "DENY_OVERRIDES", "true", "subject.g == 'v' OR operation == 'read'",
			"ALLOW", ``, true, allow},
		{"a false operand AND the failed PIP AND a leaf over the resource", "DENY_OVERRIDES", "true",
			"operation == 'write' AND subject.g == 'v' AND resource.a == 'y'", "ALLOW", ``, true, open},
		{"the failed PIP AND a leaf over the resource OR a true operand", "DENY_OVERRIDES", "true",
			"subject.g == 'v' AND resource.a == 'y' OR operation == 'read'", "ALLOW", ``, true, allow},
		{"the failed PIP AND a leaf over the resource", "DENY_OVERRIDES", "true",
			"subject.g == 'v' AND resource.a == 'y'", "ALLOW", ``, true, deny},
		{"a leaf over the resource AND the failed PIP", "DENY_OVERRIDES", "true",
			"resource.a == 'y' AND subject.g == 'v'", "ALLOW", ``, true, deny},
		{"the failed PIP OR a leaf over the resource", "DENY_OVERRIDES", "true",
			"subject.g == 'v' OR resource.a == 'y'", "ALLOW", ``, true, deny},
		{"the failed PIP AND a leaf over a number", "DENY_OVERRIDES", "true", "subject.g == 'v' AND resource.n != 5",
			"ALLOW", ``, true, deny},
		{"the failed PIP AND a leaf over a literal with a star", "DENY_OVERRIDES", "true",
			"subject.g == 'v' AND resource.a != 'y*'", "ALLOW", ``, true, deny},
		{"the failed PIP AND a comparison without text", "DENY_OVERRIDES", "true", "subject.g == 'v' AND resource.n > 1",
			"ALLOW", ``, true, deny},
		{"a PIP that is not declared AND a leaf over the resource", "DENY_OVERRIDES", "true",
			"subject.h == 'v' AND resource.a == 'y'", "ALLOW", ``, true, deny},
		{"an ALLOW rule under a target over the resource", "DENY_OVERRIDES", "resource.a == 'y'", "subject.g == 'v'",
			"ALLOW", ``, true, deny},
		{"a false operand AND the failed PIP under a target over the resource", "DENY_OVERRIDES", "resource.a == 'y'",
			"operation == 'write' AND subject.g == 'v'", "ALLOW", ``, true, open},
		{"a DENY rule without a predicate under a target over the resource", "DENY_OVERRIDES", "resource.a == 'y'",
			"subject.g == 'v'", "DENY", ``, true, deny},
		{"a leaf that compares the resource with the failed PIP", "DENY_OVERRIDES", "true", "resource.a == subject.g",
			"ALLOW", ``, true, deny},
		{"a leaf that compares the resource with a PIP that is not declared", "DENY_OVERRIDES", "true",
			"resource.a == subject.h", "ALLOW", ``, true, deny},
		{"a DENY rule with a predicate under a target over the resource", "DENY_OVERRIDES", "resource.a == 'y'",
			"subject.g == 'v'", "DENY", `, "sqlPredicate": "b=2"`, true, deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := fmt.Sprintf(`{"ruleId": "probe", "target": %q, "condition": %q, "effect": %q, "tenantId": "a"%s}`,
				tc.ruleTarget, tc.condition, tc.effect, tc.predicate)
			if tc.beside {
				rules += ", " + openRule
			}
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": %q,
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": %q, "tenantId": "a",
					"rules": [%s]}]}`, tc.setAlg, tc.setAlg, rules))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A DENY rule with a predicate whose condition reads a failed PIP denies in the
// check a row its predicate does not name, such as a = y under the predicate
// a==n. The filter denies every row there, whichever targets of the rule are
// unknown; where the PIP answers, the predicate names the denied rows.
func TestADENYRuleWithAPredicateUnderAnUnknownTargetDeniesEveryRowOnceItsConditionFails(t *testing.T) {
	const allowRule = `{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}, `
	for _, tc := range []struct {
		name, policyTarget, alg, beside, ruleTarget, condition string
		status                                                 int
		want                                                   string
	}{
		{"a rule target over the resource", "true", "PERMIT_UNLESS_DENY", "", "resource.a == 'y'", "subject.g == 'v'",
			http.StatusInternalServerError, deny},
		{"a rule target over the resource and a predicate for the other operand of OR", "true", "PERMIT_UNLESS_DENY", "",
			"resource.a == 'y'", "subject.g == 'v' OR resource.a == 'n'", http.StatusInternalServerError, deny},
		{"a rule target over a failed source", "true", "PERMIT_UNLESS_DENY", "", "subject.h == 'y'", "subject.g == 'v'",
			http.StatusInternalServerError, deny},
		{"a policy target over the resource beside an ALLOW rule", "resource.a == 'y'", "PERMIT_OVERRIDES", allowRule,
			"true", "subject.g == 'v'", http.StatusInternalServerError, deny},
		{"a policy target over a failed source and a rule target over the resource beside an ALLOW rule",
			"subject.h == 'y'", "PERMIT_OVERRIDES", allowRule, "resource.a == 'y'", "subject.g == 'v'",
			http.StatusInternalServerError, deny},
		{"a rule target over the resource and a PIP that answers", "true", "PERMIT_UNLESS_DENY", "", "resource.a == 'y'",
			"subject.g == 'v'", http.StatusOK, answerOf("", "", "a!=n", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, tc.status, `["v"]`)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "PERMIT_UNLESS_DENY",
				"policies": [{"policyId": "p", "target": %q, "combiningAlgorithm": %q, "tenantId": "a", "rules": [%s
					{"ruleId": "deny", "target": %q, "condition": %q, "effect": "DENY", "tenantId": "a",
					"rsqlPredicate": "a==n"}]}]}`, tc.policyTarget, tc.alg, tc.beside, tc.ruleTarget, tc.condition))
			if decide(t, r, readDoc(t, "a", "y", 1))[0].Allowed {
				t.Error("check(read) of the doc with a = y allows it, want a denial")
			}
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// A comparison over the resource that the check finds unknown on every row
// where the path holds a value, though no source failed, denies every row, as
// a failed source does: a path that ends in a dot, permissionScope outside an
// iterate, a PIP that answers a list of one number, and a PIP that answers a
// number on the left of the comparison. On the right, a number is unknown
// against some classes of the row value only; the filter has no leaf for
// those rows and leaves them to the rule. A comparison of two paths and a PIP
// that answers a list of strings leave no row unknown, so the probe rule,
// which has no predicate, denies no row, and the filter is the predicate of
// the sibling rule open.
func TestAComparisonUnknownOnEveryRowDeniesEveryRow(t *testing.T) {
	open := answerOf("doc.allowed.eq(1)", `{"allowed": 1}`, "allowed==1", "allowed=1")
	for _, tc := range []struct {
		name, condition, body, want string
	}{
		{"a path ending in a dot", "resource.a. == 'x'", `["x"]`, deny},
		{"a path ending in a dot on the right", "'x' == resource.a.", `["x"]`, deny},
		{"IS EMPTY over a path ending in a dot", "resource.a. IS EMPTY", `["x"]`, deny},
		{"a path ending in a dot and another path", "resource.a. == resource.b", `["x"]`, deny},
		{"another path and a path ending in a dot", "resource.b == resource.a.", `["x"]`, deny},
		{"two paths", "resource.a == resource.b", `["x"]`, open},
		{"permissionScope outside an iterate", "resource.a == subject.permissionScope.k", `["x"]`, deny},
		{"a PIP that answers a number, on the left", "subject.g == resource.a", `5`, deny},
		{"a PIP that answers a number, on the right", "resource.a == subject.g", `5`, open},
		{"a path ending in a dot AND a leaf over the resource", "resource.b == 'no' AND resource.a. == 'x'", `["x"]`,
			deny},
		{"a PIP that answers a list of one number", "resource.a == subject.g", `[5]`, deny},
		{"a PIP that answers a list of strings", "resource.a == subject.g", `["x"]`, open},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusOK, tc.body)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "probe", "target": "true", "condition": %q, "effect": "ALLOW", "tenantId": "a"},
					%s]}]}`, tc.condition, openRule))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) with %s, body %s = %s, want %s", tc.condition, tc.body, got, tc.want)
			}
		})
	}
}

// A PIP that answers leaves no row unknown, and the filter is the one it
// gives without a failed source: the condition is false, so only the rule
// beside it allows.
func TestAnAnsweringPIPDeniesNoRowOfACondition(t *testing.T) {
	srv, _ := pipServer(t, http.StatusOK, `["x"]`)
	r := pipRegistry(t)
	load(t, r, generalPIP(srv.URL, ""), `{"policySetId": "s", "name": "s", "status": "ACTIVE",
		"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "probe", "target": "true", "condition": "subject.g == 'v' AND resource.a == 'y'",
			"effect": "ALLOW", "tenantId": "a"}, `+openRule+`]}]}`)
	want := answerOf("doc.allowed.eq(1)", `{"allowed": 1}`, "allowed==1", "allowed=1")
	if got := filterOf(t, r, "a", "read"); got != want {
		t.Errorf("Filter(doc, read) = %s, want %s", got, want)
	}
}

// Inside an iterate, a condition that a PIP whose call failed leaves unknown
// on the rows with a = 'y' denies every row.
func TestAFailedConditionInAnIterateDeniesEveryRow(t *testing.T) {
	failed, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	scope, _ := countingServer(t, "/api/v1/permission-scope/user/u1/policies",
		`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "y"}]}]}]}]}`)
	r := pipRegistry(t)
	load(t, r, generalPIP(failed.URL, "")+`, {"tenantId": "a", "name": "subject.permissionScope",
		"pipType": "PERMISSION_SCOPE", "url": "`+scope.URL+`"}`, `{"policySetId": "s", "name": "s", "status": "ACTIVE",
		"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "probe", "target": "true", "condition": "subject.g == 'v' AND resource.a == 'y'",
			"effect": "ALLOW", "tenantId": "a"}, `+openRule+`]}]}`)
	claims, err := jsonvalue.Decode([]byte(`{"sub": "u1", "realm_access": {"roles": ["R"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	op := "read"
	a, err := r.Filter(context.Background(), FilterRequest{Subject: Subject{Tenant: "a", Claims: claims.(*jsonvalue.Object)},
		ResourceType: "doc", Operation: &op})
	if err != nil {
		t.Fatalf("Filter(doc, read): %v", err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(raw), deny; got != want {
		t.Errorf("Filter(doc, read) = %s, want %s", got, want)
	}
}

// A simplified policy whose condition a PIP whose call failed leaves unknown
// on some row denies every row, unless a known operand settles the condition.
// The simplified policy beside it that allows every row does not lift the
// denial, in either order.
func TestASimplifiedPolicyOverAFailedSourceDeniesEveryRow(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	allows := `{"policyId": "p", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"tenantId": "a", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'R'", "effect": "ALLOW", "tenantId": "a"}]}`
	overG := func(condition string) string {
		return `{"policyId": "q", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "a", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'R'",
			"condition": "` + condition + `", "effect": "ALLOW", "tenantId": "a", "sqlPredicate": "b = 2"}]}`
	}
	tests := []struct {
		name     string
		policies string
		want     string
	}{
		{"over the resource, after a policy that allows every row",
			allows + "," + overG("subject.g == 'x' AND resource.a == 'y'"), deny},
		{"over the resource, before a policy that allows every row",
			overG("subject.g == 'x' AND resource.a == 'y'") + "," + allows, deny},
		{"over the resource with a false operand, before a policy that allows every row",
			overG("operation == 'write' AND subject.g == 'x' AND resource.a == 'y'") + "," + allows, allow},
		{"over the subject alone, after a policy that allows every row", allows + "," + overG("subject.g == 'x'"), deny},
		{"over the subject alone, before a policy that allows every row", overG("subject.g == 'x'") + "," + allows, deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := pipRegistry(t)
			loadSimplified(t, r, generalPIP(srv.URL, ""), `{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"type": "SIMPLIFIED", "tenantId": "a", "target": "resourceType == 'doc'",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [`+tt.policies+`]}`)
			claims := mustObject(t, `{"sub": "u1", "realm_access": {"roles": ["R"]}}`).(*jsonvalue.Object)
			got := filterOfClaims(t, r, claims, "a", "read")
			assertOrKnown(t, got == tt.want, "Filter(doc, read) = %s, want %s", got, tt.want)
		})
	}
}

// A pass of the permission scope whose value holds more than 10000 elements
// gives the filter of a permission scope that cannot be read, as it gives the
// answer of check/resource: the iterate's failure denies every row, though
// the set s2 allows the rows with open = 1. A pass of 10000 elements
// gives the filter of a scope that answered.
func TestAFilterOverAScopePassOfTooManyElementsIsTheFilterOfAFailedScope(t *testing.T) {
	filter := func(t *testing.T, scope *httptest.Server) string {
		t.Helper()
		r := pipRegistry(t)
		load(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE",
			"url": "`+scope.URL+`"}`, `{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
				"rules": [{"ruleId": "r", "target": "subject.permissionScope.domain CONTAINS 'v0'", "effect": "ALLOW",
				"tenantId": "a", "predicate": "doc.allowed.eq(1)", "mongodbPredicate": "\"allowed\": 1",
				"rsqlPredicate": "allowed==1", "sqlPredicate": "allowed=1"}]}]}`,
			`{"policySetId": "s2", "name": "s2", "status": "ACTIVE", "tenantId": "a",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"policies": [{"policyId": "q", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
				"rules": [{"ruleId": "open", "target": "true", "effect": "ALLOW", "tenantId": "a",
				"predicate": "doc.open.eq(1)", "mongodbPredicate": "\"open\": 1", "rsqlPredicate": "open==1",
				"sqlPredicate": "open=1"}]}]}`)
		claims, err := jsonvalue.Decode([]byte(`{"sub": "u1", "realm_access": {"roles": ["R"]}}`))
		if err != nil {
			t.Fatal(err)
		}
		op := "read"
		a, err := r.Filter(context.Background(), FilterRequest{Subject: Subject{Tenant: "a",
			Claims: claims.(*jsonvalue.Object)}, ResourceType: "doc", Operation: &op})
		if err != nil {
			t.Fatalf("Filter(doc, read): %v", err)
		}
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	pass := func(n int) *httptest.Server {
		values := make([]string, n)
		for i := range values {
			values[i] = fmt.Sprintf(`{"id": "v%d"}`, i)
		}
		srv, _ := pipServer(t, http.StatusOK, `{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", `+
			`"values": [`+strings.Join(values, ",")+`]}]}]}]}`)
		return srv
	}
	failing, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	both := answerOf("(doc.allowed.eq(1)).or(doc.open.eq(1))", `{ "$or": [ {"allowed": 1},{"open": 1} ] }`,
		"(allowed==1),(open==1)", "(allowed=1) or (open=1)")
	for _, tc := range []struct {
		name  string
		scope *httptest.Server
		want  string
	}{
		{"failed call", failing, deny},
		{"10000 elements", pass(10000), both},
		{"10001 elements", pass(10001), deny},
	} {
		if got := filter(t, tc.scope); got != tc.want {
			t.Errorf("Filter(doc, read) with %s = %s, want %s", tc.name, got, tc.want)
		}
	}
}
