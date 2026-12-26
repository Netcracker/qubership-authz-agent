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
	"regexp"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// rowComparisons are the comparisons of each operand of inappOperands with a
// column, the whole resource, and a path that ends in a dot, on each side the
// grammar admits.
func rowComparisons() []string {
	var out []string
	for _, kind := range spectables.Kinds {
		// the scope has a value only in an iterate, which reads it by the pass
		if o := inappOperands[kind]; o != "" && !strings.HasPrefix(o, "resource") && kind != spectables.KindSubjPermissionScope {
			for _, op := range policyir.Operators() {
				for _, row := range rowForms {
					out = append(out, o+" "+operatorSpelling(op)+" "+row, row+" "+operatorSpelling(op)+" "+o)
				}
			}
		}
	}
	return slices.DeleteFunc(out, func(c string) bool { return !inappParses(c) })
}

// fieldsInText are the fields of the record of s that the expressions of ds
// name.
func fieldsInText(s *side, ds ...dnf) fieldSet {
	c := s.unread()
	var out fieldSet
	for _, f := range recordFields {
		named := regexp.MustCompile(regexp.QuoteMeta(c.field(f)) + `(?:\W|$)`)
		for _, d := range ds {
			for _, cl := range d {
				if slices.ContainsFunc(cl, func(e expr) bool { return named.MatchString(e.text) }) {
					out |= fieldBit(f)
				}
			}
		}
	}
	return out
}

// operandsRead builds condition for one of the two endpoints and returns its
// leaf and the operands the request prepares for it.
func operandsRead(t *testing.T, condition string, filter bool) (leafRails, []*side) {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+inappAllow("s1", "true", condition)+`]}`), []byte(inappPIPs))
	if err != nil {
		t.Fatalf("FromRegular(%s): %v", condition, err)
	}
	g, err := newGen(exp.Trees["t1"], table(t), agentOptions())
	if err != nil {
		t.Fatalf("newGen(%s): %v", condition, err)
	}
	g.filter = filter
	c := exp.Trees["t1"].Sets[0].Policies[0].Rules[0].Condition
	built, err := g.cond(c, spectables.PlaceRuleCondition, policyir.EffectAllow)
	if err != nil {
		t.Fatalf("cond(%s): %v", condition, err)
	}
	return built.groups[0][0], g.operands[c]
}

// The mark of a list on the left of IS SUBSET stands in no expression, so the
// comparison of the check says where the request needs it.
func TestTheFilterPreparesTheFieldsItsComparisonsRead(t *testing.T) {
	marks := 0
	for _, condition := range rowComparisons() {
		_, ofCheck := operandsRead(t, condition, false)
		marked := map[string]bool{}
		for _, s := range ofCheck {
			marked[s.ref.Key] = s.read.has(fieldSubsetLeft)
		}
		leaf, operands := operandsRead(t, condition, true)
		for _, s := range operands {
			want := fieldsInText(s, leaf.t, leaf.f, leaf.failed)
			if want != 0 && marked[s.ref.Key] {
				want |= fieldBit(fieldSubsetLeft)
				marks++
			}
			if got := s.read &^ fieldsKnown; got != want {
				t.Errorf("%s: the filter prepares %q of %s, want %q", condition, fieldNames(got), s.ref.Key, fieldNames(want))
			}
		}
	}
	if marks == 0 {
		t.Error("no comparison marks a list on the left of IS SUBSET")
	}
}

func fieldNames(fs fieldSet) []string {
	return slices.DeleteFunc(slices.Clone(recordFields), func(f string) bool { return fs&fieldBit(f) == 0 })
}

// spelledZeros is a list of n strings that spell 0 differently, as the text of
// a default value.
func spelledZeros(n int) string {
	return strings.NewReplacer("[", "", "]", "", `"`, "").Replace(crowdedOf(n, asItIs))
}

// A list of one element fewer than the limit shows that the limit decides.
func TestAListTooBigForTheLeftOfIsSubsetDeniesTheFilterAsTheCheck(t *testing.T) {
	sources := []struct {
		name, operand string
		clients       bool // the value comes from the client, whose request fails
	}{
		{"a GENERAL PIP", "subject.g", false},
		{"a FILTERED PIP", "subject.f", false},
		{"the permissions", "subject.permissions", false},
		{"the default of a HEADER PIP", "subject.hdrDefault", false},
		{"the default of a TOKEN PIP", "subject.tokDefault", false},
		{"the entitled resources", "subject.entitledResources.of('order').as('owner')", false},
		{"a pass of the permission scope", "subject.permissionScope.k", false},
		{"a claim of the token", "subject.tok", true},
	}
	nodes := []struct{ name, set string }{
		{"an ALLOW rule with a predicate", `{"policySetId": "s1", "status": "ACTIVE", "tenantId": "t1", "target": "true",
			"combiningAlgorithm": "DENY_OVERRIDES", "policies": [{"policyId": "p1", "tenantId": "t1", "target": "true",
			"combiningAlgorithm": "DENY_OVERRIDES", "rules": [{"ruleId": "r1", "tenantId": "t1", "target": "true",
			"condition": %q, "effect": "ALLOW", "rsqlPredicate": "a==\"x\""}]}]}`},
		{"a DENY rule beside a policy that allows", `{"policySetId": "s1", "status": "ACTIVE", "tenantId": "t1", "target": "true",
			"combiningAlgorithm": "DENY_OVERRIDES", "policies": [{"policyId": "p0", "tenantId": "t1", "target": "true",
			"combiningAlgorithm": "PERMIT_UNLESS_DENY", "rules": []}, {"policyId": "p1", "tenantId": "t1", "target": "true",
			"combiningAlgorithm": "DENY_OVERRIDES", "rules": [{"ruleId": "r1", "tenantId": "t1", "target": "true",
			"condition": %q, "effect": "DENY", "rsqlPredicate": "a==\"x\""}]}]}`},
	}
	for _, n := range []int{maxLookup - 1, maxLookup} {
		zeros := crowdedOf(n, asItIs)
		ids := crowdedOf(n, func(v string) string { return `{"id": ` + v + `}` })
		pips := strings.NewReplacer(`["p1", "p2"]`, zeros, "/${resource.id}", "").Replace(strings.TrimSuffix(inappPIPs, "]}")) + fmt.Sprintf(`,
			{"tenantId": "t1", "name": "subject.hdrDefault", "pipType": "HEADER", "header": "X-Absent", "defaultValue": %q},
			{"tenantId": "t1", "name": "subject.tokDefault", "pipType": "TOKEN", "claim": "absent", "defaultValue": %[1]q}]}`,
			spelledZeros(n))
		r := inappRequest{claims: strings.Replace(inappClaims, `"c": "t"`, `"c": `+zeros, 1), answer: zeros, scope: ids,
			entitled: `{"entitlements": [{"resourceType": "order", "references": [{"name": "owner", "resources": ` +
				strings.ReplaceAll(ids, `"id"`, `"resourceId"`) + `}]}]}`,
			items: []Body{inappItem(t, "read", `{"id": "i", "a": ["z"]}`)}}
		for _, src := range sources {
			for _, op := range []string{"IS SUBSET resource.a", "IS NOT SUBSET resource.a", "IS SUBSET resource", "IS NOT SUBSET resource"} {
				for _, node := range nodes {
					t.Run(fmt.Sprintf("%s %s in %s, %d elements", src.name, op, node.name, n), func(t *testing.T) {
						set := fmt.Sprintf(node.set, src.operand+" "+op)
						if src.operand == "subject.permissionScope.k" {
							set = inappIterate(set)
						}
						m := inappLoadWith(t, pips, []string{set})
						check, filter := m.answer(t, inappCheck, r).answers[0], m.answer(t, inappFilter, r).answers[0]
						want := "{Result:" + FilterCondition + " "
						switch {
						case n == maxLookup && src.clients:
							want = "error: "
						case n == maxLookup:
							want = "{Result:" + FilterDeny + " "
						}
						if !strings.HasPrefix(filter, want) {
							t.Errorf("filter = %s, want the prefix %q", filter, want)
						}
						if n == maxLookup && check == "allow" {
							t.Error("the check allows, want a denial or an error")
						}
					})
				}
			}
		}
	}
}

// A comparison with the scope outside an iterate is false in a target, so
// beside a type that matches it leaves the request as the type alone does.
// resource.b is a list the agent refuses, and subject.bad a source that fails.
func TestAComparisonWithTheScopeInATargetPreparesNothing(t *testing.T) {
	const scope = "subject.permissionScope.k"
	long := `["` + strings.Repeat(`0", "`, 10000) + `0"]`
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"id": "i", "a": "x", "b": `+long+`}`),
		inappItem(t, "read", `{"id": "j", "a": "y", "b": "y"}`)}}
	places := []struct {
		name  string
		build func(target string) string
	}{
		{"a set", func(target string) string {
			return inappSet("s1", target, inappDO, inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW")))
		}},
		{"a policy", func(target string) string {
			return inappSet("s1", "true", inappDO, inappPolicy("p1", target, inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW")))
		}},
		{"a rule", func(target string) string {
			return inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappDUP, inappRule("r1", target, "resource.a == 'x'", "ALLOW")))
		}},
	}
	for _, place := range places {
		alone := inappLoad(t, []string{place.build(inappDoc)})
		for _, comparison := range []string{scope + " CONTAINS resource.b", "resource.b IN " + scope, scope + " == subject.bad",
			"subject.bad IS SUBSET " + scope, scope + " IS SUBSET resource.b"} {
			for _, target := range []string{comparison + " OR " + inappDoc, inappDoc + " OR " + comparison} {
				m := inappLoad(t, []string{place.build(target)})
				for _, mode := range inappModes {
					want, got := alone.answer(t, mode, r), m.answer(t, mode, r)
					for what, change := range inappDiffer(want, got) {
						t.Errorf("%s of target %s, %s: %s: %s", place.name, target, mode, what, change)
					}
				}
			}
		}
		// the comparison of an operand that a request does read refuses it
		read := inappLoad(t, []string{place.build("resource.b CONTAINS 'x' OR " + inappDoc)})
		for _, mode := range []string{inappCheck, inappBulk} {
			if got := read.answer(t, mode, r).answers[0]; !strings.HasPrefix(got, "error: ") {
				t.Errorf("%s of a target that reads resource.b, %s: %s, want an error", place.name, mode, got)
			}
		}
	}
}

// The rows a predicate selects are the answer only where the comparison of
// the condition may hold on one of them. A failed subject.g leaves
// resource < subject.g unknown rather than false, because the body [5] makes
// the comparison a failed value (ADR-0083 R11).
func TestTheFilterDecidesAComparisonThatHoldsOnNoRow(t *testing.T) {
	const rule = `{"policySetId": "s1", "status": "ACTIVE", "tenantId": "t1", "target": "true",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p1", "tenantId": "t1", "target": "true",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r1", "tenantId": "t1", "target": "true",
		"condition": %q, "effect": "ALLOW", "rsqlPredicate": "a==\"x\""}]}]}`
	sources := map[string]Resolved{"answers": resolved(t, "VALUE", `"5"`), "fails": resolved(t, "ERROR", "")}
	for _, tc := range []struct{ condition, answers, fails string }{
		{"resource < subject.g", FilterDeny, FilterDeny},
		{"resource < subject.g AND resource.a == 'x'", FilterDeny, FilterDeny},
		{"resource.a == 'x' AND subject.g >= resource", FilterDeny, FilterDeny},
		{"resource < subject.g OR resource.a == 'x'", FilterCondition, FilterDeny},
		{"resource.a. MATCH x*", FilterDeny, FilterDeny},
		{"resource.a. NOT MATCH x*", FilterDeny, FilterDeny},
		{"resource.a < subject.g", FilterCondition, FilterDeny},
		{"resource.a MATCH x*", FilterCondition, FilterCondition},
		{"resource MATCH /x**", FilterCondition, FilterCondition},
	} {
		for source, want := range map[string]string{"answers": tc.answers, "fails": tc.fails} {
			got := filterOfRead(t, fmt.Sprintf(rule, tc.condition), map[string]Resolved{`["subj","g"]`: sources[source]})
			if got.Result != want {
				t.Errorf("%s where subject.g %s: check/filter = %s, want %s", tc.condition, source, got.Result, want)
			}
		}
	}
}

// A failed source beside a comparison that is false on every row decides
// nothing, and beside one that differs from row to row it denies.
func TestAFailedSourceBesideAComparisonFalseOnEveryRowLeavesTheOtherAlternative(t *testing.T) {
	const rule = `{"policySetId": "s1", "status": "ACTIVE", "tenantId": "t1", "target": "true",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p1", "tenantId": "t1", "target": "true",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r1", "tenantId": "t1", "target": "true",
		"condition": "resource.a < subject.g AND subject.h == 'x' OR resource.a == 'x'", "effect": "ALLOW",
		"rsqlPredicate": "a==\"x\""}]}]}`
	for _, tc := range []struct{ g, want string }{{`"word"`, FilterCondition}, {`"5"`, FilterDeny}} {
		got := filterOfRead(t, rule, map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", tc.g),
			`["subj","h"]`: resolved(t, "ERROR", "")})
		if got.Result != tc.want {
			t.Errorf("where subject.g is %s and subject.h fails: check/filter = %s, want %s", tc.g, got.Result, tc.want)
		}
	}
}
