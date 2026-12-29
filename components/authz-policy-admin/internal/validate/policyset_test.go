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

package validate

import (
	"encoding/json"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
)

func strPtr(s string) *string { return &s }

func validRegularSet(id string) model.PolicySet {
	return model.PolicySet{
		PolicySetID:        id,
		Name:               "set-" + id,
		Status:             "ACTIVE",
		Type:               "REGULAR",
		CombiningAlgorithm: "DENY_UNLESS_PERMIT",
		Target:             strPtr("resourceType == 'Order'"),
		Policies: []model.Policy{{
			PolicyID:           "p-" + id,
			Name:               "pol-" + id,
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Target:             strPtr("operation == 'READ'"),
			Rules: []model.Rule{{
				RuleID:    "r-" + id,
				RuleType:  "DEFAULT",
				Target:    strPtr("subject.roles CONTAINS ANY 'ROLE_ADMIN'"),
				Condition: strPtr("resource.ownerId == subject.id"),
				Effect:    "ALLOW",
			}},
		}},
	}
}

func TestPolicySets_AcceptsValidSetsAndBuiltInSubjects(t *testing.T) {
	declared := map[string]struct{}{
		"subject.region":          {},
		"subject.orders.filtered": {},
		"subject.permissionScope": {},
	}
	builtInSet := validRegularSet("s-builtins")
	builtInSet.Policies[0].Rules[0].Condition = strPtr(
		"subject.id == resource.a AND subject.name == resource.b AND subject.type == resource.c " +
			"AND subject.serviceAccount == 'svc-1' AND subject.roles CONTAINS ANY 'R' " +
			"AND subject.scopes CONTAINS ANY 'S' AND subject.permissions CONTAINS ANY 'P' " +
			"AND subject.isM2M == true AND subject.permissionScope.region == 'eu' " +
			"AND subject.region == 'us' AND resource.id IN subject.orders FILTERED 'READ' " +
			"AND subject.permissionScope == 'raw'",
	)
	builtInSet.Policies[0].Rules[0].RSQLPredicate = strPtr(
		"a==${subject.id};b==${subject.name};c==${subject.type};d==${subject.serviceAccount};" +
			"e==${subject.roles};f==${subject.scopes};g==${subject.permissions};h==${subject.isM2M};" +
			"i==${subject.permissionScope.region};j==${subject.region};k==${subject.permissionScope}",
	)

	inactive := validRegularSet("s-inactive")
	inactive.Status = "INACTIVE"

	// Depth exactly 8 (root = 1, 7 nested children).
	depth8 := nestedSetChain("d", 8)

	if got := PolicySets("t1", []model.PolicySet{builtInSet, inactive, depth8}, declared, DefaultLimits); len(got) != 0 {
		t.Errorf("PolicySets(valid) = %+v, want none", got)
	}

	// Expression length exactly at limit using multi-byte UTF-8 runes.
	lim := DefaultLimits
	lim.MaxExprChars = 32
	exactExpr := validRegularSet("s-expr")
	exactExpr.Policies[0].Rules[0].Target = strPtr("true")
	exactExpr.Policies[0].Rules[0].Condition = strPtr("'x' == '" + strings.Repeat("\u00e9", 23) + "'")
	if got := PolicySets("t1", []model.PolicySet{exactExpr}, declared, lim); len(got) != 0 {
		t.Errorf("PolicySets(exact 32-rune expr) = %+v, want none", got)
	}
}

func TestPolicySets_TreeBuildFailureShortCircuitsPerR19(t *testing.T) {
	// Unknown combiningAlgorithm prevents FromRegular from building a tree.
	// The same set also has an undeclared PIP and exceeds depth/expr limits;
	// ADR-0112 R19 requires exactly one ELEMENT_UNREADABLE and no other error.
	bad := nestedSetChain("bad-algo", 10)
	bad.CombiningAlgorithm = "NOT_A_REAL_ALGORITHM"
	bad.Policies = []model.Policy{{
		PolicyID:           "p1",
		CombiningAlgorithm: "DENY_UNLESS_PERMIT",
		Rules: []model.Rule{{
			RuleID:        "r1",
			Effect:        "ALLOW",
			Condition:     strPtr("subject.missing == 'x'"),
			RSQLPredicate: strPtr("x==${subject.missing}"),
		}},
	}}
	// Also test unknown effect in a second written set to verify both fail independently.
	badEffect := validRegularSet("bad-effect")
	badEffect.Policies[0].Rules[0].Effect = "UNKNOWN_EFFECT"

	got := PolicySets("t1", []model.PolicySet{bad, badEffect}, nil, Limits{MaxSetDepth: 8, MaxExprChars: 5})
	if len(got) != 2 {
		t.Fatalf("PolicySets(two unreadable sets) returned %d errors (%+v), want 2", len(got), got)
	}
	if got[0].Code != model.ElementUnreadable || got[0].Element != "bad-algo-1" || got[0].Record != -1 || got[0].Text == "" {
		t.Errorf("error[0] = %+v, want ELEMENT_UNREADABLE Record=-1 non-empty Text for bad-algo-1", got[0])
	}
	if got[1].Code != model.ElementUnreadable || got[1].Element != "bad-effect" || got[1].Record != -1 || got[1].Text == "" {
		t.Errorf("error[1] = %+v, want ELEMENT_UNREADABLE Record=-1 non-empty Text for bad-effect", got[1])
	}

	// Empty tenant produces a FromRegular orphan (no tenant tree built) and must
	// also short-circuit R2 and R10 checks per ADR-0112 R19.
	orphanSet := nestedSetChain("orphan", 10)
	orphanSet.Policies = []model.Policy{{
		PolicyID:           "p1",
		CombiningAlgorithm: "DENY_UNLESS_PERMIT",
		Rules: []model.Rule{{
			RuleID:    "r1",
			Effect:    "ALLOW",
			Condition: strPtr("subject.missing == 'x'"),
		}},
	}}
	gotOrphan := PolicySets("", []model.PolicySet{orphanSet}, nil, Limits{MaxSetDepth: 8, MaxExprChars: 5})
	if len(gotOrphan) != 1 || gotOrphan[0].Code != model.ElementUnreadable || gotOrphan[0].Element != "orphan-1" || gotOrphan[0].Record != -1 || !strings.Contains(gotOrphan[0].Text, "tenant") {
		t.Errorf("PolicySets(empty tenant orphan) = %+v, want 1 ELEMENT_UNREADABLE naming tenant orphan", gotOrphan)
	}
}

func TestPolicySets_IsolatedSetIsElementUnreadable(t *testing.T) {
	// A nested policy set carrying another tenant's tenantId causes FromRegular
	// to isolate the top-level set rather than failing the tenant. Secondary
	// checks (undeclared PIP, non-projectable M2M, depth, expr length) must
	// not run once the set is isolated (ADR-0112 R19).
	s := validRegularSet("s-foreign")
	s.Policies[0].Rules[0].Condition = strPtr("subject.missing == 'x' AND subject.serviceAccount MATCH svc*")
	child := nestedSetChain("s-child", 10)
	child.Unknown = map[string]json.RawMessage{"tenantId": json.RawMessage(`"other-tenant"`)}
	s.PolicySets = []model.PolicySet{child}

	got := PolicySets("t1", []model.PolicySet{s}, nil, Limits{MaxSetDepth: 8, MaxExprChars: 5})
	if len(got) != 1 || got[0].Code != model.ElementUnreadable || got[0].Element != "s-foreign" || got[0].Record != -1 || got[0].Text == "" {
		t.Fatalf("PolicySets(foreign nested tenant) = %+v, want 1 ELEMENT_UNREADABLE Record=-1 for s-foreign", got)
	}
}

func TestPolicySets_RejectsNonProjectableM2MPredicates(t *testing.T) {
	cases := []struct {
		name string
		expr string
	}{
		{"serviceAccount dynamic equality", "subject.serviceAccount == resource.owner"},
		{"serviceAccount IN empty string", "subject.serviceAccount IN '','svc'"},
		{"serviceAccount NOT IN empty string", "subject.serviceAccount NOT IN '','svc'"},
		{"serviceAccount MATCH", "subject.serviceAccount MATCH svc*"},
		{"isM2M IS NULL", "subject.isM2M IS NULL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validRegularSet("s-m2m")
			s.Policies[0].Rules[0].Condition = strPtr(tc.expr)
			got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
			if len(got) != 1 || got[0].Code != model.FormNotExecutable || got[0].Element != "s-m2m" {
				t.Errorf("PolicySets(%q) = %+v, want 1 FORM_NOT_EXECUTABLE for s-m2m", tc.expr, got)
			}
		})
	}

	t.Run("broken M2M syntax emits only one FORM_NOT_EXECUTABLE", func(t *testing.T) {
		s := validRegularSet("s-m2m-syntax")
		s.Policies[0].Rules[0].Condition = strPtr("subject.serviceAccount ==")
		got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(got) != 1 || got[0].Code != model.FormNotExecutable {
			t.Errorf("PolicySets(broken M2M syntax) = %+v, want 1 FORM_NOT_EXECUTABLE", got)
		}
	})
}

func TestPolicySets_UnsupportedAndAlwaysFailsAreFormNotExecutable(t *testing.T) {
	t.Run("broken condition syntax produces FormSyntax and keeps independent R2 and R10 checks", func(t *testing.T) {
		s := validRegularSet("s-syntax")
		s.Policies[0].Rules[0].Condition = strPtr("resource.a == 1 && resource.b == 2")
		s.Policies[0].Rules[0].RSQLPredicate = strPtr("x==${subject.missing}")
		lim := DefaultLimits
		lim.MaxExprChars = 20

		got := PolicySets("t1", []model.PolicySet{s}, nil, lim)
		var codes []model.Code
		for _, e := range got {
			if e.Element != "s-syntax" || e.Record != -1 || e.Text == "" {
				t.Errorf("error %+v has unexpected Element/Record/Text, want Element=s-syntax Record=-1 non-empty Text", e)
			}
			codes = append(codes, e.Code)
		}
		if !containsCode(codes, model.FormNotExecutable) ||
			!containsCode(codes, model.PIPNotDeclared) ||
			!containsCode(codes, model.LimitExceeded) {
			t.Errorf("PolicySets(syntax + missing PIP + long expr) codes = %v (%+v), want FORM_NOT_EXECUTABLE, PIP_NOT_DECLARED, LIMIT_EXCEEDED",
				codes, got)
		}
	})

	t.Run("unsupported jsonpath in resource condition", func(t *testing.T) {
		s := validRegularSet("s-jp")
		s.Policies[0].Rules[0].Condition = strPtr("resource.a[:] == 'x'")
		got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(got) != 1 || got[0].Code != model.FormNotExecutable || !strings.Contains(got[0].Text, "jsonpath") {
			t.Errorf("PolicySets(bad resource jsonpath) = %+v, want FORM_NOT_EXECUTABLE mentioning jsonpath", got)
		}
	})

	t.Run("nested iterate produces FormNestedIterate", func(t *testing.T) {
		outer := validRegularSet("s-iter")
		outer.Iterate = &model.Iterate{Foreach: "subject.permissionScope", CombiningAlgorithm: "PERMIT_OVERRIDES"}
		inner := validRegularSet("s-iter-inner")
		inner.Iterate = &model.Iterate{Foreach: "subject.permissionScope", CombiningAlgorithm: "DENY_OVERRIDES"}
		outer.PolicySets = []model.PolicySet{inner}

		declared := map[string]struct{}{"subject.permissionScope": {}}
		got := PolicySets("t1", []model.PolicySet{outer}, declared, DefaultLimits)
		if len(got) != 1 || got[0].Code != model.FormNotExecutable || !strings.Contains(got[0].Text, "nested-iterate") {
			t.Errorf("PolicySets(nested iterate) = %+v, want FORM_NOT_EXECUTABLE mentioning nested-iterate", got)
		}
	})

	t.Run("AlwaysFails iterate over non-permissionScope on root and nested child produces FormNotExecutable", func(t *testing.T) {
		s := validRegularSet("s-always-fails")
		s.Iterate = &model.Iterate{Foreach: "subject.roles", CombiningAlgorithm: "PERMIT_OVERRIDES"}
		got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(got) != 1 || got[0].Code != model.FormNotExecutable || got[0].Element != "s-always-fails" ||
			got[0].Record != -1 || strings.Contains(got[0].Text, "nested policy set") {
			t.Errorf("PolicySets(AlwaysFails root) = %+v, want 1 FORM_NOT_EXECUTABLE Record=-1 without nested prefix", got)
		}

		parent := validRegularSet("s-parent")
		child := validRegularSet("s-child")
		child.Iterate = &model.Iterate{Foreach: "subject.roles", CombiningAlgorithm: "PERMIT_OVERRIDES"}
		parent.PolicySets = []model.PolicySet{child}
		gotNested := PolicySets("t1", []model.PolicySet{parent}, nil, DefaultLimits)
		if len(gotNested) != 1 || gotNested[0].Code != model.FormNotExecutable || gotNested[0].Element != "s-parent" ||
			gotNested[0].Record != -1 || !strings.Contains(gotNested[0].Text, "nested policy set s-child:") {
			t.Errorf("PolicySets(AlwaysFails child) = %+v, want FORM_NOT_EXECUTABLE mentioning nested policy set s-child", gotNested)
		}
	})
}

func TestPolicySets_ChecksUndeclaredPIPsAcrossConditionsPredicatesAndStatuses(t *testing.T) {
	t.Run("simplified policy condition and predicates plus inactive regular set", func(t *testing.T) {
		// Simplified policy set built by model.Build (read into tree.Simplified by FromRegular).
		recs, errs := model.ReadPolicies([]byte(`[{
			"component":"billing","resourceType":"Invoice","operation":"READ",
			"roles":["ROLE_ADMIN"],
			"condition":"subject.fromCond == 'a'",
			"rsqlPredicate":"x==${subject.fromRsql}",
			"predicates":{"mongodbPredicate":"{\"z\":\"${subject.fromMongo}\"}"}
		}]`))
		if len(errs) != 0 {
			t.Fatalf("ReadPolicies: %+v", errs)
		}
		simpSets, errs := model.Build("billing", recs)
		if len(errs) != 0 {
			t.Fatalf("Build: %+v", errs)
		}

		// Inactive regular set: still checked per ADR-0112 R1, including SQL and QueryDSL predicates.
		inactive := validRegularSet("s-inactive-miss")
		inactive.Status = "INACTIVE"
		inactive.Target = strPtr("subject.inSetTarget == '1'")
		inactive.Policies[0].Target = strPtr("subject.inPolTarget == '2'")
		inactive.Policies[0].Rules[0].Target = strPtr("subject.inRuleTarget == '3'")
		inactive.Policies[0].Rules[0].Condition = strPtr(
			"resource.x IN subject.items FILTERED 'READ' AND subject.permissionScope == 'raw'",
		)
		inactive.Policies[0].Rules[0].SQLPredicate = strPtr("y=${subject.fromSql}")
		inactive.Policies[0].Rules[0].Predicate = strPtr("q=${subject.fromQuerydsl}")

		got := PolicySets("t1", []model.PolicySet{simpSets[0], inactive}, nil, DefaultLimits)
		wantSimp := []string{
			`PIP "subject.fromCond" is not declared`,
			`PIP "subject.fromMongo" is not declared`,
			`PIP "subject.fromRsql" is not declared`,
		}
		wantInactive := []string{
			`PIP "subject.fromQuerydsl" is not declared`,
			`PIP "subject.fromSql" is not declared`,
			`PIP "subject.inPolTarget" is not declared`,
			`PIP "subject.inRuleTarget" is not declared`,
			`PIP "subject.inSetTarget" is not declared`,
			`PIP "subject.items.filtered" is not declared`,
			`PIP "subject.permissionScope" is not declared`,
		}
		if len(got) != len(wantSimp)+len(wantInactive) {
			t.Fatalf("PolicySets(missing PIPs) returned %d errors (%+v), want %d", len(got), got, len(wantSimp)+len(wantInactive))
		}
		for i, want := range wantSimp {
			if got[i].Code != model.PIPNotDeclared || got[i].Element != simpSets[0].PolicySetID || got[i].Text != want {
				t.Errorf("error[%d] = %+v, want PIP_NOT_DECLARED %s %q", i, got[i], simpSets[0].PolicySetID, want)
			}
		}
		for i, want := range wantInactive {
			e := got[len(wantSimp)+i]
			if e.Code != model.PIPNotDeclared || e.Element != "s-inactive-miss" || e.Text != want {
				t.Errorf("error[%d] = %+v, want PIP_NOT_DECLARED s-inactive-miss %q", len(wantSimp)+i, e, want)
			}
		}
	})
	t.Run("simplified group second policy, nested set missing PIP, multi-placeholder predicate, and empty permissionScope key", func(t *testing.T) {
		// Two records in one simplified group: first has no PIPs, second reads
		// missing PIPs in condition and predicate (after a built-in placeholder).
		recs, errs := model.ReadPolicies([]byte(`[
			{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]},
			{"component":"billing","resourceType":"Invoice","operation":"UPDATE","roles":["ROLE_ADMIN"],
			 "condition":"resource.a < 1 AND subject.fromSecond == 'x'",
			 "rsqlPredicate":"owner==${subject.id};tenant==${subject.fromSecondPred};bad==${subject.permissionScope.}"}
		]`))
		if len(errs) != 0 {
			t.Fatalf("ReadPolicies: %+v", errs)
		}
		simpSets, errs := model.Build("billing", recs)
		if len(errs) != 0 {
			t.Fatalf("Build: %+v", errs)
		}

		// Nested child policy set under a regular parent reads an undeclared PIP.
		parent := validRegularSet("s-nest-parent")
		child := validRegularSet("s-nest-child")
		child.Policies[0].Rules[0].Condition = strPtr("resource.x == subject.fromChild")
		parent.PolicySets = []model.PolicySet{child}

		got := PolicySets("t1", []model.PolicySet{simpSets[0], parent}, nil, DefaultLimits)
		want := []struct{ elem, text string }{
			{simpSets[0].PolicySetID, `PIP "subject.fromSecond" is not declared`},
			{simpSets[0].PolicySetID, `PIP "subject.fromSecondPred" is not declared`},
			{simpSets[0].PolicySetID, `PIP "subject.permissionScope" is not declared`},
			{"s-nest-parent", `PIP "subject.fromChild" is not declared`},
		}
		if len(got) != len(want) {
			t.Fatalf("PolicySets(second simplified + nested child) = %+v, want %d errors", got, len(want))
		}
		for i, w := range want {
			if got[i].Code != model.PIPNotDeclared || got[i].Element != w.elem || got[i].Record != -1 || got[i].Text != w.text {
				t.Errorf("error[%d] = %+v, want PIP_NOT_DECLARED %s Record=-1 %q", i, got[i], w.elem, w.text)
			}
		}
	})

	t.Run("undeclared subject.permissionScope in condition, predicate, and iterate plus non-Compare atom and sql-only predicate", func(t *testing.T) {
		// Condition referencing subject.permissionScope.region without PERMISSION_SCOPE PIP.
		condScope := validRegularSet("s-cond-scope")
		condScope.Policies[0].Rules[0].Condition = strPtr("subject.permissionScope.region == 'eu'")

		// Predicate referencing ${subject.permissionScope.region} in sqlPredicate only
		// (verifies collectPredicatePIPs continues past absent earlier dialects).
		sqlOnly := validRegularSet("s-sql-only")
		sqlOnly.Policies[0].Rules[0].Condition = strPtr("subject.roles CONTAINS ANY 'ROLE_A' AND subject.afterRole == 'x'")
		sqlOnly.Policies[0].Rules[0].SQLPredicate = strPtr("r=${subject.permissionScope.region}")

		// Iterate over subject.permissionScope without PERMISSION_SCOPE PIP.
		iterScope := validRegularSet("s-iter-scope")
		iterScope.Iterate = &model.Iterate{Foreach: "subject.permissionScope", CombiningAlgorithm: "PERMIT_OVERRIDES"}

		got := PolicySets("t1", []model.PolicySet{condScope, sqlOnly, iterScope}, nil, DefaultLimits)
		want := []struct{ elem, text string }{
			{"s-cond-scope", `PIP "subject.permissionScope" is not declared`},
			{"s-sql-only", `PIP "subject.afterRole" is not declared`},
			{"s-sql-only", `PIP "subject.permissionScope" is not declared`},
			{"s-iter-scope", `PIP "subject.permissionScope" is not declared`},
		}
		if len(got) != len(want) {
			t.Fatalf("PolicySets(permissionScope + sql-only + non-Compare) = %+v, want %d errors", got, len(want))
		}
		for i, w := range want {
			if got[i].Code != model.PIPNotDeclared || got[i].Element != w.elem || got[i].Record != -1 || got[i].Text != w.text {
				t.Errorf("error[%d] = %+v, want PIP_NOT_DECLARED %s Record=-1 %q", i, got[i], w.elem, w.text)
			}
		}
	})
}

func TestPolicySets_EnforcesDepthAndExpressionLengthLimits(t *testing.T) {
	t.Run("depth 9 exceeds default limit 8", func(t *testing.T) {
		s := nestedSetChain("d9", 9)
		got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(got) != 1 || got[0].Code != model.LimitExceeded || got[0].Element != "d9-1" || got[0].Record != -1 ||
			!strings.Contains(got[0].Text, "depth 9 exceeds limit 8") {
			t.Errorf("PolicySets(depth 9) = %+v, want LIMIT_EXCEEDED Record=-1 depth 9 exceeds limit 8", got)
		}
	})

	t.Run("expression 1 rune over limit in root and nested child", func(t *testing.T) {
		lim := DefaultLimits
		lim.MaxExprChars = 32
		// 8 + 24 + 1 = 33 runes.
		longExpr := "'x' == '" + strings.Repeat("\u00e9", 24) + "'"
		s := validRegularSet("s-long")
		s.Target = strPtr(longExpr)
		s.Policies[0].Target = strPtr(longExpr)
		s.Policies[0].Rules[0].Target = strPtr(longExpr)
		s.Policies[0].Rules[0].Condition = strPtr(longExpr)
		childOK := validRegularSet("s-child-ok")
		childOK.Policies[0].Rules[0].Target = strPtr("true")
		childLong := validRegularSet("s-child-long")
		childLong.Policies[0].Rules[0].Target = strPtr("true")
		childLong.Target = strPtr(longExpr)
		s.PolicySets = []model.PolicySet{childOK, childLong}

		got := PolicySets("t1", []model.PolicySet{s}, nil, lim)
		if len(got) != 5 {
			t.Fatalf("PolicySets(5 long exprs) returned %d errors (%+v), want 5", len(got), got)
		}
		wantPlaces := []string{
			"policy set s-long target",
			"policy p-s-long target",
			"rule r-s-long target",
			"rule r-s-long condition",
			"policy set s-child-long target",
		}
		for i, place := range wantPlaces {
			if got[i].Code != model.LimitExceeded || got[i].Element != "s-long" || got[i].Record != -1 || !strings.Contains(got[i].Text, place) {
				t.Errorf("error[%d] = %+v, want LIMIT_EXCEEDED Record=-1 for %q", i, got[i], place)
			}
		}
	})
}

func nestedSetChain(prefix string, depth int) model.PolicySet {
	cur := model.PolicySet{
		PolicySetID:        prefix + "-" + itoa(depth),
		Name:               prefix,
		Status:             "ACTIVE",
		Type:               "REGULAR",
		CombiningAlgorithm: "DENY_UNLESS_PERMIT",
		Target:             strPtr("true"),
	}
	for d := depth - 1; d >= 1; d-- {
		cur = model.PolicySet{
			PolicySetID:        prefix + "-" + itoa(d),
			Name:               prefix,
			Status:             "ACTIVE",
			Type:               "REGULAR",
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Target:             strPtr("true"),
			PolicySets:         []model.PolicySet{cur},
		}
	}
	return cur
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func containsCode(codes []model.Code, want model.Code) bool {
	for _, c := range codes {
		if c == want {
			return true
		}
	}
	return false
}

func TestPolicySets_BoundedFormMissingPIPsAndOversizedExpressions(t *testing.T) {
	t.Run("shared 64-finding FormNotExecutable cap across AlwaysFails and VisitUnsupported with truncated labels", func(t *testing.T) {
		// Build a root with 70 nested sets that each have an unsupported condition and long labels.
		longDomain := strings.Repeat("d", 400)
		longComp := strings.Repeat("c", 400)
		longRes := strings.Repeat("r", 400)
		var conds strings.Builder
		for i := range 80 {
			if i > 0 {
				conds.WriteString(" OR ")
			}
			conds.WriteString("resource.a[:] == 'x'")
		}
		condStr := conds.String()
		s := model.PolicySet{
			PolicySetID:        "11111111-1111-4111-8111-111111111111",
			Name:               "big",
			Type:               "SIMPLIFIED",
			Domain:             &longDomain,
			Component:          &longComp,
			Status:             "ACTIVE",
			Target:             strPtr("resourceType == '" + longRes + "'"),
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Policies: []model.Policy{{
				PolicyID:           "22222222-2222-4222-8222-222222222222",
				Name:               "p",
				Target:             strPtr("operation == 'READ'"),
				CombiningAlgorithm: "DENY_UNLESS_PERMIT",
				Rules: []model.Rule{{
					RuleID:    "33333333-3333-4333-8333-333333333333",
					RuleType:  "DEFAULT",
					Target:    strPtr("subject.isM2M"),
					Condition: &condStr,
					Effect:    "ALLOW",
				}},
			}},
		}
		errs := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		formErrs := 0
		for _, e := range errs {
			if e.Code == model.FormNotExecutable {
				formErrs++
				if len(e.Text) > 1024 {
					t.Errorf("FormNotExecutable text len = %d, want truncated labels", len(e.Text))
				}
			}
		}
		if formErrs != maxFormErrorsPerSet {
			t.Errorf("FormNotExecutable count = %d, want %d", formErrs, maxFormErrorsPerSet)
		}
	})

	t.Run("oversized ASCII expression skips parser without mutating input; valid multibyte <=65536 runes still parses", func(t *testing.T) {
		hugeCond := strings.Repeat("a == 1 OR ", 10000) + "a == 1"
		s := model.PolicySet{
			PolicySetID:        "11111111-1111-4111-8111-111111111111",
			Name:               "huge",
			Type:               "DEFAULT",
			Status:             "ACTIVE",
			Target:             strPtr("true"),
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Policies: []model.Policy{{
				PolicyID:           "22222222-2222-4222-8222-222222222222",
				Name:               "p",
				Target:             strPtr("true"),
				CombiningAlgorithm: "DENY_UNLESS_PERMIT",
				Rules: []model.Rule{{
					RuleID:    "33333333-3333-4333-8333-333333333333",
					RuleType:  "DEFAULT",
					Target:    strPtr("true"),
					Condition: &hugeCond,
					Effect:    "ALLOW",
				}},
			}},
		}
		origPtr := s.Policies[0].Rules[0].Condition
		errs := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if s.Policies[0].Rules[0].Condition != origPtr || *s.Policies[0].Rules[0].Condition != hugeCond {
			t.Errorf("validate.PolicySets mutated caller's PolicySet condition")
		}
		hasLimit := false
		for _, e := range errs {
			if e.Code == model.LimitExceeded {
				hasLimit = true
			}
		}
		if !hasLimit {
			t.Errorf("PolicySets(hugeCond) = %+v, want LIMIT_EXCEEDED", errs)
		}

		// 22000 3-byte UTF-8 runes (>64 KiB bytes, <=65536 runes) must still run FromRegular normally.
		mbVal := strings.Repeat("\u4e2d", 22000)
		mbCond := "resource.x == '" + mbVal + "'"
		sMB := s
		sMB.Policies = []model.Policy{{
			PolicyID:           "22222222-2222-4222-8222-222222222222",
			Name:               "p",
			Target:             strPtr("true"),
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Rules: []model.Rule{{
				RuleID:    "33333333-3333-4333-8333-333333333333",
				RuleType:  "DEFAULT",
				Target:    strPtr("true"),
				Condition: &mbCond,
				Effect:    "ALLOW",
			}},
		}}
		if mbErrs := PolicySets("t1", []model.PolicySet{sMB}, nil, DefaultLimits); len(mbErrs) != 0 {
			t.Errorf("PolicySets(22000 multibyte runes) = %+v, want no errors", mbErrs)
		}
	})

	t.Run("rsqlPredicate with >64 distinct missing PIPs caps at 64", func(t *testing.T) {
		var pred strings.Builder
		for i := range 100 {
			if i > 0 {
				pred.WriteByte(';')
			}
			pred.WriteString("a==${subject.p")
			pred.WriteString(itoa(i))
			pred.WriteByte('}')
		}
		rsql := pred.String()
		s := model.PolicySet{
			PolicySetID:        "11111111-1111-4111-8111-111111111111",
			Name:               "preds",
			Type:               "DEFAULT",
			Status:             "ACTIVE",
			Target:             strPtr("true"),
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Policies: []model.Policy{{
				PolicyID:           "22222222-2222-4222-8222-222222222222",
				Name:               "p",
				Target:             strPtr("true"),
				CombiningAlgorithm: "DENY_UNLESS_PERMIT",
				Rules: []model.Rule{{
					RuleID:        "33333333-3333-4333-8333-333333333333",
					RuleType:      "DEFAULT",
					Target:        strPtr("true"),
					Condition:     strPtr("true"),
					Effect:        "USE_FILTER_CONDITION",
					RSQLPredicate: &rsql,
				}},
			}},
		}
		errs := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(errs) != maxMissingPIPsPerSet {
			t.Errorf("PolicySets(100 missing predicate PIPs) = %d errors, want %d", len(errs), maxMissingPIPsPerSet)
		}
	})
}

func TestPolicySets_OversizedExpressionThresholdAndNonMutation(t *testing.T) {
	t.Run("expression at exact 65536-rune threshold is parsed normally", func(t *testing.T) {
		prefix := "subject.atLimit == '"
		expr := prefix + strings.Repeat("a", defaultMaxExprChars-len(prefix)-1) + "'"
		s := validRegularSet("s-at-limit")
		s.Policies[0].Rules[0].Condition = &expr

		got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(got) != 1 || got[0].Code != model.PIPNotDeclared || !strings.Contains(got[0].Text, `"subject.atLimit"`) {
			t.Errorf("PolicySets(65536-rune expr) = %+v, want 1 PIP_NOT_DECLARED for subject.atLimit", got)
		}
	})

	oversizedPrefix := "subject.oversized == '"
	oversizedExpr := oversizedPrefix + strings.Repeat("a", defaultMaxExprChars-len(oversizedPrefix)) + "'"

	slots := []struct {
		name      string
		build     func() model.PolicySet
		slot      func(*model.PolicySet) **string
		wantPlace string
	}{
		{
			name: "root set target",
			build: func() model.PolicySet {
				s := validRegularSet("s-over-root")
				expr := oversizedExpr
				s.Target = &expr
				s.Policies[0].Rules[0].Condition = strPtr("subject.kept == 'x'")
				return s
			},
			slot:      func(s *model.PolicySet) **string { return &s.Target },
			wantPlace: "policy set s-over-root target",
		},
		{
			name: "second policy target",
			build: func() model.PolicySet {
				s := validRegularSet("s-over-pol")
				s.Policies[0].Rules[0].Condition = strPtr("subject.kept == 'x'")
				expr := oversizedExpr
				s.Policies = append(s.Policies, model.Policy{
					PolicyID:           "p-second",
					Name:               "pol-second",
					CombiningAlgorithm: "DENY_UNLESS_PERMIT",
					Target:             &expr,
					Rules: []model.Rule{{
						RuleID:    "r-second",
						RuleType:  "DEFAULT",
						Target:    strPtr("true"),
						Condition: strPtr("true"),
						Effect:    "ALLOW",
					}},
				})
				return s
			},
			slot:      func(s *model.PolicySet) **string { return &s.Policies[1].Target },
			wantPlace: "policy p-second target",
		},
		{
			name: "second rule target",
			build: func() model.PolicySet {
				s := validRegularSet("s-over-rtarget")
				s.Policies[0].Rules[0].Condition = strPtr("subject.kept == 'x'")
				expr := oversizedExpr
				s.Policies[0].Rules = append(s.Policies[0].Rules, model.Rule{
					RuleID:    "r-second",
					RuleType:  "DEFAULT",
					Target:    &expr,
					Condition: strPtr("true"),
					Effect:    "ALLOW",
				})
				return s
			},
			slot:      func(s *model.PolicySet) **string { return &s.Policies[0].Rules[1].Target },
			wantPlace: "rule r-second target",
		},
		{
			name: "second rule condition",
			build: func() model.PolicySet {
				s := validRegularSet("s-over-rcond")
				s.Policies[0].Rules[0].Condition = strPtr("subject.kept == 'x'")
				expr := oversizedExpr
				s.Policies[0].Rules = append(s.Policies[0].Rules, model.Rule{
					RuleID:    "r-second",
					RuleType:  "DEFAULT",
					Target:    strPtr("true"),
					Condition: &expr,
					Effect:    "ALLOW",
				})
				return s
			},
			slot:      func(s *model.PolicySet) **string { return &s.Policies[0].Rules[1].Condition },
			wantPlace: "rule r-second condition",
		},
		{
			name: "second nested policy set target",
			build: func() model.PolicySet {
				s := validRegularSet("s-over-child")
				s.Policies[0].Rules[0].Condition = strPtr("subject.kept == 'x'")
				child0 := validRegularSet("s-child-0")
				child1 := validRegularSet("s-child-1")
				expr := oversizedExpr
				child1.Target = &expr
				s.PolicySets = []model.PolicySet{child0, child1}
				return s
			},
			slot:      func(s *model.PolicySet) **string { return &s.PolicySets[1].Target },
			wantPlace: "policy set s-child-1 target",
		},
	}

	for _, tc := range slots {
		t.Run("skips oversized "+tc.name+" without mutating caller input", func(t *testing.T) {
			sets := []model.PolicySet{tc.build()}
			slotPtr := tc.slot(&sets[0])
			origPtr := *slotPtr

			got := PolicySets("t1", sets, nil, DefaultLimits)
			if *slotPtr != origPtr || **slotPtr != oversizedExpr {
				t.Errorf("PolicySets(%s) mutated caller expression pointer or content", tc.name)
			}
			if len(got) != 2 ||
				got[0].Code != model.PIPNotDeclared || !strings.Contains(got[0].Text, `"subject.kept"`) ||
				got[1].Code != model.LimitExceeded || !strings.Contains(got[1].Text, tc.wantPlace) {
				t.Errorf("PolicySets(%s) = %+v, want [PIP_NOT_DECLARED(subject.kept), LIMIT_EXCEEDED(%s)]", tc.name, got, tc.wantPlace)
			}
		})
	}
}

func TestPolicySets_FormErrorCapSharedBetweenAlwaysFailsAndUnsupported(t *testing.T) {
	t.Run("65 AlwaysFails children plus unsupported condition caps at 64", func(t *testing.T) {
		root := validRegularSet("s-cap-af")
		root.Policies[0].Rules[0].Condition = strPtr("resource.a[:] == 'x'")
		root.PolicySets = make([]model.PolicySet, 65)
		for i := range 65 {
			child := validRegularSet("s-af-" + itoa(i))
			child.Iterate = &model.Iterate{Foreach: "subject.roles", CombiningAlgorithm: "PERMIT_OVERRIDES"}
			root.PolicySets[i] = child
		}

		got := PolicySets("t1", []model.PolicySet{root}, nil, DefaultLimits)
		if len(got) != maxFormErrorsPerSet {
			t.Fatalf("PolicySets(65 AlwaysFails + 1 unsupported) returned %d errors, want %d", len(got), maxFormErrorsPerSet)
		}
		for i, e := range got {
			if e.Code != model.FormNotExecutable || !strings.Contains(e.Text, "nested policy set s-af-") {
				t.Errorf("error[%d] = %+v, want FORM_NOT_EXECUTABLE from nested AlwaysFails child", i, e)
			}
		}
	})

	t.Run("10 AlwaysFails children plus 60 unsupported conditions share the 64-error cap", func(t *testing.T) {
		var cond strings.Builder
		for i := range 60 {
			if i > 0 {
				cond.WriteString(" OR ")
			}
			cond.WriteString("resource.a[:] == 'x'")
		}
		root := validRegularSet("s-cap-shared")
		root.Policies[0].Rules[0].Condition = strPtr(cond.String())
		root.PolicySets = make([]model.PolicySet, 10)
		for i := range 10 {
			child := validRegularSet("s-af-" + itoa(i))
			child.Iterate = &model.Iterate{Foreach: "subject.roles", CombiningAlgorithm: "PERMIT_OVERRIDES"}
			root.PolicySets[i] = child
		}

		got := PolicySets("t1", []model.PolicySet{root}, nil, DefaultLimits)
		if len(got) != maxFormErrorsPerSet {
			t.Fatalf("PolicySets(10 AlwaysFails + 60 unsupported) returned %d errors, want %d", len(got), maxFormErrorsPerSet)
		}
		alwaysFailsCount := 0
		for _, e := range got {
			if e.Code != model.FormNotExecutable {
				t.Errorf("unexpected error code %s (%+v), want FORM_NOT_EXECUTABLE", e.Code, e)
			}
			if strings.Contains(e.Text, "nested policy set s-af-") {
				alwaysFailsCount++
			}
		}
		if alwaysFailsCount != 10 {
			t.Errorf("AlwaysFails error count = %d, want 10 (with 54 remaining for VisitUnsupported)", alwaysFailsCount)
		}
	})
}

func TestPolicySets_MissingPIPsEdgeCasesAndCap(t *testing.T) {
	t.Run("nil targets and conditions are accepted", func(t *testing.T) {
		s := model.PolicySet{
			PolicySetID:        "s-nil-exprs",
			Name:               "nil-exprs",
			Status:             "ACTIVE",
			Type:               "REGULAR",
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Policies: []model.Policy{{
				PolicyID:           "p-nil",
				Name:               "pol-nil",
				CombiningAlgorithm: "DENY_UNLESS_PERMIT",
				Rules: []model.Rule{{
					RuleID:   "r-nil",
					RuleType: "DEFAULT",
					Effect:   "ALLOW",
				}},
			}},
		}
		if got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits); len(got) != 0 {
			t.Errorf("PolicySets(nil targets/conditions) = %+v, want none", got)
		}
	})

	t.Run("condition caps missing PIPs at 64 even across two operands of the 64th comparison", func(t *testing.T) {
		var cond strings.Builder
		for i := range 63 {
			if i > 0 {
				cond.WriteString(" AND ")
			}
			cond.WriteString("subject.c")
			cond.WriteString(itoa(i))
			cond.WriteString(" == 'x'")
		}
		cond.WriteString(" AND subject.c63 == subject.c64")

		s := validRegularSet("s-cond-cap")
		s.Policies[0].Rules[0].Condition = strPtr(cond.String())

		got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(got) != maxMissingPIPsPerSet {
			t.Fatalf("PolicySets(65 condition PIPs) returned %d errors, want %d", len(got), maxMissingPIPsPerSet)
		}
		for i, e := range got {
			if e.Code != model.PIPNotDeclared {
				t.Errorf("error[%d] = %+v, want PIP_NOT_DECLARED", i, e)
			}
		}
	})

	t.Run("iterate permissionScope is not added after set target already reaches 64 missing PIPs", func(t *testing.T) {
		var target strings.Builder
		for i := range 64 {
			if i > 0 {
				target.WriteString(" AND ")
			}
			target.WriteString("subject.p")
			target.WriteString(itoa(i))
			target.WriteString(" == 'x'")
		}

		s := validRegularSet("s-iter-cap")
		s.Target = strPtr(target.String())
		s.Iterate = &model.Iterate{Foreach: "subject.permissionScope", CombiningAlgorithm: "PERMIT_OVERRIDES"}

		got := PolicySets("t1", []model.PolicySet{s}, nil, DefaultLimits)
		if len(got) != maxMissingPIPsPerSet {
			t.Fatalf("PolicySets(64 target PIPs + iterate) returned %d errors, want %d", len(got), maxMissingPIPsPerSet)
		}
		for i, e := range got {
			if e.Code != model.PIPNotDeclared || strings.Contains(e.Text, "subject.permissionScope") {
				t.Errorf("error[%d] = %+v, want PIP_NOT_DECLARED without subject.permissionScope", i, e)
			}
		}
	})
}
