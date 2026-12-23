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

package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// The stub only earns its keep if what it serves is what the service reads
// back, so these tests read the export through the service's reader and fail
// when the v3 wire shape changes.
func TestV3RoundTripThroughTheServiceReader(t *testing.T) {
	input := []simplifiedPolicy{
		{Tenant: "tenant-a", Component: "billing", ResourceType: "Invoice", Operation: "READ", Roles: []string{"ROLE_ADMIN"}},
		{Tenant: "tenant-a", Component: "billing", ResourceType: "Invoice", Operation: "UPDATE", Roles: []string{"ROLE_ADMIN"}, Condition: "subject.tenantId == resource.tenantId"},
		{Tenant: "tenant-a", Component: "billing", ResourceType: "Invoice", Operation: "READ", Roles: []string{"ROLE_USER"}, RSQLPredicate: "ownerId==${subject.id}"},
	}
	raw, err := json.Marshal(v3PolicySetsResponse{Hash: "deadbeef", PolicySets: toV3PolicySets(input)})
	if err != nil {
		t.Fatalf("marshal v3 envelope: %v", err)
	}

	tree := readTree(t, raw, []byte(`{"pips": []}`), "tenant-a")
	if len(tree.Sets) != 0 {
		t.Errorf("regular sets read back = %d, want 0; dump:\n%s", len(tree.Sets), tree.Dump())
	}
	var got []string
	for _, g := range tree.Simplified {
		for _, p := range g.Policies {
			got = append(got, g.Component+" "+g.ResourceType+" "+p.Operation+" "+strings.Join(p.Roles, ",")+
				" | "+format(p.Condition)+" | rsql="+p.Predicates.Text[policyir.DialectRSQL].Text())
		}
	}
	slices.Sort(got)
	want := []string{
		`billing Invoice READ ROLE_ADMIN |  | rsql=`,
		`billing Invoice READ ROLE_USER |  | rsql=ownerId==${subject.id}`,
		`billing Invoice UPDATE ROLE_ADMIN | pip("subject.tenantId") EQ resource.tenantId | rsql=`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("simplified policies read back =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestASimplifiedPolicyReadsBackAsASimplifiedGroup: whatever its roles and
// operation, a simplified policy of one resource type reaches the service as
// a simplified group, not as a regular set.
func TestASimplifiedPolicyReadsBackAsASimplifiedGroup(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []simplifiedPolicy
		// exported is the number of v3 policies of the set, one per
		// operation.
		exported int
		want     []string
	}{
		{"one role", []simplifiedPolicy{{Operation: "READ", Roles: []string{"R"}}}, 1, []string{"READ R"}},
		{"two roles", []simplifiedPolicy{{Operation: "READ", Roles: []string{"R", "S"}}}, 1, []string{"READ R,S"}},
		{"operation ALL", []simplifiedPolicy{{Operation: "ALL", Roles: []string{"R"}}}, 1, []string{"ALL R"}},
		{"two operations", []simplifiedPolicy{
			{Operation: "READ", Roles: []string{"R"}, Condition: "resource.a == 'x'"},
			{Operation: "WRITE", Roles: []string{"R", "S"}},
		}, 2, []string{"READ R", "WRITE R,S"}},
		{"two policies of one operation", []simplifiedPolicy{
			{Operation: "READ", Roles: []string{"S"}},
			{Operation: "READ", Roles: []string{"R"}},
		}, 1, []string{"READ S", "READ R"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.input {
				tc.input[i].Tenant, tc.input[i].Component, tc.input[i].ResourceType = "tenant-a", "PARITY", "PARITY_DOC"
			}
			sets := toV3PolicySets(tc.input)
			if len(sets) != 1 {
				t.Fatalf("exported %d sets, want 1", len(sets))
			}
			if len(sets[0].Policies) != tc.exported {
				t.Errorf("exported %d policies, want %d", len(sets[0].Policies), tc.exported)
			}
			raw, err := json.Marshal(v3PolicySetsResponse{Hash: "deadbeef", PolicySets: sets})
			if err != nil {
				t.Fatalf("marshal v3 envelope: %v", err)
			}
			tree := readTree(t, raw, []byte(`{"pips": []}`), "tenant-a")
			if len(tree.Simplified) != 1 || len(tree.Sets) != 0 {
				t.Fatalf("read back %d simplified groups and %d regular sets, want 1 and 0; dump:\n%s",
					len(tree.Simplified), len(tree.Sets), tree.Dump())
			}
			var got []string
			for _, p := range tree.Simplified[0].Policies {
				got = append(got, p.Operation+" "+strings.Join(p.Roles, ","))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("policies read back = %q, want %q", got, tc.want)
			}
		})
	}
}

// A global policy, of component, resourceType, and operation ALL, reaches
// the service as a set the reader accepts, so it carries its component.
func TestAGlobalPolicyRoundTripsThroughTheServiceReader(t *testing.T) {
	input := []simplifiedPolicy{
		{Tenant: "tenant-a", Component: "ALL", ResourceType: "ALL", Operation: "ALL", Roles: []string{"ROLE_ADMIN"}},
	}
	raw, err := json.Marshal(v3PolicySetsResponse{Hash: "deadbeef", PolicySets: toV3PolicySets(input)})
	if err != nil {
		t.Fatalf("marshal v3 envelope: %v", err)
	}

	tree := readTree(t, raw, []byte(`{"pips": []}`), "tenant-a")
	if len(tree.Sets) != 1 {
		t.Errorf("sets read back = %d, want 1; dump:\n%s", len(tree.Sets), tree.Dump())
	}
}

// The PAP reads only the resource type ALL, exactly, as every resource type.
// Any other value names one resource type, with the spaces around it cut, and
// the reader loads the tenant whatever the component.
func TestASimplifiedSetTargetsTheResourceTypeThePAPWrites(t *testing.T) {
	for _, tc := range []struct{ resourceType, want string }{
		{"Invoice", "resourceType == 'Invoice'"},
		{"all", "resourceType == 'all'"},
		{"All", "resourceType == 'All'"},
		{"*", "resourceType == '*'"},
		{" ALL ", "resourceType == 'ALL'"},
	} {
		t.Run(tc.resourceType, func(t *testing.T) {
			sets := toV3PolicySets([]simplifiedPolicy{
				{Tenant: "tenant-a", Component: "billing", ResourceType: tc.resourceType, Operation: "READ", Roles: []string{"R"}},
			})
			if got := sets[0].Target; got != tc.want {
				t.Errorf("set target of resourceType %q = %q, want %q", tc.resourceType, got, tc.want)
			}
			raw, err := json.Marshal(v3PolicySetsResponse{Hash: "deadbeef", PolicySets: sets})
			if err != nil {
				t.Fatalf("marshal v3 envelope: %v", err)
			}
			readTree(t, raw, []byte(`{"pips": []}`), "tenant-a")
		})
	}
}

// The PAP reads only the operation ALL, exactly, as every operation.
func TestASimplifiedPolicyTargetsTheOperationThePAPWrites(t *testing.T) {
	for _, tc := range []struct{ operation, want string }{
		{"ALL", "true"},
		{"READ", "operation == 'READ'"},
		{"all", "operation == 'all'"},
		{"*", "operation == '*'"},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			sets := toV3PolicySets([]simplifiedPolicy{
				{Tenant: "tenant-a", Component: "billing", ResourceType: "Invoice", Operation: tc.operation, Roles: []string{"R"}},
			})
			if got := sets[0].Policies[0].Target; got != tc.want {
				t.Errorf("policy target of operation %q = %q, want %q", tc.operation, got, tc.want)
			}
		})
	}
}

// format is the condition c as the reader parsed it, "" for none.
func format(c *policyir.Condition) string {
	if c == nil {
		return ""
	}
	return policyir.FormatCondition(c)
}

func TestPIPRoundTripThroughTheServiceReader(t *testing.T) {
	input := []simplifiedPIP{
		{Tenant: "tenant-a", Name: "subject.tenant", PipType: "TOKEN", Claim: "tenant_id", Domain: "billing"},
		{Tenant: "tenant-a", Name: "subject.org", PipType: "HEADER", Header: "X-Org-Id", Domain: "billing"},
	}
	raw, err := json.Marshal(v3PIPsResponse{Hash: "deadbeef", PIPs: toV3PIPs(input)})
	if err != nil {
		t.Fatalf("marshal v3 envelope: %v", err)
	}

	tree := readTree(t, []byte(`{"policySets": []}`), raw, "tenant-a")
	var got []string
	for _, p := range tree.PIPs {
		got = append(got, p.Name+" "+string(p.Type)+" "+p.Claim+p.Header)
	}
	want := []string{"subject.tenant TOKEN tenant_id", "subject.org HEADER X-Org-Id"}
	if !slices.Equal(got, want) {
		t.Errorf("PIPs read back = %q, want %q", got, want)
	}
}

// TestTheRuleTakesThePredicatesAccessControlReads: a rule's filter
// predicates are the rsqlPredicate of the policy and the mongodbPredicate of
// its predicates object, or its predicates text; every other predicate key,
// top-level or nested, gives the rule nothing.
func TestTheRuleTakesThePredicatesAccessControlReads(t *testing.T) {
	tests := []struct{ name, fields, rsql, mongodb string }{
		{"a predicates object", `"predicates": {"mongodbPredicate": "nested", "sqlPredicate": "s"}`, "", "nested"},
		{"a predicates text", `"predicates": "as text"`, "", "as text"},
		{"a number mongodbPredicate", `"predicates": {"mongodbPredicate": 5}`, "", "5"},
		{"a boolean mongodbPredicate", `"predicates": {"mongodbPredicate": true}`, "", "true"},
		{"nested beside top-level", `"predicates": {"mongodbPredicate": "nested"}, "mongodbPredicate": "top"`, "", "nested"},
		{"a top-level mongodbPredicate", `"mongodbPredicate": "top"`, "", ""},
		{"every top-level key", `"rsqlPredicate": "a==1", "sqlPredicate": "a = 1", "mongodbPredicate": "{}",
			"predicate": "doc.a.eq(1)", "querydslPredicate": "doc.a.eq(1)"`, "a==1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p simplifiedPolicy
			if err := json.Unmarshal([]byte(`{"component": "PARITY", "resourceType": "PARITY_DOC",
				"operation": "READ", "roles": ["ROLE_A"], `+tt.fields+`}`), &p); err != nil {
				t.Fatalf("unmarshal the policy: %v", err)
			}
			r := toV3PolicySets([]simplifiedPolicy{p})[0].Policies[0].Rules[0]
			got := fmt.Sprintf("rsql=%q mongodb=%q sql=%q querydsl=%q", r.RSQLPredicate, r.MongoDBPredicate,
				r.SQLPredicate, r.Predicate)
			want := fmt.Sprintf("rsql=%q mongodb=%q sql=%q querydsl=%q", tt.rsql, tt.mongodb, "", "")
			if got != want {
				t.Errorf("rule predicates = %s, want %s", got, want)
			}
		})
	}
}

// TestPIPExportKeepsTheMappingAndCacheFields: the tables of a MAPPING PIP,
// the cache settings, and the resource type of a FILTERED PIP reach the
// service reader as uploaded.
func TestPIPExportKeepsTheMappingAndCacheFields(t *testing.T) {
	var input []simplifiedPIP
	if err := json.Unmarshal([]byte(`[
		{"name": "subject.permissions", "pipType": "MAPPING", "domain": "billing",
		 "productMapping": {}, "customMapping": {"ROLE_A": ["P1"]}},
		{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "domain": "billing",
		 "cacheable": true, "cachePeriod": 5},
		{"name": "subject.f", "pipType": "FILTERED", "url": "http://f", "domain": "billing",
		 "resourceType": "ORDER"}]`), &input); err != nil {
		t.Fatalf("unmarshal the upload: %v", err)
	}
	for i := range input {
		input[i].Tenant = "tenant-a"
	}
	raw, err := json.Marshal(v3PIPsResponse{Hash: "deadbeef", PIPs: toV3PIPs(input)})
	if err != nil {
		t.Fatalf("marshal v3 envelope: %v", err)
	}

	tree := readTree(t, []byte(`{"policySets": []}`), raw, "tenant-a")
	var got []string
	for _, p := range tree.PIPs {
		got = append(got, fmt.Sprintf("%s product=%s custom=%s cacheable=%s period=%s rt=%s",
			p.Name, p.ProductMapping, p.CustomMapping, p.Cacheable, p.CachePeriod, p.ResourceType))
	}
	want := []string{
		`subject.permissions product={} custom={"ROLE_A":["P1"]} cacheable= period= rt=`,
		`subject.g product= custom= cacheable=true period=5 rt=`,
		`subject.f product= custom= cacheable= period= rt=ORDER`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("PIPs read back =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// readTree reads the two documents as the service does and returns the tree
// of tenant, failing the test when the reader drops or fails anything.
func readTree(t *testing.T, policySets, pips []byte, tenant string) *policyir.Tree {
	t.Helper()
	export, err := policyir.FromRegular(policySets, pips)
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	if len(export.Failed) != 0 || len(export.Orphans) != 0 || len(export.Dropped) != 0 {
		t.Fatalf("FromRegular failed %v, orphaned %v, dropped %v; want everything read", export.Failed, export.Orphans, export.Dropped)
	}
	tree := export.Trees[tenant]
	if tree == nil {
		t.Fatalf("FromRegular read tenants %v, want %s", export.Trees, tenant)
	}
	return tree
}

// Only toV3PolicySets writes the target of a set, a policy, or a rule, so that
// every target the admin exports is one targetRefusal checked at upload: no
// other function of the admin calls a target writer of policyir or sets the
// Target field of a composite literal.
func TestOnlyTheConverterWritesATarget(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	writers := map[string]bool{
		"SimplifiedSetTarget": true, "SimplifiedPolicyTarget": true, "SimplifiedRuleTarget": true,
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name == "toV3PolicySets" {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); ok && x.Name == "policyir" && writers[n.Sel.Name] {
						t.Errorf("%s: %s calls policyir.%s; only toV3PolicySets writes a target",
							fset.Position(n.Pos()), fn.Name.Name, n.Sel.Name)
					}
				case *ast.KeyValueExpr:
					if k, ok := n.Key.(*ast.Ident); ok && k.Name == "Target" {
						t.Errorf("%s: %s sets a Target field; only toV3PolicySets writes a target",
							fset.Position(n.Pos()), fn.Name.Name)
					}
				}
				return true
			})
		}
	}
}
