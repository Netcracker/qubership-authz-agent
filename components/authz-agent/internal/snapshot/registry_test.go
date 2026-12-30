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
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/components/authz-agent/internal/panics"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
	"authz-agent/internal/regogen/spectables"
)

type quiet struct{}

func (quiet) Infof(string, ...any) {}
func (quiet) Warnf(string, ...any) {}

var table *spectables.Table

func tab(t *testing.T) *spectables.Table {
	t.Helper()
	if table == nil {
		var err error
		if table, err = regogen.DefaultTable(); err != nil {
			t.Fatalf("DefaultTable: %v", err)
		}
	}
	return table
}

// set is a policy set of tenant whose one rule allows the operation read on
// the resource type doc where condition holds.
func set(tenant, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s", "status": "ACTIVE", "tenantId": %[1]q,
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": %[1]q, "rules": [{"ruleId": "r", "target": "operation == 'read'",
				"condition": %[2]q, "effect": "ALLOW", "tenantId": %[1]q}]}]}`, tenant, condition)
}

// documents are the v3 policy-sets and PIPs documents of sets and pips.
func documents(pips string, sets ...string) (policySets, pipsDoc []byte) {
	return []byte(`{"policySets": [` + strings.Join(sets, ",") + `]}`), []byte(`{"pips": [` + pips + `]}`)
}

// loadSnapshots is [Registry.LoadSnapshots] of sets, with no PIP.
func loadSnapshots(r *Registry, sets ...string) error {
	policySets, pips := documents(``, sets...)
	return r.LoadSnapshots(context.Background(), policySets, pips)
}

// setShape is how the export reader reads every top-level set of a load.
type setShape int

const (
	// regularSets: every set is read as a regular [policyir.PolicySet].
	regularSets setShape = iota
	// simplifiedSets: every set is read as a [policyir.SimplifiedGroup].
	simplifiedSets
)

// load is [Registry.Load] of sets and pips, and fails the test unless the
// export reader reads every set as a regular set and leaves nothing out, and
// no tenant is refused.
func load(t *testing.T, r *Registry, pips string, sets ...string) LoadSummary {
	t.Helper()
	return loadAs(t, r, regularSets, pips, sets...)
}

// loadSimplified is load for sets that the export reader must read as
// simplified policies.
func loadSimplified(t *testing.T, r *Registry, pips string, sets ...string) LoadSummary {
	t.Helper()
	return loadAs(t, r, simplifiedSets, pips, sets...)
}

// loadAs is [Registry.Load] of sets and pips. It fails the test when the
// export reader fails a tenant, finds an element of no tenant, drops or
// isolates anything, or reads a set in a shape other than want, and when the
// load refuses a tenant: a test whose setup did any of these would run its
// assertions on another branch than the one it names.
func loadAs(t *testing.T, r *Registry, want setShape, pips string, sets ...string) LoadSummary {
	t.Helper()
	policySets, pipsDoc := documents(pips, sets...)
	exp, err := policyir.FromRegular(policySets, pipsDoc)
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	var problems []string
	for _, tenant := range slices.Sorted(maps.Keys(exp.Failed)) {
		problems = append(problems, fmt.Sprintf("the export reader fails tenant %s: %v", tenant, exp.Failed[tenant]))
	}
	for _, e := range exp.Orphans {
		problems = append(problems, fmt.Sprintf("the export reader finds an element of no tenant: %v", e))
	}
	for _, tenant := range slices.Sorted(maps.Keys(exp.Dropped)) {
		for _, d := range exp.Dropped[tenant] {
			problems = append(problems, fmt.Sprintf("the export reader leaves out of tenant %s: %s", tenant, d))
		}
	}
	for _, tenant := range slices.Sorted(maps.Keys(exp.Trees)) {
		tree := exp.Trees[tenant]
		switch {
		case want == regularSets && len(tree.Simplified) > 0:
			problems = append(problems, fmt.Sprintf("tenant %s: %d sets are read as simplified policies, want every set read as regular",
				tenant, len(tree.Simplified)))
		case want == simplifiedSets && len(tree.Sets) > 0:
			problems = append(problems, fmt.Sprintf("tenant %s: %d sets are read as regular sets, want every set read as simplified policies",
				tenant, len(tree.Sets)))
		}
	}
	sum, err := r.Load(context.Background(), policySets, pipsDoc)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, ref := range sum.RejectedTenants {
		problems = append(problems, fmt.Sprintf("Load refuses tenant %s at stage %s: %s", ref.Tenant, ref.Stage, ref.Reason))
	}
	if len(problems) > 0 {
		t.Fatalf("the setup of the test does not load as it intends:\n%s", strings.Join(problems, "\n"))
	}
	return sum
}

// loadUnchecked is [Registry.Load] of sets and pips that fails the test only
// when Load returns an error. It is for a test whose subject is a refused
// tenant, an isolated or dropped set, an element of no tenant, or a PIP
// declared more than once, and for a table of cases that mixes them with
// cases [load] would accept.
func loadUnchecked(t *testing.T, r *Registry, pips string, sets ...string) LoadSummary {
	t.Helper()
	policySets, pipsDoc := documents(pips, sets...)
	sum, err := r.Load(context.Background(), policySets, pipsDoc)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return sum
}

// readDoc is a request of the user u1 to read a doc whose member a is a.
func readDoc(t *testing.T, tenant, a string, items int) Request {
	t.Helper()
	return readDocAs(t, "u1", tenant, a, items)
}

// readDocAs is readDoc of the user sub.
func readDocAs(t *testing.T, sub, tenant, a string, items int) Request {
	t.Helper()
	claims, err := jsonvalue.Decode([]byte(`{"sub": "` + sub + `", "preferred_username": "alice",
		"realm_access": {"roles": ["R"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Subject: Subject{Tenant: tenant, Claims: claims.(*jsonvalue.Object), Headers: map[string]string{}}}
	for range items {
		req.Entries = append(req.Entries, readEntry(t, `{"a": "`+a+`"}`))
	}
	return req
}

// readEntry asks to read the doc res.
func readEntry(t *testing.T, res string) regogen.Entry {
	t.Helper()
	return regogen.Entry{Resource: mustObject(t, res), HasResource: true, Type: regogen.NewKey("doc"),
		Ops: []*regogen.Key{regogen.NewKey("read")}}
}

func mustObject(t *testing.T, s string) jsonvalue.Value {
	t.Helper()
	v, err := jsonvalue.Decode([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func decide(t *testing.T, r *Registry, req Request) []Result {
	t.Helper()
	got, err := r.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("Decide(%s): %v", req.Tenant, err)
	}
	return got
}

// namedSources returns results with each reason cut before its first
// semicolon, where the causes of the calls that failed with an answer start:
// a cause names the url of a test server, whose port changes from run to run.
func namedSources(results []Result) []Result {
	out := make([]Result, len(results))
	for i, r := range results {
		r.Reason, _, _ = strings.Cut(r.Reason, "; ")
		out[i] = r
	}
	return out
}

func tenantHealth(r *Registry, tenant string) (TenantHealth, bool) {
	for _, th := range r.Health().Tenants {
		if th.Tenant == tenant {
			return th, true
		}
	}
	return TenantHealth{}, false
}

// A tenant is decided by the sets that carry its tenantId alone: a set of
// tenant a that allows every doc allows nothing in tenant b, and a tenant
// the export does not name denies with the reason that names it.
func TestEachTenantIsDecidedByItsOwnPolicies(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	load(t, r, ``, set("a", "true"), set("b", "resource.a == 'x'"))

	for _, tc := range []struct {
		tenant, a string
		want      Result
	}{
		{"a", "y", Result{Allowed: true}},
		{"b", "y", Result{Reason: ReasonDenied}},
		{"b", "x", Result{Allowed: true}},
		{"c", "x", Result{Reason: "no policies are published for tenant c"}},
	} {
		if got := decide(t, r, readDoc(t, tc.tenant, tc.a, 1)); got[0] != tc.want {
			t.Errorf("Decide(tenant %s, a=%s) = %+v, want %+v", tc.tenant, tc.a, got[0], tc.want)
		}
	}
}

// Two top-level sets of one policySetId in one tenant are evaluated as one set
// when they are identical, and answer as a failed source when they differ.
func TestTwoSetsOfOnePolicySetIdAreEvaluatedOnlyWhenIdentical(t *testing.T) {
	for _, tc := range []struct {
		name   string
		second string
		want   Result
	}{
		{"identical", set("a", "true"), Result{Allowed: true}},
		{"different", set("a", "false"), Result{Reason: "PIP resolution failed: set s-a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			loadUnchecked(t, r, ``, set("a", "true"), tc.second)
			if got := decide(t, r, readDoc(t, "a", "x", 1)); got[0] != tc.want {
				t.Errorf("Decide(read doc) = %+v, want %+v", got[0], tc.want)
			}
		})
	}
}

// subject.isM2M as an operand of a comparison is ABSENT, whatever the
// subject's token holds: IS NULL holds, and an equality with a literal
// aborts the condition. The decision request used to fail with "no resolved
// value of ["subj","isM2M"]", which the service answered with 500.
func TestAComparisonWithSubjectIsM2MIsDecided(t *testing.T) {
	for _, tc := range []struct {
		condition string
		want      Result
	}{
		{"subject.isM2M IS NULL", Result{Allowed: true}},
		{"subject.isM2M == true", Result{Reason: ReasonDenied}},
		{"subject.isM2M != true", Result{Reason: ReasonDenied}},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, set("a", tc.condition))
			if got := decide(t, r, readDoc(t, "a", "x", 1)); got[0] != tc.want {
				t.Errorf("Decide(%s) = %+v, want %+v", tc.condition, got[0], tc.want)
			}
		})
	}
}

// The filter reads subject.isM2M in a comparison as the check does.
func TestAComparisonWithSubjectIsM2MIsFiltered(t *testing.T) {
	for _, tc := range []struct{ condition, want string }{
		{"subject.isM2M IS NULL", allow},
		{"subject.isM2M == true", deny},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, set("a", tc.condition))
			if got := filterOf(t, r, "a", "read"); got != tc.want {
				t.Errorf("Filter(doc, read) with %s = %s, want %s", tc.condition, got, tc.want)
			}
		})
	}
}

// denyWhere is a DENY_OVERRIDES set of tenant a on the resource type doc:
// one rule allows every operation, and one denies where condition holds.
func denyWhere(condition string) string {
	return fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"},
				{"ruleId": "deny", "target": "true", "condition": %q, "effect": "DENY", "tenantId": "a"}]}]}`,
		condition)
}

// Items that share one decoded resource are each decided on it while
// several workers evaluate them, and an item among them with a resource of
// its own is decided on that one.
func TestItemsThatShareAResourceAreDecidedOnIt(t *testing.T) {
	r := New(Config{BulkWorkers: 4}, tab(t), quiet{})
	load(t, r, ``, set("a", "resource..secret IS NOT NULL"))
	for _, tc := range []struct{ name, shared, own string }{
		{"an object", `{"c": {"secret": 1}}`, `{"c": {}}`},
		{"a list", `[{"secret": 1}]`, `[{}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := readDoc(t, "a", "", 0)
			shared := readEntry(t, tc.shared)
			shared.Ops = slices.Repeat(shared.Ops, 4)
			req.Entries = []regogen.Entry{shared, readEntry(t, tc.own), shared}
			got := decide(t, r, req)
			for i := range got {
				if i != 4 && got[i] != (Result{Allowed: true}) {
					t.Errorf("Decide item %d of resource %s = %+v, want allowed", i, tc.shared, got[i])
				}
			}
			if got[4] != (Result{Reason: ReasonDenied}) {
				t.Errorf("Decide item 4 of resource %s = %+v, want %+v", tc.own, got[4], Result{Reason: ReasonDenied})
			}
		})
	}
}

// A deep scan the jsonpath package stops as too large leaves a DENY rule
// over it unknown, so the item is denied as on a failed source. Such a
// selection used to fall on neither rail of a two-valued leaf, and the DENY
// rule did not apply. A resource without the member is the control that
// the ALLOW rule allows.
func TestADenyOverASelectionTooLargeDenies(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	load(t, r, ``, denyWhere("resource..secret IS NOT NULL"))
	nested := strings.Repeat(`{"secret":`, 40) + `1` + strings.Repeat(`}`, 40)
	for _, tc := range []struct {
		name, resource string
		want           Result
	}{
		{"secret nested 40 deep", nested, Result{Reason: ReasonUnknown}},
		{"no secret", `{"a": 1}`, Result{Allowed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := readDoc(t, "a", "x", 1)
			req.Entries[0].Resource = mustObject(t, tc.resource)
			if got := decide(t, r, req); got[0] != tc.want {
				t.Errorf("Decide(resource %.40s) = %+v, want %+v", tc.resource, got[0], tc.want)
			}
		})
	}
}

// broken is a condition the agent's parser refuses, which rejects the
// candidate of its tenant as a whole.
const broken = "resource.a =="

// A tenant whose new candidate is refused keeps answering from its previous
// snapshot and names the refusal in its health, while another tenant of the
// same load is published.
func TestARefusedCandidateKeepsThePreviousSnapshot(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	load(t, r, ``, set("a", "true"), set("b", "resource.a == 'x'"))
	sum := loadUnchecked(t, r, ``, set("a", broken), set("b", "true"))

	if sum.Rejected != 1 || sum.Generated != 1 {
		t.Errorf("Load summary = %+v, want 1 refused and 1 generated", sum)
	}
	if got := decide(t, r, readDoc(t, "a", "y", 1)); !got[0].Allowed {
		t.Errorf("Decide(tenant a) = %+v, want allowed by the previous snapshot", got[0])
	}
	if got := decide(t, r, readDoc(t, "b", "y", 1)); !got[0].Allowed {
		t.Errorf("Decide(tenant b) = %+v, want allowed by the new snapshot", got[0])
	}
	th, _ := tenantHealth(r, "a")
	if !th.Ready || th.Rejected == nil || th.Rejected.Stage != "unsupported" || len(th.Rejected.Forms) == 0 {
		t.Errorf("health of a = %+v, want ready with a refusal at stage unsupported naming the form", th)
	}
}

// A tenant whose candidate fails at a stage after the export keeps answering
// from its previous snapshot, and its health names the stage, while another
// tenant of the same load is published. The replaced stage fails only on a
// text that contains the marker. Tenant a's new set has the marker in its
// condition, which the module and the decision module contain, and in its
// ID, which the filter contains.
func TestACandidateRefusedAfterTheExportKeepsThePreviousSnapshot(t *testing.T) {
	const marker = "zzrefused"
	errStage := errors.New("refused by the test")
	failGenerate := func(gen func(*policyir.Tree, *spectables.Table, regogen.Options) (*regogen.Module, error)) func(
		*policyir.Tree, *spectables.Table, regogen.Options) (*regogen.Module, error) {
		return func(tree *policyir.Tree, tab *spectables.Table, opt regogen.Options) (*regogen.Module, error) {
			m, err := gen(tree, tab, opt)
			if err == nil && strings.Contains(m.Text, marker) {
				return nil, errStage
			}
			return m, err
		}
	}
	failPrepare := func(file string) func(context.Context, string, string, string) (rego.PreparedEvalQuery, error) {
		return func(ctx context.Context, query, f, text string) (rego.PreparedEvalQuery, error) {
			if f == file && strings.Contains(text, marker) {
				return rego.PreparedEvalQuery{}, errStage
			}
			return prepareQuery(ctx, query, f, text)
		}
	}
	for _, tc := range []struct {
		name       string
		fail       func(r *Registry)
		wantStage  string
		wantReason string
	}{
		{"the module is not generated", func(r *Registry) { r.generate = failGenerate(r.generate) },
			"generate", "refused by the test"},
		{"the filter is not generated", func(r *Registry) { r.generateFilter = failGenerate(r.generateFilter) },
			"generate", "the filter: refused by the test"},
		{"the module does not compile", func(r *Registry) { r.prepareQuery = failPrepare("tenant.rego") },
			"compile", "compile the module: refused by the test"},
		{"the decision module does not compile", func(r *Registry) { r.prepareQuery = failPrepare("decision.rego") },
			"compile", "compile the decision module: refused by the test"},
		{"the filter does not compile", func(r *Registry) { r.prepareQuery = failPrepare("filter.rego") },
			"compile", "compile the filter module: refused by the test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, set("a", "true"), set("b", "false"))
			prev, _ := r.Snapshot("a")
			tc.fail(r)

			refused := strings.Replace(set("a", "resource.a == '"+marker+"'"), `"s-a"`, `"s-`+marker+`"`, 1)
			sum := loadUnchecked(t, r, ``, refused, set("b", "true"))

			if sum.Rejected != 1 || sum.Generated != 1 {
				t.Errorf("Load summary = %+v, want 1 refused and 1 generated", sum)
			}
			if got, _ := r.Snapshot("a"); got != prev {
				t.Errorf("snapshot of a = %+v, want the previous one %+v", got, prev)
			}
			if got := decide(t, r, readDoc(t, "a", "y", 1)); !got[0].Allowed {
				t.Errorf("Decide(tenant a) = %+v, want allowed by the previous snapshot", got[0])
			}
			if got := decide(t, r, readDoc(t, "b", "y", 1)); !got[0].Allowed {
				t.Errorf("Decide(tenant b) = %+v, want allowed by the new snapshot", got[0])
			}
			th, _ := tenantHealth(r, "a")
			if !th.Ready || th.Rejected == nil || th.Rejected.Stage != tc.wantStage || th.Rejected.Reason != tc.wantReason {
				t.Errorf("health of a = %+v, refused %+v, want ready with a refusal at stage %s: %q",
					th, th.Rejected, tc.wantStage, tc.wantReason)
			}
		})
	}
}

// The user of readDoc holds the role R.
func TestAGlobalPolicyWithTheConditionTrueAllowsItsRolesAlone(t *testing.T) {
	for _, tc := range []struct {
		role   string
		want   Result
		filter string
	}{
		{"R", Result{Allowed: true}, allow},
		{"S", Result{Reason: ReasonDenied}, deny},
	} {
		t.Run("role "+tc.role, func(t *testing.T) {
			r := pipRegistry(t)
			load(t, r, ``, `{"type": "SIMPLIFIED", "tenantId": "a", "component": "ALL", "status": "ACTIVE",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policySetId": "s-all", "target": "true",
				"policies": [{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
					"rules": [{"ruleId": "r-all", "effect": "ALLOW", "condition": "true",
						"target": "subject.roles CONTAINS ANY '`+tc.role+`'"}]}]}`)
			one := readDoc(t, "a", "y", 1)
			if got := decide(t, r, one); got[0] != tc.want {
				t.Errorf("check = %+v, want %+v", got[0], tc.want)
			}
			if got := filterOfClaims(t, r, one.Claims, "a", "read"); got != tc.filter {
				t.Errorf("filter = %s, want %s", got, tc.filter)
			}
		})
	}
}

// A policy whose MATCH pattern package regexp does not compile is a failure
// the health check lists with its set and its policy, and the candidate is
// generated: the policy denies with a reason that names it, the tenant
// serves its other policies, and the load warns that the tree leaves the
// policy out and that the agent cannot evaluate it.
func TestAPolicyWithAPatternRegexpRefusesIsAFailureOfTheTenant(t *testing.T) {
	const refused = "rule \"r\": MATCH pattern \"a)|(b\" is not a valid regular expression: " +
		"error parsing regexp: unexpected ): `a)|(b`"
	for _, tc := range []struct {
		name, pattern string
		wantFailures  []Failure
		wantAllowed   bool
		wantReason    string
		wantWarnings  []string
	}{
		{"a pattern regexp refuses", "a)|(b", []Failure{{Set: "s-a", Policy: "p", Reason: "isolated: " + refused}},
			false, "PIP resolution failed: policy p", []string{
				`policies: tenant a: the tree leaves out an element, listed under dropped in /health: ` +
					`policy set 0 "s-a": policy "p": isolated: ` + refused,
				cannotEvaluate + `policy set s-a: policy p: isolated: ` + refused,
			}},
		{"a pattern that compiles", "y|z", nil, true, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &warnings{}
			r := New(Config{}, tab(t), w)
			sum := loadUnchecked(t, r, ``, set("a", "resource.a MATCH "+tc.pattern))
			if sum.Rejected != 0 || sum.Generated != 1 {
				t.Errorf("Load summary = %+v, want 1 generated and none refused", sum)
			}
			th, _ := tenantHealth(r, "a")
			if !th.Ready || th.Rejected != nil || !reflect.DeepEqual(th.Failures, tc.wantFailures) {
				t.Errorf("health of a = %+v, want ready with no refusal and failures %+v", th, tc.wantFailures)
			}
			if got := decide(t, r, readDoc(t, "a", "y", 1)); got[0].Allowed != tc.wantAllowed || got[0].Reason != tc.wantReason {
				t.Errorf("Decide(read doc with a = y) = %+v, want allowed %v with reason %q", got[0], tc.wantAllowed,
					tc.wantReason)
			}
			if !slices.Equal(w.lines, tc.wantWarnings) {
				t.Errorf("warnings of the load:\n%s\nwant:\n%s", strings.Join(w.lines, "\n"),
					strings.Join(tc.wantWarnings, "\n"))
			}
		})
	}
}

// A failure names the node by the ID of its own set, unquoted and cut at 64
// bytes, and so does the warning that the agent cannot evaluate the part; the dropped
// element names the path from the top-level set down. The README describes
// both forms.
func TestAFailureNamesItsOwnSetByACutID(t *testing.T) {
	const reason = "isolated: MATCH pattern \"a)|(b\" is not a valid regular expression: " +
		"error parsing regexp: unexpected ): `a)|(b`"
	n64 := strings.Repeat("n", 64)
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	nested := `{"policySetId": "` + strings.Repeat("n", 100) + `", "status": "ACTIVE", "tenantId": "a",
		"target": "resource.uri MATCH a)|(b", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "tenantId": "a"}]}]}`
	loadUnchecked(t, r, ``, strings.TrimSuffix(set("a", "true"), "}")+`, "policySets": [`+nested+`]}`)

	th, _ := tenantHealth(r, "a")
	if want := []Failure{{Set: n64 + "…", Reason: reason}}; !reflect.DeepEqual(th.Failures, want) {
		t.Errorf("failures of a = %+v, want %+v", th.Failures, want)
	}
	want := []string{
		`policies: tenant a: the tree leaves out an element, listed under dropped in /health: ` +
			`policy set 0 "s-a": policy set "` + n64 + `"…: ` + reason,
		cannotEvaluate + `policy set ` + n64 + `…: ` + reason,
	}
	if !slices.Equal(w.lines, want) {
		t.Errorf("warnings of the load:\n%s\nwant:\n%s", strings.Join(w.lines, "\n"), strings.Join(want, "\n"))
	}
}

// warnings records the warnings a registry writes, formatted.
type warnings struct {
	quiet
	lines []string
}

func (w *warnings) Warnf(format string, args ...any) {
	w.lines = append(w.lines, fmt.Sprintf(format, args...))
}

// cannotEvaluate opens the warning of a part of a published snapshot of
// tenant a that the agent cannot evaluate.
const cannotEvaluate = `policies: tenant a: the agent cannot evaluate a part, listed under failures in /health; ` +
	`a check that depends on it denies, and its debug line gives a reason that starts with "PIP resolution failed": `

// cannotFilter opens that warning for a part that only check/filter reads.
const cannotFilter = `policies: tenant a: the agent cannot evaluate a part that only check/filter reads, listed under ` +
	`failures in /health; a filter that depends on it answers DENY where the rule of the part applies: `

func TestTheWarningOfAPartNamesTheRequestsThatReadIt(t *testing.T) {
	predicate := strings.Replace(set("a", "true"), `"effect": "ALLOW"`,
		`"effect": "ALLOW", "customPredicate": {"predicate": "owner", "params": {"x": "subject.g"}}`, 1)
	for _, tc := range []struct{ name, set, want string }{
		{"a condition", set("a", "subject.g == 'x'"), cannotEvaluate + "policy set s-a: PIP subject.g: not declared"},
		{"a parameter of a customPredicate", predicate, cannotFilter + "policy set s-a: PIP subject.g: not declared"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &warnings{}
			r := New(Config{}, tab(t), w)
			loadUnchecked(t, r, ``, tc.set)
			loadUnchecked(t, r, ``, tc.set, set("b", "true"))
			if want := []string{tc.want}; !slices.Equal(w.lines, want) {
				t.Errorf("warnings of two loads = %q, want %q", w.lines, want)
			}
		})
	}
}

// A load warns of each element the export leaves out, each element that
// names no tenant, and each part of a published snapshot that the agent
// cannot evaluate; a later load warns only of what the previous one did not
// have, whatever the position of the element in the export.
func TestALoadWarnsOfWhatItLeavesOutOnce(t *testing.T) {
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	inactive := strings.Replace(set("a", "true"), `"ACTIVE"`, `"INACTIVE"`, 1)
	inactive = strings.Replace(inactive, `"s-a"`, `"s-a2"`, 1)
	orphan := strings.Replace(set("", "true"), `"tenantId": ""`, `"x": 1`, 1)
	loadUnchecked(t, r, ``, set("a", "subject.g == 'x'"), inactive, orphan)

	want := []string{
		`policies: tenant a: the tree leaves out an element, listed under dropped in /health: policy set 1 "s-a2": status INACTIVE`,
		cannotEvaluate + `policy set s-a: PIP subject.g: not declared`,
		`policies: an element names no tenant and is listed under orphans in /health: policy set 2 "s-": ` +
			`tenantId absent, empty, or not a string`,
	}
	slices.Sort(want)
	got := slices.Sorted(slices.Values(w.lines))
	if !slices.Equal(got, want) {
		t.Errorf("warnings of the first load:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	w.lines = nil
	inactive3 := strings.Replace(inactive, `"s-a2"`, `"s-a3"`, 1)
	loadUnchecked(t, r, ``, set("a", "subject.g == 'x'"), inactive, orphan, set("b", "true"), inactive3)
	if want := []string{`policies: tenant a: the tree leaves out an element, listed under dropped in /health: ` +
		`policy set 4 "s-a3": status INACTIVE`}; !slices.Equal(w.lines, want) {
		t.Errorf("warnings of a load that adds a tenant b and an inactive set s-a3 = %q, want %q", w.lines, want)
	}

	// a set inserted first moves every element after it, and an orphan the
	// export already had is new when it occurs once more
	w.lines = nil
	inactive0 := strings.Replace(inactive, `"s-a2"`, `"s-a0"`, 1)
	loadUnchecked(t, r, ``, inactive0, orphan, set("a", "subject.g == 'x'"), inactive, orphan, set("b", "true"), inactive3)
	want = []string{
		`policies: tenant a: the tree leaves out an element, listed under dropped in /health: policy set 0 "s-a0": status INACTIVE`,
		`policies: an element names no tenant and is listed under orphans in /health: policy set 4 "s-": ` +
			`tenantId absent, empty, or not a string`,
	}
	slices.Sort(want)
	if got := slices.Sorted(slices.Values(w.lines)); !slices.Equal(got, want) {
		t.Errorf("warnings of a load that inserts set s-a0 first and repeats the orphan:\n%s\nwant:\n%s",
			strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A load warns once of each tenant whose candidate is newly refused or
// refused for another reason, and not of a tenant whose refusal is the one
// the previous load had, whatever moved in the export.
func TestALoadWarnsOfEachTenantWhoseRefusalIsNew(t *testing.T) {
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	const otherBroken = "resource.b =="
	refusals := func() []string {
		var out []string
		for _, l := range w.lines {
			if strings.Contains(l, "candidate snapshot rejected") {
				out = append(out, l)
			}
		}
		w.lines = nil
		return out
	}

	loadUnchecked(t, r, ``, set("a", broken), set("b", broken), set("c", "true"))
	if got := refusals(); len(got) != 2 || !strings.HasPrefix(got[0], "policies: tenant a: candidate snapshot rejected, "+
		"the tenant is not served: unsupported: ") || !strings.HasPrefix(got[1], "policies: tenant b: ") {
		t.Errorf("refusal warnings of the first load = %q, want one for tenant a and one for tenant b", got)
	}

	loadUnchecked(t, r, ``, set("c", "false"), set("a", broken), set("b", otherBroken))
	got := refusals()
	if len(got) != 1 || !strings.HasPrefix(got[0], "policies: tenant b: candidate snapshot rejected, the tenant is not served: ") ||
		!strings.Contains(got[0], "resource.b") {
		t.Errorf("refusal warnings of a load that changes only the refusal of b = %q, want one naming b and resource.b", got)
	}

	loadUnchecked(t, r, ``, set("c", "false"), set("a", broken), set("b", otherBroken))
	if got := refusals(); got != nil {
		t.Errorf("refusal warnings of a load of the same documents = %q, want none", got)
	}
}

// On its first load a refused tenant has no snapshot: it is not ready and
// denies every request, and the other tenants are served.
func TestATenantRefusedOnItsFirstLoadIsNotServed(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	loadUnchecked(t, r, ``, set("a", broken), set("b", "true"))

	if got := decide(t, r, readDoc(t, "a", "y", 1)); got[0].Allowed || got[0].Reason != "no policies are published for tenant a" {
		t.Errorf("Decide(tenant a) = %+v, want denied as unpublished", got[0])
	}
	if got := decide(t, r, readDoc(t, "b", "y", 1)); !got[0].Allowed {
		t.Errorf("Decide(tenant b) = %+v, want allowed", got[0])
	}
	if th, _ := tenantHealth(r, "a"); th.Ready || th.Rejected == nil {
		t.Errorf("health of a = %+v, want not ready with the refusal", th)
	}
}

// A condition that reads a PIP whose jsonPath the agent does not compile
// rejects its tenant whole, naming the PIP; the tenant beside it is served.
// The same PIP declared and read by no condition rejects nothing.
func TestAPIPWithAJSONPathOutsideTheSubsetRejectsTheTenantThatReadsIt(t *testing.T) {
	pip := func(tenant string) string {
		return `{"tenantId": "` + tenant + `", "name": "subject.g", "pipType": "GENERAL", "type": "JSON",
			"url": "http://pip.invalid", "jsonPath": "$.a.concat('x')"}`
	}
	r := New(Config{}, tab(t), quiet{})
	loadUnchecked(t, r, pip("a")+`, `+pip("b"), set("a", "subject.g == 'x'"), set("b", "true"))

	th, _ := tenantHealth(r, "a")
	if th.Ready || th.Rejected == nil || th.Rejected.Stage != "unsupported" || len(th.Rejected.Forms) != 1 ||
		th.Rejected.Forms[0].Form != "jsonpath" || !strings.Contains(th.Rejected.Forms[0].Text, "subject.g") {
		t.Errorf("health of a = %+v, want not ready, refused as unsupported with one jsonpath form naming subject.g", th)
	}
	if got := decide(t, r, readDoc(t, "b", "y", 1)); !got[0].Allowed {
		t.Errorf("Decide(tenant b) = %+v, want allowed", got[0])
	}
}

// A filter predicate that reads a GENERAL or FILTERED PIP whose jsonPath the
// agent does not compile, by a placeholder or by the first word of a
// customPredicate parameter, rejects its tenant whole, naming the PIP and the
// predicate; the tenant beside it is served. An escaped placeholder, a
// parameter whose first word is empty, and a PIP of another type or declared
// twice differently read no such path, and reject nothing.
func TestAPredicateOverAPIPWithAJSONPathOutsideTheSubsetRejectsTheTenant(t *testing.T) {
	rule := func(predicate string) string {
		return `{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "a", ` + predicate + `}`
	}
	regular := func(predicate string) string {
		return `{"policySetId": "s-a", "name": "s", "status": "ACTIVE", "tenantId": "a",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
				"rules": [` + rule(predicate) + `]}]}`
	}
	nested := `{"policySetId": "s-a", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policySets": [{"policySetId": "n", "name": "n", "status": "ACTIVE", "tenantId": "a", "target": "true",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
				"rules": [` + rule(`"rsqlPredicate": "a==${subject.g}"`) + `]}]}]}`
	simplified := `{"policySetId": "s-a", "type": "SIMPLIFIED", "tenantId": "a", "domain": "D", "component": "C",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "resourceType == 'doc'",
		"policies": [{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'read'",
			"tenantId": "a", "rules": [{"ruleId": "r", "effect": "ALLOW", "tenantId": "a",
				"target": "subject.roles CONTAINS ANY 'R'", "rsqlPredicate": "a==${subject.g}"}]}]}`
	rejected := []struct{ name, pipType, set, where string }{
		{"a placeholder", "GENERAL", regular(`"rsqlPredicate": "a==${subject.g}"`), `set "s-a" > policy "p" > rule "r" > predicate`},
		{"a customPredicate parameter", "GENERAL", regular(`"customPredicate": {"predicate": "owner", "params": {"x": "subject.g"}}`),
			`set "s-a" > policy "p" > rule "r" > predicate`},
		{"a FILTERED PIP", "FILTERED", regular(`"rsqlPredicate": "a==${subject.g}"`), `set "s-a" > policy "p" > rule "r" > predicate`},
		{"a nested set", "GENERAL", nested, `set "s-a" > set "n" > policy "p" > rule "r" > predicate`},
		{"a simplified policy", "GENERAL", simplified, `simplified "D"/"C"/"doc" > policy "r" > predicate`},
	}
	served := []struct{ name, pips, set string }{
		{"an escaped placeholder", "", regular(`"rsqlPredicate": "a==$${subject.g}"`)},
		{"a parameter whose first word is empty", "", regular(`"customPredicate": {"predicate": "owner", "params": {"x": " subject.g"}}`)},
		{"a HEADER PIP", `{"tenantId": "a", "name": "subject.g", "pipType": "HEADER", "header": "h", "jsonPath": "$.a.concat('x')"}`,
			regular(`"rsqlPredicate": "a==${subject.g}"`)},
		{"a PIP declared twice", "twice", regular(`"rsqlPredicate": "a==${subject.g}"`)},
	}
	pip := func(tenant, pipType string) string {
		return `{"tenantId": "` + tenant + `", "name": "subject.g", "pipType": "` + pipType + `", "type": "JSON",
			"url": "http://pip.invalid", "jsonPath": "$.a.concat('x')"}`
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			loadUnchecked(t, r, pip("a", tc.pipType)+`, `+pip("b", tc.pipType), tc.set, set("b", "true"))

			th, _ := tenantHealth(r, "a")
			want := []Form{{Where: tc.where, Form: "jsonpath",
				Text: `jsonPath "$.a.concat('x')" of PIP subject.g: jsonpath: unsupported path: ".a.concat('x')"`}}
			if th.Ready || th.Rejected == nil || th.Rejected.Stage != "unsupported" || !slices.Equal(th.Rejected.Forms, want) {
				t.Errorf("health of a = %+v, refused %+v, want not ready, refused as unsupported with forms %+v", th, th.Rejected, want)
			}
			if got := decide(t, r, readDoc(t, "b", "y", 1)); !got[0].Allowed {
				t.Errorf("Decide(tenant b) = %+v, want allowed", got[0])
			}
		})
	}
	for _, tc := range served {
		t.Run(tc.name, func(t *testing.T) {
			pips := tc.pips
			switch pips {
			case "":
				pips = pip("a", "GENERAL")
			case "twice":
				pips = pip("a", "GENERAL") + `, ` + pip("a", "FILTERED")
			}
			r := New(Config{}, tab(t), quiet{})
			loadUnchecked(t, r, pips, tc.set)

			if th, _ := tenantHealth(r, "a"); !th.Ready || th.Rejected != nil {
				t.Errorf("health of a = %+v, want ready and not refused", th)
			}
		})
	}
}

// LoadSnapshots fails with a *RejectedTenantsError for as long as a tenant's latest
// candidate is refused: on the load that refuses it, on a load of the same
// documents, and on a load that changes only another tenant. The load that
// publishes the tenant's new tree succeeds.
func TestLoadSnapshotsFailsWhileACandidateIsRefused(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	if err := loadSnapshots(r, set("a", "true"), set("b", "true")); err != nil {
		t.Fatalf("LoadSnapshots of two valid tenants = %v, want nil", err)
	}
	steps := []struct {
		name string
		sets []string
	}{
		{"the refusing load", []string{set("a", broken), set("b", "true")}},
		{"the same documents again", []string{set("a", broken), set("b", "true")}},
		{"a change to another tenant", []string{set("a", broken), set("b", "resource.a == 'x'")}},
	}
	for _, step := range steps {
		err := loadSnapshots(r, step.sets...)
		var refused *RejectedTenantsError
		if !errors.As(err, &refused) {
			t.Errorf("LoadSnapshots after %s = %v, want a *RejectedTenantsError", step.name, err)
			continue
		}
		if len(refused.Tenants) != 1 || refused.Tenants[0].Tenant != "a" || !refused.Tenants[0].Served ||
			refused.Tenants[0].Stage != "unsupported" {
			t.Errorf("LoadSnapshots after %s refused %+v, want tenant a served by its previous snapshot at stage unsupported",
				step.name, refused.Tenants)
		}
		if want := "tenants with a rejected candidate snapshot: 1"; err.Error() != want {
			t.Errorf("LoadSnapshots after %s = %q, want %q", step.name, err, want)
		}
		if got := refused.Unserved(); got != nil {
			t.Errorf("Unserved() after %s = %q, want none: tenant a keeps its previous snapshot", step.name, got)
		}
	}
	if err := loadSnapshots(r, set("a", "true"), set("b", "true")); err != nil {
		t.Errorf("LoadSnapshots after tenant a is repaired = %v, want nil", err)
	}
}

// A tenant refused on its first load is named as not served.
func TestLoadSnapshotsNamesARefusedTenantWithNoSnapshotAsNotServed(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})

	err := loadSnapshots(r, set("a", broken), set("b", "true"))

	var refused *RejectedTenantsError
	if !errors.As(err, &refused) || len(refused.Tenants) != 1 || refused.Tenants[0].Served {
		t.Fatalf("LoadSnapshots = %v, want a *RejectedTenantsError naming tenant a as not served", err)
	}
	if want := "tenants with a rejected candidate snapshot: 1; not served: a"; err.Error() != want {
		t.Errorf("LoadSnapshots = %q, want %q", err, want)
	}
	if got := refused.Unserved(); !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("Unserved() = %q, want [a]", got)
	}
	if _, ok := r.Snapshot("b"); !ok {
		t.Error("tenant b has no snapshot, want it published beside the refusal")
	}
}

// The error of a load counts every refused tenant and names only those
// without a previous snapshot.
func TestLoadSnapshotsCountsEveryRefusedTenantAndNamesTheUnserved(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	if err := loadSnapshots(r, set("a", "true")); err != nil {
		t.Fatalf("LoadSnapshots of a valid tenant = %v, want nil", err)
	}

	err := loadSnapshots(r, set("a", broken), set("b", broken), set("c", "true"))

	if want := "tenants with a rejected candidate snapshot: 2; not served: b"; err == nil || err.Error() != want {
		t.Errorf("LoadSnapshots = %v, want %q", err, want)
	}
}

// Refused tenants are named in the order of their IDs, and a load of the
// same documents, which the registry skips, names them with the same text.
// The pull reports a refusal only when its text changes, so a text that
// differed between the two loads would be reported on every pull.
func TestLoadSnapshotsNamesRefusedTenantsInOrderAcrossLoads(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	first := loadSnapshots(r, set("b", broken), set("c", "true"), set("a", broken))
	second := loadSnapshots(r, set("b", broken), set("c", "true"), set("a", broken))

	var refused *RejectedTenantsError
	if !errors.As(first, &refused) {
		t.Fatalf("LoadSnapshots = %v, want a *RejectedTenantsError", first)
	}
	var tenants []string
	for _, tr := range refused.Tenants {
		tenants = append(tenants, tr.Tenant)
	}
	if !reflect.DeepEqual(tenants, []string{"a", "b"}) {
		t.Errorf("refused tenants = %q, want [a b]", tenants)
	}
	if want := "tenants with a rejected candidate snapshot: 2; not served: a, b"; first.Error() != want {
		t.Errorf("LoadSnapshots = %q, want %q", first, want)
	}
	if second == nil || second.Error() != first.Error() {
		t.Errorf("LoadSnapshots of the same documents =\n%v\nwant\n%v", second, first)
	}
}

// A load in which a tenant's tree is unchanged keeps the tenant's snapshot
// as it was, and an unchanged refused tree is neither generated nor counted
// as refused again.
func TestAnUnchangedTreeIsNotGeneratedAgain(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	loadUnchecked(t, r, ``, set("a", "true"), set("b", broken))
	before, _ := r.Snapshot("a")
	sum := loadUnchecked(t, r, ``, set("a", "true"), set("b", broken), set("c", "true"))

	if after, _ := r.Snapshot("a"); after != before {
		t.Errorf("snapshot of a after an unchanged load = %p, want the same %p", after, before)
	}
	if sum.Kept != 1 || sum.Generated != 1 || sum.Rejected != 0 {
		t.Errorf("Load summary = %+v, want a kept, c generated, and b not refused again", sum)
	}
}

// pipServer answers every call with body and counts the calls.
func pipServer(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func pipRegistry(t *testing.T) *Registry {
	t.Helper()
	return New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
}

func generalPIP(url, cacheable string) string {
	return `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "` + url +
		`", "httpMethod": "GET"` + cacheable + `}`
}

// The items of one bulk request share one call of the PIP, and the next
// decision request calls it again, though the PIP declares itself
// cacheable: no answer outlives its decision request.
func TestTheItemsOfABulkRequestShareOneCall(t *testing.T) {
	srv, calls := pipServer(t, http.StatusOK, `["x"]`)
	r := pipRegistry(t)
	load(t, r, generalPIP(srv.URL, `, "cacheable": true`), set("a", "subject.g == 'x'"))

	decide(t, r, readDoc(t, "a", "y", 5))
	if n := calls.Load(); n != 1 {
		t.Errorf("calls of the PIP for a bulk of 5 = %d, want 1", n)
	}
	decide(t, r, readDoc(t, "a", "y", 1))
	if n := calls.Load(); n != 2 {
		t.Errorf("calls of the PIP after the next request = %d, want 2", n)
	}
}

// A panic while an item of a bulk request is evaluated on a worker reaches
// the caller of Decide, whose goroutine the server recovers, instead of
// ending the process on the worker.
func TestAPanicInABulkItemReachesTheCaller(t *testing.T) {
	srv, _ := pipServer(t, http.StatusOK, `["x"]`)
	r := New(Config{BulkWorkers: 4, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { panic("token exploded") }}}, tab(t), quiet{})
	load(t, r, generalPIP(srv.URL, ``), set("a", "subject.g == 'x'"))

	defer func() {
		raised := recover()
		p, ok := raised.(*panics.Recovered)
		if !ok {
			t.Fatalf("Decide of a bulk of 5 panicked with %T %v, want *panics.Recovered", raised, raised)
		}
		if p.Value != "token exploded" || !strings.Contains(p.Site, "TestAPanicInABulkItemReachesTheCaller") {
			t.Errorf("Decide of a bulk of 5 panicked with %v at %s, want the worker's panic, token exploded, at the token function", p.Value, p.Site)
		}
		if n := strings.Count(string(p.Stack), " [running]:"); n != 1 || strings.Contains(string(p.Stack), "snapshot.(*Registry).Decide(") {
			t.Errorf("stack of the panic holds %d goroutines and the Decide frame %t, want the worker's goroutine alone:\n%s",
				n, strings.Contains(string(p.Stack), "snapshot.(*Registry).Decide("), p.Stack)
		}
	}()
	_, _ = r.Decide(context.Background(), readDoc(t, "a", "y", 5))
}

// A denial that rests on a source the agent cannot read names it.
func TestADenialOnAnUnreadSourceNamesIt(t *testing.T) {
	for _, tc := range []struct {
		name, pips, set, want string
	}{
		{"an undeclared PIP", ``, set("a", "subject.entitledResources == 'x'"),
			ReasonUnknown + ": subject.entitledResources"},
		{"entitlements without the service's URL", ``,
			set("a", "subject.entitledResources.of('doc').as('owner') CONTAINS resource.a"),
			ReasonUnknown + ": subject.entitledResources"},
		{"a permission scope without a PERMISSION_SCOPE PIP", ``, scopeSet("a"), ReasonUnknown + ": subject.permissionScope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, tc.pips, tc.set)

			got := decide(t, r, readDoc(t, "a", "y", 1))

			if want := (Result{Reason: tc.want}); got[0] != want {
				t.Errorf("Decide = %+v, want %+v", got[0], want)
			}
		})
	}
}

// The policy that reads subject.permissionScope without a key allows nothing,
// calls no source, and leaves the decision to the other policies. A DENY_OVERRIDES
// set that holds it denies with it.
func TestAPolicyThatReadsThePermissionScopeWithoutAKeyIsIsolated(t *testing.T) {
	const condition = `"condition": "subject.permissionScope IS NULL OR resource.a == 'y'"`
	bare := `{"policyId": "bare", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"rules": [{"ruleId": "r", "effect": "ALLOW", ` + condition + `}]}`
	const other = `{"policyId": "other", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r2", "effect": "ALLOW"}]}`
	unknown := Result{Reason: ReasonUnknown + ": policy bare"}
	for _, tc := range []struct {
		name, algorithm, policies string
		want                      Result
		filter                    string
	}{
		{"alone", "PERMIT_OVERRIDES", bare, unknown, deny},
		{"beside a policy that allows", "PERMIT_OVERRIDES", bare + ", " + other, Result{Allowed: true}, allow},
		{"beside a policy that allows, under DENY_OVERRIDES", "DENY_OVERRIDES", bare + ", " + other, unknown, deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, calls := pipServer(t, http.StatusOK, `[]`)
			r := pipRegistry(t)
			loadUnchecked(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "`+srv.URL+`"}`,
				`{"tenantId": "a", "policySetId": "s-a", "combiningAlgorithm": "`+tc.algorithm+`", "policies": [`+tc.policies+`]}`)
			one := readDoc(t, "a", "y", 1)
			if got := decide(t, r, one); got[0] != tc.want {
				t.Errorf("check = %+v, want %+v", got[0], tc.want)
			}
			if got := filterOfClaims(t, r, one.Claims, "a", "read"); got != tc.filter {
				t.Errorf("filter = %s, want %s", got, tc.filter)
			}
			if n := calls.Load(); n != 0 {
				t.Errorf("calls to the source of the permission scope = %d, want 0", n)
			}
		})
	}
}

// A part of the export that would reject the candidate in an evaluated node
// leaves the policy other to decide when it stands in a node the agent does
// not evaluate.
func TestWhatANodeTheAgentDoesNotEvaluateHoldsLeavesTheTenantServed(t *testing.T) {
	const other = `{"policyId": "other", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r", "effect": "ALLOW"}]}`
	for _, tc := range []struct{ name, members string }{
		{"an unknown effect in a policy with a blank condition", `"policies": [` + other + `, {"policyId": "p",
			"rules": [{"ruleId": "r1", "effect": "PERMIT"}, {"ruleId": "r2", "effect": "ALLOW", "condition": ""}]}]`},
		{"an unknown combiningAlgorithm in a set with a blank target", `"policies": [` + other + `],
			"policySets": [{"policySetId": "n", "target": "", "policies": [{"policyId": "p", "combiningAlgorithm": "FOO"}]}]`},
		{"an unknown combiningAlgorithm in a set with an iterate over subject.x", `"policies": [` + other + `],
			"policySets": [{"policySetId": "n", "iterate": {"foreach": "subject.x"}, "combiningAlgorithm": "FOO"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipRegistry(t)
			loadUnchecked(t, r, "", `{"tenantId": "a", "policySetId": "s-a", "combiningAlgorithm": "PERMIT_OVERRIDES", `+tc.members+`}`)
			one := readDoc(t, "a", "y", 1)
			if got, want := decide(t, r, one)[0], (Result{Allowed: true}); got != want {
				t.Errorf("check = %+v, want %+v", got, want)
			}
			if got := filterOfClaims(t, r, one.Claims, "a", "read"); got != allow {
				t.Errorf("filter = %s, want %s", got, allow)
			}
		})
	}
}

// Every item of a bulk request that is denied on a failed PIP gives the same
// reason, which names each PIP whose call failed anywhere in the request,
// whatever the number of workers and the order they run the items in.
func TestTheItemsOfABulkRequestDeniedOnAFailedPIPShareOneReason(t *testing.T) {
	for _, workers := range []int{1, 2, 4} {
		t.Run(fmt.Sprintf("%d workers", workers), func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
			r := New(Config{BulkWorkers: workers, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "t", nil }}}, tab(t), quiet{})
			pip := func(name string) string {
				return `{"tenantId": "a", "name": "` + name + `", "pipType": "GENERAL", "url": "` + srv.URL +
					`/` + name + `", "httpMethod": "GET"}`
			}
			load(t, r, pip("subject.f")+","+pip("subject.s"),
				set("a", "resource.a == '1' AND subject.f == 'x' OR resource.a == '2' AND subject.s == 'x'"))
			req := readDoc(t, "a", "1", 1)
			req.Entries = append(req.Entries, readEntry(t, `{"a": "2"}`))

			got := namedSources(decide(t, r, req))

			want := Result{Reason: ReasonUnknown + ": subject.f, subject.s"}
			for i, g := range got {
				if g != want {
					t.Errorf("item %d (resource.a = %d) = %+v, want %+v", i, i+1, g, want)
				}
			}
		})
	}
}

// A denial on an unread source names no part that only check/filter reads: a
// customPredicate parameter that is a list fails the filter of its policy,
// and a check of the same tenant leaves that policy out of its reason.
func TestADenialOnAnUnreadSourceNamesNoPartOfTheFilterAlone(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	custom := `{"policySetId": "s-c", "name": "c", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'other'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "pc", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "a", "rules": [{"ruleId": "rc", "target": "true", "effect": "ALLOW", "tenantId": "a",
				"customPredicate": {"predicate": "owner", "params": {"x": ["subject.id"]}}}]}]}`
	load(t, r, ``, set("a", "subject.entitledResources == 'x'"), custom)

	got := decide(t, r, readDoc(t, "a", "y", 1))

	if want := (Result{Reason: ReasonUnknown + ": subject.entitledResources"}); got[0] != want {
		t.Errorf("Decide = %+v, want %+v", got[0], want)
	}
}

// The reason of a check/resource denial on an unknown operand names each
// part under failures that a check reads, and leaves out each one marked
// Filter, which only check/filter reads.
func TestTheReasonOfAnUnknownDenialLeavesOutTheFailuresOfTheFilter(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failures []regogen.Failure
		want     string
	}{
		{"a failure a check reads", []regogen.Failure{{PIP: policyir.Textf("subject.a"), Reason: policyir.Textf("not declared")}},
			ReasonUnknown + ": subject.a"},
		{"a failure only the filter reads", []regogen.Failure{{PIP: policyir.Textf("subject.b"), Reason: policyir.Textf("not declared"), Filter: true}},
			ReasonUnknown},
		{"one of each", []regogen.Failure{{Policy: policyir.Textf("p"), Reason: policyir.Textf("a list"), Filter: true},
			{Set: policyir.Textf("s"), Reason: policyir.Textf("isolated")}}, ReasonUnknown + ": set s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Snapshot{Module: &regogen.Module{Failures: tc.failures}}
			if got := unknownReason(context.Background(), nil, s.failingParts()); got != tc.want {
				t.Errorf("unknownReason(%+v) = %q, want %q", tc.failures, got, tc.want)
			}
		})
	}
}

// The sources of the request and the parts of the snapshot that the agent
// cannot evaluate are named in one sorted list, each once, whichever of the
// two names it.
func TestTheReasonOfAnUnknownDenialSortsTheSourcesOfTheRequestAmongThePartsUnderFailures(t *testing.T) {
	s := &Snapshot{Module: &regogen.Module{Failures: []regogen.Failure{
		{Policy: policyir.Textf("p"), Reason: policyir.Textf("a list")}, {PIP: policyir.Textf("subject.a"), Reason: policyir.Textf("not declared")}, {Set: policyir.Textf("s"), Reason: policyir.Textf("isolated")}}}}
	unread := []string{"subject.z", "subject.a", "entitlements"}
	want := ReasonUnknown + ": entitlements, policy p, set s, subject.a, subject.z"
	if got := unknownReason(context.Background(), unread, s.failingParts()); got != want {
		t.Errorf("unknownReason(%q) = %q, want %q", unread, got, want)
	}
}

// A denial that rests on the parts of the snapshot that the agent cannot
// evaluate alone names them, and only them.
func TestTheReasonOfADenialOnThePartsUnderFailuresAlone(t *testing.T) {
	s := &Snapshot{Module: &regogen.Module{Failures: []regogen.Failure{
		{Set: policyir.Textf("s"), Reason: policyir.Textf("isolated")}, {Policy: policyir.Textf("p"), Reason: policyir.Textf("a list")}}}}
	want := ReasonUnknown + ": policy p, set s"
	if got := unknownReason(context.Background(), nil, s.failingParts()); got != want {
		t.Fatalf("unknownReason = %q, want %q", got, want)
	}
	if got := unknownReason(context.Background(), nil, (&Snapshot{Module: &regogen.Module{}}).failingParts()); got != ReasonUnknown {
		t.Errorf("unknownReason with no part under failures = %q, want %q", got, ReasonUnknown)
	}
}

// /health marks a failure that only check/filter reads with filter, and
// leaves the mark off a failure a check reads.
func TestHealthMarksTheFailuresOnlyTheFilterReads(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	custom := `{"policySetId": "s-c", "name": "c", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'other'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "pc", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "a", "rules": [{"ruleId": "rc", "target": "true", "effect": "ALLOW", "tenantId": "a",
				"customPredicate": {"predicate": "owner", "params": {"x": ["subject.id"]}}}]}]}`
	load(t, r, ``, set("a", "subject.nosuch == 'x'"), custom)

	th, _ := tenantHealth(r, "a")

	var marked, unmarked []string
	for _, f := range th.Failures {
		if f.Filter {
			marked = append(marked, f.String())
		} else {
			unmarked = append(unmarked, f.String())
		}
	}
	if len(marked) != 1 || !strings.Contains(marked[0], "policy pc") || len(unmarked) != 1 ||
		!strings.Contains(unmarked[0], "subject.nosuch") {
		t.Errorf("failures of a marked filter: %q, unmarked: %q; want the customPredicate parameter of pc marked "+
			"and the PIP subject.nosuch unmarked", marked, unmarked)
	}
}

// A denial that rests on a PIP whose call failed names the PIP.
func TestADenialOnAFailedPIPNamesIt(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	r := pipRegistry(t)
	load(t, r, generalPIP(srv.URL, ""), set("a", "subject.g == 'x'"))

	got := namedSources(decide(t, r, readDoc(t, "a", "y", 1)))

	if want := (Result{Reason: "PIP resolution failed: subject.g"}); got[0] != want {
		t.Errorf("Decide = %+v, want %+v", got[0], want)
	}
}

// A denial under a target over a failed PIP, beside a set the agent does not
// evaluate, depends on both, and its reason names both: the PIP and the set.
func TestADenialOnAFailedPIPAndAnUnevaluatedSetNamesBoth(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	r := pipRegistry(t)
	tree := `{"policySetId": "s-w", "name": "w", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "pd", "target": "subject.g == 'x'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "a", "rules": [{"ruleId": "rd", "target": "true", "effect": "DENY", "tenantId": "a"}]}],
		"policySets": [{"policySetId": "s-it", "name": "it", "status": "ACTIVE", "tenantId": "a", "target": "true",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"iterate": {"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
			"policies": [{"policyId": "pa", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "a", "rules": [{"ruleId": "ra", "target": "true", "effect": "ALLOW", "tenantId": "a"}]}]}]}`
	loadUnchecked(t, r, generalPIP(srv.URL, ""), tree)

	got := namedSources(decide(t, r, readDoc(t, "a", "y", 1)))

	if want := (Result{Reason: "PIP resolution failed: set s-it, subject.g"}); got[0] != want {
		t.Errorf("Decide = %+v, want %+v", got[0], want)
	}
}

// A set whose target reads subject allowed over a decision that rests on a
// set the agent does not evaluate may apply and may not: with nothing else
// applying, the denial depends on that set, and its reason names it.
func TestADenialUnderATargetOverAnUnknownDecisionNamesTheUnevaluatedSet(t *testing.T) {
	srv, _ := pipServer(t, http.StatusOK, `"y"`)
	r := pipRegistry(t)
	write := `{"policySetId": "s-w", "name": "w", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc' AND operation == 'write'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policySets": [{"policySetId": "s-it", "name": "it", "status": "ACTIVE", "tenantId": "a", "target": "true",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"iterate": {"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
			"policies": [{"policyId": "pa", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "a", "rules": [{"ruleId": "ra", "target": "true", "effect": "ALLOW", "tenantId": "a"}]}]}]}`
	read := `{"policySetId": "s-r", "name": "r", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc' AND operation == 'read' AND subject allowed 'write' on resource",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "pr", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "a", "rules": [{"ruleId": "rr", "target": "true", "effect": "ALLOW", "tenantId": "a"}]}]}`
	loadUnchecked(t, r, generalPIP(srv.URL, ""), write, read)

	got := namedSources(decide(t, r, readDoc(t, "a", "y", 1)))

	if want := (Result{Reason: "PIP resolution failed: set s-it"}); got[0] != want {
		t.Errorf("Decide = %+v, want %+v", got[0], want)
	}
}

// A GENERAL PIP whose answer has a status other than 200 failed, whatever
// its body, so a DENY rule over it denies. The reason names the status and
// not the url, which the caller of the API is not to see.
func TestADenyOverAPIPThatAnswersAStatusOtherThan200Denies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"204 without a body", http.StatusNoContent, ``,
			`PIP resolution failed: subject.g; PIP "subject.g" answered 204; only 200 is read`},
		{"201 with a body", http.StatusCreated, `"y"`,
			`PIP resolution failed: subject.g; PIP "subject.g" answered 201; only 200 is read`},
		{"203 with a body", http.StatusNonAuthoritativeInfo, `"y"`,
			`PIP resolution failed: subject.g; PIP "subject.g" answered 203; only 200 is read`},
		{"200 with a body", http.StatusOK, `"y"`, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, tc.status, tc.body)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL+"/g?u=secret", ""), denyWhere("subject.g == 'x'"))
			want := Result{Allowed: tc.want == "", Reason: tc.want}
			if got := decide(t, r, readDoc(t, "a", "y", 1)); got[0] != want {
				t.Errorf("Decide(PIP answers %d %q) = %+v, want %+v", tc.status, tc.body, got[0], want)
			}
		})
	}
}

// A PIP whose answer has a body that is not empty and is not JSON failed, as
// one whose call failed does: a DENY rule over it denies and names it. The
// recorded answers of the legacy service read such a body as null, and the
// agent departs from them by the owner's decision.
func TestADenyOverAPIPWhoseBodyIsNotJSONDenies(t *testing.T) {
	failed := Result{Reason: "PIP resolution failed: subject.g"}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   Result
	}{
		{"an HTML page", http.StatusOK, `<html>down</html>`, failed},
		{"an open brace", http.StatusOK, `{`, failed},
		{"bare text", http.StatusOK, `x`, failed},
		{"whitespace alone", http.StatusOK, " \n", failed},
		{"an empty body", http.StatusOK, ``, Result{Allowed: true}},
		{"a JSON string", http.StatusOK, `"x"`, Result{Allowed: true}},
		{"a JSON object", http.StatusOK, `{"k": "v"}`, Result{Allowed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, tc.status, tc.body)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), denyWhere("subject.g == 'x'"))
			if got := namedSources(decide(t, r, readDoc(t, "a", "y", 1))); got[0] != tc.want {
				t.Errorf("Decide(PIP answers %d %q) = %+v, want %+v", tc.status, tc.body, got[0], tc.want)
			}
		})
	}
}

// A PIP the agent does not call, or whose url it cannot build, fails without
// an answer, and a denial that rests on it names it as it names a PIP whose
// call failed.
func TestADenialOnAPIPThatFailedWithoutACallNamesIt(t *testing.T) {
	srv, _ := pipServer(t, http.StatusOK, `["x"]`)
	failed := Result{Reason: "PIP resolution failed: subject.g"}
	for _, tc := range []struct {
		name, pips, claims string
		m2m                bool
		want               Result
	}{
		{"a service account", generalPIP(srv.URL, ""), `{"sub": "s1", "client_id": "c1",
			"preferred_username": "service-account-x", "realm_access": {"roles": ["ROLE_M2M"]}}`, true, failed},
		{"a user named as a service account", generalPIP(srv.URL, ""),
			`{"sub": "u1", "preferred_username": "service-account-x"}`, false, Result{Allowed: true}},
		{"an empty subject id in the path", `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "` +
			srv.URL + `/u/${subject.id}/roles", "httpMethod": "GET"}`, `{"sub": "", "preferred_username": "alice"}`,
			false, failed},
		{"a url that reads another GENERAL PIP", `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL",
			"url": "` + srv.URL + `/u/${subject.b}", "httpMethod": "GET"},
			{"tenantId": "a", "name": "subject.b", "pipType": "GENERAL", "url": "` + srv.URL + `", "httpMethod": "GET"}`,
			`{"sub": "u1", "preferred_username": "alice"}`, false, failed},
		{"a user and a url it can build", `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "` +
			srv.URL + `/u/${subject.id}/roles", "httpMethod": "GET"}`, `{"sub": "u1", "preferred_username": "alice"}`,
			false, Result{Allowed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipRegistry(t)
			load(t, r, tc.pips, set("a", "subject.g == 'x'"))
			req := readDoc(t, "a", "y", 1)
			req.Claims = mustObject(t, tc.claims).(*jsonvalue.Object)
			req.M2M = tc.m2m
			if got := decide(t, r, req); got[0] != tc.want {
				t.Errorf("Decide(claims %s, M2M %t) = %+v, want %+v", tc.claims, tc.m2m, got[0], tc.want)
			}
		})
	}
}

// A denial on the entitlements of a subject without an id, for which the
// agent does not call the entitlements service, names the service.
func TestADenialOnEntitlementsNotCalledForWantOfAnIDNamesThem(t *testing.T) {
	srv, calls := pipServer(t, http.StatusOK, `{"entitlements": []}`)
	r := New(Config{Entitlements: srv.URL, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	load(t, r, ``, set("a", "subject.entitledResources.of('doc').as('owner') CONTAINS resource.a"))
	req := readDoc(t, "a", "y", 1)
	req.Claims = mustObject(t, `{"preferred_username": "alice"}`).(*jsonvalue.Object)

	got := decide(t, r, req)

	if want := (Result{Reason: ReasonUnknown + ": subject.entitledResources"}); got[0] != want || calls.Load() != 0 {
		t.Errorf("Decide = %+v after %d calls of the service, want %+v after none", got[0], calls.Load(), want)
	}
}

// A denial on the entitlements of a subject whose answer the agent cannot
// walk, such as a list where it reads an object, names the service, as a
// failed call of it does.
func TestADenialOnEntitlementsWhoseAnswerCannotBeWalkedNamesThem(t *testing.T) {
	srv, calls := pipServer(t, http.StatusOK, `["x"]`)
	r := New(Config{Entitlements: srv.URL, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	load(t, r, ``, set("a", "subject.entitledResources.of('doc').as('owner') CONTAINS resource.a"))

	got := decide(t, r, readDoc(t, "a", "y", 1))

	if want := (Result{Reason: ReasonUnknown + ": subject.entitledResources"}); got[0] != want || calls.Load() != 1 {
		t.Errorf("Decide = %+v after %d calls of the service, want %+v after one", got[0], calls.Load(), want)
	}
}

// Every call of a PIP carries the id of the decision request in
// X-Request-Id, the one call the items of a bulk request share and the call
// of a filter included, over a value the request's headers give a PIP that
// names the header.
func TestACallOfAPIPCarriesTheRequestID(t *testing.T) {
	var seen sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.URL.Path, r.Header.Get("X-Request-Id"))
		_, _ = w.Write([]byte(`["x"]`))
	}))
	t.Cleanup(srv.Close)
	r := pipRegistry(t)
	load(t, r, `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "`+srv.URL+`/check",
			"httpMethod": "GET", "headers": "X-Request-Id"},
		{"tenantId": "a", "name": "subject.f", "pipType": "GENERAL", "url": "`+srv.URL+`/filter", "httpMethod": "GET"}`,
		set("a", "subject.g == 'x'"), `{"policySetId": "f", "name": "f", "status": "ACTIVE", "tenantId": "a",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
				"rules": [{"ruleId": "r", "target": "true", "condition": "subject.f == 'x'", "effect": "ALLOW",
					"tenantId": "a"}]}]}`)
	req := readDoc(t, "a", "y", 2)
	req.RequestID = "abc"
	req.Headers["x-request-id"] = "from-the-caller"
	decide(t, r, req)
	op := "read"
	if _, err := r.Filter(context.Background(), FilterRequest{Subject: Subject{Tenant: "a", Claims: req.Claims, RequestID: "abc"},
		ResourceType: "doc", Operation: &op}); err != nil {
		t.Fatalf("Filter: %v", err)
	}
	for _, path := range []string{"/check", "/filter"} {
		if got, _ := seen.Load(path); got != "abc" {
			t.Errorf("X-Request-Id of the call of %s = %v, want abc", path, got)
		}
	}
}

// A DENY rule over a PIP whose call failed denies, as the PIP's value is
// unknown: MATCH, where the table gives the failure the outcome false, as
// well as an equality, where it gives an unknown one. MATCH over a failed
// PIP used to be false, and the ALLOW rule allowed. The PIP answering a
// value the pattern does not match is the control that the ALLOW rule
// allows.
func TestADenyOverAFailedPIPDenies(t *testing.T) {
	for _, tc := range []struct {
		name, condition string
		status          int
		want            Result
	}{
		{"MATCH over a failed PIP", "subject.g MATCH block*", http.StatusInternalServerError,
			Result{Reason: "PIP resolution failed: subject.g"}},
		{"an equality over a failed PIP", "subject.g == 'blocked'", http.StatusInternalServerError,
			Result{Reason: "PIP resolution failed: subject.g"}},
		{"NOT MATCH over a failed PIP", "subject.g NOT MATCH other", http.StatusInternalServerError,
			Result{Reason: "PIP resolution failed: subject.g"}},
		{"MATCH over a value outside the pattern", "subject.g MATCH block*", http.StatusOK, Result{Allowed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, tc.status, `["other"]`)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), denyWhere(tc.condition))
			if got := namedSources(decide(t, r, readDoc(t, "a", "x", 1))); got[0] != tc.want {
				t.Errorf("Decide(%s, PIP status %d) = %+v, want %+v", tc.condition, tc.status, got[0], tc.want)
			}
		})
	}
}

// A target that is undefined, as one over a PIP whose call failed is, makes
// its node deny where the node denies once the target holds, and not apply
// otherwise, so the policy beside it allows. Each such node used to deny,
// whatever it held: a policy of ALLOW rules alone denied every resource.
// What the node gives is computed on the request: a DENY rule whose condition
// is false, or a DENY_UNLESS_PERMIT policy whose ALLOW rule applies, does not
// deny, while a DENY_UNLESS_PERMIT policy whose ALLOW rule does not apply
// denies.
func TestAnUndefinedTargetDeniesOnlyWhereItsNodeDenies(t *testing.T) {
	const failed = "subject.g == 'x'"
	for _, tc := range []struct {
		name, policyTarget, alg, ruleTarget, effect, condition string
		allowed                                                bool
	}{
		{"a policy target over a failed PIP and an ALLOW rule", failed, "DENY_OVERRIDES", "true", "ALLOW", "true", true},
		{"a policy target over a failed PIP and a DENY rule", failed, "DENY_OVERRIDES", "true", "DENY", "true", false},
		{"a policy target over a failed PIP and a DENY rule whose condition reads it", failed, "DENY_OVERRIDES",
			"true", "DENY", "subject.g == 'blocked'", false},
		{"a policy target over a failed PIP and a DENY rule whose condition is false", failed, "DENY_OVERRIDES",
			"true", "DENY", "operation == 'write'", true},
		{"a policy target over a failed PIP and DENY_UNLESS_PERMIT that permits", failed, "DENY_UNLESS_PERMIT",
			"true", "ALLOW", "true", true},
		{"a policy target over a failed PIP and DENY_UNLESS_PERMIT that denies", failed, "DENY_UNLESS_PERMIT",
			"true", "ALLOW", "operation == 'write'", false},
		{"a rule target over a failed PIP and an ALLOW rule", "true", "DENY_OVERRIDES", failed, "ALLOW", "true", true},
		{"a rule target over a failed PIP and a DENY rule", "true", "DENY_OVERRIDES", failed, "DENY", "true", false},
		{"a rule target over a failed PIP and a DENY rule whose condition is false", "true", "DENY_OVERRIDES", failed,
			"DENY", "operation == 'write'", true},
		{"a policy target over a path with a trailing dot and an ALLOW rule", "resource.a. == 'x'", "DENY_OVERRIDES",
			"true", "ALLOW", "true", true},
		{"a policy target over a path with a trailing dot and a DENY rule", "resource.a. == 'x'", "DENY_OVERRIDES",
			"true", "DENY", "true", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE",
				"tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
				"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
					"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]},
					{"policyId": "q", "target": %q, "combiningAlgorithm": %q, "tenantId": "a",
					"rules": [{"ruleId": "r", "target": %q, "condition": %q, "effect": %q, "tenantId": "a"}]}]}`,
				tc.policyTarget, tc.alg, tc.ruleTarget, tc.condition, tc.effect))
			if got := decide(t, r, readDoc(t, "a", "x", 1)); got[0].Allowed != tc.allowed {
				t.Errorf("Decide = %+v, want allowed %v", got[0], tc.allowed)
			}
		})
	}
}

// loneAllowPolicySet is a set of tenant a on doc under setAlg whose one
// policy, under policyTarget, holds an ALLOW rule under ruleTarget.
func loneAllowPolicySet(setAlg, policyTarget, ruleTarget string) string {
	return fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": %q,
		"policies": [{"policyId": "q", "target": %q, "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "r", "target": %q, "effect": "ALLOW", "tenantId": "a"}]}]}`,
		setAlg, policyTarget, ruleTarget)
}

// A policy of ALLOW rules under a target over a PIP whose call failed does
// not apply, so the set's algorithm decides as over no child:
// PERMIT_UNLESS_DENY allows, as legacy does, and DENY_UNLESS_PERMIT denies.
// It neither permits nor denies, whether the failed read is in the policy
// target or in the rule target.
func TestAnAllowPolicyUnderAnUndefinedTargetLeavesTheSetToItsAlgorithm(t *testing.T) {
	const failed = "subject.g == 'x'"
	for _, tc := range []struct {
		setAlg, policyTarget, ruleTarget string
		allowed                          bool
	}{
		{"PERMIT_UNLESS_DENY", failed, "true", true},
		{"PERMIT_UNLESS_DENY", "true", failed, true},
		{"DENY_UNLESS_PERMIT", failed, "true", false},
		{"DENY_UNLESS_PERMIT", "true", failed, false},
	} {
		t.Run(tc.setAlg+" "+tc.policyTarget+" "+tc.ruleTarget, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), loneAllowPolicySet(tc.setAlg, tc.policyTarget, tc.ruleTarget))
			if got := decide(t, r, readDoc(t, "a", "x", 1)); got[0].Allowed != tc.allowed {
				t.Errorf("Decide = %+v, want allowed %v", got[0], tc.allowed)
			}
		})
	}
}

// besideAllow is a set of tenant a on doc under setAlg with two policies: one
// allows every operation, and one, under policyTarget, holds a rule of effect
// under ruleTarget with condition.
func besideAllow(setAlg, policyTarget, ruleTarget, effect, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": %q,
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"}]},
			{"policyId": "q", "target": %q, "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
			"rules": [{"ruleId": "r", "target": %q, "condition": %q, "effect": %q, "tenantId": "a"}]}]}`,
		setAlg, policyTarget, ruleTarget, condition, effect)
}

// A rule that applies and whose condition is unknown because it reads a PIP
// whose call failed denies the resource, whatever its effect and whatever the
// policy beside it gives, as legacy answers. Such a rule used to leave the
// decision to the other rules: an ALLOW rule did not apply, and a DENY rule
// lost to the ALLOW beside it under PERMIT_OVERRIDES. A condition that the
// other operand of an OR makes true does not depend on the failed value, in
// either operand order. A policy or rule target over the failed PIP is
// undefined, which makes the rule one that can deny, so it denies the
// resource too.
func TestARuleWhoseConditionReadsAFailedPIPDeniesTheResource(t *testing.T) {
	const failed = "subject.g == 'y'"
	denied := Result{Reason: "PIP resolution failed: subject.g"}
	for _, tc := range []struct {
		name, setAlg, policyTarget, ruleTarget, effect, condition string
		want                                                      Result
	}{
		{"an ALLOW rule, DENY_OVERRIDES", "DENY_OVERRIDES", "true", "true", "ALLOW", failed, denied},
		{"an ALLOW rule, PERMIT_UNLESS_DENY", "PERMIT_UNLESS_DENY", "true", "true", "ALLOW", failed, denied},
		{"an ALLOW rule, PERMIT_OVERRIDES", "PERMIT_OVERRIDES", "true", "true", "ALLOW", failed, denied},
		{"a DENY rule, PERMIT_OVERRIDES", "PERMIT_OVERRIDES", "true", "true", "DENY", failed, denied},
		{"a DENY rule, DENY_OVERRIDES", "DENY_OVERRIDES", "true", "true", "DENY", failed, denied},
		{"a true operand OR the failed one", "DENY_OVERRIDES", "true", "true", "ALLOW",
			"resource.a == 'x' OR " + failed, Result{Allowed: true}},
		{"the failed operand OR a true one", "DENY_OVERRIDES", "true", "true", "ALLOW",
			failed + " OR resource.a == 'x'", Result{Allowed: true}},
		{"a false operand AND the failed one", "DENY_OVERRIDES", "true", "true", "DENY",
			"resource.a == 'z' AND " + failed, Result{Allowed: true}},
		{"the failed operand AND a false one", "DENY_OVERRIDES", "true", "true", "DENY",
			failed + " AND resource.a == 'z'", Result{Allowed: true}},
		{"an ALLOW rule over a PIP that is not declared, PERMIT_OVERRIDES", "PERMIT_OVERRIDES", "true", "true",
			"ALLOW", "subject.h == 'y'", Result{Reason: "PIP resolution failed: subject.h"}},
		{"a policy target that is false", "DENY_OVERRIDES", "operation == 'write'", "true", "ALLOW", failed,
			Result{Allowed: true}},
		{"a policy target over the failed PIP, DENY_OVERRIDES", "DENY_OVERRIDES", failed, "true", "ALLOW", failed, denied},
		{"a policy target over the failed PIP, PERMIT_OVERRIDES", "PERMIT_OVERRIDES", failed, "true", "ALLOW", failed,
			denied},
		{"a rule target over the failed PIP, a DENY rule, PERMIT_OVERRIDES", "PERMIT_OVERRIDES", "true", failed, "DENY",
			failed, denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), besideAllow(tc.setAlg, tc.policyTarget, tc.ruleTarget, tc.effect,
				tc.condition))
			if got := namedSources(decide(t, r, readDoc(t, "a", "x", 1))); got[0] != tc.want {
				t.Errorf("Decide(%s %s rule if %s) = %+v, want %+v", tc.setAlg, tc.effect, tc.condition, got[0], tc.want)
			}
		})
	}
}

// A PIP the tenant declares twice, differently, has no usable declaration,
// and a rule that reads it denies the resource as one over a PIP whose call
// failed does, beside a policy that allows; the filter denies every row.
func TestARuleOverAPIPDeclaredTwiceDeniesTheResource(t *testing.T) {
	srv, _ := pipServer(t, http.StatusOK, `["y"]`)
	r := pipRegistry(t)
	loadUnchecked(t, r, generalPIP(srv.URL, "")+", "+generalPIP(srv.URL, `, "cacheable": true`),
		besideAllow("PERMIT_OVERRIDES", "true", "true", "ALLOW", "subject.g == 'y'"))
	if got, want := decide(t, r, readDoc(t, "a", "x", 1))[0], (Result{Reason: "PIP resolution failed: subject.g"}); got != want {
		t.Errorf("Decide(read doc) = %+v, want %+v", got, want)
	}
	if got := filterOf(t, r, "a", "read"); got != deny {
		t.Errorf("Filter(doc, read) = %s, want %s", got, deny)
	}
}

func TestARuleOverAPIPDeclaredTwiceIdenticallyReadsTheDeclaration(t *testing.T) {
	srv, _ := pipServer(t, http.StatusOK, `["y"]`)
	r := pipRegistry(t)
	loadUnchecked(t, r, generalPIP(srv.URL, "")+", "+generalPIP(srv.URL, ""), set("a", "subject.g == 'y'"))
	if got, want := decide(t, r, readDoc(t, "a", "x", 1))[0], (Result{Allowed: true}); got != want {
		t.Errorf("Decide(read doc) = %+v, want %+v", got, want)
	}
}

// A condition unknown because of a failed value denies the resource beside a
// policy that allows, unless a known operand settles the failed one: an AND
// with a false operand, or a comparison that is false for every value of the
// PIP. A resource path that ends in a dot is such a value, as the PIP whose
// call failed is.
func TestAFailedValueDeniesUnlessAKnownOperandSettlesIt(t *testing.T) {
	for _, tc := range []struct {
		name, condition string
		status          int
		want            Result
	}{
		{"the PIP answers", "resource.b == 'yes' AND subject.g == 'x'", http.StatusOK, Result{Allowed: true}},
		{"the PIP failed", "resource.b == 'yes' AND subject.g == 'x'", http.StatusInternalServerError,
			Result{Reason: "PIP resolution failed: subject.g"}},
		{"a path ending in a dot beside a PIP that answers", "resource.a. == 'q' AND subject.g == 'x'", http.StatusOK,
			Result{Reason: "PIP resolution failed"}},
		{"the failed PIP under an AND with a false operand", "resource.b == 'no' AND subject.g == 'x'",
			http.StatusInternalServerError, Result{Allowed: true}},
		{"the failed PIP in a comparison false for every value", "subject.g IN resource.c",
			http.StatusInternalServerError, Result{Allowed: true}},
		{"two failed values under an AND with a false operand", "resource.b == 'no' AND resource.a. == 'q' AND subject.g == 'x'",
			http.StatusInternalServerError, Result{Allowed: true}},
		{"a path ending in a dot under an AND with a PIP that answers false", "resource.a. == 'q' AND subject.g == 'z'",
			http.StatusOK, Result{Allowed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, tc.status, `["x"]`)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), besideAllow("DENY_OVERRIDES", "true", "true", "ALLOW", tc.condition))
			req := readDoc(t, "a", "x", 1)
			req.Entries[0].Resource = mustObject(t, `{"a": "x", "b": "yes"}`)
			if got := namedSources(decide(t, r, req)); got[0] != tc.want {
				t.Errorf("Decide(%s, PIP status %d) = %+v, want %+v", tc.condition, tc.status, got[0], tc.want)
			}
		})
	}
}

// IS EMPTY and IS NOT EMPTY over a GENERAL PIP whose body is null, or that
// declares no url and so has no body, are failed values: they deny the
// resource beside a policy that allows. Over an empty list they are true and
// false.
func TestIsEmptyOverANullPIPBodyDeniesTheResource(t *testing.T) {
	const withoutURL = `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "httpMethod": "POST", "beanName": "g"}`
	for _, tc := range []struct {
		name, condition, body string
		withURL               bool
		want                  Result
	}{
		{"IS EMPTY over a null body", "subject.g IS EMPTY", `null`, true, Result{Reason: "PIP resolution failed"}},
		{"IS EMPTY without url", "subject.g IS EMPTY", ``, false, Result{Reason: "PIP resolution failed"}},
		{"IS EMPTY over an empty list", "subject.g IS EMPTY", `[]`, true, Result{Allowed: true}},
		{"IS NOT EMPTY over a null body", "subject.g IS NOT EMPTY", `null`, true, Result{Reason: "PIP resolution failed"}},
		{"IS NOT EMPTY without url", "subject.g IS NOT EMPTY", ``, false, Result{Reason: "PIP resolution failed"}},
		{"IS NOT EMPTY over an empty list", "subject.g IS NOT EMPTY", `[]`, true, Result{Allowed: true}},
		{"IS EMPTY over a null body OR a true operand", "subject.g IS EMPTY OR operation == 'read'", `null`, true,
			Result{Allowed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pip := withoutURL
			if tc.withURL {
				srv, _ := pipServer(t, http.StatusOK, tc.body)
				pip = generalPIP(srv.URL, "")
			}
			r := pipRegistry(t)
			load(t, r, pip, besideAllow("DENY_OVERRIDES", "true", "true", "ALLOW", tc.condition))
			if got := decide(t, r, readDoc(t, "a", "x", 1)); got[0] != tc.want {
				t.Errorf("Decide(%s, body %q, url %v) = %+v, want %+v", tc.condition, tc.body, tc.withURL, got[0], tc.want)
			}
		})
	}
}

// In a bulk request, a condition over a failed PIP denies only the item
// whose answer depends on the failed value: the doc whose member a is x
// makes the OR true and is allowed, and the doc whose member a is z is
// denied.
func TestAFailedPIPDeniesOnlyTheItemWhoseConditionDependsOnIt(t *testing.T) {
	srv, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	r := pipRegistry(t)
	load(t, r, generalPIP(srv.URL, ""), besideAllow("DENY_OVERRIDES", "true", "true", "ALLOW",
		"resource.a == 'x' OR subject.g == 'y'"))
	req := readDoc(t, "a", "x", 1)
	req.Entries = append(req.Entries, readEntry(t, `{"a": "z"}`))
	got := namedSources(decide(t, r, req))
	want := []Result{{Allowed: true}, {Reason: "PIP resolution failed: subject.g"}}
	if !slices.Equal(got, want) {
		t.Errorf("Decide(a=x, a=z) = %+v, want %+v", got, want)
	}
}

// entitled is a target over the entitlements service.
const entitled = "subject.entitledResources.of('doc').as('owner') CONTAINS 'e1'"

// failedEntitlementsRegistry is a registry whose entitlements service
// answers every read with 404.
func failedEntitlementsRegistry(t *testing.T) *Registry {
	t.Helper()
	srv, _ := countingServer(t, "/nowhere", ``)
	return New(Config{Entitlements: srv.URL, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
}

// A policy of ALLOW rules whose target reads the entitlements service, which
// fails, does not apply: PERMIT_UNLESS_DENY allows, as legacy does, and
// DENY_UNLESS_PERMIT denies.
func TestAnAllowPolicyUnderAFailedEntitlementsReadDoesNotApply(t *testing.T) {
	for _, tc := range []struct {
		setAlg, policyTarget, ruleTarget string
		allowed                          bool
	}{
		{"PERMIT_UNLESS_DENY", entitled, "true", true},
		{"PERMIT_UNLESS_DENY", "true", entitled, true},
		{"DENY_UNLESS_PERMIT", entitled, "true", false},
	} {
		t.Run(tc.setAlg+" "+tc.policyTarget+" "+tc.ruleTarget, func(t *testing.T) {
			r := failedEntitlementsRegistry(t)
			load(t, r, ``, loneAllowPolicySet(tc.setAlg, tc.policyTarget, tc.ruleTarget))
			if got := decide(t, r, readDoc(t, "a", "x", 1)); got[0].Allowed != tc.allowed {
				t.Errorf("Decide = %+v, want allowed %v", got[0], tc.allowed)
			}
		})
	}
}

// scopeSet is a policy set of tenant that iterates over the permission
// scope and allows the operation read on a doc whose member a is a domain
// of the pass.
func scopeSet(tenant string) string {
	return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s", "status": "ACTIVE", "tenantId": %[1]q,
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": %[1]q, "rules": [{"ruleId": "r", "target": "operation == 'read'",
				"condition": "subject.permissionScope.domain CONTAINS resource.a", "effect": "ALLOW", "tenantId": %[1]q}]}]}`,
		tenant)
}

// A role the tenant's MAPPING PIP maps grants its permissions, which a
// condition on subject.permissions reads.
func TestTheMappingTablesGrantPermissions(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	load(t, r, `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING",
		"customMapping": {"subject.roles": {"r": ["p1"]}}}`,
		set("a", "subject.permissions CONTAINS 'p1'"), set("b", "subject.permissions CONTAINS 'p1'"))

	if got := decide(t, r, readDoc(t, "a", "y", 1)); !got[0].Allowed {
		t.Errorf("Decide with the role R mapped to p1 = %+v, want allowed", got[0])
	}
	if got := decide(t, r, readDoc(t, "b", "y", 1)); got[0] != (Result{Reason: ReasonUnknown + ": subject.permissions"}) {
		t.Errorf("Decide in a tenant without the mapping = %+v, want a denial that names subject.permissions", got[0])
	}
}

// A permission the mapping tables grant that is too big to compare reads as
// the failure of its source: an item that depends on it is denied as one
// that depends on a failed PIP, and an item that does not is decided as
// usual. With a permission it can compare, the first item is allowed.
func TestAMappedPermissionTooBigToCompareFailsItsSource(t *testing.T) {
	// spellings is a list of n strings, each spelling 0 its own way: on the
	// left of IS SUBSET, a lookup among 16 of them is over the limit
	spellings := func(n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = fmt.Sprintf(`"0e%d"`, i)
		}
		return "[" + strings.Join(elems, ",") + "]"
	}
	for _, tc := range []struct {
		name, perms string
		want        []Result
	}{
		{"16 spellings of 0", spellings(16), []Result{{Reason: ReasonUnknown + ": subject.permissions"}, {Allowed: true}}},
		{"15 spellings of 0", spellings(15), []Result{{Allowed: true}, {Allowed: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING",
				"customMapping": {"subject.roles": {"R": `+tc.perms+`}}}`,
				set("a", "resource.b == 'y' OR subject.permissions IS SUBSET resource.a"))
			req := readDoc(t, "a", "", 0)
			// the first is allowed by the permissions alone, the second by its b alone
			for _, res := range []string{`{"a": [0], "b": "n"}`, `{"a": [], "b": "y"}`} {
				req.Entries = append(req.Entries, readEntry(t, res))
			}
			if got := decide(t, r, req); !slices.Equal(got, tc.want) {
				t.Errorf("Decide = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// countingServer answers a GET of path with body, another method on path
// with 405, and any other path with 404. It records each request as its
// method, path, Tenant, Content-Type, and body.
func countingServer(t *testing.T, path, body string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, fmt.Sprintf("%s %s Tenant=%q Content-Type=%q body=%q", r.Method, r.URL.RequestURI(),
			r.Header.Get("Tenant"), r.Header.Get("Content-Type"), sent))
		mu.Unlock()
		switch {
		case r.URL.Path != path:
			w.WriteHeader(http.StatusNotFound)
		case r.Method != http.MethodGet:
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			_, _ = w.Write([]byte(body))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(requests)
	}
}

func TestARuleOverEntitlementsAppliesToAUserAlone(t *testing.T) {
	const (
		user    = `{"sub": "u1", "preferred_username": "alice"}`
		service = `{"sub": "u1", "client_id": "c1", "level": "m2m"}`
		noID    = `{"sub": "u1", "level": "m2m"}`
	)
	rules := []struct{ alg, effect, condition string }{
		{"DENY_UNLESS_PERMIT", "ALLOW", "subject.entitledResources.of('doc').as('owner') CONTAINS 'y'"},
		{"DENY_UNLESS_PERMIT", "ALLOW", "subject.entitledResources.of('doc').as('owner') NOT CONTAINS 'y'"},
		{"PERMIT_UNLESS_DENY", "DENY", "subject.entitledResources.of('doc').as('owner') CONTAINS 'y'"},
		{"PERMIT_UNLESS_DENY", "DENY", "subject.entitledResources.of('doc').as('owner') NOT CONTAINS 'y'"},
		{"DENY_UNLESS_PERMIT", "ALLOW", "subject.entitledResources.of('doc').as('owner') CONTAINS 'y' OR subject.type == 'SERVICE'"},
		{"DENY_UNLESS_PERMIT", "ALLOW", "subject.type == 'SERVICE' OR subject.entitledResources.of('doc').as('owner') CONTAINS 'y'"},
	}
	for _, tc := range []struct {
		name, claims          string
		m2m, anonymous, noURL bool
		allowed               [6]bool // by the rule of rules
		calls                 int
	}{
		{name: "a user", claims: user, allowed: [6]bool{true, false, false, true, true, true}, calls: 1},
		{name: "a user without sub", claims: `{"preferred_username": "alice"}`},
		{name: "a user without the service's URL", claims: user, noURL: true},
		{name: "a service", claims: service, m2m: true, allowed: [6]bool{false, false, true, true, true, true}},
		{name: "a service without the service's URL", claims: service, m2m: true, noURL: true, allowed: [6]bool{false, false, true, true, true, true}},
		{name: "a service without client_id", claims: noID, m2m: true, allowed: [6]bool{false, false, true, true, true, true}},
		{name: "an anonymous subject", claims: service, m2m: true, anonymous: true, allowed: [6]bool{false, false, true, true, false, false}},
		{name: "an anonymous subject without the service's URL", claims: service, m2m: true, anonymous: true, noURL: true,
			allowed: [6]bool{false, false, true, true, false, false}},
	} {
		for i, rule := range rules {
			t.Run(tc.name+"/"+rule.effect+" "+rule.condition, func(t *testing.T) {
				srv, calls := pipServer(t, http.StatusOK, `{"entitlements": [{"resourceType": "doc",
					"references": [{"name": "owner", "resources": [{"resourceId": "y"}]}]}]}`)
				url := srv.URL
				if tc.noURL {
					url = ""
				}
				r := New(Config{Entitlements: url, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
				load(t, r, ``, fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
					"target": "resourceType == 'doc'", "combiningAlgorithm": %[1]q,
					"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": %[1]q, "tenantId": "a",
						"rules": [{"ruleId": "r", "target": "true", "condition": %[2]q, "effect": %[3]q, "tenantId": "a"}]}]}`,
					rule.alg, rule.condition, rule.effect))
				for _, items := range []int{1, 3} {
					req := readDoc(t, "a", "y", items)
					req.Claims = mustObject(t, tc.claims).(*jsonvalue.Object)
					req.M2M, req.Anonymous = tc.m2m, tc.anonymous
					before := int(calls.Load())
					for n, got := range decide(t, r, req) {
						if got.Allowed != tc.allowed[i] {
							t.Errorf("Decide of item %d of %d = %+v, want allowed %t", n+1, items, got, tc.allowed[i])
						}
					}
					if got := int(calls.Load()) - before; got != tc.calls {
						t.Errorf("Decide of %d items made %d calls of the service, want %d", items, got, tc.calls)
					}
				}
				want, op, before := deny, "read", int(calls.Load())
				if tc.allowed[i] {
					want = allow
				}
				got, err := r.Filter(context.Background(), FilterRequest{Subject: Subject{Tenant: "a",
					Claims: mustObject(t, tc.claims).(*jsonvalue.Object), M2M: tc.m2m, Anonymous: tc.anonymous}, ResourceType: "doc", Operation: &op})
				if err != nil {
					t.Fatalf("Filter: %v", err)
				}
				if raw, err := json.Marshal(got); err != nil || string(raw) != want {
					t.Errorf("Filter(doc, read) = %s, %v; want %s", raw, err, want)
				}
				if got := int(calls.Load()) - before; got != tc.calls {
					t.Errorf("Filter made %d calls of the service, want %d", got, tc.calls)
				}
			})
		}
	}
}

// The items of a bulk request share one call of the entitlements service.
func TestTheEntitlementsServiceIsCalledOncePerRequest(t *testing.T) {
	srv, calls := countingServer(t, "/api/v3/user-entitlements/user/u1", `{"entitlements": [{"resourceType": "doc",
		"references": [{"name": "owner", "resources": [{"resourceId": "y"}]}]}]}`)
	r := New(Config{Entitlements: srv.URL, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	load(t, r, ``, set("a", "subject.entitledResources.of('doc').as('owner') CONTAINS resource.a"))

	got := decide(t, r, readDoc(t, "a", "y", 3))

	if !got[0].Allowed || !got[2].Allowed {
		t.Errorf("Decide of the entitled doc y = %+v, want every item allowed", got)
	}
	want := []string{`GET /api/v3/user-entitlements/user/u1 Tenant="a" Content-Type="" body=""`}
	if got := calls(); !slices.Equal(got, want) {
		t.Errorf("requests to the entitlements service = %q, want %q", got, want)
	}
	if got := decide(t, r, readDoc(t, "a", "z", 1)); got[0].Allowed {
		t.Errorf("Decide of the doc z the service does not grant = %+v, want denied", got[0])
	}
}

// A permission scope service that answers 404 fails the scope rather than
// returning an empty one: an iterate under PERMIT_UNLESS_DENY, which permits
// over an empty scope, denies.
func TestAPermissionScopeOf404Fails(t *testing.T) {
	srv, calls := countingServer(t, "/nowhere", ``)
	r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	load(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "`+srv.URL+`"}`,
		`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "PERMIT_UNLESS_DENY",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_UNLESS_DENY"},
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "PERMIT_UNLESS_DENY",
			"tenantId": "a", "rules": [{"ruleId": "r", "target": "true",
				"condition": "subject.permissionScope.domain CONTAINS resource.a", "effect": "DENY", "tenantId": "a"}]}]}`)

	if got := decide(t, r, readDoc(t, "a", "y", 1)); got[0].Allowed {
		t.Errorf("Decide of the doc y with the scope service answering 404 = %+v, want denied", got[0])
	}
	if got := calls(); len(got) != 1 {
		t.Errorf("requests to the permission scope service = %q, want 1", got)
	}
}

// The items of a bulk request share one read of the permission scope, at
// the url of the tenant's PERMISSION_SCOPE PIP.
func TestThePermissionScopeIsReadOncePerRequest(t *testing.T) {
	srv, calls := countingServer(t, "/api/v1/permission-scope/user/u1/policies",
		`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "y"}]}]}]}]}`)
	r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	load(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "`+srv.URL+`"}`,
		scopeSet("a"))

	got := decide(t, r, readDoc(t, "a", "y", 2))

	if !got[0].Allowed || !got[1].Allowed {
		t.Errorf("Decide of the doc y in the scope = %+v, want every item allowed", got)
	}
	want := []string{`GET /api/v1/permission-scope/user/u1/policies Tenant="a" Content-Type="" body=""`}
	if got := calls(); !slices.Equal(got, want) {
		t.Errorf("requests to the permission scope service = %q, want %q", got, want)
	}
	if got := decide(t, r, readDoc(t, "a", "z", 1)); got[0].Allowed {
		t.Errorf("Decide of the doc z outside the scope = %+v, want denied", got[0])
	}
}

// The permission scope fails without a call where one of the declarations of a
// repeated PIP name is a PERMISSION_SCOPE PIP, wherever they stand beside a
// usable one.
func TestARepeatedPermissionScopePIPFailsTheScopeInAnyOrder(t *testing.T) {
	const path = "/api/v1/permission-scope/user/u1/policies"
	pip := func(name, fields string) string {
		return `{"tenantId": "a", "name": "` + name + `", ` + fields + `}`
	}
	token := pip("subject.x", `"pipType": "TOKEN", "claim": "a"`)
	otherToken := pip("subject.x", `"pipType": "TOKEN", "claim": "b"`)
	failed := Result{Reason: ReasonUnknown + ": subject.permissionScope"}
	for _, tc := range []struct {
		name string
		// pips returns the declarations, given the usable PERMISSION_SCOPE
		// PIP and another declaration of that type under the name subject.x.
		pips  func(usable, scope string) []string
		want  Result
		calls int
	}{
		{"TOKEN and PERMISSION_SCOPE after the usable one",
			func(usable, scope string) []string { return []string{usable, token, scope} }, failed, 0},
		{"TOKEN and PERMISSION_SCOPE around the usable one",
			func(usable, scope string) []string { return []string{token, usable, scope} }, failed, 0},
		{"PERMISSION_SCOPE and TOKEN before the usable one",
			func(usable, scope string) []string { return []string{scope, token, usable} }, failed, 0},
		{"two TOKEN declarations before the usable one",
			func(usable, _ string) []string { return []string{token, otherToken, usable} }, Result{Allowed: true}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, calls := countingServer(t, path,
				`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "y"}]}]}]}]}`)
			r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
			scope := `"pipType": "PERMISSION_SCOPE", "url": "` + srv.URL + `"`
			loadUnchecked(t, r, strings.Join(tc.pips(pip("subject.ok", scope), pip("subject.x", scope)), ", "), scopeSet("a"))

			got := decide(t, r, readDoc(t, "a", "y", 1))

			if got[0] != tc.want {
				t.Errorf("Decide of the doc y in the scope = %+v, want %+v", got[0], tc.want)
			}
			if got := calls(); len(got) != tc.calls {
				t.Errorf("requests to the permission scope service = %q, want %d", got, tc.calls)
			}
		})
	}
}

// A comparison with subject.isM2M reads it as absent, so it is never true:
// an ALLOW rule over subject.isM2M == 'yes' allows a user nothing, and a DENY
// rule over subject.isM2M == true denies a user nothing. The load
// warns of each such comparison once, naming the policy, and the tenant's
// health lists it; the bare condition subject.isM2M draws no warning. No
// golden records a decision of such a comparison: legacy refuses the load of
// the policies that hold one (dm-is-m2m-declared, dm-is-m2m-undeclared, and
// rule-condition-subject-is-m2m record 400).
func TestAComparisonWithSubjectIsM2MIsNeverTrueAndTheLoadWarnsOfIt(t *testing.T) {
	const m2mWarning = "reads subject.isM2M as absent whatever the token; " +
		"the condition subject.isM2M alone tests whether the token is M2M"
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	deny := strings.NewReplacer(`"DENY_UNLESS_PERMIT"`, `"PERMIT_UNLESS_DENY"`, `"ALLOW"`, `"DENY"`).
		Replace(set("b", "subject.isM2M == true"))
	loadUnchecked(t, r, ``, set("a", "subject.isM2M == 'yes'"), deny, set("c", "subject.isM2M"))

	if got := decide(t, r, readDoc(t, "a", "y", 1)); got[0].Allowed {
		t.Errorf("Decide(ALLOW over subject.isM2M == 'yes') = %+v, want denied", got[0])
	}
	if got := decide(t, r, readDoc(t, "b", "y", 1)); !got[0].Allowed {
		t.Errorf("Decide(DENY over subject.isM2M == true) = %+v, want allowed", got[0])
	}
	want := []string{
		`policies: tenant a: set "s-a" > policy "p" > rule "r" > condition: subject.isM2M EQ "yes" ` + m2mWarning,
		`policies: tenant b: set "s-b" > policy "p" > rule "r" > condition: subject.isM2M EQ true ` + m2mWarning,
	}
	got := slices.Sorted(slices.Values(w.lines))
	if !slices.Equal(got, want) {
		t.Errorf("warnings of the first load:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if th, ok := tenantHealth(r, "a"); !ok || len(th.Warnings) != 1 {
		t.Errorf("health of tenant a: warnings %q, want one", th.Warnings)
	}
	if th, ok := tenantHealth(r, "c"); !ok || len(th.Warnings) != 0 {
		t.Errorf("health of tenant c: warnings %q, want none", th.Warnings)
	}

	w.lines = nil
	loadUnchecked(t, r, ``, set("a", "subject.isM2M == 'yes'"), deny, set("c", "subject.isM2M"))
	if len(w.lines) != 0 {
		t.Errorf("warnings of the same load again = %q, want none", w.lines)
	}
}

// A rule with no effect counts as NOT_APPLICABLE, so under PERMIT_UNLESS_DENY
// the resource it was written to deny is allowed; the load warns once,
// naming the rule, and not of a rule that names its effect.
func TestALoadWarnsOfARuleWithNoEffect(t *testing.T) {
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	loadUnchecked(t, r, ``, `{"policySetId": "s-a", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "a",
			"rules": [{"ruleId": "r-none", "target": "true", "condition": "resource.a == 'y'", "tenantId": "a"},
				{"ruleId": "r-deny", "target": "true", "condition": "operation == 'z'", "effect": "DENY",
					"tenantId": "a"}]}]}`)

	want := []string{`policies: tenant a: set "s-a" > policy "p" > rule "r-none": names no effect, ` +
		`so the rule counts as NOT_APPLICABLE and neither permits nor denies`}
	if !slices.Equal(w.lines, want) {
		t.Errorf("warnings of the load:\n%s\nwant:\n%s", strings.Join(w.lines, "\n"), strings.Join(want, "\n"))
	}
	if got := decide(t, r, readDoc(t, "a", "y", 1)); !got[0].Allowed {
		t.Errorf("Decide(read doc with a = y) = %+v, want allowed: the rule with no effect denies nothing", got[0])
	}
}

// warnedSet is the set s-a of tenant a that holds policies, each a JSON
// object that [warnedPolicy] builds.
func warnedSet(policies ...string) string {
	return `{"policySetId": "s-a", "status": "ACTIVE", "tenantId": "a", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [` + strings.Join(policies, ",") + `]}`
}

// warnedPolicy is the policy p of tenant a, under PERMIT_UNLESS_DENY, with
// target and rules, each a JSON object that [warnedRule] builds.
func warnedPolicy(target string, rules ...string) string {
	return fmt.Sprintf(`{"policyId": "p", "target": %q, "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "a",
		"rules": [%s]}`, target, strings.Join(rules, ","))
}

// warnedRule is the rule r of tenant a with condition, and with effect where
// effect is not empty.
func warnedRule(condition, effect string) string {
	e := ""
	if effect != "" {
		e = fmt.Sprintf(`, "effect": %q`, effect)
	}
	return fmt.Sprintf(`{"ruleId": "r", "target": "true", "condition": %q, "tenantId": "a"%s}`, condition, e)
}

// A load warns of a warning of the tree that the previous load did not
// have, comparing the node of each warning without the position that tells
// apart siblings sharing an ID: a sibling inserted ahead of the node moves
// its position and draws no warning again, and one more node of the same ID
// and warning draws one.
func TestALoadWarnsOfATreeWarningByItsNodeNotItsPosition(t *testing.T) {
	const noEffect = `: names no effect, so the rule counts as NOT_APPLICABLE and neither permits nor denies`
	const m2m = `subject.isM2M EQ "yes" reads subject.isM2M as absent whatever the token; ` +
		`the condition subject.isM2M alone tests whether the token is M2M`
	none := warnedRule("resource.a == 'y'", "")
	deny := warnedRule("operation == 'z'", "DENY")
	m2mRule := warnedRule("subject.isM2M == 'yes'", "ALLOW")
	plain := warnedPolicy("true", deny)
	for _, tc := range []struct {
		name          string
		before, after string
		want          []string
	}{{
		name:   "a rule with no effect moves behind a rule of its ID",
		before: warnedSet(warnedPolicy("true", none)),
		after:  warnedSet(warnedPolicy("true", deny, none)),
	}, {
		name:   "a policy with a comparison over subject.isM2M moves behind a policy of its ID",
		before: warnedSet(warnedPolicy("subject.isM2M == 'yes'", deny)),
		after:  warnedSet(plain, warnedPolicy("subject.isM2M == 'yes'", deny)),
	}, {
		name:   "two rules with no effect move behind a rule of their ID",
		before: warnedSet(warnedPolicy("true", none, none)),
		after:  warnedSet(warnedPolicy("true", deny, none, none)),
	}, {
		name:   "a second rule of the ID with the same comparison over subject.isM2M",
		before: warnedSet(warnedPolicy("true", m2mRule)),
		after:  warnedSet(warnedPolicy("true", m2mRule, m2mRule)),
		want:   []string{`policies: tenant a: set "s-a" > policy "p" > rule "r" #1 > condition: ` + m2m},
	}, {
		name:   "one of two rules of the ID with the same comparison over subject.isM2M removed",
		before: warnedSet(warnedPolicy("true", m2mRule, m2mRule)),
		after:  warnedSet(warnedPolicy("true", m2mRule)),
	}, {
		name:   "another comparison over subject.isM2M in the same rule",
		before: warnedSet(warnedPolicy("true", m2mRule)),
		after:  warnedSet(warnedPolicy("true", warnedRule("subject.isM2M == 'no'", "ALLOW"))),
		want: []string{`policies: tenant a: set "s-a" > policy "p" > rule "r" > condition: ` +
			strings.Replace(m2m, `"yes"`, `"no"`, 1)},
	}, {
		name:   "a rule with no effect in place of a rule of its ID with an effect",
		before: warnedSet(warnedPolicy("true", deny, deny)),
		after:  warnedSet(warnedPolicy("true", deny, none)),
		want:   []string{`policies: tenant a: set "s-a" > policy "p" > rule "r" #1` + noEffect},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			w := &warnings{}
			r := New(Config{}, tab(t), w)
			loadUnchecked(t, r, ``, tc.before)
			w.lines = nil
			loadUnchecked(t, r, ``, tc.after)
			if !slices.Equal(w.lines, tc.want) {
				t.Errorf("warnings of the second load:\n%s\nwant:\n%s",
					strings.Join(w.lines, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}
