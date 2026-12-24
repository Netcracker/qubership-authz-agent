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
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

func TestOnlyValuesOfApplicableRulesCanFailARequest(t *testing.T) {
	for _, path := range []string{"resource.b", "resource.b[0]"} {
		for _, cond := range []string{"true OR " + path + " == 'z'", path + " == 'z' OR true"} {
			t.Run(cond, func(t *testing.T) {
				m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", cond), table(t), DefaultOptions())
				if err != nil {
					t.Fatal(err)
				}
				b, err := ReadBody([]byte(`{"resource":{"b":[` + nestedElements(2500, "x") + `]}}`))
				if err != nil {
					t.Fatal(err)
				}
				bulk, err := NewBulk(m, Request{})
				if err != nil {
					t.Fatal(err)
				}
				for _, tc := range []struct {
					typ, op string
					want    error
				}{
					{"user", "read", nil}, {"doc", "write", nil}, {"DOC", "READ", errTooManyElements},
				} {
					b.ResourceType, b.Operation = tc.typ, tc.op
					req := Request{Body: b, Values: map[string]Resolved{}}
					m.Resolve(b, req.Values)
					if _, err := Project(m, req); !errors.Is(err, tc.want) {
						t.Errorf("Project(%s, %s) = %v, want %v", tc.typ, tc.op, err, tc.want)
					}
					if _, err := bulk.Item(b); !errors.Is(err, tc.want) {
						t.Errorf("Item(%s, %s) = %v, want %v", tc.typ, tc.op, err, tc.want)
					}
				}
			})
		}
	}
}

// pathsOf returns how many lazily read paths in holds the value of.
func pathsOf(in *Input) int {
	n := 0
	for r := range in.view.values {
		if r.Path != "" {
			n++
		}
	}
	return n
}

func TestAnInapplicablePolicyPreparesNoResourceOrPIPValues(t *testing.T) {
	const pip = `{"name":"subject.g","pipType":"GENERAL","url":"http://g","requestAttributes":{"key":"${resource.a}"}}`
	body, err := ReadBody([]byte(`{"type":"user","operation":"read","resource":{"a":["x"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, typ, op string
		reads         int
	}{
		{"another type", "user", "read", 0}, {"another operation", "doc", "write", 0}, {"matching", "doc", "read", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a[0] == 'x' AND subject.g == 'ok' AND resource.a IS NOT NULL", pip)
			m, err := Generate(tree, table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			body.ResourceType, body.Operation = tc.typ, tc.op
			req := Request{Body: body, Values: map[string]Resolved{}}
			m.Resolve(body, req.Values)
			if got := len(req.Values); got != tc.reads {
				t.Errorf("resolved resource operands = %d, want %d", got, tc.reads)
			}
			in, err := Project(m, req)
			if err != nil {
				t.Fatal(err)
			}
			if got := pathsOf(in); got != tc.reads {
				t.Errorf("path selections = %d, want %d", got, tc.reads)
			}
			calls := 0
			if in.calls != nil {
				calls = in.calls.Len()
			}
			if calls != tc.reads {
				t.Errorf("prepared calls = %d, want %d", calls, tc.reads)
			}
		})
	}
}

// A filter predicate can call a PIP whose body needs values no condition
// mentions. Only a predicate of the selected type needs those values.
func TestFilterPreparesOnlyThePlaceholdersOfApplicablePredicates(t *testing.T) {
	const pips = `{"name":"subject.g","pipType":"GENERAL","url":"http://g","httpMethod":"POST","requestAttributes":{"role":"${subject.permissions}"}}`
	tree, err := placeholderTree(t, "ALLOW", "subject.g", pips, false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := GenerateFilter(tree, table(t), agentOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"user", "doc"} {
		b := Body{ResourceType: typ, Operation: "read"}
		req := Request{Body: b}
		m.ForBody(b).ResolveSubject(&req)
		if _, got := req.Values[keySubjPermissions]; got != (typ == "doc") {
			t.Errorf("%s resolved permissions = %t", typ, got)
		}
	}
}

func TestAnAlternativeTargetKeepsTheReadIfItCouldApply(t *testing.T) {
	for _, tc := range []struct {
		target string
		read   bool
	}{
		{"subject.id == 'u' OR resourceType == 'doc'", true},
		{"'user' != resourceType", false},
		{"resourceType != 'USER' OR operation == 'WRITE'", false},
		{"operation != 'read' OR resourceType == 'user'", true},
		{"'read' != operation", false},
		{"false OR resourceType == 'doc'", false},
		{"operation == resourceType OR resourceType == 'doc'", false},
		{"operation == resourceType OR subject.id == 'u'", true},
		{"operation == resourceType OR resourceType == 'user'", true},
		{"operation IN 'write','remove'", false},
		{"operation IN 'read','remove'", true},
		{"resourceType == 'doc' OR subject.id == 'u'", true},
		{"resourceType == 'doc' AND resource.a == 'x'", false},
		{"resourceType == 'doc' OR resourceType == 'invoice'", false},
		{"resourceType == 'doc' OR resourceType == 'user'", true},
	} {
		raw := strings.Replace(setForReadTest, "TARGET", tc.target, 1)
		tree, err := policyir.FromRegular([]byte(raw), []byte(`{"pips":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		m, err := Generate(tree.Trees["t1"], table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		b := Body{Operation: "read", ResourceType: "user", Resource: mustDecode(t, `{"a":"x","b":"y"}`), HasResource: true}
		values := map[string]Resolved{}
		m.Resolve(b, values)
		if got, want := len(values), tc.read; (got != 0) != want {
			t.Errorf("%s resolved %d paths, want a read: %t", tc.target, got, want)
		}
	}
}

func TestATypeOrAnOperationThatIsNoStringKeepsTheRead(t *testing.T) {
	resource := mustDecode(t, `{"b": "y"}`)
	for _, tc := range []struct {
		name, target string
		body         Body
	}{
		{"a number as the type", "resourceType == '5'", Body{ResourceType: jsonvalue.Number("5"), Operation: "read"}},
		{"a number as the operation", "operation == '5'", Body{ResourceType: "doc", Operation: jsonvalue.Number("5")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := policyir.FromRegular([]byte(strings.Replace(setForReadTest, "TARGET", tc.target, 1)), []byte(`{"pips":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Generate(tree.Trees["t1"], table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			tc.body.Resource, tc.body.HasResource = resource, true
			if view := m.ForBody(tc.body); !slices.ContainsFunc(view.Refs, func(r Read) bool { return r.ID == "resource.b" }) {
				t.Errorf("ForBody of the target %s reads %v, want resource.b among them", tc.target, refsDump(view.Refs))
			}
		})
	}
}

const setForReadTest = `{"policySets":[{"policySetId":"s","tenantId":"t1","status":"ACTIVE","target":"TARGET","combiningAlgorithm":"DENY_UNLESS_PERMIT",
 "policies":[{"policyId":"p","tenantId":"t1","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT",
 "rules":[{"ruleId":"r","tenantId":"t1","target":"true","condition":"resource.b == 'y'","effect":"ALLOW"}]}]}]}`

func TestANestedTargetCannotReplaceAnAncestorConstraint(t *testing.T) {
	for _, field := range []string{"resourceType", "operation"} {
		raw := strings.Replace(setForReadTest, "TARGET", field+" == 'doc'", 1)
		raw = strings.Replace(raw, `"target":"true"`, `"target":"`+field+` == 'user'"`, 1)
		tree, err := policyir.FromRegular([]byte(raw), []byte(`{"pips":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		m, err := Generate(tree.Trees["t1"], table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"doc", "user"} {
			b := Body{ResourceType: key, Operation: key, Resource: mustDecode(t, `{"b":"x"}`), HasResource: true}
			values := map[string]Resolved{}
			m.Resolve(b, values)
			if len(values) != 0 {
				t.Errorf("inconsistent %s targets read %v for %q", field, values, key)
			}
		}
	}
}

func TestTheApplicableComparisonChoosesTheLookupIndex(t *testing.T) {
	const pip = `{"name":"subject.t","pipType":"TOKEN","claim":"t"}`
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.t IS NOT NULL", pip)
	other := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.t IS SUBSET resource.a", pip).Sets[0]
	other.ID = "s2"
	other.Target = nil
	other.Policies[0].ID = "p2"
	other.Policies[0].Rules[0].ID = "r2"
	other.Policies[0].Rules[0].Target = tree.Sets[0].Policies[0].Rules[0].Target
	tree.Sets[0].Policies[0].Rules[0].Target = nil
	tree.Sets = append(tree.Sets, other)
	m, err := Generate(tree, table(t), agentOptions())
	if err != nil {
		t.Fatal(err)
	}
	v := resolved(t, "VALUE", tooBigSpellings(func(s string) string { return s }))
	for _, tc := range []struct {
		op   string
		want error
	}{{"write", nil}, {"read", errIndexTooBig}} {
		b := Body{ResourceType: "doc", Operation: tc.op}
		req := Request{Body: b, Values: map[string]Resolved{`["subj","t"]`: v, keyA: resolved(t, "VALUE", `["x"]`)}}
		if _, err := Project(m, req); !errors.Is(err, tc.want) {
			t.Errorf("Project %s: %v, want %v", tc.op, err, tc.want)
		}
		if _, err := NewBulk(m.ForEntries(entriesOf(b, b)), req); !errors.Is(err, tc.want) {
			t.Errorf("bulk %s: %v, want %v", tc.op, err, tc.want)
		}
	}
}

func TestTargetSelectsFilterPlaceholdersAndGeneralCalls(t *testing.T) {
	const pips = `{"name":"subject.g","pipType":"GENERAL","url":"http://g","httpMethod":"POST","requestAttributes":{"role":"${subject.permissions}"}}`
	for _, tc := range []struct {
		target string
		want   int
	}{
		{"resourceType == 'doc'", 0}, {"'doc' == resourceType", 0}, {"resourceType != 'user'", 0}, {"resourceType == ''", 0}, {"false", 0}, {"resourceType == 'user'", 1},
	} {
		target := tc.target
		raw := strings.Replace(setForReadTest, "TARGET", target, 1)
		parsed, err := policyir.FromRegular([]byte(raw), []byte(`{"pips":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		tr, err := placeholderTree(t, "ALLOW", "subject.g", pips, false)
		if err != nil {
			t.Fatal(err)
		}
		tr.Sets[0].Target = parsed.Trees["t1"].Sets[0].Target
		filter, err := GenerateFilter(tr, table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		b := Body{Operation: "read", ResourceType: "user", HasResource: true, Resource: mustDecode(t, `{"b":["y"]}`)}
		req := Request{Body: b}
		filter.ForBody(b).ResolveSubject(&req)
		_, hasPermissions := req.Values[keySubjPermissions]
		tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.b[0] == 'y' AND subject.g == 'ok'", pips)
		tree.Sets[0].Target = tr.Sets[0].Target
		m, err := Generate(tree, table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		req = Request{Body: b}
		m.ForBody(b).ResolveSubject(&req)
		in, err := Project(m, req)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		if in.calls != nil {
			calls = in.calls.Len()
		}
		if hasPermissions != (tc.want == 1) || pathsOf(in) != tc.want || calls != tc.want {
			t.Errorf("%s: filter permissions=%t, paths=%d, GENERAL calls=%d, want %t, %d, %d", target, hasPermissions, pathsOf(in), calls, tc.want == 1, tc.want, tc.want)
		}
	}
}

func TestOnlyGroupsOfApplicableRulesEnterTheInput(t *testing.T) {
	for _, expr := range []string{"operation == 'read'", "operation == resourceType OR operation == 'read'", "operation IS SUBSET 'read','remove'"} {
		t.Run(expr, func(t *testing.T) {
			target, err := policyir.ParseCondition(expr, policyir.PlaceRuleTarget, "")
			if err != nil {
				t.Fatal(err)
			}
			tree := tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissions CONTAINS 'p1'")
			tree.Sets[0].Policies[0].Rules[0].Target = nil
			var write, wantRead []string
			for i := 0; i < 5; i++ {
				if i > 0 {
					single := tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", fmt.Sprintf("subject.permissions CONTAINS 'p%d'", i+1))
					control, err := Generate(single, table(t), agentOptions())
					if err != nil {
						t.Fatal(err)
					}
					one, err := Project(control, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Values: map[string]Resolved{keySubjPermissions: resolved(t, "VALUE", fmt.Sprintf(`["p%d"]`, i+1))}})
					if err != nil {
						t.Fatal(err)
					}
					if len(one.SubjectGroups) != 1 {
						t.Fatalf("read with p%d alone got %v, want one group", i+1, one.SubjectGroups)
					}
					wantRead = append(wantRead, one.SubjectGroups[0])
					slices.Sort(wantRead)
					other := single.Sets[0]
					other.Policies[0].Rules[0].Target = target
					other.ID = fmt.Sprintf("s%d", i+1)
					other.Policies[0].ID = fmt.Sprintf("p%d", i+1)
					other.Policies[0].Rules[0].ID = fmt.Sprintf("r%d", i+1)
					tree.Sets = append(tree.Sets, other)
				}
				opt := agentOptions()
				m, err := Generate(tree, table(t), opt)
				if err != nil {
					t.Fatal(err)
				}
				req := Request{Body: Body{Operation: "write", ResourceType: "doc"}, Values: map[string]Resolved{keySubjPermissions: resolved(t, "VALUE", `["p1","p2","p3","p4","p5"]`)}}
				in, err := Project(m, req)
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					write = in.SubjectGroups
					wantRead = slices.Clone(write)
					if len(write) != 1 {
						t.Fatalf("write groups = %v, want one", write)
					}
				}
				if !slices.Equal(in.SubjectGroups, write) {
					t.Errorf("write with %d read sets got groups %v, want %v", i, in.SubjectGroups, write)
				}
				if got := evalInput(t, m, in, "decision"); got != "permit" {
					t.Errorf("write with %d read sets = %v, want permit", i, got)
				}
				req.Body.Operation = "read"
				read, err := Project(m, req)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(read.SubjectGroups, wantRead) {
					t.Errorf("read groups = %v, want %v", read.SubjectGroups, wantRead)
				}
				if got := evalInput(t, m, read, "decision"); got != "permit" {
					t.Errorf("read = %v, want permit", got)
				}
			}
		})
	}
}

func TestTheSegmentsOfTheTypeArePreparedForAPatternThatMayDecide(t *testing.T) {
	long := "a" + strings.Repeat("/a", 1000)
	for _, tc := range []struct {
		target, typ string
		segments    int
	}{
		{"resourceType MATCH x/*/y", long, 0},
		{"resourceType NOT MATCH a/**", long, 0},
		{"operation == 'write' AND resourceType MATCH a/**", long, 0},
		{"operation == 'write' AND resourceType NOT MATCH x/*/y", long, 0},
		{"resourceType MATCH a/**", long, 1001},
		{"resourceType MATCH x/*/y", "x/a/y", 3},
	} {
		m := inappLoad(t, []string{inappAllow("s1", tc.target, "resource.a == 'x'")})
		b := inappItem(t, "read", `{"a": "x"}`)
		b.ResourceType = tc.typ
		req := func(m *Module) Request {
			r := Request{Body: b, Values: map[string]Resolved{}}
			m.ForBody(b).Resolve(b, r.Values)
			return r
		}
		check, err := Project(m.check, req(m.check))
		if err != nil {
			t.Fatal(err)
		}
		filter, err := Project(m.filter, req(m.filter))
		if err != nil {
			t.Fatal(err)
		}
		entries := entriesOf(b, b)
		bulk, items, err := PrepareBulk(m.check.ForEntries(entries), Request{}, entries)
		if err != nil {
			t.Fatal(err)
		}
		if err := bulk.SharePasses(m.shared); err != nil {
			t.Fatal(err)
		}
		item, err := items[1].Input()
		if err != nil {
			t.Fatal(err)
		}
		for name, in := range map[string]*Input{"check": check, "filter": filter, "bulk": item} {
			got := 0
			if v, err := in.Value().Find(ast.MustParseRef("x." + fieldSegments + ".resourceType")[1:]); err == nil {
				got = v.(*ast.Array).Len()
			}
			if got != tc.segments {
				t.Errorf("%s of a type of %d bytes under %s carries %d segments, want %d", name, len(tc.typ), tc.target, got, tc.segments)
			}
		}
	}
}

// A request that carries every field the module reads is the reference: the
// selection may leave out only fields that decide nothing.
func TestTheFieldsLeftOutOfARequestDecideNothing(t *testing.T) {
	rights := []string{"'doc'", "'zzz'", "'doc', 'read'", "'zzz', 'yyy'", "d*", "z*/*", "resource.a", "subject.g", "subject.roles", "5"}
	shapes := []string{"%s", "%s AND subject.bad == 'x'", "subject.bad == 'x' OR %s", "%s AND resource.a == 'x' OR subject.g == 'x'"}
	var targets []string
	for _, key := range []string{"resourceType", "operation"} {
		for _, op := range policyir.Operators() {
			for _, right := range rights {
				if op.Unary() {
					right = ""
				}
				if c := strings.TrimSpace(key + " " + operatorSpelling(op) + " " + right); inappParses(c) && !slices.Contains(targets, c) {
					targets = append(targets, c)
				}
			}
		}
	}
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"id": "i", "a": "doc"}`), inappItem(t, "zzz", `{"id": "j", "a": ["read", "x"]}`)}}
	for i, key := range targets {
		shape := shapes[i%len(shapes)]
		target := fmt.Sprintf(shape, key)
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			for _, of := range []struct{ alg, effect string }{{inappDO, "ALLOW"}, {inappPO, "DENY"}, {inappDUP, "ALLOW"}, {inappPUD, "DENY"}} {
				m := inappLoad(t, []string{inappSet("s1", target, of.alg,
					inappPolicy("p1", target, of.alg, inappRule("r1", "true", key, of.effect), inappRule("r2", key, "true", of.effect))),
					inappAllow("s2", key, "resource.a == 'doc'")})
				inappSameAsWhole(t, m, r, of.alg+", "+of.effect)
			}
		})
	}
}

// inappSameAsWhole reports each kind of request that m answers otherwise than
// with every field the module reads. name names the policies in the report.
func inappSameAsWhole(t *testing.T, m *inappModule, r inappRequest, name string) {
	t.Helper()
	whole := *m
	check, filter := *m.check, *m.filter
	check.index, filter.index = nil, nil
	whole.check, whole.filter = &check, &filter
	for _, mode := range inappModes {
		got, want := m.answer(t, mode, r).answers, whole.answer(t, mode, r).answers
		if !slices.Equal(got, want) {
			t.Errorf("%s, %s: %q, want %q as with every field", mode, name, got, want)
		}
	}
}

// The policies of the type zzz read every field of the operand that some
// comparison reads, so a field of the policy of the type doc is selected only
// where its own comparison counts it.
func TestAPolicyReadsItsFieldsBesideAPolicyThatDoesNotApply(t *testing.T) {
	items := []Body{inappItem(t, "read", `{"id": "i", "a": "x", "b": "y"}`), inappItem(t, "read", `{"id": "j", "a": ["x", "y"], "b": ["x"]}`),
		inappItem(t, "read", `{"id": "k", "b": 5}`)}
	requests := []inappRequest{{claims: inappClaims, items: items}, {claims: `{"sub": "doc", "c": "doc", "realm_access": {"roles": ["doc"]}}`, items: items, answer: `null`}}
	for _, left := range []string{"resource.a", "subject.g", "subject.roles", "subject.id", "subject.tok", "subject.bad"} {
		for _, right := range []string{"'x', 'y'", "resource.b", "resourceType"} {
			var conditions, rules []string
			for _, op := range policyir.Operators() {
				c := left + " " + operatorSpelling(op)
				if !op.Unary() {
					c += " " + right
				}
				if inappParses(c) {
					conditions = append(conditions, c)
					rules = append(rules, inappRule(fmt.Sprintf("a%d", len(rules)), "true", c, "ALLOW"), inappRule(fmt.Sprintf("d%d", len(rules)), c, "true", "DENY"))
				}
			}
			other := inappSet("s2", "resourceType == 'zzz'", inappDO, inappPolicy("p2", "true", inappDO, rules...))
			for _, c := range conditions {
				t.Run(c, func(t *testing.T) {
					t.Parallel()
					subject := inappRule("r2", "true", "subject.id == 'u1'", "ALLOW")
					for name, set := range map[string]string{
						"allows":                   inappSet("s1", "resourceType == 'doc'", inappDO, inappPolicy("p1", "true", inappDO, inappRule("r1", "true", c, "ALLOW"))),
						"denies":                   inappSet("s1", "resourceType == 'doc'", inappDO, inappPolicy("p1", "true", inappDO, inappRule("r1", c, "true", "DENY"), subject)),
						"permits unless it denies": inappSet("s1", "resourceType == 'doc'", inappPUD, inappPolicy("p1", "true", inappPUD, inappRule("r1", "true", c, "DENY"))),
						"simplified": fmt.Sprintf(`{"policySetId": "s1", "name": "s1", "status": "ACTIVE", "type": "SIMPLIFIED", "tenantId": "t1",
							"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p1", "target": "operation == 'read'",
							"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r1", "target": "subject.roles CONTAINS ANY 'r1'",
							"condition": %q, "effect": "ALLOW", "tenantId": "t1"}]}]}`, c),
					} {
						m := inappLoad(t, []string{set, other})
						for _, r := range requests {
							inappSameAsWhole(t, m, r, name)
						}
					}
				})
			}
		}
	}
}

// The items share the type, and a target over the type stands under one over
// the operation, so what the type alone decides is not all that decides which
// items the policy applies to.
func TestEachItemReadsForItsOwnOperationWhereATargetReadsBothKeys(t *testing.T) {
	for _, tc := range []struct{ name, set, policy string }{
		{"the operation above the type", "operation != 'read'", "resourceType != 'zzz'"},
		{"the type above the operation", "resourceType != 'zzz'", "operation != 'read'"},
		{"both in one target", "true", "resourceType != 'zzz' AND operation != 'read'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := inappLoad(t, []string{inappSet("s1", tc.set, inappDUP, inappPolicy("p1", tc.policy, inappDUP,
				inappRule("r1", "true", "resource.a == 'x'", "ALLOW")))})
			for _, tr := range []struct {
				operations [2]string
				want       []string
			}{{[2]string{"read", "write"}, []string{"deny", "allow"}}, {[2]string{"write", "read"}, []string{"allow", "deny"}}} {
				r := inappRequest{claims: inappClaims}
				for _, op := range tr.operations {
					r.items = append(r.items, inappItem(t, op, `{"id": "i", "a": "x"}`))
				}
				if got := m.answer(t, inappBulk, r).answers[:2]; !slices.Equal(got, tr.want) {
					t.Errorf("answers for %q = %q, want %q", tr.operations, got, tr.want)
				}
			}
		})
	}
}

// A target of a set that has no decision of its own belongs to the requests of
// each child. indexed counts the operands in the index, each once per read set
// that holds it.
func TestTheOperandsOfASharedTargetAreIndexedOnceForAllItsChildren(t *testing.T) {
	const attributes = 128
	var target []string
	for i := range attributes {
		target = append(target, fmt.Sprintf("resource.a%d == 'x'", i))
	}
	indexed := func(children int) int {
		policies := make([]string, children)
		for i := range policies {
			policies[i] = inappPolicy(fmt.Sprintf("p%d", i), fmt.Sprintf("resourceType == 't%d'", i), inappDUP,
				inappRule(fmt.Sprintf("r%d", i), "true", "resource.b == 'y'", "ALLOW"))
		}
		m := inappLoad(t, []string{inappSet("s1", strings.Join(target, " AND "), inappDO, policies...)}).check
		seen, n := map[*readSet]bool{}, 0
		for _, byKey := range m.index.sites {
			for _, sites := range byKey {
				for _, s := range sites {
					for _, r := range s.reads {
						if !seen[r] {
							seen[r] = true
							n += len(r.refs)
						}
					}
				}
			}
		}
		return n
	}
	// a child has its type and resource.b
	const perChild = 2
	for _, children := range []int{10, 40} {
		if got, want := indexed(children), attributes+perChild*children; got > want {
			t.Errorf("%d attributes in the target of a set of %d policies: %d operands indexed, want at most %d", attributes, children, got, want)
		}
	}
}
