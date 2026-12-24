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
