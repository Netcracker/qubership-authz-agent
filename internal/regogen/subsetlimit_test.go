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
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/regogen/spectables"
)

// limitPIPs declares, beside the sources of inappPIPs, the PIPs subject.pg,
// subject.ph, and subject.pf, whose calls send an attribute of the resource.
var limitPIPs = strings.TrimSuffix(inappPIPs, "]}") + `,
	{"tenantId": "t1", "name": "subject.pg", "pipType": "GENERAL", "url": "http://s/pg", "requestAttributes": {"k": "${resource.k}"}},
	{"tenantId": "t1", "name": "subject.ph", "pipType": "GENERAL", "url": "http://s/ph", "requestAttributes": {"id": "${resource.id}"}},
	{"tenantId": "t1", "name": "subject.pf", "pipType": "FILTERED", "url": "http://s/pf", "requestAttributes": {"k": "${resource.k}"}}]}`

// limitOf reports whether m limits the list of the operand id.
func limitOf(m *Module, id string) bool {
	return slices.ContainsFunc(m.Refs, func(r Read) bool { return r.ID == id && r.reads(fieldSubsetLeft) })
}

// limitModule loads an ALLOW rule over condition in an iterate, beside another
// ALLOW rule that a filter answers by its own predicate.
func limitModule(t *testing.T, condition string) *inappModule {
	t.Helper()
	return inappLoadWith(t, limitPIPs, []string{inappIterate(fmt.Sprintf(`{"policySetId": "s1", "status": "ACTIVE",
		"tenantId": "t1", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "policies": [{"policyId": "p1",
		"tenantId": "t1", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "rules": [
		{"ruleId": "r1", "tenantId": "t1", "target": "true", "condition": %q, "effect": "ALLOW", "rsqlPredicate": "a==\"x\""},
		{"ruleId": "r2", "tenantId": "t1", "target": "true", "condition": "resource.id == 'i'", "effect": "ALLOW",
			"rsqlPredicate": "id==\"i\""}]}]}`, condition))})
}

func TestEveryKindOfOperandHasAnOwner(t *testing.T) {
	owners := map[owner][]spectables.Kind{
		ofRequest: {spectables.KindSubjID, spectables.KindSubjName, spectables.KindSubjType, spectables.KindSubjServiceAccount,
			spectables.KindSubjRoles, spectables.KindSubjScopes, spectables.KindSubjPermissions, spectables.KindSubjPermissionScope,
			spectables.KindSubjIsM2M, spectables.KindPIPToken, spectables.KindPIPHeader, spectables.KindPIPGeneral,
			spectables.KindPIPFiltered, spectables.KindPIPMapping, spectables.KindEntitled, spectables.KindLitStr,
			spectables.KindLitNum, spectables.KindLitBool, spectables.KindListStr1, spectables.KindListStrN,
			spectables.KindListNum1, spectables.KindListNumN, spectables.KindPattern},
		ofResource: {spectables.KindResource, spectables.KindResPath, spectables.KindResNested, spectables.KindResJSONPath,
			spectables.KindNull},
		ofType:      {spectables.KindResourceType},
		ofOperation: {spectables.KindOperation},
	}
	want := map[spectables.Kind]owner{}
	for o, kinds := range owners {
		for _, k := range kinds {
			want[k] = o
		}
	}
	for _, k := range spectables.Kinds {
		o, ok := want[k]
		if !ok {
			t.Errorf("the kind %q has no owner here: decide which part of a request its value belongs to, in this test and in ownerOf", k)
			continue
		}
		if got := ownerOf(&Ref{Kind: k}); got != o {
			t.Errorf("ownerOf(an operand of kind %q) = %d, want %d", k, got, o)
		}
	}
}

func TestAValueOfAKindWithoutAnOwnerCountsAsOneThatNothingShares(t *testing.T) {
	unknown, resource := &Ref{Kind: "new"}, &Ref{Kind: spectables.KindResPath}
	if !perItem(unknown) {
		t.Error("perItem(an operand of an unknown kind) = false, want true")
	}
	if !changesUnder(resource, unknown) {
		t.Error("changesUnder(an attribute of the resource, an operand of an unknown kind) = false, want true")
	}
	if !changesUnder(unknown, resource) {
		t.Error("changesUnder(an operand of an unknown kind, an attribute of the resource) = false, want true")
	}
	in, known, other := &Input{view: &resourceView{}}, &list{owner: ofPass}, &list{owner: noOwner}
	if kept := new(lists).answersOf(in, known, other); kept != nil {
		t.Error("answersOf(the value of a pass, a value of an unknown kind) keeps the answer, want nil")
	}
}

func TestAListIsLimitedWhereTheRightSideCanChangeWhileTheListStaysTheSame(t *testing.T) {
	const pass, otherPass = "subject.permissionScope.k", "subject.permissionScope.m"
	for _, tc := range []struct {
		left               string
		limited, unlimited []string
	}{
		{"subject.roles", []string{"resource.a", "resource.a[0]", "null", "resourceType", "operation", "subject.pg", "subject.pf", pass},
			[]string{"subject.scopes", "subject.g", "'x', 'y'", "subject.roles"}},
		{"subject.g", []string{"resource.a", "resourceType", "operation", "subject.pg", pass}, []string{"subject.h", "'x', 'y'"}},
		{"subject.pg", []string{"resource.a", "resourceType", "operation", "subject.ph", "subject.pf", pass},
			[]string{"subject.g", "subject.roles", "'x', 'y'", "subject.pg"}},
		{"subject.pf", []string{"resource.a", "resourceType", "operation", "subject.ph", pass}, []string{"subject.g", "subject.pf"}},
		{"resource.a", []string{"operation", pass},
			[]string{"resource.b", "resource.b[0]", "null", "resourceType", "subject.pg", "subject.roles", "'x', 'y'"}},
		{"resource.a[0]", []string{"operation", pass}, []string{"resource.b", "subject.pg"}},
		{"resourceType", []string{"resource.a", "operation", "subject.pg", pass}, []string{"subject.roles", "resourceType"}},
		{pass, []string{"resource.a", "resourceType", "operation", "subject.pg"}, []string{otherPass, "subject.roles", "'x', 'y'"}},
	} {
		for want, rights := range map[bool][]string{true: tc.limited, false: tc.unlimited} {
			for _, right := range rights {
				for _, op := range []string{"IS SUBSET", "IS NOT SUBSET"} {
					condition := tc.left + " " + op + " " + right
					if got := limitOf(limitModule(t, condition).check, tc.left); got != want {
						t.Errorf("%s: the list on the left has a limit = %t, want %t", condition, got, want)
					}
				}
			}
		}
	}
}

func TestCheckFilterLimitsTheListsThatCheckResourceLimits(t *testing.T) {
	calledPerResource := []string{"subject.pg", "subject.ph", "subject.pf"}
	var operands []string
	for _, o := range inappOperands {
		if o != "" {
			operands = append(operands, o)
		}
	}
	slices.Sort(operands)
	limits := 0
	for _, left := range operands {
		// a filter holds no list of the resource
		if strings.HasPrefix(left, "resource") && left != "resourceType" {
			continue
		}
		for _, right := range append(slices.Clone(operands), append(calledPerResource, "resource.b[0]", "resource.a.", "null")...) {
			for _, op := range []string{"IS SUBSET", "IS NOT SUBSET"} {
				condition := left + " " + op + " " + right
				if !inappParses(condition) {
					continue
				}
				m := limitModule(t, condition)
				want, got := limitOf(m.check, left), limitOf(m.filterModule(t), left)
				if got != want {
					t.Errorf("%s: check/filter limits the list on the left = %t, want %t as check/resource", condition, got, want)
				}
				if want {
					limits++
				}
			}
		}
	}
	if limits == 0 {
		t.Error("check/resource limits no list")
	}
}

func TestCheckFilterRefusesTheCrowdedListThatCheckResourceRefuses(t *testing.T) {
	const badRequest, deny = "error: ", "{Result:" + FilterDeny + " "
	for _, tc := range []struct{ left, right, want string }{
		{"subject.g", "subject.pg", deny},
		{"subject.g", "resource.a", deny},
		{"subject.permissionScope.k", "subject.pg", deny},
		{"subject.tok", "subject.pg", badRequest},
		{"subject.roles", "subject.pg", badRequest},
		{"subject.roles", "subject.pf", badRequest},
		{"subject.roles", "resource.a", badRequest},
		{"subject.roles", "resource.a[0]", badRequest},
	} {
		for _, op := range []string{"IS SUBSET", "IS NOT SUBSET"} {
			condition := tc.left + " " + op + " " + tc.right
			m := limitModule(t, condition)
			for n, want := range map[int]string{maxLookup - 1: "{Result:" + FilterCondition + " ", maxLookup: tc.want} {
				list := crowdedOf(n, asItIs)
				r := inappRequest{answer: list, scope: crowdedOf(n, func(v string) string { return `{"id": ` + v + `}` }),
					items: []Body{inappItem(t, "read", `{"id": "i", "k": "k", "a": ["z"]}`)},
					claims: `{"sub": "u1", "preferred_username": "u1", "tenant-id": "t1", "c": ` + list +
						`, "realm_access": {"roles": ` + list + `}}`}
				if got := m.answer(t, inappFilter, r).answers[0]; !strings.HasPrefix(got, want) {
					t.Errorf("%s with %d spellings of one number: filter = %.120s, want the prefix %q", condition, n, got, want)
				}
				if check := m.answer(t, inappCheck, r).answers[0]; (check == "allow") != (n < maxLookup) {
					t.Errorf("%s with %d spellings of one number: check = %.120s", condition, n, check)
				}
			}
		}
	}
}

func TestACrowdedAnswerThatItemsShareIsRefusedBesideAValueOfEachItem(t *testing.T) {
	for _, right := range []string{"resource.a", "subject.ph"} {
		for _, op := range []string{"IS SUBSET", "IS NOT SUBSET"} {
			condition := "subject.pg " + op + " " + right
			m := inappLoadWith(t, limitPIPs, []string{inappAllow("s1", "true", condition)})
			for _, mode := range []string{inappCheck, inappBulk} {
				r := inappRequest{claims: inappClaims, answer: crowdedOf(maxLookup, asItIs), items: []Body{
					inappItem(t, "read", `{"id": "1", "k": "same", "a": [0]}`), inappItem(t, "read", `{"id": "2", "k": "same", "a": [0]}`)}}
				got := m.answer(t, mode, r)
				if want := "unknown, sources []"; got.answers[0] != want {
					t.Errorf("%s of %s with %d spellings of one number = %s, want %s", mode, condition, maxLookup, got.answers[0], want)
				}
				r.answer = crowdedOf(maxLookup-1, asItIs)
				want := "allow"
				if op == "IS NOT SUBSET" {
					want = "deny"
				}
				if got := m.answer(t, mode, r); got.answers[0] != want {
					t.Errorf("%s of %s with %d spellings of one number = %s, want %s", mode, condition, maxLookup-1, got.answers[0], want)
				}
			}
		}
	}
}
