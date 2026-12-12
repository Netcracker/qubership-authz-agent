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
	"slices"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// Only the membership indexes discard repeated keys. List equality and
// the text of the list still see every value in order, including null.
func TestMembershipKeysPreserveTheListTheyIndex(t *testing.T) {
	const raw = `["Read","1",null,"READ","01","1",1,"Read"]`
	v := resolved(t, "VALUE", raw)
	r := record(&Ref{}, v)
	if got := jsonvalue.Encode(v.Value); got != raw {
		t.Errorf("value = %s, want %s", got, raw)
	}
	if r.Length == nil || *r.Length != 8 || !r.HasNull || r.TextKey == nil ||
		*r.TextKey != "[read, 1, null, read, 01, 1, 1, read]" {
		t.Errorf("list length, null or text changed: %+v", r)
	}
	for _, tc := range []struct {
		name      string
		got, want []string
	}{
		{"match", r.ElementKeys, []string{"read", "1", "N1", "01", "S1"}},
		{"own", r.ElementOwnKeys, []string{"read", "1", "S1", "01", "N1"}},
		{"string", r.ElementStringKeys, []string{"read", "1", "01"}},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s keys = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

// A simplified policy uses folded roles for membership. A module that
// ignores roles needs no keys. The size check still counts each role.
func TestOnlyDistinctRolesReachAMembershipTest(t *testing.T) {
	tree, err := policyir.NewTree([]*policyir.SimplifiedGroup{{
		ID: "s", ResourceType: "doc",
		Policies: []*policyir.SimplifiedPolicy{{ID: "p", Operation: "read", Roles: []string{"user", "a", "b", "c", "d"}}},
	}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, groups := range []bool{false, true} {
		opt := DefaultOptions()
		opt.Groups = groups
		m, err := Generate(tree, table(t), opt)
		if err != nil {
			t.Fatal(err)
		}
		req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Roles: []string{"user", "other", "USER", "user"}}
		in, err := Project(m, req)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(in.FoldedRoles, []string{"user", "other"}) {
			t.Errorf("groups %t: folded roles = %q, want user and other once each", groups, in.FoldedRoles)
		}
		got := in.Value().(ast.Object).Get(strTerm(memberFoldedRoles)).Value
		if _, ok := got.(ast.Set); !ok {
			t.Errorf("groups %t: folded roles in Rego = %T, want set", groups, got)
		}
		if got := evalInput(t, m, in, "allow"); got != true {
			t.Errorf("groups %t: allow = %v, want true", groups, got)
		}
		req.Roles = slices.Repeat([]string{"user"}, maxValueElements+1)
		if _, err = Project(m, req); !errors.Is(err, errTooManyElements) {
			t.Errorf("groups %t: repeated roles error = %v, want too many elements", groups, err)
		}
		in, err = Project(&Module{}, req)
		if err != nil || len(in.FoldedRoles) != 0 {
			t.Errorf("unused roles: projected keys or failed with %v", err)
		}
	}
}
