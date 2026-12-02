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

//go:build unix && complexity

package regogen

import (
	"fmt"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// The bytes and the time subject.permissions takes per request grow linearly
// when the mapping table and the subject's roles grow together: the table
// is indexed once per module, so a request looks each role up rather than
// comparing it with every key of the table. Half the roles are in the table.
func TestPermissionsCostIsLinearInTheTableAndTheRoles(t *testing.T) {
	checkGrowth(t, 4096, 3, requestBudget, true, func(n int) func() {
		tbl := make([]string, n)
		for i := range tbl {
			tbl[i] = fmt.Sprintf(`"role-%d": ["perm-%d"]`, i, i)
		}
		m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissions CONTAINS 'p1'",
			mapping(`{"subject.roles": {`+strings.Join(tbl, ",")+`}}`, `null`)), table(t), DefaultOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		rs := make([]string, n)
		for i := range rs {
			rs[i] = fmt.Sprintf(`"ROLE-%d"`, i+n/2)
		}
		claims := mustDecode(t, roles("["+strings.Join(rs, ",")+"]")).(*jsonvalue.Object)
		// the first request builds the index, which the module keeps
		m.permissions(&Request{})
		return func() {
			req := Request{Claims: claims}
			SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
			if v := m.permissions(&req); n > 1 && v.State != "VALUE" {
				t.Fatalf("permissions at size %d = %+v, want VALUE", n, v)
			}
		}
	})
}

// The bytes and the time subject.permissions takes per request grow linearly
// when the MAPPING PIPs and the subject's roles grow together: a request
// reads and folds the roles once, not once per table, and a role the subject
// holds many times finds its tables once. Each table grants one permission,
// to a role of its own or, with shared set, to the one role every copy the
// subject holds folds to.
func TestPermissionsCostIsLinearInTheTablesAndTheRoles(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) { checkTablesGrowth(t, shared) })
	}
}

func checkTablesGrowth(t *testing.T, shared bool) {
	role := func(i int) int {
		if shared {
			return 0
		}
		return i
	}
	checkGrowth(t, 2048, 3, requestBudget, true, func(n int) func() {
		pips := make([]string, n)
		for i := range pips {
			pips[i] = fmt.Sprintf(`{"name": "subject.m%d", "pipType": "MAPPING",
				"customMapping": {"subject.roles": {"role-%d": ["perm-%d"]}}, "productMapping": null}`, i, role(i), i)
		}
		m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissions CONTAINS 'p1'",
			strings.Join(pips, ",")), table(t), DefaultOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		rs := make([]string, n)
		for i := range rs {
			rs[i] = fmt.Sprintf(`"ROLE-%d"`, role(i))
		}
		claims := mustDecode(t, roles("["+strings.Join(rs, ",")+"]")).(*jsonvalue.Object)
		// the first request builds the index, which the module keeps
		m.permissions(&Request{})
		return func() {
			req := Request{Claims: claims}
			SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
			if v := m.permissions(&req); v.State != "VALUE" || len(v.Value.([]jsonvalue.Value)) != n {
				t.Fatalf("permissions at size %d = %+v, want %d permissions", n, v, n)
			}
		}
	})
}
