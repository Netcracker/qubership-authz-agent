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
