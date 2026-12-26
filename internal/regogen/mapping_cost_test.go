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
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// 1200 permissions are the most a subject holds. Twenty roles that each grant
// them all list 24000 grants for the same 1200 values.
func TestSubjectPermissionsAllocatesNoKeyForARepeatedGrant(t *testing.T) {
	perms := make([]string, 1200)
	for i := range perms {
		perms[i] = fmt.Sprintf(`"PERMISSION_%d"`, i)
	}
	read := func(n int) func() {
		roles := make([]jsonvalue.Value, n)
		rows := make([]string, n)
		for i := range rows {
			roles[i] = fmt.Sprintf("r%d", i)
			rows[i] = fmt.Sprintf(`"r%d": [%s]`, i, strings.Join(perms, ","))
		}
		pip := &policyir.PIP{Name: "subject.map", Type: policyir.PIPMapping,
			CustomMapping: `{"subject.name": {` + strings.Join(rows, ",") + `}}`}
		m := &Module{mappings: []*policyir.PIP{pip}, mapIx: newMappingIndex([]*policyir.PIP{pip})}
		req := &Request{Values: map[string]Resolved{
			specKey("subj", "name"): {State: spectables.StateValue, Value: roles}}}
		return func() {
			if got, _ := m.permissions(req).Value.([]jsonvalue.Value); len(got) != len(perms) {
				t.Fatalf("subject.permissions of %d roles holds %d values, want %d", n, len(got), len(perms))
			}
		}
	}
	one, twenty := measure(read(1), 3, false), measure(read(20), 3, false)
	if twenty.bytes > 2*one.bytes {
		t.Errorf("20 roles of the same permissions allocate %d bytes and one role %d, want at most twice as many",
			twenty.bytes, one.bytes)
	}
}
