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
	"strings"
	"testing"
)

// The condition language has no number on the right of MATCH, and no list of
// numbers beside == or <.
func TestANumberLiteralLoadsUnderEachOperatorHoweverItIsWritten(t *testing.T) {
	literals := []string{"0", "00", "05", "0.5", "00.5", "001.10", "-0.5", "-5", "1" + strings.Repeat("0", 400), "'05'"}
	lists := []string{"05, 06", "001.1, 02", "'05', '06'"}
	var conditions []string
	for _, literal := range literals {
		conditions = append(conditions, literal+" MATCH 0*", literal+" NOT MATCH 0*")
		for _, op := range []string{"IS SUBSET", "IS NOT SUBSET", "CONTAINS ANY", "NOT CONTAINS ANY", "CONTAINS", "NOT CONTAINS",
			"==", "!=", "IN", "NOT IN", "<", "<=", ">", ">="} {
			conditions = append(conditions, "resource.a "+op+" "+literal, literal+" "+op+" resource.a")
		}
	}
	for _, list := range lists {
		for _, op := range []string{"IS SUBSET", "IS NOT SUBSET", "CONTAINS ANY", "NOT CONTAINS ANY", "IN", "NOT IN"} {
			conditions = append(conditions, "resource.a "+op+" "+list)
		}
	}
	for _, c := range conditions {
		if got := loadUnchecked(t, New(Config{}, tab(t), quiet{}), "", set("a", c)).RejectedTenants; len(got) != 0 {
			t.Errorf("tenants rejected for the condition %.60s = %.300v, want none", c, got)
		}
	}
}

func TestANumberLiteralWithLeadingZerosIsComparedByItsValue(t *testing.T) {
	for _, tc := range []struct {
		condition, a string
		want         bool
	}{
		{"resource.a IS SUBSET 05", `[5]`, true},
		{"resource.a IS SUBSET 05", `[50]`, false},
		{"resource.a IS SUBSET 05", `["005"]`, true},
		{"resource.a IS SUBSET '05'", `["05"]`, true},
		{"resource.a IS SUBSET '05'", `["5"]`, false},
		{"05 IS SUBSET resource.a", `[4, 5]`, true},
		{"resource.a IS NOT SUBSET 05", `[5]`, false},
		{"resource.a CONTAINS ANY 05, 06", `[6]`, true},
		{"resource.a CONTAINS ANY 05, 06", `[7]`, false},
		{"resource.a IS SUBSET 001.1, 02", `[2, 1.1]`, true},
		{"resource.a CONTAINS 00", `[0]`, true},
		{"resource.a CONTAINS 00.5", `[0.5]`, true},
		{"resource.a CONTAINS 00.5", `[5]`, false},
	} {
		t.Run(tc.condition+" of "+tc.a, func(t *testing.T) {
			src := &bulkSources{}
			r := bulkRegistry(t, src, 1, "", set("a", tc.condition))
			got := decideResources(t, r, src, checkAlone(t, bulkElement{`"doc"`, `"read"`, `{"a":` + tc.a + `}`}))
			if allowed := got.results[0].Allowed; allowed != tc.want {
				t.Errorf("Allowed = %t, want %t", allowed, tc.want)
			}
		})
	}
}
