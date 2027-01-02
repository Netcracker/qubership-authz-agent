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
	"math"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
)

func TestEntResolve_TimeGrowsLinearlyWithTheIDsOfTheAnswer(t *testing.T) {
	ids := func(n int, each string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf(each, i)
		}
		return strings.Join(parts, ",")
	}
	for _, tc := range []struct {
		name string
		body func(n int) string
	}{
		{"distinct ids under one reference", func(n int) string {
			return `{"entitlements": [{"resourceType": "doc", "references": [{"name": "owner", "resources": [` +
				ids(n, `{"resourceId": "r%d"}`) + `]}]}]}`
		}},
		{"one distinct id in each entitlement", func(n int) string {
			return `{"entitlements": [` + ids(n, `{"resourceType": "doc", "references": [{"name": "owner", "resources": [{"resourceId": %d}]}]}`) + `]}`
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			took := func(n int) time.Duration {
				resp := entAnswer(200, tc.body(n))
				best := time.Duration(math.MaxInt64)
				for range 3 {
					start := time.Now()
					got := entResolve(rego.BuiltinContext{}, resp, "doc", []string{"owner"})
					best = min(best, time.Since(start))
					if l, _ := got.Value.([]jsonvalue.Value); got.State != "VALUE" || len(l) != n {
						t.Fatalf("entResolve over %d ids = %s with %d ids, want VALUE with %d", n, got.State, len(l), n)
					}
				}
				return best
			}
			small, large := took(maxValueElements/4), took(maxValueElements)
			if large > 8*small {
				t.Errorf("entResolve over %d ids took %v, %.1f times the %v of %d; want at most 8 times, as 4 times the ids take about 4 times as long",
					maxValueElements, large, float64(large)/float64(small), small, maxValueElements/4)
			}
		})
	}
}
