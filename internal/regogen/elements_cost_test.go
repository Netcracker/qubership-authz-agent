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
	"runtime"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen/spectables"
)

// The element count runs before any part of the record is built, and stops
// once it has counted past the limit, so refusing a list of a million
// strings allocates far less than its record would: under 1 MiB, where the
// record of 10000 short strings already takes over 10 MB.
func TestAValueOverTheElementLimitIsRefusedBeforeItsRecordIsBuilt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []jsonvalue.Value
	}{
		{"a flat list", make([]jsonvalue.Value, 1_000_000)},
		{"a list of two lists", []jsonvalue.Value{make([]jsonvalue.Value, 500_000), make([]jsonvalue.Value, 500_000)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fill := func(l []jsonvalue.Value) {
				for i := range l {
					l[i] = fmt.Sprintf("s%07d", i)
				}
			}
			if len(tc.value) == 2 {
				fill(tc.value[0].([]jsonvalue.Value))
				fill(tc.value[1].([]jsonvalue.Value))
			} else {
				fill(tc.value)
			}
			least := uint64(math.MaxUint64)
			for range 3 {
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				rec := record((&Ref{}).whole(), Resolved{State: spectables.StateValue, Value: tc.value})
				runtime.ReadMemStats(&after)
				if !rec.TooBig || rec.tooBig.over != overElements {
					t.Fatalf("record of %s of a million strings: TooBig = %v, over = %v; want true and %v",
						tc.name, rec.TooBig, rec.tooBig.over, overElements)
				}
				least = min(least, after.TotalAlloc-before.TotalAlloc)
			}
			if least > 1<<20 {
				t.Errorf("refusing %s of a million strings allocated %d bytes, want at most 1 MiB (1048576)",
					tc.name, least)
			}
		})
	}
}
