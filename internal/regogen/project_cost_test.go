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
	"testing"
)

// A deep without texts, such as a string that is not a number, adds no group
// of its own to an index: a list of 1024 such strings costs the index its
// map and nothing per element.
func TestADeepWithoutTextsAddsNoGroup(t *testing.T) {
	ds := make([]deep, 1024)
	for i := range ds {
		ds[i] = deepOf(fmt.Sprintf("x%d", i), inputNumberValue)
	}
	allocs := testing.AllocsPerRun(5, func() {
		ix := deepIndex{}
		for _, d := range ds {
			ix.add(d)
		}
	})
	if perDeep := allocs / float64(len(ds)); perDeep > 1 {
		t.Errorf("allocations per deep without texts = %.2f, want at most 1", perDeep)
	}
}
