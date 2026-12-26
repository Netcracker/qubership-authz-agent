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

package legacyvalue

import (
	"runtime"
	"strings"
	"testing"
)

// Building the record of a list nested 1000 deep allocates a few times the
// size of the document, where joining the text level by level would copy each
// byte once per level.
func TestOf_RecordOfADeepListAllocatesAFewTimesItsSize(t *testing.T) {
	const depth = 1000
	doc := strings.Repeat(`["abc",`, depth) + "1" + strings.Repeat("]", depth)
	v := mustDecode(t, doc)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	Of(v)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	if limit := uint64(20 * len(doc)); allocated > limit {
		t.Errorf("Of(a list nested %d deep) allocates %d bytes, want at most %d, twenty times the %d-byte document", depth, allocated, limit, len(doc))
	}
}
