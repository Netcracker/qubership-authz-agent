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
	"context"
	"math"
	"runtime"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
)

// The operations of one bulk/operations item share its resource, and so do
// the records derived from it, whether the resource is an object or a list:
// the items of 100 operations over a list of 8001 elements allocate at most
// three times what the item of one operation does. The deep scan selects one
// value of each element, so the list stays below maxValueElements.
func TestTheOperationsOfABulkItemShareTheRecordsOfAResourceThatIsAList(t *testing.T) {
	m, pq := bulkAnswerModule(t, "resource..x CONTAINS 'z'", "")
	read, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": [` +
		strings.Repeat(`{"x": "yyyyyyyyyyyyyyyyyyyyyyyy"},`, 8000) + `{"x": "z"}]}`))
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	decide := func(ops int) {
		entry := entriesOf(read)[0]
		for i := range ops - 1 {
			entry.Ops = append(entry.Ops, NewKey([]string{"write", "read"}[i%2]))
		}
		b := serviceBulk(t, m, "")
		items, err := b.prepare([]Entry{entry})
		if err != nil {
			t.Fatalf("prepare: %v", err)
		}
		for i, item := range items {
			in, err := item.Input()
			if err != nil {
				t.Fatalf("Input: %v", err)
			}
			rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Fatalf("Eval: %v", err)
			}
			if got := len(rs) == 1 && rs[0].Expressions[0].Value == true; got != (i%2 == 0) {
				t.Fatalf("allow of %s over the list = %v, want %v", entry.Ops[i].Value(), got, !got)
			}
		}
	}
	one, hundred := allocatedBy(func() { decide(1) }), allocatedBy(func() { decide(100) })
	if hundred > 3*one {
		t.Errorf("100 operations over a list allocated %d KiB, %.1f times the %d KiB of one; want at most 3 times",
			hundred>>10, float64(hundred)/float64(one), one>>10)
	}
}

// allocatedBy returns the bytes act allocates, the least of three runs.
func allocatedBy(act func()) uint64 {
	least := uint64(math.MaxUint64)
	for range 3 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		act()
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	return least
}
