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

	"github.com/open-policy-agent/opa/v1/rego"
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

// One check whose shared list sits on the left of IS SUBSET or == builds the
// idIndex of that list, and one whose shared list sits on the right builds
// its deepIndex. An element without numeric strings costs either index about
// the same, so a list of 1200 such strings from a GENERAL PIP allocates at
// most twice as many bytes on the left as on the right.
func TestTheIdIndexOfAListCostsAboutItsDeepIndex(t *testing.T) {
	const n = 1200
	for _, tc := range []struct{ left, right, elem, item string }{
		{"subject.g IS SUBSET resource.a", "resource.a IS SUBSET subject.g", `"s%d"`, `["s1", "x"]`},
		{"subject.g == resource.a", "resource.a == subject.g", `["s%d"]`, `[["s1"], ["x"]]`},
	} {
		t.Run(tc.left, func(t *testing.T) {
			elems := make([]string, n)
			for i := range elems {
				elems[i] = fmt.Sprintf(tc.elem, i)
			}
			shared := Request{Values: map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", "["+strings.Join(elems, ",")+"]")}}
			body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"a": ` + tc.item + `}}`))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			bytes := map[string]uint64{}
			for _, cond := range []string{tc.left, tc.right} {
				m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, generalPIPs), table(t), agentOptions())
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				pq, _ := prepareModule(t, m)
				check := func() {
					bulk, err := NewBulk(m, shared)
					if err != nil {
						t.Fatalf("NewBulk: %v", err)
					}
					in := bulkItem(t, bulk, body)
					if _, err := pq.Eval(in.Context(replayContext(t, in)), rego.EvalParsedInput(in.Value())); err != nil {
						t.Fatalf("Eval: %v", err)
					}
				}
				check()
				bytes[cond] = measure(check, 3, false).bytes
			}
			if l, r := bytes[tc.left], bytes[tc.right]; l > 2*r {
				t.Errorf("one check of %s allocates %d bytes, %s %d: %.2f times, want at most 2",
					tc.left, l, tc.right, r, float64(l)/float64(r))
			} else {
				t.Logf("%s: %d bytes, %s: %d bytes", tc.left, l, tc.right, r)
			}
		})
	}
}
