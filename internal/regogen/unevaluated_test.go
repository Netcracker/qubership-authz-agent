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

package regogen

import (
	"slices"
	"strings"
	"testing"
)

// The part of the tree that a target or a comparison limits to reading asks for
// the decision for writing. The decision for writing does not reach that part,
// so it does not depend on itself there.
func TestADecisionIsUnevaluatedOnlyWhereItsOperationReachesTheNodeThatAsksForIt(t *testing.T) {
	t.Parallel()
	const reading, write = "operation == 'read'", "subject allowed 'write' on resource"
	asks := func(id, target, condition string) string { return inappRule(id, target, condition, "ALLOW") }
	for _, tc := range []struct {
		name, set string
		want      []string
	}{
		{"every operation", inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDO, asks("r", "true", write))),
			[]string{"operation write"}},
		{"a set for reading", inappSet("s", reading, inappDO, inappPolicy("p", "true", inappDO, asks("r", "true", write))), nil},
		{"a policy for reading", inappSet("s", "true", inappDO, inappPolicy("p", reading, inappDO, asks("r", "true", write))), nil},
		{"a rule for reading", inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDO, asks("r", reading, write))), nil},
		{"a target with two alternatives, one of them for writing", inappSet("s", "true", inappDO,
			inappPolicy("p", reading+" OR operation == 'write'", inappDO, asks("r", "true", write))), []string{"operation write"}},
		{"a target FALSE", inappSet("s", "true", inappDO, inappPolicy("p", "FALSE", inappDO, asks("r", "true", write))), nil},
		{"a condition for reading", inappSet("s", "true", inappDO,
			inappPolicy("p", "true", inappDO, asks("r", "true", reading+" AND "+write))), nil},
		{"a condition for reading, the decision first", inappSet("s", "true", inappDO,
			inappPolicy("p", "true", inappDO, asks("r", "true", write+" AND "+reading))), nil},
		{"a condition beside FALSE", inappSet("s", "true", inappDO,
			inappPolicy("p", "true", inappDO, asks("r", "true", "FALSE AND "+write))), nil},
		{"an alternative after one for reading", inappSet("s", "true", inappDO,
			inappPolicy("p", "true", inappDO, asks("r", "true", reading+" AND "+write+" OR "+write))), []string{"operation write"}},
		{"a rule after one for reading", inappSet("s", "true", inappDO,
			inappPolicy("p", "true", inappDO, asks("r1", reading, write), asks("r2", "true", write))), []string{"operation write"}},
		{"a policy after one for reading", inappSet("s", "true", inappDO, inappPolicy("p1", reading, inappDO, asks("r", "true", write)),
			inappPolicy("p2", "true", inappDO, asks("r", "true", write))), []string{"operation write"}},
		{"a set after one for reading", inappNested(inappSet("s", "true", inappDO),
			inappSet("n1", reading, inappDO, inappPolicy("p", "true", inappDO, asks("r", "true", write))),
			inappSet("n2", "true", inappDO, inappPolicy("p", "true", inappDO, asks("r", "true", write)))), []string{"operation write"}},
		{"an operation with a long name", inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDO,
			asks("r", "true", "subject allowed '"+strings.Repeat("w", 65)+"' on resource"))),
			[]string{"operation " + strings.Repeat("w", 64) + "…"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, err := Generate(specLoad(t, []string{tc.set}, uncalledPIPList), table(t), DefaultOptions())
			if err != nil {
				t.Fatal(err)
			}
			if got := m.UnevaluatedOperations(); !slices.Equal(got, tc.want) {
				t.Errorf("UnevaluatedOperations = %q, want %q", got, tc.want)
			}
			if got, _ := m.ForBody(Body{ResourceType: "doc", Operation: "read"}).ApplicableParts(); !slices.Equal(got, tc.want) {
				t.Errorf("ApplicableParts for reading a doc = %q, want %q", got, tc.want)
			}
		})
	}
}
