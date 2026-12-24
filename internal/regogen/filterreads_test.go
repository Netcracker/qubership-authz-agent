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
	"strings"
	"testing"
)

// A comparison with the scope outside an iterate is false in a target, so
// beside a type that matches it leaves the request as the type alone does.
// resource.b is a list the agent refuses, and subject.bad a source that fails.
func TestAComparisonWithTheScopeInATargetPreparesNothing(t *testing.T) {
	const scope = "subject.permissionScope.k"
	long := `["` + strings.Repeat(`0", "`, 10000) + `0"]`
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"id": "i", "a": "x", "b": `+long+`}`),
		inappItem(t, "read", `{"id": "j", "a": "y", "b": "y"}`)}}
	places := []struct {
		name  string
		build func(target string) string
	}{
		{"a set", func(target string) string {
			return inappSet("s1", target, inappDO, inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW")))
		}},
		{"a policy", func(target string) string {
			return inappSet("s1", "true", inappDO, inappPolicy("p1", target, inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW")))
		}},
		{"a rule", func(target string) string {
			return inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappDUP, inappRule("r1", target, "resource.a == 'x'", "ALLOW")))
		}},
	}
	for _, place := range places {
		alone := inappLoad(t, []string{place.build(inappDoc)})
		for _, comparison := range []string{scope + " CONTAINS resource.b", "resource.b IN " + scope, scope + " == subject.bad",
			"subject.bad IS SUBSET " + scope, scope + " IS SUBSET resource.b"} {
			for _, target := range []string{comparison + " OR " + inappDoc, inappDoc + " OR " + comparison} {
				m := inappLoad(t, []string{place.build(target)})
				for _, mode := range inappModes {
					want, got := alone.answer(t, mode, r), m.answer(t, mode, r)
					for what, change := range inappDiffer(want, got) {
						t.Errorf("%s of target %s, %s: %s: %s", place.name, target, mode, what, change)
					}
				}
			}
		}
		// the comparison of an operand that a request does read refuses it
		read := inappLoad(t, []string{place.build("resource.b CONTAINS 'x' OR " + inappDoc)})
		for _, mode := range []string{inappCheck, inappBulk} {
			if got := read.answer(t, mode, r).answers[0]; !strings.HasPrefix(got, "error: ") {
				t.Errorf("%s of a target that reads resource.b, %s: %s, want an error", place.name, mode, got)
			}
		}
	}
}
