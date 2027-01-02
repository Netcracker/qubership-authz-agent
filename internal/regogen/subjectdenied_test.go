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

import "testing"

func TestADecisionUnderAFailedTargetIsUnknownWhereverItIsRead(t *testing.T) {
	t.Parallel()
	const write = "resourceType == 'doc' AND operation == 'write'"
	const overG = "subject.g == 'x'"
	const onScope = `{"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"}`
	// permitsWhere is a set that permits only where condition holds, and
	// permitsUnder one that permits only where the target of its policy does.
	permitsWhere := func(id, target, condition string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy(id+"p", "true", condition)})
	}
	permitsUnder := func(target, iterate, policyTarget string) string {
		return railSet("w", target, "DENY_UNLESS_PERMIT", iterate, []string{railPolicy("wp", policyTarget, "")})
	}
	writeUnderG := permitsUnder(write, "", overG)
	onDenied := permitsWhere("r", railReadOnly, "subject denied 'write' on resource")
	besideAllow := func(alg, condition string) string {
		return railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{denyBesideAllow(alg, condition)})
	}
	twoLevels := []string{
		permitsUnder("resourceType == 'doc' AND operation == 'other'", "", overG),
		permitsWhere("w2", write, "subject denied 'other' on resource"),
		permitsWhere("r", railReadOnly, "subject allowed 'write' on resource"),
	}
	answersX, answersY := railSource{"subject.g answers x", "VALUE x", false, ""},
		railSource{"subject.g answers y", "VALUE y", false, ""}
	type answers struct {
		src      railSource
		decision string
	}
	failedXY := func(x, y string) []answers {
		return []answers{{railPIPFailed, "unknown"}, {answersX, x}, {answersY, y}}
	}
	for _, c := range []struct {
		name    string
		sets    []string
		answers []answers
	}{
		{"subject denied in an ALLOW rule", []string{writeUnderG, onDenied}, failedXY("deny", "permit")},
		{"subject allowed in a DENY rule beside an ALLOW rule",
			[]string{writeUnderG, besideAllow("DENY_OVERRIDES", "subject allowed 'write' on resource")}, failedXY("deny", "permit")},
		// ADR-0098 R11 denies the resource for the failed value of a condition,
		// also of a rule that the algorithm overrides
		{"subject denied beside the failed comparison in a DENY rule that an ALLOW rule overrides",
			[]string{writeUnderG, besideAllow("PERMIT_OVERRIDES", overG+" OR subject denied 'write' on resource")},
			failedXY("permit", "permit")},
		{"subject denied below subject allowed", twoLevels, failedXY("deny", "permit")},
		{"a set with an iterate over the permission scope", []string{permitsUnder(write, onScope, overG), onDenied},
			[]answers{{railPIPFailedInDomain, "unknown"}, {railSource{"subject.g answers x, a pass in domain a",
				"VALUE x", false, "a"}, "deny"}, {railSource{"subject.g answers y, a pass in domain a", "VALUE y", false,
				"a"}, "permit"}}},
		{"a target over a PIP that is not declared", []string{permitsUnder(write, "", "subject.nope == 'x'"), onDenied},
			[]answers{{railAnswered, "unknown"}}},
		{"a target over the PIP above a policy that permits for no value",
			[]string{railSet("w", write+" AND "+overG, "DENY_UNLESS_PERMIT", "", []string{railPolicy("wp", "false", "")}),
				onDenied}, []answers{{railPIPFailed, "permit"}, {answersX, "permit"}, {answersY, "permit"}}},
	} {
		for _, a := range c.answers {
			t.Run(c.name+", "+a.src.name, func(t *testing.T) {
				allow, decision, err := railAnswer(t, c.sets, a.src)
				if err != nil {
					t.Fatal(err)
				}
				if want := a.decision == "permit"; allow != want || decision != a.decision {
					t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, want, a.decision)
				}
			})
		}
	}
}
