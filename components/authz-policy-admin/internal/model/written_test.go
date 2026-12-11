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

package model

import (
	"reflect"
	"testing"
)

// Each stored document holds one ID more than once with different unknown
// keys x; next holds the ID once, and the test reads which x it took.
func TestCarryUnknownTakesTheStoredOccurrenceThatMatchesBest(t *testing.T) {
	cases := []struct {
		name   string
		stored string
		next   string
		want   string
	}{
		{"a rule in three policies, the middle one kept",
			`[{"policySetId":"s","policies":[` +
				`{"policyId":"p1","rules":[{"ruleId":"x","target":"t","x":"p1"}]},` +
				`{"policyId":"p2","rules":[{"ruleId":"x","target":"t","x":"p2"}]},` +
				`{"policyId":"p3","rules":[{"ruleId":"x","target":"t","x":"p3"}]}]}]`,
			`[{"policySetId":"s","policies":[{"policyId":"p2","rules":[{"ruleId":"x","target":"t"}]}]}]`,
			`"p2"`},
		{"a rule moved under new IDs, told apart by its target",
			`[{"policySetId":"s","policies":[` +
				`{"policyId":"p1","rules":[{"ruleId":"a","target":"ta"},{"ruleId":"x","target":"t1","x":"x1"}]},` +
				`{"policyId":"p2","rules":[{"ruleId":"b","target":"tb"},{"ruleId":"x","target":"t2","x":"x2"}]}]}]`,
			`[{"policySetId":"s9","policies":[{"policyId":"p9","rules":[{"ruleId":"x","target":"t2"}]}]}]`,
			`"x2"`},
		{"a rule with the same members in two policy sets, moved under new IDs",
			`[{"policySetId":"r1","policies":[{"policyId":"p1","rules":[{"ruleId":"x","target":"t","x":"r1"}]}]},` +
				`{"policySetId":"r2","policies":[{"policyId":"p2","rules":[{"ruleId":"x","target":"t","x":"r2"}]}]}]`,
			`[{"policySetId":"s9","policies":[{"policyId":"p9","rules":[{"ruleId":"x","target":"t"}]}]}]`,
			`"r1"`},
		{"a policy in two nested policy sets, the second one kept",
			`[{"policySetId":"s","policySets":[` +
				`{"policySetId":"i1","policies":[{"policyId":"q","target":"t","x":"i1"}]},` +
				`{"policySetId":"i2","policies":[{"policyId":"q","target":"t","x":"i2"}]}]}]`,
			`[{"policySetId":"s","policySets":[{"policySetId":"i2","policies":[{"policyId":"q","target":"t"}]}]}]`,
			`"i2"`},
		{"a nested policy set in two policy sets, the second one kept",
			`[{"policySetId":"s","policySets":[` +
				`{"policySetId":"i1","policySets":[{"policySetId":"x","target":"t","x":"i1"}]},` +
				`{"policySetId":"i2","policySets":[{"policySetId":"x","target":"t","x":"i2"}]}]}]`,
			`[{"policySetId":"s","policySets":[{"policySetId":"i2","policySets":[{"policySetId":"x","target":"t"}]}]}]`,
			`"i2"`},
		{"a policy moved under new IDs, told apart by its target and not by its rules or unknown keys",
			`[{"policySetId":"s1","policies":[{"policyId":"q","target":"ta","x":"a","rules":[{"ruleId":"r1"}]}]},` +
				`{"policySetId":"s2","policies":[{"policyId":"q","target":"tb","x":"b","y":1,"rules":[{"ruleId":"r2"}]}]}]`,
			`[{"policySetId":"s9","policies":[{"policyId":"q","target":"tb","rules":[{"ruleId":"r3"}]}]}]`,
			`"b"`},
		{"a policy set moved under new IDs, told apart by its iterate and not by the unknown keys of it",
			`[{"policySetId":"a","policySets":[{"policySetId":"x","iterate":{"foreach":"f1"},"x":"f1"}]},` +
				`{"policySetId":"b","policySets":[{"policySetId":"x","iterate":{"foreach":"f2","z":1},"x":"f2"}]}]`,
			`[{"policySetId":"c","policySets":[{"policySetId":"x","iterate":{"foreach":"f2"}}]}]`,
			`"f2"`},
		{"a rule moved under new IDs, told apart by its customPredicate and not by the unknown keys of it",
			`[{"policySetId":"s","policies":[` +
				`{"policyId":"p1","rules":[{"ruleId":"x","customPredicate":{"predicate":"a"},"x":"a"}]},` +
				`{"policyId":"p2","rules":[{"ruleId":"x","customPredicate":{"predicate":"b","z":1},"x":"b"}]}]}]`,
			`[{"policySetId":"s9","policies":[{"policyId":"p9","rules":[{"ruleId":"x","customPredicate":{"predicate":"b"}}]}]}]`,
			`"b"`},
		{"a rule moved under new IDs that matches neither by place nor by members: the first",
			`[{"policySetId":"s","policies":[` +
				`{"policyId":"p1","rules":[{"ruleId":"x","target":"t1","x":"x1"}]},` +
				`{"policyId":"p2","rules":[{"ruleId":"x","target":"t2","x":"x2"}]}]}]`,
			`[{"policySetId":"s9","policies":[{"policyId":"p9","rules":[{"ruleId":"x","target":"t3"}]}]}]`,
			`"x1"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			next := sets(t, c.next)
			CarryUnknown(sets(t, c.stored), next)
			var got string
			walk(next, func(o occurrence) {
				switch {
				case o.kind == kindRule && o.id == "x":
					got = string(o.rule.Unknown["x"])
				case o.kind == kindPolicy && o.id == "q":
					got = string(o.policy.Unknown["x"])
				case o.kind == kindSet && o.id == "x":
					got = string(o.set.Unknown["x"])
				}
			})
			if got != c.want {
				t.Errorf("x of the element after CarryUnknown = %s, want %s", got, c.want)
			}
		})
	}
}

const removedRoot = `[{"policySetId":"s","target":"ts","policies":[` +
	`{"policyId":"p","rules":[{"ruleId":"a","effect":"PERMIT"},{"ruleId":"b","effect":"PERMIT"},` +
	`{"ruleId":"c","effect":"PERMIT"}]},{"policyId":"q","rules":[{"ruleId":"d","effect":"PERMIT"}]}],` +
	`"policySets":[{"policySetId":"i","policies":[{"policyId":"r"}]}],"x":1}]`

func TestRemovalOnly(t *testing.T) {
	cases := []struct {
		name string
		next string
		want bool
	}{
		{"the same policy set", removedRoot, true},
		{"no policy set", `[]`, true},
		{"a rule left out", `[{"policySetId":"s","target":"ts","policies":[` +
			`{"policyId":"p","rules":[{"ruleId":"a","effect":"PERMIT"},{"ruleId":"c","effect":"PERMIT"}]}]}]`, true},
		{"different unknown keys only", `[{"policySetId":"s","target":"ts","y":2}]`, true},
		{"two rules swapped", `[{"policySetId":"s","target":"ts","policies":[` +
			`{"policyId":"p","rules":[{"ruleId":"a","effect":"PERMIT"},{"ruleId":"c","effect":"PERMIT"},` +
			`{"ruleId":"b","effect":"PERMIT"}]}]}]`, false},
		{"a rule added", `[{"policySetId":"s","target":"ts","policies":[` +
			`{"policyId":"p","rules":[{"ruleId":"a","effect":"PERMIT"},{"ruleId":"e","effect":"PERMIT"}]}]}]`, false},
		{"a rule whose effect changed", `[{"policySetId":"s","target":"ts","policies":[` +
			`{"policyId":"p","rules":[{"ruleId":"a","effect":"DENY"}]}]}]`, false},
		{"a policy set whose target changed", `[{"policySetId":"s","target":"other"}]`, false},
		{"a policy moved into the nested policy set", `[{"policySetId":"s","target":"ts",` +
			`"policySets":[{"policySetId":"i","policies":[{"policyId":"q","rules":[{"ruleId":"d","effect":"PERMIT"}]}]}]}]`,
			false},
		{"a nested policy set taken to the top level", `[{"policySetId":"i","policies":[{"policyId":"r"}]}]`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := RemovalOnly(sets(t, removedRoot), sets(t, c.next)); got != c.want {
				t.Errorf("RemovalOnly(%s, %s) = %t, want %t", removedRoot, c.next, got, c.want)
			}
		})
	}
	t.Run("multiple removed sets including duplicate IDs match by ID", func(t *testing.T) {
		removed := sets(t, `[{"policySetId":"s1","target":"t1"},{"policySetId":"s2","target":"t2a"},{"policySetId":"s2","target":"t2b"}]`)
		if !RemovalOnly(removed, sets(t, `[{"policySetId":"s2","target":"t2b"}]`)) {
			t.Errorf("RemovalOnly with duplicate removed IDs = false, want true")
		}
		if RemovalOnly(removed, sets(t, `[{"policySetId":"s3","target":"t3"}]`)) {
			t.Errorf("RemovalOnly with unknown ID s3 = true, want false")
		}
	})
}

func TestStoredDuplicatesNamesEachIDAKeptElementOfItsKindHolds(t *testing.T) {
	kept := sets(t, `[{"policySetId":"k1","policies":[{"policyId":"kp","rules":[{"ruleId":"x"}]}]},`+
		`{"policySetId":"k2","policySets":[{"policySetId":"n"}]}]`)
	kept = append(kept, sets(t, `[{"policySetId":"k3","policySets":[{"policySetId":"m","policies":[{"policyId":"pp"}]}]}]`)...)
	written := sets(t, `[{"policySetId":"w","policies":[{"policyId":"x","rules":[{"ruleId":"x"},{"ruleId":"y"}]},`+
		`{"policyId":"pp"}],"policySets":[{"policySetId":"n"}]}]`)
	want := []Error{
		{DuplicateElement, "x", -1, "a rule with this id is stored in the policy set k1"},
		{DuplicateElement, "pp", -1, "a policy with this id is stored in the policy set k3"},
		{DuplicateElement, "n", -1, "a policy set with this id is stored in the policy set k2"},
	}
	if got := StoredDuplicates(written, kept); !reflect.DeepEqual(got, want) {
		t.Errorf("StoredDuplicates =\n%+v\nwant\n%+v", got, want)
	}
}

// Canonical gives two numbers that differ only past the precision of a
// float64 two forms, and refuses a text that is not JSON.
func TestCanonical(t *testing.T) {
	a, errA := Canonical([]byte(`{"b":12345678901234567891, "a":1}`))
	b, errB := Canonical([]byte(`{"a":1,"b":12345678901234567892}`))
	if errA != nil || errB != nil || string(a) != `{"a":1,"b":12345678901234567891}` ||
		string(b) != `{"a":1,"b":12345678901234567892}` {
		t.Errorf("Canonical = %s, %v and %s, %v, want each number with all its digits, members sorted", a, errA, b, errB)
	}
	if got, err := Canonical([]byte(`{"a":`)); err == nil {
		t.Errorf("Canonical of a cut text = %s, want an error", got)
	}
}

func TestRemovalOnlyPIPs(t *testing.T) {
	removed := map[string]string{
		"subject.a": `{"name":"subject.a","pipType":"TOKEN","claim":"a"}`,
		"subject.b": `{"name":"subject.b","pipType":"TOKEN","claim":"b"}`,
	}
	cases := []struct {
		name      string
		next      []PIP
		canonical [][]byte
		want      bool
	}{
		{"empty slice clears domain", nil, nil, true},
		{"subset with identical canonical bytes",
			[]PIP{{Name: "subject.a"}},
			[][]byte{[]byte(removed["subject.a"])},
			true},
		{"all elements unchanged",
			[]PIP{{Name: "subject.a"}, {Name: "subject.b"}},
			[][]byte{[]byte(removed["subject.a"]), []byte(removed["subject.b"])},
			true},
		{"changed canonical bytes",
			[]PIP{{Name: "subject.a"}},
			[][]byte{[]byte(`{"name":"subject.a","pipType":"TOKEN","claim":"other"}`)},
			false},
		{"added PIP not in removed",
			[]PIP{{Name: "subject.c"}},
			[][]byte{[]byte(`{"name":"subject.c","pipType":"TOKEN","claim":"c"}`)},
			false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := RemovalOnlyPIPs(removed, c.next, c.canonical); got != c.want {
				t.Errorf("RemovalOnlyPIPs(%s) = %t, want %t", c.name, got, c.want)
			}
		})
	}
}

func TestCountPolicySetElements(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want int
	}{
		{"one empty policy set", `[{"policySetId":"s1"}]`, 1},
		{"nested sets policies and rules", removedRoot, 9},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := sets(t, c.raw)
			if got := CountPolicySetElements(&s[0]); got != c.want {
				t.Errorf("CountPolicySetElements(%s) = %d, want %d", c.name, got, c.want)
			}
		})
	}
}
