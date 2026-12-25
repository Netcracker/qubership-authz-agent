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
	"encoding/json"
	"reflect"
	"strings"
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
	t.Run("status deactivation and re-activation under ADR-0112 R17", func(t *testing.T) {
		active := sets(t, `[{"policySetId":"s","status":"ACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"ACTIVE","target":"tn"}]}]`)
		inactive := sets(t, `[{"policySetId":"s","status":"INACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"INACTIVE","target":"tn"}]}]`)
		cases := []struct {
			name    string
			removed []PolicySet
			next    string
			want    bool
		}{
			{"ACTIVE to INACTIVE", active, `[{"policySetId":"s","status":"INACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"ACTIVE","target":"tn"}]}]`, true},
			{"ACTIVE to DRAFT", active, `[{"policySetId":"s","status":"DRAFT","target":"ts","policySets":[{"policySetId":"n","status":"ACTIVE","target":"tn"}]}]`, true},
			{"ACTIVE to ARCHIVED", active, `[{"policySetId":"s","status":"ARCHIVED","target":"ts","policySets":[{"policySetId":"n","status":"ACTIVE","target":"tn"}]}]`, true},
			{"INACTIVE to ARCHIVED", inactive, `[{"policySetId":"s","status":"ARCHIVED","target":"ts","policySets":[{"policySetId":"n","status":"INACTIVE","target":"tn"}]}]`, true},
			{"nested set ACTIVE to INACTIVE is refused by R17", active, `[{"policySetId":"s","status":"ACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"INACTIVE","target":"tn"}]}]`, false},
			{"ACTIVE to INACTIVE with child removed", active, `[{"policySetId":"s","status":"INACTIVE","target":"ts"}]`, true},
			{"INACTIVE to ACTIVE is refused by R17", inactive, `[{"policySetId":"s","status":"ACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"INACTIVE","target":"tn"}]}]`, false},
			{"nested INACTIVE to ACTIVE is refused by R17", inactive, `[{"policySetId":"s","status":"INACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"ACTIVE","target":"tn"}]}]`, false},
			{"ACTIVE to INACTIVE with target changed is refused", active, `[{"policySetId":"s","status":"INACTIVE","target":"other"}]`, false},
			{"same root repeated twice in next is refused", active, `[{"policySetId":"s","status":"ACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"ACTIVE","target":"tn"}]},{"policySetId":"s","status":"ACTIVE","target":"ts","policySets":[{"policySetId":"n","status":"ACTIVE","target":"tn"}]}]`, false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				if got := RemovalOnly(c.removed, sets(t, c.next)); got != c.want {
					t.Errorf("RemovalOnly(%s) = %t, want %t", c.name, got, c.want)
				}
			})
		}
	})
}

func TestCheckImportDuplicates(t *testing.T) {
	t.Run("accepts unique IDs and shared UUID across distinct kinds", func(t *testing.T) {
		incoming := sets(t, `[{"policySetId":"u1","policies":[{"policyId":"u1","rules":[{"ruleId":"u1"}]}]}]`)
		unchanged := sets(t, `[{"policySetId":"k1","policies":[{"policyId":"kp1","rules":[{"ruleId":"kr1"}]}]}]`)
		if got := CheckImportDuplicates(incoming, incoming, unchanged); len(got) != 0 {
			t.Errorf("CheckImportDuplicates = %+v, want none", got)
		}
	})
	t.Run("catches duplicate inside unchangedIncoming root (Clause 1)", func(t *testing.T) {
		a := sets(t, `[{"policySetId":"a","policies":[{"policyId":"pa","rules":[{"ruleId":"ra"}]}]}]`)
		b := sets(t, `[{"policySetId":"b","policies":[{"policyId":"pb","rules":[{"ruleId":"rdup"},{"ruleId":"rdup"}]}]}]`)
		incoming := append(append([]PolicySet{}, a...), b...)
		got := CheckImportDuplicates(incoming, a, b)
		want := []Error{{DuplicateElement, "rdup", -1, "a rule with this id appears more than once in the request body (first in policy set b)"}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CheckImportDuplicates = %+v, want %+v", got, want)
		}
	})
	t.Run("catches shared ID across two unchangedIncoming roots (Clause 1)", func(t *testing.T) {
		a := sets(t, `[{"policySetId":"a"}]`)
		b1 := sets(t, `[{"policySetId":"b1","policies":[{"policyId":"p1","rules":[{"ruleId":"rdup"}]}]}]`)
		b2 := sets(t, `[{"policySetId":"b2","policies":[{"policyId":"p2","rules":[{"ruleId":"rdup"}]}]}]`)
		incoming := append(append(append([]PolicySet{}, a...), b1...), b2...)
		unchanged := append(append([]PolicySet{}, b1...), b2...)
		got := CheckImportDuplicates(incoming, a, unchanged)
		want := []Error{{DuplicateElement, "rdup", -1, "a rule with this id appears more than once in the request body (first in policy set b1)"}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CheckImportDuplicates = %+v, want %+v", got, want)
		}
	})
	t.Run("does not refuse unchangedIncoming colliding with untouched keptUnchanged outside body", func(t *testing.T) {
		a := sets(t, `[{"policySetId":"a"}]`)
		b := sets(t, `[{"policySetId":"b","policies":[{"policyId":"pb","rules":[{"ruleId":"rdup"}]}]}]`)
		k := sets(t, `[{"policySetId":"k","policies":[{"policyId":"pk","rules":[{"ruleId":"rdup"}]}]}]`)
		incoming := append(append([]PolicySet{}, a...), b...)
		unchanged := append(append([]PolicySet{}, k...), b...)
		if got := CheckImportDuplicates(incoming, a, unchanged); len(got) != 0 {
			t.Errorf("CheckImportDuplicates = %+v, want none", got)
		}
	})
	t.Run("catches written modifiedParent colliding with unchangedIncoming and pairs without double reporting", func(t *testing.T) {
		c := sets(t, `[{"policySetId":"c"}]`)
		u := sets(t, `[{"policySetId":"u","policies":[{"policyId":"pu","rules":[{"ruleId":"r-u"}]}]}]`)
		p1 := sets(t, `[{"policySetId":"p1","policies":[{"policyId":"pp1","rules":[{"ruleId":"r-u"},{"ruleId":"r-pair"}]}]}]`)
		p2 := sets(t, `[{"policySetId":"p2","policies":[{"policyId":"pp2","rules":[{"ruleId":"r-pair"}]}]}]`)
		incoming := append(append([]PolicySet{}, c...), u...)
		written := append(append(append([]PolicySet{}, c...), p1...), p2...)
		got := CheckImportDuplicates(incoming, written, u)
		want := []Error{
			{DuplicateElement, "r-u", -1, "a rule with this id is stored in the policy set u"},
			{DuplicateElement, "r-pair", -1, "a rule with this id appears more than once in the written policy sets (first in policy set p1)"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CheckImportDuplicates =\n%+v\nwant\n%+v", got, want)
		}
	})
	t.Run("duplicate top-level policySetId in incoming reported once", func(t *testing.T) {
		dup := sets(t, `[{"policySetId":"s"},{"policySetId":"s"},{"policySetId":"s"}]`)
		got := CheckImportDuplicates(dup, dup, nil)
		want := []Error{{DuplicateElement, "s", -1, "a policy set with this id appears more than once in the request body (first in policy set s)"}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CheckImportDuplicates = %+v, want %+v", got, want)
		}
	})
	t.Run("duplicate written-vs-written and written-vs-unchanged reported once even when repeated three times", func(t *testing.T) {
		w1 := sets(t, `[{"policySetId":"w1","policies":[{"policyId":"p1","rules":[{"ruleId":"r-w"},{"ruleId":"r-u"}]}]}]`)
		w2 := sets(t, `[{"policySetId":"w2","policies":[{"policyId":"p2","rules":[{"ruleId":"r-w"},{"ruleId":"r-u"}]}]}]`)
		w3 := sets(t, `[{"policySetId":"w3","policies":[{"policyId":"p3","rules":[{"ruleId":"r-w"}]}]}]`)
		u := sets(t, `[{"policySetId":"u","policies":[{"policyId":"pu","rules":[{"ruleId":"r-u"}]}]}]`)
		written := append(append(append([]PolicySet{}, w1...), w2...), w3...)
		got := CheckImportDuplicates(nil, written, u)
		want := []Error{
			{DuplicateElement, "r-u", -1, "a rule with this id is stored in the policy set u"},
			{DuplicateElement, "r-w", -1, "a rule with this id appears more than once in the written policy sets (first in policy set w1)"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CheckImportDuplicates(3x) =\n%+v\nwant\n%+v", got, want)
		}
	})
}

func TestRemovalOnly_DuplicateStoredIDsAndCarryUnknownStatusMatch(t *testing.T) {
	// Two stored roots share PolicySetID; only the second matches incoming.
	stored := sets(t, `[
		{"policySetId":"s1","name":"Other","status":"ACTIVE"},
		{"policySetId":"s1","name":"Keep","status":"ACTIVE"}
	]`)
	next := sets(t, `[{"policySetId":"s1","name":"Keep","status":"INACTIVE"}]`)
	if !RemovalOnly(stored, next) {
		t.Errorf("RemovalOnly(second matching stored root) = false, want true")
	}
	// Two identical stored roots with two matching next roots consume distinct indices.
	if RemovalOnly(stored, sets(t, `[{"policySetId":"s1","name":"Keep","status":"INACTIVE"},{"policySetId":"s1","name":"Keep","status":"INACTIVE"}]`)) {
		t.Errorf("RemovalOnly(two next matching only one stored) = true, want false")
	}
	// Status reactivation INACTIVE -> ACTIVE is not removal-only.
	if RemovalOnly(sets(t, `[{"policySetId":"s1","status":"INACTIVE"}]`), sets(t, `[{"policySetId":"s1","status":"ACTIVE"}]`)) {
		t.Errorf("RemovalOnly(INACTIVE -> ACTIVE) = true, want false")
	}
	// CarryUnknown distinguishes stored nested sets with the same policySetId
	// under different ancestors by their own known fields including status.
	src := sets(t, `[
		{"policySetId":"p1","policySets":[{"policySetId":"s1","status":"ACTIVE","extra":"from-active"}]},
		{"policySetId":"p2","policySets":[{"policySetId":"s1","status":"INACTIVE","extra":"from-inactive"}]}
	]`)
	dst := sets(t, `[{"policySetId":"s1","status":"INACTIVE"}]`)
	CarryUnknown(src, dst)
	if string(dst[0].Unknown["extra"]) != `"from-inactive"` {
		t.Errorf("CarryUnknown(status match) = %s, want \"from-inactive\"", dst[0].Unknown["extra"])
	}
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

func TestCarryUnknownForRemoval_PreservesDistinctDuplicateMetadataAndNestedUnknown(t *testing.T) {
	stored := sets(t, `[{
		"policySetId":"AAAAAAAA-0000-0000-0000-000000000001",
		"status":"ACTIVE",
		"setMeta":"s",
		"iterate":{"foreach":"f","iterMeta":"it"},
		"policies":[{
			"policyId":"PPPPPPPP-0000-0000-0000-000000000001",
			"polMeta":"p",
			"rules":[
				{"ruleId":"RRRRRRRR-0000-0000-0000-000000000001","target":"t1","effect":"ALLOW","rMeta":"first","customPredicate":{"predicate":"cp","cpMeta":"cp1"}},
				{"ruleId":"RRRRRRRR-0000-0000-0000-000000000002","target":"t-drop","effect":"ALLOW","rMeta":"dropped"},
				{"ruleId":"RRRRRRRR-0000-0000-0000-000000000001","target":"t2","effect":"ALLOW","rMeta":"second","customPredicate":{"predicate":"cp","cpMeta":"cp2"}}
			]
		}]
	}]`)
	next := sets(t, `[{
		"policySetId":"aaaaaaaa-0000-0000-0000-000000000001",
		"status":"INACTIVE",
		"iterate":{"foreach":"f"},
		"policies":[{
			"policyId":"pppppppp-0000-0000-0000-000000000001",
			"rules":[
				{"ruleId":"rrrrrrrr-0000-0000-0000-000000000001","target":"t1","effect":"ALLOW","customPredicate":{"predicate":"cp"}},
				{"ruleId":"rrrrrrrr-0000-0000-0000-000000000001","target":"t2","effect":"ALLOW","customPredicate":{"predicate":"cp"}}
			]
		}]
	}]`)

	if ok := CarryUnknownForRemoval(stored, next); !ok {
		t.Fatalf("CarryUnknownForRemoval() = false, want true")
	}
	if got := string(next[0].Unknown["setMeta"]); got != `"s"` {
		t.Errorf("set Unknown[setMeta] = %s, want \"s\"", got)
	}
	if got := string(next[0].Iterate.Unknown["iterMeta"]); got != `"it"` {
		t.Errorf("iterate Unknown[iterMeta] = %s, want \"it\"", got)
	}
	if got := string(next[0].Policies[0].Unknown["polMeta"]); got != `"p"` {
		t.Errorf("policy Unknown[polMeta] = %s, want \"p\"", got)
	}
	r0 := next[0].Policies[0].Rules[0]
	r1 := next[0].Policies[0].Rules[1]
	if got := string(r0.Unknown["rMeta"]); got != `"first"` {
		t.Errorf("rule 0 Unknown[rMeta] = %s, want \"first\"", got)
	}
	if got := string(r0.CustomPredicate.Unknown["cpMeta"]); got != `"cp1"` {
		t.Errorf("rule 0 customPredicate Unknown[cpMeta] = %s, want \"cp1\"", got)
	}
	if got := string(r1.Unknown["rMeta"]); got != `"second"` {
		t.Errorf("rule 1 Unknown[rMeta] = %s, want \"second\"", got)
	}
	if got := string(r1.CustomPredicate.Unknown["cpMeta"]); got != `"cp2"` {
		t.Errorf("rule 1 customPredicate Unknown[cpMeta] = %s, want \"cp2\"", got)
	}

	// Non-removal edit returns false without mutating next.
	edited := sets(t, `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","status":"ACTIVE","name":"changed"}]`)
	if ok := CarryUnknownForRemoval(stored, edited); ok {
		t.Errorf("CarryUnknownForRemoval(edited) = true, want false")
	}
	if edited[0].Unknown != nil {
		t.Errorf("edited[0].Unknown = %v, want nil (must not mutate on false)", edited[0].Unknown)
	}
}

func TestDuplicatesAndRemovalOnly_CaseInsensitiveUUIDsAndMemoizedCost(t *testing.T) {
	kept := sets(t, `[{"policySetId":"AAAAAAAA-0000-0000-0000-000000000001","policies":[{"policyId":"PPPPPPPP-0000-0000-0000-000000000001","rules":[{"ruleId":"RRRRRRRR-0000-0000-0000-000000000001","effect":"ALLOW"}]}]}]`)
	written := sets(t, `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000002","policies":[{"policyId":"pppppppp-0000-0000-0000-000000000002","rules":[{"ruleId":"rrrrrrrr-0000-0000-0000-000000000001","effect":"ALLOW"}]}]}]`)
	if errs := StoredDuplicates(written, kept); len(errs) != 1 || errs[0].Code != DuplicateElement {
		t.Errorf("StoredDuplicates(uppercase kept vs lowercase written) = %+v, want 1 DUPLICATE_ELEMENT", errs)
	}
	if errs := CheckImportDuplicates(written, written, kept); len(errs) != 1 || errs[0].Code != DuplicateElement {
		t.Errorf("CheckImportDuplicates(uppercase unchanged vs lowercase written) = %+v, want 1 DUPLICATE_ELEMENT", errs)
	}

	// Memoized RemovalOnly with many duplicate stored rules and a large non-matching incoming rule.
	largeReason := strings.Repeat("r", 8192)
	storedRules := make([]Rule, 1000)
	for i := range storedRules {
		tgt := "true"
		storedRules[i] = Rule{RuleID: "rrrrrrrr-0000-0000-0000-000000000001", Target: &tgt, Effect: "ALLOW"}
	}
	storedSet := []PolicySet{{
		PolicySetID: "aaaaaaaa-0000-0000-0000-000000000001",
		Status:      "ACTIVE",
		Policies:    []Policy{{PolicyID: "pppppppp-0000-0000-0000-000000000001", Rules: storedRules}},
	}}
	nextSet := []PolicySet{{
		PolicySetID: "aaaaaaaa-0000-0000-0000-000000000001",
		Status:      "ACTIVE",
		Policies: []Policy{{
			PolicyID: "pppppppp-0000-0000-0000-000000000001",
			Rules:    []Rule{{RuleID: "rrrrrrrr-0000-0000-0000-000000000001", Name: &largeReason, Effect: "ALLOW"}},
		}},
	}}
	if RemovalOnly(storedSet, nextSet) {
		t.Errorf("RemovalOnly(non-matching large rule) = true, want false")
	}
	_ = json.RawMessage(nil)
}

func TestRemovalOnly_MultipleRootsPolicyMutationAndDuplicateElementCaching(t *testing.T) {
	t.Run("matches two distinct top-level sets in next", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"s1","target":"t1"},{"policySetId":"s2","target":"t2"}]`)
		next := sets(t, `[{"policySetId":"s1","target":"t1"},{"policySetId":"s2","target":"t2"}]`)
		if !RemovalOnly(stored, next) {
			t.Errorf("RemovalOnly(two distinct roots) = false, want true")
		}
	})

	t.Run("refuses a policy whose target changed under the same policyId", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"s1","policies":[{"policyId":"p1","target":"t1"}]}]`)
		next := sets(t, `[{"policySetId":"s1","policies":[{"policyId":"p1","target":"t2"}]}]`)
		if RemovalOnly(stored, next) {
			t.Errorf("RemovalOnly(policy target changed) = true, want false")
		}
	})

	t.Run("matches second duplicate policy and second duplicate rule after skipping first mismatch", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"s1","policies":[
			{"policyId":"p1","target":"t-old","rules":[{"ruleId":"r1","target":"rt-old"}]},
			{"policyId":"p1","target":"t-keep","rules":[
				{"ruleId":"r1","target":"rt-skip"},
				{"ruleId":"r1","target":"rt-keep"}
			]}
		]}]`)
		next := sets(t, `[{"policySetId":"s1","policies":[
			{"policyId":"p1","target":"t-keep","rules":[{"ruleId":"r1","target":"rt-keep"}]}
		]}]`)
		if !RemovalOnly(stored, next) {
			t.Errorf("RemovalOnly(second matching policy and rule) = false, want true")
		}
	})

	t.Run("CarryUnknownForRemoval discards pairs from rejected set and policy candidates", func(t *testing.T) {
		stored := sets(t, `[
			{"policySetId":"s1","target":"ts","staleSet":"bad","policies":[{"policyId":"p-other"}]},
			{"policySetId":"s1","target":"ts","goodSet":"ok","policies":[
				{"policyId":"p1","target":"tp","stalePol":"bad","rules":[{"ruleId":"r-other"}]},
				{"policyId":"p1","target":"tp","goodPol":"ok","rules":[{"ruleId":"r1","target":"tr","goodRule":"ok"}]}
			]}
		]`)
		next := sets(t, `[
			{"policySetId":"s1","target":"ts","policies":[
				{"policyId":"p1","target":"tp","rules":[{"ruleId":"r1","target":"tr"}]}
			]}
		]`)
		if !CarryUnknownForRemoval(stored, next) {
			t.Fatalf("CarryUnknownForRemoval() = false, want true")
		}
		if _, leaked := next[0].Unknown["staleSet"]; leaked {
			t.Errorf("next[0].Unknown = %v, must not carry staleSet from rejected set candidate", next[0].Unknown)
		}
		if got := string(next[0].Unknown["goodSet"]); got != `"ok"` {
			t.Errorf("next[0].Unknown[goodSet] = %s, want \"ok\"", got)
		}
		pol := next[0].Policies[0]
		if _, leaked := pol.Unknown["stalePol"]; leaked {
			t.Errorf("policy.Unknown = %v, must not carry stalePol from rejected policy candidate", pol.Unknown)
		}
		if got := string(pol.Unknown["goodPol"]); got != `"ok"` {
			t.Errorf("policy.Unknown[goodPol] = %s, want \"ok\"", got)
		}
		if got := string(pol.Rules[0].Unknown["goodRule"]); got != `"ok"` {
			t.Errorf("rule.Unknown[goodRule] = %s, want \"ok\"", got)
		}
	})
}
