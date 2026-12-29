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
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// fullSet is a set that holds every known key of a set, a policy, a rule, an
// iterate object, and a customPredicate object, with the rule in a nested set.
const fullSet = `{"policySetId":"s","name":"n","type":"REGULAR","domain":"d","component":"c","status":"ACTIVE",` +
	`"target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT",` +
	`"iterate":{"foreach":"x","combiningAlgorithm":"PERMIT_UNLESS_DENY"},"policies":[],` +
	`"policySets":[{"policySetId":"s2","name":"n2","type":"REGULAR","domain":"d","status":"ACTIVE",` +
	`"combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p","name":"pn","target":"true",` +
	`"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"r","name":"rn","ruleType":"DEFAULT",` +
	`"target":"true","condition":"true","effect":"ALLOW","rsqlPredicate":"a==1","sqlPredicate":"a = 1",` +
	`"mongodbPredicate":"{}","predicate":"q","customPredicate":{"predicate":"own","params":{"k":1}}}]}]}],` +
	`"externalId":"e"}`

// fullPIP is a PIP declaration with every known key.
const fullPIP = `{"name":"subject.x","pipType":"GENERAL","type":"t","domain":"d","url":"http://h","httpMethod":"GET",` +
	`"header":"h","claim":"c","beanName":"b","jsonPath":"$.x","resourceType":"R","description":"desc","deprecated":false,` +
	`"defaultValue":"1","headers":"H","requestAttributes":{"a":1},"productMapping":{},"customMapping":{},"cacheable":true,` +
	`"cachePeriod":5,"query":{"q":"v"},"body":{},"timeoutSeconds":3,"response":{}}`

func TestStoredKeysAreTheKeysTheExportReaderKnows(t *testing.T) {
	var set PolicySet
	if err := json.Unmarshal([]byte(fullSet), &set); err != nil {
		t.Fatal(err)
	}
	var pip PIP
	if err := json.Unmarshal([]byte(fullPIP), &pip); err != nil {
		t.Fatal(err)
	}
	sets := withTenant(t, mustMarshal(t, []PolicySet{set}))
	pips := withTenant(t, mustMarshal(t, []PIP{pip}))
	e, err := policyir.FromRegular([]byte(`{"policySets":`+sets+`}`), []byte(`{"pips":`+pips+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Failed) > 0 || len(e.Orphans) > 0 || len(e.Dropped["t"]) > 0 {
		t.Errorf("policyir.FromRegular of the stored documents: Failed %v, Orphans %v, Dropped %q; want none",
			e.Failed, e.Orphans, e.Dropped["t"])
	}
}

func TestDocumentKeepsUnknownKeysAfterTheKnownOnes(t *testing.T) {
	in := `{"zeta":[1e400],"policySetId":"s","tenantId":"other","policies":[{"policyId":"p",` +
		`"tenantId":"other","rules":[{"ruleId":"r","tenantId":"other","big":9007199254740993,` +
		`"customPredicate":{"predicate":"own","tenantId":"kept","params":{"n":9007199254740993}}}]}],` +
		`"iterate":{"foreach":"x","tenantId":"kept"},"alpha":null,"name":"a < b & c"}`
	want := `{"policySetId":"s","name":"a < b & c","type":"","status":"",` +
		`"combiningAlgorithm":"","iterate":{"foreach":"x","combiningAlgorithm":"","tenantId":"kept"},` +
		`"policies":[{"policyId":"p","name":"","combiningAlgorithm":"","rules":[{"ruleId":"r","ruleType":"",` +
		`"effect":"","customPredicate":{"predicate":"own","params":{"n":9007199254740993},"tenantId":"kept"},` +
		`"big":9007199254740993}]}],"alpha":null,"zeta":[1e400]}`
	var set PolicySet
	if err := json.Unmarshal([]byte(in), &set); err != nil {
		t.Fatal(err)
	}
	if got := mustMarshal(t, set); got != want {
		t.Errorf("stored document of\n%s\n=\n%s\nwant\n%s", in, got, want)
	}
}

// TestDocumentReadsEachKeyByItsExactName reads into a set that already holds
// values, so that a key read into the wrong field, or a field left from the
// earlier value, shows. Of the two values of type, the last counts.
func TestDocumentReadsEachKeyByItsExactName(t *testing.T) {
	in := `{"type":"S","":1,"Name ":"x","name":null,"type":"T","tenantId":"t"}`
	set := PolicySet{PolicySetID: "old", Status: "ACTIVE", Unknown: map[string]json.RawMessage{"stale": []byte("1")}}
	if err := json.Unmarshal([]byte(in), &set); err != nil {
		t.Fatal(err)
	}
	want := PolicySet{Type: "T", Unknown: map[string]json.RawMessage{"": []byte("1"), "Name ": []byte(`"x"`)}}
	if !reflect.DeepEqual(set, want) {
		t.Errorf("set read from %s = %+v, want %+v", in, set, want)
	}
}

// TestDocumentDropsAKeyThatDiffersFromAKnownOneOnlyInCase reads keys that
// json.Unmarshal into a struct, as the agent reads the export, would take for
// a known field, ſ (U+017F) folding to s among them, and keys it would not.
func TestDocumentDropsAKeyThatDiffersFromAKnownOneOnlyInCase(t *testing.T) {
	var agent struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(`{"ſtatus":"z"}`), &agent); err != nil || agent.Status != "z" {
		t.Fatalf(`json.Unmarshal of {"ſtatus":"z"} into a status field = %q, %v; want "z", nil`, agent.Status, err)
	}
	cases := []struct {
		name       string
		in         string
		into, want any
	}{
		{"a set", `{"policySetId":"s","Status":"x","STATUS":"y","ſtatus":"z","TenantId":"t","TENANTID":"u",` +
			`"status_":1}`,
			&PolicySet{}, &PolicySet{PolicySetID: "s", Unknown: map[string]json.RawMessage{"status_": []byte("1")}}},
		{"an iterate object, which has no tenantId", `{"foreach":"f","Foreach":"g","TenantId":"t"}`,
			&Iterate{}, &Iterate{Foreach: "f", Unknown: map[string]json.RawMessage{"TenantId": []byte(`"t"`)}}},
		{"a rule", `{"ruleId":"r","RuleType":"OTHER","Condition":"x","TenantID":"t"}`, &Rule{}, &Rule{RuleID: "r"}},
		{"a PIP declaration", `{"name":"a","URL":"u","Name":"b","TENANTID":"t"}`, &PIP{}, &PIP{Name: "a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := json.Unmarshal([]byte(c.in), c.into); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(c.into, c.want) {
				t.Errorf("value read from %s = %+v, want %+v", c.in, c.into, c.want)
			}
		})
	}
}

// TestDocumentReadKeepsNothingOfTheEarlierValue reads each kind of object
// into a value that already holds other values.
func TestDocumentReadKeepsNothingOfTheEarlierValue(t *testing.T) {
	stale := map[string]json.RawMessage{"stale": []byte("1")}
	cases := []struct {
		name       string
		in         string
		into, want any
	}{
		{"a set", `{"policySetId":"s","tenantId":"t"}`,
			&PolicySet{PolicySetID: "old", Status: "ACTIVE", Unknown: stale}, &PolicySet{PolicySetID: "s"}},
		{"an iterate object", `{"foreach":"f"}`,
			&Iterate{Foreach: "old", CombiningAlgorithm: "A", Unknown: stale}, &Iterate{Foreach: "f"}},
		{"a policy", `{"policyId":"p","tenantId":"t"}`,
			&Policy{PolicyID: "old", Name: "n", Unknown: stale}, &Policy{PolicyID: "p"}},
		{"a rule", `{"ruleId":"r","tenantId":"t"}`,
			&Rule{RuleID: "old", Effect: "ALLOW", Unknown: stale}, &Rule{RuleID: "r"}},
		{"a customPredicate object", `{"predicate":"c"}`,
			&CustomPredicate{Predicate: "old", Params: []byte("{}"), Unknown: stale}, &CustomPredicate{Predicate: "c"}},
		{"a PIP declaration", `{"name":"a","tenantId":"t"}`,
			&PIP{Name: "old", URL: ptr("u"), Unknown: stale}, &PIP{Name: "a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := json.Unmarshal([]byte(c.in), c.into); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(c.into, c.want) {
				t.Errorf("value read from %s = %+v, want %+v", c.in, c.into, c.want)
			}
		})
	}
}

func TestDocumentWritesUnknownKeysCompactAndOnce(t *testing.T) {
	set := PolicySet{PolicySetID: "s", Target: ptr("x < 5"),
		Unknown: map[string]json.RawMessage{"policySetId": []byte(`"other"`), "x": []byte(`[1, "<"]`)}}
	want := `{"policySetId":"s","name":"","type":"","status":"","target":"x < 5",` +
		`"combiningAlgorithm":"","x":[1,"<"]}`
	got, err := set.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("stored document of %+v = %s, want %s", set, got, want)
	}
}

func TestDocumentRefusesWhatIsNotAStoredObject(t *testing.T) {
	cases := []struct {
		name string
		read func() error
	}{
		{`a set with "status":1`, func() error {
			var set PolicySet
			return json.Unmarshal([]byte(`{"policySetId":"s","status":1}`), &set)
		}},
		{"a set that is not JSON", func() error {
			var set PolicySet
			return set.UnmarshalJSON([]byte(`{"policySetId":`))
		}},
		{"a set that is null", func() error {
			var list []PolicySet
			return json.Unmarshal([]byte(`[null]`), &list)
		}},
		{"a set whose unknown value is not JSON", func() error {
			_, err := PolicySet{Unknown: map[string]json.RawMessage{"x": []byte("{")}}.MarshalJSON()
			return err
		}},
		{"a PIP whose defaultValue is not JSON", func() error {
			_, err := PIP{Name: "a", DefaultValue: json.RawMessage("{")}.MarshalJSON()
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.read(); err == nil {
				t.Errorf("error of %s = nil, want an error", c.name)
			}
		})
	}
}

func TestCarryUnknownMovesKeysToTheObjectWithTheSameID(t *testing.T) {
	stored := sets(t, `[{"policySetId":"s","x":1,"iterate":{"foreach":"f","y":2},"policies":[`+
		`{"policyId":"p","x":3,"rules":[{"ruleId":"r","x":4,"customPredicate":{"predicate":"c","y":5}},`+
		`{"ruleId":"gone","x":6}]}],"policySets":[{"policySetId":"inner","x":7}]}]`)
	next := sets(t, `[{"policySetId":"s","x":"own","iterate":{"foreach":"f"},"policies":[`+
		`{"policyId":"p","rules":[{"ruleId":"r","customPredicate":{"predicate":"c"}},{"ruleId":"new"}]}],`+
		`"policySets":[{"policySetId":"inner"}]},{"policySetId":"other"}]`)
	CarryUnknown(stored, next)
	want := `[{"policySetId":"s","name":"","type":"","status":"","combiningAlgorithm":"",` +
		`"iterate":{"foreach":"f","combiningAlgorithm":"","y":2},"policies":[{"policyId":"p","name":"",` +
		`"combiningAlgorithm":"","rules":[{"ruleId":"r","ruleType":"","effect":"",` +
		`"customPredicate":{"predicate":"c","y":5},"x":4},{"ruleId":"new","ruleType":"","effect":""}],"x":3}],` +
		`"policySets":[{"policySetId":"inner","name":"","type":"","status":"",` +
		`"combiningAlgorithm":"","x":7}],"x":"own"},{"policySetId":"other","name":"","type":"",` +
		`"status":"","combiningAlgorithm":""}]`
	if got := mustMarshal(t, next); got != want {
		t.Errorf("next after CarryUnknown =\n%s\nwant\n%s", got, want)
	}
	stored[0].Unknown["x"] = json.RawMessage(`"changed"`)
	if got := string(next[0].Policies[0].Rules[0].Unknown["x"]); got != "4" {
		t.Errorf("rule x after a change of the stored set = %s, want 4: the maps must not be shared", got)
	}
}

// TestCarryUnknownLeavesAnObjectWithoutAStoredMatchAsItIs covers an iterate
// or customPredicate object that only one side holds, a rule without a stored
// match ahead of one with a match, and an object with unknown keys whose
// stored match has none.
func TestCarryUnknownLeavesAnObjectWithoutAStoredMatchAsItIs(t *testing.T) {
	stored := sets(t, `[{"policySetId":"s","iterate":{"foreach":"f","y":1},"policies":[{"policyId":"p",`+
		`"rules":[{"ruleId":"r","customPredicate":{"predicate":"c","y":2}}]}]},`+
		`{"policySetId":"t","policies":[{"policyId":"q","rules":[{"ruleId":"b","x":3}]}]}]`)
	next := sets(t, `[{"policySetId":"s","z":0,"policies":[{"policyId":"p","rules":[{"ruleId":"r"}]}]},`+
		`{"policySetId":"t","iterate":{"foreach":"f"},"policies":[{"policyId":"q",`+
		`"rules":[{"ruleId":"new"},{"ruleId":"b","customPredicate":{"predicate":"c"}}]}]}]`)
	want := sets(t, `[{"policySetId":"s","z":0,"policies":[{"policyId":"p","rules":[{"ruleId":"r"}]}]},`+
		`{"policySetId":"t","iterate":{"foreach":"f"},"policies":[{"policyId":"q",`+
		`"rules":[{"ruleId":"new"},{"ruleId":"b","x":3,"customPredicate":{"predicate":"c"}}]}]}]`)
	CarryUnknown(stored, next)
	if !reflect.DeepEqual(next, want) {
		t.Errorf("next after CarryUnknown =\n%s\nwant\n%s", mustMarshal(t, next), mustMarshal(t, want))
	}
}

func TestCarryUnknownPIPsMovesKeysByName(t *testing.T) {
	var stored, next []PIP
	if err := json.Unmarshal([]byte(`[{"name":"a","x":1},{"name":"b","x":2}]`), &stored); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`[{"name":"a"},{"name":"c"}]`), &next); err != nil {
		t.Fatal(err)
	}
	CarryUnknownPIPs(stored, next)
	if got, want := mustMarshal(t, next), `[{"name":"a","x":1},{"name":"c"}]`; got != want {
		t.Errorf("next after CarryUnknownPIPs = %s, want %s", got, want)
	}
}

func TestCarryUnknown_FourPassIndexedSingleUseAndCaseInsensitive(t *testing.T) {
	t.Run("repeated rule ID in next consumes stored unknown at most once", func(t *testing.T) {
		bigVal := `"` + strings.Repeat("x", 1024) + `"`
		stored := sets(t, `[{"policySetId":"AAAAAAAA-0000-0000-0000-000000000001","policies":[{"policyId":"p1","rules":[{"ruleId":"BBBBBBBB-0000-0000-0000-000000000001","extra":`+bigVal+`}]}]}]`)
		var rules strings.Builder
		for i := range 200 {
			if i > 0 {
				rules.WriteByte(',')
			}
			rules.WriteString(`{"ruleId":"bbbbbbbb-0000-0000-0000-000000000001"}`)
		}
		next := sets(t, `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","policies":[{"policyId":"p1","rules":[`+rules.String()+`]}]}]`)
		CarryUnknown(stored, next)
		carriedCount := 0
		for _, r := range next[0].Policies[0].Rules {
			if len(r.Unknown) > 0 {
				carriedCount++
			}
		}
		if carriedCount != 1 {
			t.Errorf("rules carrying unknown = %d, want 1 (stored candidate consumed at most once)", carriedCount)
		}
	})

	t.Run("wrong-ancestor duplicate before exact-ancestor unchanged occurrence does not steal unknown", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"AAAAAAAA-0000-0000-0000-000000000001","policies":[{"policyId":"PPPPPPPP-0000-0000-0000-000000000001","rules":[{"ruleId":"RRRRRRRR-0000-0000-0000-000000000001","target":"t1","meta":"exact"}]}]}]`)
		next := sets(t, `[
			{"policySetId":"aaaaaaaa-0000-0000-0000-000000000002","policies":[{"policyId":"pppppppp-0000-0000-0000-000000000002","rules":[{"ruleId":"rrrrrrrr-0000-0000-0000-000000000001","target":"t1"}]}]},
			{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","policies":[{"policyId":"pppppppp-0000-0000-0000-000000000001","rules":[{"ruleId":"rrrrrrrr-0000-0000-0000-000000000001","target":"t1"}]}]}
		]`)
		CarryUnknown(stored, next)
		if len(next[0].Policies[0].Rules[0].Unknown) != 0 {
			t.Errorf("wrong-ancestor rule got Unknown = %v, want empty", next[0].Policies[0].Rules[0].Unknown)
		}
		if got := string(next[1].Policies[0].Rules[0].Unknown["meta"]); got != `"exact"` {
			t.Errorf("exact-ancestor rule Unknown[meta] = %s, want \"exact\"", got)
		}
	})

	t.Run("same-ID same-parent siblings preserve second sibling metadata via Pass 1", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"s1","policies":[{"policyId":"p1","rules":[`+
			`{"ruleId":"RRRRRRRR-0000-0000-0000-000000000001","target":"t1","meta":"first"},`+
			`{"ruleId":"RRRRRRRR-0000-0000-0000-000000000001","target":"t2","meta":"second"}`+
			`]}]}]`)
		next := sets(t, `[{"policySetId":"s1","name":"edited","policies":[{"policyId":"p1","rules":[`+
			`{"ruleId":"rrrrrrrr-0000-0000-0000-000000000001","target":"t2"}`+
			`]}]}]`)
		CarryUnknown(stored, next)
		if got := string(next[0].Policies[0].Rules[0].Unknown["meta"]); got != `"second"` {
			t.Errorf("retained second sibling Unknown[meta] = %s, want \"second\"", got)
		}
	})

	t.Run("many stored duplicates vs many incoming duplicates across ancestors", func(t *testing.T) {
		const n = 500
		stored := make([]PolicySet, n)
		next := make([]PolicySet, n)
		for i := range n {
			sid := fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
			meta := json.RawMessage(fmt.Sprintf(`"%d"`, i))
			stored[i] = PolicySet{
				PolicySetID: strings.ToUpper(sid),
				Policies: []Policy{{
					PolicyID: "p1",
					Rules:    []Rule{{RuleID: "rrrrrrrr-0000-0000-0000-000000000001", Unknown: map[string]json.RawMessage{"m": meta}}},
				}},
			}
			next[i] = PolicySet{
				PolicySetID: sid,
				Policies: []Policy{{
					PolicyID: "p1",
					Rules:    []Rule{{RuleID: "rrrrrrrr-0000-0000-0000-000000000001"}},
				}},
			}
		}
		CarryUnknown(stored, next)
		for i := range n {
			want := fmt.Sprintf(`"%d"`, i)
			if got := string(next[i].Policies[0].Rules[0].Unknown["m"]); got != want {
				t.Fatalf("next[%d] Unknown[m] = %s, want %s", i, got, want)
			}
		}
	})
}

func TestCanonicalAndCanonicalBounded(t *testing.T) {
	in := ` { "b" : [ 1.50e1 , -0 , "<&>" , { "z" : 1 , "a" : 2 } ] , "a" : true } `
	want := `{"a":true,"b":[15.0,0,"<&>",{"a":2,"z":1}]}`
	got, err := Canonical([]byte(in))
	if err != nil {
		t.Fatalf("Canonical() error = %v", err)
	}
	if string(got) != want {
		t.Errorf("Canonical() = %s, want %s", got, want)
	}

	// Expanding numeric array exceeds maxBytes without retaining buffer while counting exact total bytes.
	var sb strings.Builder
	sb.WriteString(`{"nums":[`)
	for i := range 500 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`1e63`)
	}
	sb.WriteString(`]}`)
	out, total, exceeded, err := CanonicalBounded([]byte(sb.String()), 1024)
	if err != nil {
		t.Fatalf("CanonicalBounded() error = %v", err)
	}
	if !exceeded || out != nil {
		t.Errorf("CanonicalBounded(1024) = (len=%d, exceeded=%t), want (nil, true)", len(out), exceeded)
	}
	// Exact length: len(`{"nums":[`) + 500*64 + 499 commas + len(`]}`) = 9 + 32000 + 499 + 2 = 32510
	const wantTotal = 9 + 500*64 + 499 + 2
	if total != wantTotal {
		t.Errorf("CanonicalBounded(1024) totalBytes = %d, want %d", total, wantTotal)
	}

	// Exact boundary maxBytes == total succeeds.
	outExact, totalExact, exceededExact, err := CanonicalBounded([]byte(sb.String()), wantTotal)
	if err != nil || exceededExact || totalExact != wantTotal || int64(len(outExact)) != wantTotal {
		t.Errorf("CanonicalBounded(exact) = (len=%d, total=%d, exceeded=%t, err=%v), want exact fit",
			len(outExact), totalExact, exceededExact, err)
	}
}

func TestCarryUnknown_AllFourPassesFirstCandidateAndAncestorBoundaries(t *testing.T) {
	t.Run("matches first stored top-level policy set across all four priority passes", func(t *testing.T) {
		stored := `[{"policySetId":"s","target":"t1","x":"first"},{"policySetId":"s","target":"t2","x":"second"}]`
		cases := []struct {
			name string
			next string
			want string
		}{
			{"pass 1 same root ancestors and own fields", `[{"policySetId":"s","target":"t1"}]`, `"first"`},
			{"pass 2 same root ancestors with changed own fields", `[{"policySetId":"s","target":"t3"}]`, `"first"`},
			{"pass 3 moved to nested with matching own fields", `[{"policySetId":"p","policySets":[{"policySetId":"s","target":"t1"}]}]`, `"first"`},
			{"pass 4 moved to nested with changed own fields", `[{"policySetId":"p","policySets":[{"policySetId":"s","target":"t3"}]}]`, `"first"`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dst := sets(t, tc.next)
				CarryUnknown(sets(t, stored), dst)
				var got string
				walk(dst, func(o occurrence) {
					if o.kind == kindSet && o.id == "s" {
						got = string(o.set.Unknown["x"])
					}
				})
				if got != tc.want {
					t.Errorf("CarryUnknown(%s) x = %s, want %s", tc.name, got, tc.want)
				}
			})
		}
	})

	t.Run("pass 1 matched item does not take a second match in pass 2 and pass 2 continues to later items", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"s","policies":[`+
			`{"policyId":"p1","rules":[{"ruleId":"x","target":"t1","a":1}]},`+
			`{"policyId":"p2","rules":[{"ruleId":"x","target":"t2","b":2},{"ruleId":"x","target":"t3","c":3}]}]}]`)
		next := sets(t, `[{"policySetId":"s","policies":[`+
			`{"policyId":"p2","rules":[{"ruleId":"x","target":"t2"},{"ruleId":"x","target":"t-edited"}]}]}]`)
		CarryUnknown(stored, next)
		r0 := next[0].Policies[0].Rules[0]
		r1 := next[0].Policies[0].Rules[1]
		if string(r0.Unknown["b"]) != "2" || r0.Unknown["c"] != nil {
			t.Errorf("pass 1 rule Unknown = %v, want only b=2", r0.Unknown)
		}
		if string(r1.Unknown["c"]) != "3" || r1.Unknown["a"] != nil {
			t.Errorf("pass 2 rule Unknown = %v, want only c=3", r1.Unknown)
		}
	})

	t.Run("pass 2 matched item does not take a second match in pass 3 and pass 3 continues to later items", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"s","policies":[`+
			`{"policyId":"p1","rules":[{"ruleId":"x","target":"t1","a":1}]},`+
			`{"policyId":"p2","rules":[{"ruleId":"x","target":"t-other","c":3}]},`+
			`{"policyId":"p3","rules":[{"ruleId":"x","target":"t2","b":2}]}]}]`)
		next := sets(t, `[{"policySetId":"s","policies":[`+
			`{"policyId":"p1","rules":[{"ruleId":"x","target":"t2"}]},`+
			`{"policyId":"p9","rules":[{"ruleId":"x","target":"t2"}]}]}]`)
		CarryUnknown(stored, next)
		r0 := next[0].Policies[0].Rules[0]
		r1 := next[0].Policies[1].Rules[0]
		if string(r0.Unknown["a"]) != "1" || r0.Unknown["b"] != nil || r0.Unknown["c"] != nil {
			t.Errorf("pass 2 rule Unknown = %v, want only a=1", r0.Unknown)
		}
		if string(r1.Unknown["b"]) != "2" || r1.Unknown["a"] != nil || r1.Unknown["c"] != nil {
			t.Errorf("pass 3 rule Unknown = %v, want only b=2", r1.Unknown)
		}
	})

	t.Run("pass 3 matched item does not take a second match in pass 4 and pass 4 continues to later items", func(t *testing.T) {
		stored := sets(t, `[{"policySetId":"s","policies":[`+
			`{"policyId":"p1","rules":[{"ruleId":"x","target":"t1","a":1}]},`+
			`{"policyId":"p2","rules":[{"ruleId":"x","target":"t2","b":2}]}]}]`)
		next := sets(t, `[{"policySetId":"s","policies":[`+
			`{"policyId":"p9","rules":[{"ruleId":"x","target":"t1"}]},`+
			`{"policyId":"p8","rules":[{"ruleId":"x","target":"t3"}]}]}]`)
		CarryUnknown(stored, next)
		r0 := next[0].Policies[0].Rules[0]
		r1 := next[0].Policies[1].Rules[0]
		if string(r0.Unknown["a"]) != "1" || r0.Unknown["b"] != nil {
			t.Errorf("pass 3 rule Unknown = %v, want only a=1", r0.Unknown)
		}
		if string(r1.Unknown["b"]) != "2" || r1.Unknown["a"] != nil {
			t.Errorf("pass 4 rule Unknown = %v, want only b=2", r1.Unknown)
		}
	})

	t.Run("ancestor key length-prefixing separates delimiter collisions", func(t *testing.T) {
		// Ancestors ["a;:b", "c"] vs ["a", "b;:c"] collide if lengths are omitted.
		storedDelim := sets(t, `[
			{"policySetId":"a;:b","policies":[{"policyId":"c","rules":[{"ruleId":"x","target":"t1","m":"first"}]}]},
			{"policySetId":"a","policies":[{"policyId":"b;:c","rules":[{"ruleId":"x","target":"t2","m":"second"}]}]}
		]`)
		nextDelim := sets(t, `[{"policySetId":"a","policies":[{"policyId":"b;:c","rules":[{"ruleId":"x","target":"t3"}]}]}]`)
		CarryUnknown(storedDelim, nextDelim)
		if got := string(nextDelim[0].Policies[0].Rules[0].Unknown["m"]); got != `"second"` {
			t.Errorf("delimiter collision m = %s, want \"second\"", got)
		}

		// Ancestors [";2ab;4cde0"] vs ["0", "ab", "cde0"] collide if the colon separator is omitted.
		storedColon := sets(t, `[
			{"policySetId":";2ab;4cde0","policySets":[{"policySetId":"x","target":"t1","m":"first"}]},
			{"policySetId":"0","policySets":[{"policySetId":"ab","policySets":[{"policySetId":"cde0","policySets":[{"policySetId":"x","target":"t2","m":"second"}]}]}]}
		]`)
		nextColon := sets(t, `[{"policySetId":"0","policySets":[{"policySetId":"ab","policySets":[{"policySetId":"cde0","policySets":[{"policySetId":"x","target":"t3"}]}]}]}]`)
		CarryUnknown(storedColon, nextColon)
		gotColon := string(nextColon[0].PolicySets[0].PolicySets[0].PolicySets[0].Unknown["m"])
		if gotColon != `"second"` {
			t.Errorf("colon collision m = %s, want \"second\"", gotColon)
		}
	})
}

func TestCanonical_PrimitivesDuplicatesInvalidAndBoundedEdges(t *testing.T) {
	validCases := []struct {
		name string
		in   string
		want string
	}{
		{"empty object", ` { } `, `{}`},
		{"empty array", ` [ ] `, `[]`},
		{"false and null literals", `[false, null, true]`, `[false,null,true]`},
		{"out-of-range numeric kept verbatim", `1e131072`, `1e131072`},
		{"small object duplicate keeps last value", `{"a":1,"b":2,"b":3}`, `{"a":1,"b":3}`},
		{"large object over map threshold deduplicates early and late keys",
			`{"k7":7,"k6":6,"k5":5,"k4":4,"k3":3,"k2":2,"k1":1,"k0":0,"k8":8,"k9":9,"k1":11,"k8":88}`,
			`{"k0":0,"k1":11,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":88,"k9":9}`},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonical([]byte(tc.in))
			if err != nil {
				t.Fatalf("Canonical(%s) error = %v", tc.in, err)
			}
			if string(got) != tc.want {
				t.Errorf("Canonical(%s) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}

	for _, bad := range []string{`{}{}`, `xyz`, `01`} {
		t.Run("rejects invalid JSON "+bad, func(t *testing.T) {
			if got, err := Canonical([]byte(bad)); err == nil {
				t.Errorf("Canonical(%s) = %s, want error", bad, got)
			}
		})
	}

	boundedCases := []struct {
		name         string
		in           string
		maxBytes     int64
		wantOut      string
		wantTotal    int64
		wantExceeded bool
	}{
		{"writeByte overflow on closing brace", `{"a":1}`, 6, "", 7, true},
		{"writeBytes exact fit on string", `"hello"`, 7, `"hello"`, 7, false},
		{"writeBytes overflow on string", `"hello"`, 6, "", 7, true},
		{"writeString exact fit on boolean", `true`, 4, `true`, 4, false},
		{"writeString overflow on boolean", `true`, 3, "", 4, true},
		{"numeric short-circuit exact fit", `1e10`, 11, `10000000000`, 11, false},
		{"numeric short-circuit overflow as final token", `1e10`, 10, "", 11, true},
		{"count-only negative maxBytes counts exact length with zero buffer", `{"b":1e63,"a":true}`, -1, "", int64(len(`{"a":true,"b":1` + strings.Repeat("0", 63) + `}`)), true},
	}
	for _, tc := range boundedCases {
		t.Run(tc.name, func(t *testing.T) {
			out, total, exceeded, err := CanonicalBounded([]byte(tc.in), tc.maxBytes)
			if err != nil {
				t.Fatalf("CanonicalBounded(%s, %d) error = %v", tc.in, tc.maxBytes, err)
			}
			if exceeded != tc.wantExceeded || total != tc.wantTotal || string(out) != tc.wantOut {
				t.Errorf("CanonicalBounded(%s, %d) = (%q, %d, %t), want (%q, %d, %t)",
					tc.in, tc.maxBytes, out, total, exceeded, tc.wantOut, tc.wantTotal, tc.wantExceeded)
			}
		})
	}
}

func TestCanonicalBoundedCountOnlyAndEquals(t *testing.T) {
	// Verify count-only mode (-1) takes the numericLength fast path on many expanding numbers without buffering.
	var sb strings.Builder
	sb.WriteString(`{"nums":[`)
	for i := range 200 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`1e63`)
	}
	sb.WriteString(`]}`)
	raw := []byte(sb.String())
	wantCanon, err := Canonical(raw)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	out, total, exceeded, err := CanonicalBounded(raw, -1)
	if err != nil || !exceeded || out != nil || total != int64(len(wantCanon)) {
		t.Fatalf("CanonicalBounded(-1) = (len=%d, total=%d, exceeded=%t, err=%v), want (nil, %d, true, nil)",
			len(out), total, exceeded, err, len(wantCanon))
	}
	// Calling NumericText on 200 expanding 1e63 numbers allocates far more than the numericLength fast path.
	fullAllocs := testing.AllocsPerRun(10, func() {
		_, _, _, _ = CanonicalBounded(raw, 0)
	})
	countOnlyAllocs := testing.AllocsPerRun(10, func() {
		_, _, _, _ = CanonicalBounded(raw, -1)
	})
	if countOnlyAllocs*2 >= fullAllocs {
		t.Errorf("CanonicalBounded(200x 1e63, -1) allocs = %.1f vs unbounded %.1f, want < half (numericLength fast path)",
			countOnlyAllocs, fullAllocs)
	}

	// Verify CanonicalEquals across formatting/key-order/number normalization, mismatches, length diffs, and invalid JSON.
	eqCases := []struct {
		name   string
		raw    string
		target string
		want   bool
	}{
		{"reordered keys and expanded number", `{ "b" : 1e2 , "a" : [ true , false , null , "hi" ] }`, `{"a":[true,false,null,"hi"],"b":100}`, true},
		{"expanded 1e63 matches canonical", `{"x":1e63}`, `{"x":1` + strings.Repeat("0", 63) + `}`, true},
		{"different value after match", `{"a":1,"b":2}`, `{"a":1,"b":3}`, false},
		{"shorter target", `{"a":1,"b":2}`, `{"a":1}`, false},
		{"longer target", `{"a":1}`, `{"a":1,"b":2}`, false},
		{"mismatch before expanding number still returns false", `{"a":1,"b":1e63}`, `{"a":2,"b":1` + strings.Repeat("0", 63) + `}`, false},
		{"mismatched string bytes", `{"a":"hello"}`, `{"a":"world"}`, false},
		{"shorter target on string write", `{"a":"hello"}`, `{"a":"he`, false},
		{"mismatched boolean literal", `{"a":true}`, `{"a":false}`, false},
		{"shorter target on boolean write", `{"a":true}`, `{"a":tr`, false},
		{"mismatched array element", `[1,2,3]`, `[1,9,3]`, false},
	}
	for _, tc := range eqCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalEquals([]byte(tc.raw), []byte(tc.target))
			if err != nil || got != tc.want {
				t.Errorf("CanonicalEquals(%s, %s) = (%t, %v), want (%t, nil)", tc.raw, tc.target, got, err, tc.want)
			}
		})
	}
	if _, err := CanonicalEquals([]byte(`{bad`), []byte(`{}`)); err == nil {
		t.Errorf("CanonicalEquals(invalid JSON) = nil error, want error")
	}
}

func sets(t *testing.T, doc string) []PolicySet {
	t.Helper()
	var out []PolicySet
	if err := json.Unmarshal([]byte(doc), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// withTenant returns the array doc with tenantId "t" on each element and on
// each policy, rule, and nested set in it, as the v3 export writes it.
func withTenant(t *testing.T, doc string) string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader([]byte(doc)))
	dec.UseNumber()
	var list []map[string]any
	if err := dec.Decode(&list); err != nil {
		t.Fatal(err)
	}
	var mark func(objects []any)
	mark = func(objects []any) {
		for _, o := range objects {
			m := o.(map[string]any)
			m["tenantId"] = "t"
			for _, key := range []string{"policies", "rules", "policySets"} {
				if inner, ok := m[key].([]any); ok {
					mark(inner)
				}
			}
		}
	}
	for _, m := range list {
		m["tenantId"] = "t"
		for _, key := range []string{"policies", "policySets"} {
			if inner, ok := m[key].([]any); ok {
				mark(inner)
			}
		}
	}
	return mustMarshal(t, list)
}

func TestCanonicalBoundedMeasured_ExactMeasurementBytes(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"ASCII object", `{"b":"hello","a":[1,2,true,false,null]}`},
		{"U+2028 and U+2029 in key and value", `{"k\u2028": "v\u2029\u2028"}`},
		{"backspace and formfeed in key and value", `{"k\b\f": "v\b\f"}`},
		{"trailing-zero decimal numbers", `{"z":0.00,"p":1.50,"n":-1.00,"tiny":0.0500,"longZero":0.` + strings.Repeat("0", 60) + `}`},
		{"64x trailing-zero scientific zero 0e-62", `{"z":[0e-62,0e-62,0e-62]}`},
		{"expanding 1e63 and mixed special chars", `{"big":1e63,"sep":"\u2028\u2029\b\f","zero":0.0000}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantCanon, err := Canonical([]byte(tc.raw))
			if err != nil {
				t.Fatalf("Canonical: %v", err)
			}
			wantMeas, err := MeasurementBytes(wantCanon)
			if err != nil {
				t.Fatalf("MeasurementBytes: %v", err)
			}

			// Fitting path: unbounded (0) and exact measurement limit (wantMeas),
			// even when encoded len(wantCanon) is much larger than wantMeas (e.g. \f, U+2028, 0e-62).
			for _, limit := range []int64{0, wantMeas} {
				out, encBytes, measBytes, exceeded, err := CanonicalBoundedMeasured([]byte(tc.raw), limit)
				if err != nil || exceeded || !bytes.Equal(out, wantCanon) || encBytes != int64(len(wantCanon)) || measBytes != wantMeas {
					t.Errorf("CanonicalBoundedMeasured(limit=%d) = (len=%d enc=%d meas=%d exceeded=%t err=%v), want (len=%d enc=%d meas=%d exceeded=false err=nil)",
						limit, len(out), encBytes, measBytes, exceeded, err, len(wantCanon), len(wantCanon), wantMeas)
				}
			}

			// Exceeded paths: count-only (-1), tight 1-byte cap, and exact wantMeas-1 boundary.
			for _, limit := range []int64{-1, 1, wantMeas - 1} {
				out, encBytes, measBytes, exceeded, err := CanonicalBoundedMeasured([]byte(tc.raw), limit)
				if err != nil || !exceeded || out != nil || encBytes != int64(len(wantCanon)) || measBytes != wantMeas {
					t.Errorf("CanonicalBoundedMeasured(limit=%d) = (len=%d enc=%d meas=%d exceeded=%t err=%v), want (nil enc=%d meas=%d exceeded=true err=nil)",
						limit, len(out), encBytes, measBytes, exceeded, err, len(wantCanon), wantMeas)
				}
			}
		})
	}

	// Verify CanonicalBoundedDual caps encoded bytes independently of measurement bytes,
	// and verify non-MAPPING v3 wire byte formula matches BuildTenantV3PIPs across
	// 0e-62, U+2028, \f, and unknown fields.
	t.Run("CanonicalBoundedDual and non-MAPPING v3 wire size parity", func(t *testing.T) {
		raw := []byte(`{"claim":"c","domain":"d1","name":"subject.tok","pipType":"TOKEN","requestAttributes":{"nums":[0e-62,0e-62,0e-62],"sep":"\u2028\f"},"type":"UUID","unknownObj":{"b":2,"a":1}}`)
		canon, err := Canonical(raw)
		if err != nil {
			t.Fatalf("Canonical: %v", err)
		}
		wantMeas, err := MeasurementBytes(canon)
		if err != nil {
			t.Fatalf("MeasurementBytes: %v", err)
		}
		if int64(len(canon)) <= wantMeas {
			t.Fatalf("expected encoded %d > measured %d for 0e-62+U+2028 fixture", len(canon), wantMeas)
		}
		// Tight encoded cap trips exceeded even though measurement fits.
		out, encB, measB, exceeded, err := CanonicalBoundedDual(raw, wantMeas+5, wantMeas+1000)
		if err != nil || !exceeded || out != nil || encB != int64(len(canon)) || measB != wantMeas {
			t.Errorf("CanonicalBoundedDual(enc tight) = (len=%d enc=%d meas=%d ex=%t err=%v), want (nil enc=%d meas=%d ex=true err=nil)",
				len(out), encB, measB, exceeded, err, len(canon), wantMeas)
		}
		// Exact fit on both caps succeeds.
		out, encB, measB, exceeded, err = CanonicalBoundedDual(raw, int64(len(canon)), wantMeas)
		if err != nil || exceeded || !bytes.Equal(out, canon) || encB != int64(len(canon)) || measB != wantMeas {
			t.Errorf("CanonicalBoundedDual(exact fit) = (len=%d enc=%d meas=%d ex=%t err=%v), want exact fit",
				len(out), encB, measB, exceeded, err)
		}
		// Verify BuildTenantV3PIPs item length == encB + len(`,"tenantId":`) + len(tenantJSON).
		tid, err := TenantJSON("acme")
		if err != nil {
			t.Fatalf("TenantJSON: %v", err)
		}
		items, _, err := BuildTenantV3PIPs("acme", []TenantPIPInput{{
			Name: "subject.tok", Domain: "d1", HasDomain: true, Raw: canon,
		}}, false)
		if err != nil || len(items) != 1 {
			t.Fatalf("BuildTenantV3PIPs = (%d items, %v)", len(items), err)
		}
		wantItemBytes := encB + int64(len(`,"tenantId":`)) + int64(len(tid))
		if int64(len(items[0])) != wantItemBytes {
			t.Errorf("BuildTenantV3PIPs item len = %d, want encB+tenantIdSuffix = %d (item=%s)", len(items[0]), wantItemBytes, items[0])
		}
	})
}

func TestPolicySetDomain(t *testing.T) {
	if got := PolicySetDomain(nil); got != "" {
		t.Errorf("PolicySetDomain(nil) = %q, want empty", got)
	}
	if got := PolicySetDomain(&PolicySet{}); got != "" {
		t.Errorf("PolicySetDomain(nil Domain) = %q, want empty", got)
	}
	d := "billing"
	if got := PolicySetDomain(&PolicySet{Domain: &d}); got != "billing" {
		t.Errorf("PolicySetDomain(billing) = %q, want billing", got)
	}
}
