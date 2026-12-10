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
	"reflect"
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
	`"defaultValue":1,"headers":["H"],"requestAttributes":{"a":1},"productMapping":{},"customMapping":{},"cacheable":true,` +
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
	want := `{"policySetId":"s","name":"a < b & c","type":"","domain":"","status":"",` +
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
	want := `{"policySetId":"s","name":"","type":"","domain":"","status":"","target":"x < 5",` +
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
	want := `[{"policySetId":"s","name":"","type":"","domain":"","status":"","combiningAlgorithm":"",` +
		`"iterate":{"foreach":"f","combiningAlgorithm":"","y":2},"policies":[{"policyId":"p","name":"",` +
		`"combiningAlgorithm":"","rules":[{"ruleId":"r","ruleType":"","effect":"",` +
		`"customPredicate":{"predicate":"c","y":5},"x":4},{"ruleId":"new","ruleType":"","effect":""}],"x":3}],` +
		`"policySets":[{"policySetId":"inner","name":"","type":"","domain":"","status":"",` +
		`"combiningAlgorithm":"","x":7}],"x":"own"},{"policySetId":"other","name":"","type":"","domain":"",` +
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
