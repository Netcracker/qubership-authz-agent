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

package policyir

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// textKeys returns the export keys of the fields of the node type t tagged
// text, in the order of the type.
func textKeys(t reflect.Type) []string {
	var keys []string
	for i := range t.NumField() {
		f := t.Field(i)
		if _, ok := f.Tag.Lookup("text"); ok {
			key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			keys = append(keys, key)
		}
	}
	return keys
}

// blankKind is a node kind of the export: a document of one top-level set
// with a valid value in every text field of the node, and the Dropped element
// a blank field of the node gives.
type blankKind struct {
	name string
	// node is the type of the node, whose text fields the cases blank.
	node reflect.Type
	// doc returns the top-level set and the node in it, as JSON objects.
	doc func() (set, node map[string]any)
	// dropped returns the element a blank field key of the node gives.
	dropped func(key string) string
}

// jsonObject decodes text as a JSON object, and fails the test when it is not
// one.
func jsonObject(t *testing.T, text string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("decode %s: %v", text, err)
	}
	return m
}

// Every text field of a set, a policy, or a rule that is empty or holds only
// characters up to U+0020 isolates the node it stands in: the set, or the
// policy for a field of the policy or of a rule, which the reason names. The
// node with the field left out or null, and with the field valid, loads with
// nothing dropped. The fields are the ones the node types tag text, so a field added
// to them is covered here too.
func TestFromRegularIsolatesANodeForEachBlankTextField(t *testing.T) {
	t.Parallel()

	const regular = `{"tenantId": "t", "policySetId": "s", "type": "DEFAULT", "status": "ACTIVE",
		"target": "resourceType == 'R'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "p", "target": "operation == 'read'", "combiningAlgorithm": "DENY_OVERRIDES",
			"rules": [{"ruleId": "r", "ruleType": "APPLICABLE_FOR_FRONTEND", "target": "subject.roles CONTAINS ANY 'A'",
				"condition": "resource.a == 'x'", "effect": "ALLOW"}]}],
		"policySets": [{"policySetId": "n", "type": "DEFAULT", "status": "ACTIVE", "target": "operation == 'write'",
			"combiningAlgorithm": "DENY_OVERRIDES"}]}`
	simplified := simplifiedSet("t", "R", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"target": "true", "rules": [{"ruleId": "r", "ruleType": "APPLICABLE_FOR_FRONTEND", "effect": "ALLOW",
		"target": "subject.roles CONTAINS ANY 'A'", "condition": "resource.a == 'x'"}]}]`)
	policyOf := func(set map[string]any) map[string]any { return set["policies"].([]any)[0].(map[string]any) }
	ruleOf := func(set map[string]any) map[string]any {
		return policyOf(set)["rules"].([]any)[0].(map[string]any)
	}
	setType, policyType, ruleType := reflect.TypeFor[exportSet](), reflect.TypeFor[exportPolicy](), reflect.TypeFor[exportRule]()
	kinds := []blankKind{
		{"top-level set", setType,
			func() (map[string]any, map[string]any) { s := jsonObject(t, regular); return s, s },
			func(key string) string { return `policy set 0 "s": isolated: the ` + key + ` is blank` }},
		{"nested set", setType,
			func() (map[string]any, map[string]any) {
				s := jsonObject(t, regular)
				return s, s["policySets"].([]any)[0].(map[string]any)
			},
			func(key string) string { return `policy set 0 "s": policy set "n": isolated: the ` + key + ` is blank` }},
		{"policy", policyType,
			func() (map[string]any, map[string]any) { s := jsonObject(t, regular); return s, policyOf(s) },
			func(key string) string { return `policy set 0 "s": policy "p": isolated: the ` + key + ` is blank` }},
		{"rule", ruleType,
			func() (map[string]any, map[string]any) { s := jsonObject(t, regular); return s, ruleOf(s) },
			func(key string) string {
				return `policy set 0 "s": policy "p": isolated: rule "r": the ` + key + ` is blank`
			}},
		{"simplified set", setType,
			func() (map[string]any, map[string]any) { s := jsonObject(t, simplified); return s, s },
			func(key string) string { return `policy set 0 "s": isolated: the ` + key + ` is blank` }},
		{"policy of a simplified set", policyType,
			func() (map[string]any, map[string]any) { s := jsonObject(t, simplified); return s, policyOf(s) },
			func(key string) string { return `policy set 0 "s": policy "p": isolated: the ` + key + ` is blank` }},
		{"rule of a simplified set", ruleType,
			func() (map[string]any, map[string]any) { s := jsonObject(t, simplified); return s, ruleOf(s) },
			func(key string) string {
				return `policy set 0 "s": policy "p": isolated: rule "r": the ` + key + ` is blank`
			}},
	}
	load := func(t *testing.T, set map[string]any) *Export {
		t.Helper()
		text, err := json.Marshal([]any{set})
		if err != nil {
			t.Fatal(err)
		}
		return fromRegular(t, string(text), `[]`)
	}
	for _, k := range kinds {
		keys := textKeys(k.node)
		if len(keys) == 0 {
			t.Fatalf("%s: %s has no field tagged text", k.name, k.node)
		}
		t.Run(k.name+" with every field valid", func(t *testing.T) {
			t.Parallel()
			set, node := k.doc()
			for _, key := range keys {
				if _, ok := node[key]; !ok {
					t.Fatalf("the %s of the document has no %s; give it a valid one", k.name, key)
				}
			}
			e := load(t, set)
			if got := droppedOf(e, "t"); len(got) != 0 {
				t.Errorf("Dropped[t] = %q, want none", got)
			}
			tree(t, e, "t")
		})
		for _, key := range keys {
			for _, b := range []struct{ name, value string }{{"empty", ""}, {"of spaces", " \t\n"}} {
				t.Run(k.name+" "+key+" "+b.name, func(t *testing.T) {
					t.Parallel()
					set, node := k.doc()
					node[key] = b.value
					e := load(t, set)
					tree(t, e, "t")
					if got, want := droppedOf(e, "t"), []string{k.dropped(key)}; !slices.Equal(got, want) {
						t.Errorf("Dropped[t] = %q, want %q", got, want)
					}
				})
			}
			t.Run(k.name+" "+key+" left out or null", func(t *testing.T) {
				t.Parallel()
				set, node := k.doc()
				delete(node, key)
				leftOut := load(t, set)
				node[key] = nil
				null := load(t, set)
				if got := droppedOf(leftOut, "t"); len(got) != 0 {
					t.Errorf("Dropped[t] without the field = %q, want none", got)
				}
				if got := droppedOf(null, "t"); len(got) != 0 {
					t.Errorf("Dropped[t] with the field null = %q, want none", got)
				}
				if got, want := tree(t, null, "t").Dump(), tree(t, leftOut, "t").Dump(); got != want {
					t.Errorf("the tree with the field null:\n%s\nwant the one without the field:\n%s", got, want)
				}
			})
		}
	}
}
