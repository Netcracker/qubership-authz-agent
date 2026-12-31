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
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// specialCharacters are the characters that the scanner of OPA, a Rego string,
// or a comment line treats apart from the rest, and others that print as
// nothing or take more than one UTF-16 unit.
var specialCharacters = []string{"\ufeff", "\x00", "\x01", "\n", "\r", "\t", "\x7f", "\u0085", "\u00a0", "\u2028",
	"\u2029", "\u200b", "\ufffd", "\\", `\u`, `"`, "`", "#", "{", "}", "$", "%", "\U0001f600", "\U000e0001"}

// Each place holds each character in a policy of its own.
func TestATextOfAPolicyLeavesTheModulesParsable(t *testing.T) {
	inCondition := func(format string) func(i int, c string) string {
		return func(i int, c string) string {
			return oneRuleSet(fmt.Sprint("s", i), "true", `"condition": `+genJSON(fmt.Sprintf(format, c)))
		}
	}
	for place, set := range map[string]func(i int, c string) string{
		"a string":              inCondition("resource.a == 'x%sy'"),
		"a string that differs": inCondition("resource.a != 'x%sy'"),
		"an element of a list":  inCondition("resource.a IN 'x%sy', 'z'"),
		"a role of a list":      inCondition("subject.roles CONTAINS ANY 'x%sy', 'z'"),
		"a value of a PIP":      inCondition("subject.g CONTAINS 'x%sy'"),
		"an operation":          inCondition("subject allowed 'x%sy' on resource"),
		"a member name":         inCondition("resource['a%sb'] == 'x'"),
		"a pattern":             inCondition("resource.a MATCH x%sy*"),
		"the IDs and the names": func(i int, c string) string {
			s := oneRuleSet("s"+c, "true", `"condition": "subject.g == 'x'", "name": `+genJSON("r"+c))
			s = strings.Replace(s, `"ruleId": "r1"`, `"ruleId": `+genJSON("r"+c), 1)
			s = strings.Replace(s, `"policyId": "p1"`, `"name": `+genJSON("p"+c)+`, "policyId": `+genJSON("p"+c), 1)
			return strings.Replace(s, `"status"`, `"name": `+genJSON("s"+c)+`, "status"`, 1)
		},
		"a role of a simplified policy": func(i int, c string) string {
			return simplifiedSet(fmt.Sprint("s", i), "x"+c+"y")
		},
	} {
		t.Run(place, func(t *testing.T) {
			for i, c := range specialCharacters {
				tree := treeOfSets(t, set(i, c))
				for kind, generate := range map[string]func(*policyir.Tree, *spectables.Table, Options) (*Module, error){
					"check": Generate, "filter": GenerateFilter} {
					m, err := generate(tree, table(t), agentOptions())
					if rej := (*RejectedError)(nil); errors.As(err, &rej) && (c != "\ufeff" || place == "a pattern") {
						continue // the condition language refuses the character in this place, and names the rule
					}
					if err != nil {
						t.Errorf("%q, %s: generation: %v", c, kind, err)
						continue
					}
					for _, text := range []string{m.Text, m.DecisionText} {
						if text == "" {
							continue
						}
						if _, err := rego.New(append([]func(*rego.Rego){rego.Query("data"), rego.Module("gen.rego", text)},
							Builtins()...)...).PrepareForEval(context.Background()); err != nil {
							t.Errorf("%q, %s module: %v", c, kind, err)
						}
					}
				}
			}
		})
	}
}

func TestACommentLineHoldsNoLineBreakAndNoControlCharacter(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb": "a b", "a\rb": "a b", "a\x00b": "a b", "a\x1fb": "a b", "a\x7fb": "a b", "a\u2028b": "a b",
		"a\u2029b": "a b", "a\ufeffb": `a\ufeffb`, "a b": "a b", "a~b": "a~b", "a\u2027b": "a\u2027b", "a\u202ab": "a\u202ab",
	} {
		if got := commentLine(in); got != want {
			t.Errorf("commentLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestALiteralComparesAsTheTextOfThePolicy(t *testing.T) {
	for _, c := range specialCharacters {
		if strings.ContainsAny(c, `\`) {
			continue // an escape of the condition language, not of the module
		}
		tree := treeOfSets(t, oneRuleSet("s1", "true", `"condition": `+genJSON("resource.a == 'x"+c+"y'")))
		m, err := Generate(tree, table(t), agentOptions())
		if err != nil {
			t.Errorf("%q: Generate: %v", c, err)
			continue
		}
		for value, want := range map[string]bool{"x" + c + "y": true, "xy": false} {
			got := evalModule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
				Values: ofUser(map[string]Resolved{keyA: resolved(t, "VALUE", genJSON(value))})})
			if got != want {
				t.Errorf("resource.a == 'x%qy' of a = %q is %t, want %t", c, value, got, want)
			}
		}
	}
}

func TestARoleWithAByteOrderMarkIsReadAsItIs(t *testing.T) {
	const role = "\ufeffADMIN"
	tree := treeOfSets(t, oneRuleSet("s1", "true", `"condition": `+genJSON("subject.roles CONTAINS '"+role+"'")))
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	pq := prepareFilter(t, m)
	for held, want := range map[string]string{role: FilterAllow, "ADMIN": FilterDeny} {
		req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Roles: []jsonvalue.Value{held},
			Values: ofUser(map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", `[`+genJSON(held)+`]`)})}
		if got := evalFilter(t, m, pq, req).Result; got != want {
			t.Errorf("the filter of a subject with the role %q is %s, want %s", held, got, want)
		}
	}
}
