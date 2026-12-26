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

// fieldReadTexts spells, in Rego, a read of each field of a record in the input
// and in a pass value, bare and with the name of an operand. inert is a text of
// the same length that spells none.
func fieldReadTexts() (reads, inert string) {
	var texts []string
	for _, f := range recordFields {
		for _, record := range []string{"input.", "p."} {
			texts = append(texts, record+f, record+f+".operation")
		}
	}
	reads = strings.Join(texts, " ")
	return reads, strings.NewReplacer("input.", "inpux.", "p.", "x.").Replace(reads)
}

// Each policy is compared with the same one whose text is replaced by an inert
// text of the same length, over a request that has a resource value too long to
// compare as a list, and lists too crowded for the left of IS SUBSET.
func TestTheTextsOfAPolicyReadNoFieldOfARecord(t *testing.T) {
	reads, inert := fieldReadTexts()
	const long = 65537
	bodies := map[string]string{
		inappDoc:               `{"a": ` + crowdedOf(16, asItIs) + `, "b": "y"}`,
		"operation == 'write'": `{"a": ` + crowdedOf(16, asItIs) + `, "b": "` + strings.Repeat("x", long) + `"}`,
	}
	for _, place := range []struct {
		name, text, inert string
		// policy is a policy of the target that holds the text
		policy func(target, text string) (pips, set string)
	}{
		{"a string of a condition", reads, inert, func(target, text string) (string, string) {
			return inappPIPs, inappSet("s1", target, inappDUP, inappPolicy("p1", "true", inappDUP, inappRule("r1", "true",
				"resource.a CONTAINS 'z' AND resource.b == '"+text+"' OR subject.tok == '"+text+"'", "ALLOW")))
		}},
		{"a string of a target", reads, inert, func(target, text string) (string, string) {
			return inappPIPs, inappSet("s1", target, inappDUP, inappPolicy("p1", "true", inappDUP, inappRule("r1",
				"resource.a CONTAINS 'z' AND resource.b == '"+text+"' OR subject.tok == '"+text+"'", "true", "ALLOW")))
		}},
		{"the IDs", reads, inert, func(target, text string) (string, string) {
			return inappPIPs, inappSet("s1 "+text, target, inappDUP, inappPolicy("p1 "+text, "true", inappDUP,
				inappRule("r1 "+text, "true", "resource.a CONTAINS 'z' AND resource.b == 'z' OR subject.tok == 'z'", "ALLOW")))
		}},
		{"a path of the resource", "input.list", "inpux.list", func(target, text string) (string, string) {
			return inappPIPs, inappSet("s1", target, inappDUP, inappPolicy("p1", "true", inappDUP, inappRule("r1", "true",
				"resource.a CONTAINS 'z' AND resource.b == 'z' AND resource."+text+" == 'z' OR subject.tok == 'z'", "ALLOW")))
		}},
		{"the name of a PIP", "input.list", "inpux.list", func(target, text string) (string, string) {
			return strings.TrimSuffix(inappPIPs, "]}") + `, {"tenantId": "t1", "name": "subject.` + text +
					`", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/named"}]}`,
				inappSet("s1", target, inappDUP, inappPolicy("p1", "true", inappDUP, inappRule("r1", "true",
					"resource.a CONTAINS 'z' AND resource.b == 'z' OR subject.tok == 'z' OR subject."+text+" == 'z'", "ALLOW")))
		}},
	} {
		for target, body := range bodies {
			t.Run(place.name+" of a policy for "+target, func(t *testing.T) {
				r := inappRequest{claims: strings.Replace(inappClaims, `"c": "t"`, `"c": `+crowdedOf(16, asItIs), 1),
					items: []Body{inappItem(t, "read", body), inappItem(t, "delete", body)}}
				load := func(text string) *inappModule {
					pips, set := place.policy(target, text)
					return inappLoadWith(t, pips, []string{set, inappSet("s2", inappDoc, inappDUP,
						inappPolicy("p2", "true", inappDUP, inappRule("r2", "true", "true", "ALLOW")))})
				}
				got, want := load(place.text), load(place.inert)
				for _, mode := range inappModes {
					was, is := want.answer(t, mode, r), got.answer(t, mode, r)
					for i, prepared := range is.prepared {
						is.prepared[i] = map[string]string{}
						for k, v := range prepared {
							is.prepared[i][strings.ReplaceAll(k, place.text, place.inert)] = strings.ReplaceAll(v, place.text, place.inert)
						}
					}
					if slices.ContainsFunc(was.answers, func(a string) bool { return strings.HasPrefix(a, "error") }) {
						t.Errorf("%s: with the text %.40q: %.300q, want an answer", mode, place.inert, was.answers)
					}
					for k, v := range inappDiffer(was, is) {
						t.Errorf("%s: the %s with the text %.40q in place of %.40q: %s", mode, k, place.text, place.inert, v)
					}
				}
			})
		}
	}
}

func TestAPolicyThatAppliesReadsAValueTooLongToCompare(t *testing.T) {
	m := inappLoad(t, []string{inappSet("s1", inappDoc, inappDUP, inappPolicy("p1", "true", inappDUP,
		inappRule("r1", "true", "resource.b == 'p.list'", "ALLOW")))})
	body := `{"b": "` + strings.Repeat("x", 65537) + `"}`
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", body), inappItem(t, "delete", body)}}
	for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
		const want = "the value of resource.b holds a string, a member key, or a number of more than 65536 bytes"
		if got := m.answer(t, mode, r).answers[0]; !strings.HasPrefix(got, "error: ") || !strings.Contains(got, want) {
			t.Errorf("%s = %.200q, want an error with %q", mode, got, want)
		}
	}
}
