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
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// lookupPair is a lookup as a module's text shows it: the field whose value is
// looked up, "" for a literal, and the field of the index it is looked up in.
type lookupPair struct{ item, index string }

func (p lookupPair) String() string {
	item := p.item
	if item == "" {
		item = "literal"
	}
	return item + " in " + p.index
}

// The parts of a module's text moduleLookups reads. A field of a record is
// input.<field>["<reference>"], input.<field>.<operand> for the operation and
// the resource type, or p_<var>.<field> and p.<field> for a PIP and a pass. A
// value is a string literal, such a field, a variable, or a literal list or
// set.
const (
	fieldRefPattern = `(?:\binput\.(\w+)(?:\["[^"]+"\]|\.\w+)|\bp(?:_\w+)?\.(\w+))`
	valuePattern    = `("(?:[^"\\]|\\.)*"|\binput\.\w+(?:\["[^"]+"\]|\.\w+)|\bp(?:_\w+)?\.\w+|\w+|[\[{])`
)

var (
	fieldRef = regexp.MustCompile(fieldRefPattern)
	// binding matches a loop, some x in v or every x in v, and the
	// membership x in v, which looks x up where it is not a loop.
	binding = regexp.MustCompile(`(\b(?:some|every)\s+(?:\w+,\s*)?)?` + valuePattern + ` in ` + valuePattern)
	// deepCall matches a call that looks a deep up in an index.
	deepCall = regexp.MustCompile(`\b(?:` + deepHitName + `|` + deepIDsName + `)\((\w+), ` + fieldRefPattern + `\)`)
	// subscript matches a field read at a key, which looks the key up.
	subscript   = regexp.MustCompile(fieldRefPattern + `\[("|\w+\])`)
	compareCall = regexp.MustCompile(regexp.QuoteMeta(ListCompareDecl.Name) + `\([^\n]*?\)`)
)

// moduleLookups returns the lookups the text of a module holds, each with a
// line that holds it. It reads every comparison of a value with a field of a
// record that is not a loop over it: x in <field>, deep_hit(a, <field>),
// deep_ids(a, <field>), and <field>[key]. A key of 0 reads the count of an
// idIndex and is not a lookup. A variable stands for the field its loop walks
// on the same line or, failing that, anywhere in the text; a loop over a
// literal stands for a literal. The calls of nc.list.compare are left out:
// compareKinds holds their kinds.
func moduleLookups(text string) map[lookupPair]string {
	text = compareCall.ReplaceAllString(text, "")
	lines := strings.Split(text, "\n")
	global := map[string]string{}
	for _, line := range lines {
		for v, f := range loops(line) {
			global[v] = f
		}
	}
	out := map[lookupPair]string{}
	for _, line := range lines {
		local := loops(line)
		item := func(v string) (string, bool) {
			for range 4 {
				switch {
				case strings.HasPrefix(v, `"`), v == "[", v == "{":
					return "", true
				case fieldRef.MatchString(v):
					return refField(v), true
				}
				f, ok := local[v]
				if !ok {
					f, ok = global[v]
				}
				if !ok {
					return "", false
				}
				v = f
			}
			return "", false
		}
		add := func(v, index string) {
			it, ok := item(v)
			if !ok {
				it = "?" + v
			}
			out[lookupPair{it, index}] = strings.TrimSpace(line)
		}
		for _, m := range binding.FindAllStringSubmatch(line, -1) {
			if m[1] == "" && fieldRef.MatchString(m[3]) {
				add(m[2], refField(m[3]))
			}
		}
		for _, m := range deepCall.FindAllStringSubmatch(line, -1) {
			add(m[1], m[2]+m[3])
		}
		for _, m := range subscript.FindAllStringSubmatch(line, -1) {
			key := m[3]
			if key == `"` {
				add(`""`, m[1]+m[2])
			} else if key != "0]" {
				add(strings.TrimSuffix(key, "]"), m[1]+m[2])
			}
		}
	}
	return out
}

// loops returns the variables the loops of line bind, each with the value it
// walks: a field, another variable, or a literal.
func loops(line string) map[string]string {
	out := map[string]string{}
	for _, m := range binding.FindAllStringSubmatch(line, -1) {
		if m[1] != "" {
			out[m[2]] = m[3]
		}
	}
	return out
}

// refField returns the field a reference of fieldRefPattern reads.
func refField(ref string) string {
	m := fieldRef.FindStringSubmatch(ref)
	return m[1] + m[2]
}

// tableLookups returns the rows of lookups by the pair a module's text shows.
func tableLookups() map[lookupPair]string {
	out := map[lookupPair]string{}
	for name, l := range lookups {
		out[lookupPair{l.item, l.index}] = name
	}
	return out
}

// Every lookup a module holds is a row of lookups, for each condition
// TestNoModuleWalksAListTheItemsOfABulkShare generates: a lookup written
// outside lookupText would be found in no row.
func TestEveryLookupOfAModuleIsInTheTable(t *testing.T) {
	rows := tableLookups()
	for _, op := range []string{"==", "IS SUBSET", "CONTAINS", "CONTAINS ANY", "IN", "!=", "IS NOT SUBSET",
		"NOT CONTAINS", "NOT CONTAINS ANY", "NOT IN"} {
		for _, src := range sharedListSources {
			for _, cond := range sharedListConditions(op, src) {
				m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, listOperandPIPs),
					table(t), agentOptions())
				if err != nil {
					t.Errorf("Generate(%s): %v", cond, err)
					continue
				}
				for p, line := range moduleLookups(m.Text + "\n" + m.DecisionText) {
					if _, ok := rows[p]; !ok {
						t.Errorf("the module of %s looks up %s, which lookups does not hold:\n%s", cond, p, line)
					}
				}
			}
		}
	}
}

// moduleLookups finds each form of lookup the generator writes, and no loop.
func TestModuleLookupsReadsEachFormOfLookup(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       []lookupPair
	}{
		{"a literal", `	"x" in p_subject_g.element_keys`, []lookupPair{{"", "element_keys"}}},
		{"a field", `	input.key["resource.a"] in p_subject_g.element_keys`, []lookupPair{{"key", "element_keys"}}},
		{"a negated field", `	not input.text_key["resource.a"] in input.element_string_keys["subject.g"]`,
			[]lookupPair{{"text_key", "element_string_keys"}}},
		{"a variable of another line", "\tsome x_g_a in input.element_own_keys[\"resource.a\"]\n\tx_g_a in p_subject_g.element_keys",
			[]lookupPair{{"element_own_keys", "element_keys"}}},
		{"a deep hit", `	count([a | some d in input.element_alts["resource.a"]; some a in d; deep_hit(a, p_subject_g.element_index)]) > 0`,
			[]lookupPair{{"element_alts", "element_index"}}},
		{"a deep hit of a literal", `	every d in [[["\"x\"", []]]] { some a in d; deep_hit(a, p_subject_g.subset_index) }`,
			[]lookupPair{{"", "subset_index"}}},
		{"deep ids", `	count({i | some a in input.eq_alts["resource.a"]; some i in deep_ids(a, p_subject_g.eq_ids)}) == p_subject_g.eq_ids[0]`,
			[]lookupPair{{"eq_alts", "eq_ids"}}},
		{"a shape", `	p_subject_g.element_index["[]"]`, []lookupPair{{"", "element_index"}}},
		{"shapes", `	count([s | some s in {"[]", "{}"}; p_subject_g.element_index[s]]) > 0`,
			[]lookupPair{{"", "element_index"}}},
		{"a loop and a class", `	some x in input.element_alts["resource.a"]; p_subject_g.class in {"list"}`, nil},
		{"a call of nc.list.compare", `	nc.list.compare("any", p_subject_g.element_own_keys, p_subject_h.element_keys)`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := moduleLookups(c.text)
			var gotPairs []string
			for p := range got {
				gotPairs = append(gotPairs, p.String())
			}
			var wantPairs []string
			for _, p := range c.want {
				wantPairs = append(wantPairs, p.String())
			}
			if fmt.Sprint(gotPairs) != fmt.Sprint(wantPairs) {
				t.Errorf("moduleLookups(%q) = %v, want %v", c.text, gotPairs, wantPairs)
			}
		})
	}
}
