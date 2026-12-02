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

import "fmt"

// A lookup is a way a module finds the value of one side of a comparison in
// an index of the other side's record, rather than walking the other side.
// [lookups] holds every lookup the generator emits, and a template writes the
// Rego text of a lookup only through [lookupText]. A growth test finds each
// lookup in the text of its cases' modules, and fails on a lookup that is
// missing from the table and on a row that no case reaches.
type lookup struct {
	// item is the field of the record whose value is looked up, or "" where
	// the value is a literal of the condition.
	item string
	// index is the field of the record looked up in.
	index string
	// form returns the Rego texts that hold where the value x is found in the
	// index ix, and where it is not.
	form func(x lookupItem, ix string) (holds, fails string)
	// compare is the kind of nc.list.compare that decides the same lookup
	// once for every item of a bulk ([sharedWalk]), or "" where none does.
	compare string
}

// lookupItem is the value a lookup finds: the text of a field, a variable, or
// a literal, and the deeps of a literal where the lookup reads them.
type lookupItem struct {
	text string
	alts [][]deep
}

// The names of the rows of [lookups].
const (
	lookupLiteralInElementKeys      = "literal in element_keys"
	lookupKeyInElementKeys          = "key in element_keys"
	lookupValueKeyInElementKeys     = "value_key in element_keys"
	lookupOwnKeyInElementKeys       = "element_own_keys in element_keys"
	lookupTextKeyInStringKeys       = "text_key in element_string_keys"
	lookupLiteralInElementIndex     = "literal in element_index"
	lookupElementAltsInElementIndex = "element_alts in element_index"
	lookupLiteralInSubsetIndex      = "literal in subset_index"
	lookupElementAltsInSubsetIndex  = "element_alts in subset_index"
	lookupEqAltsInEqIndex           = "eq_alts in eq_index"
	lookupEqAltsInEqIDs             = "eq_alts in eq_ids"
	lookupElementAltsInSubsetIDs    = "element_alts in subset_ids"
)

// lookups holds every lookup the generator emits, by name.
var lookups = map[string]lookup{
	lookupLiteralInElementKeys:      {item: "", index: fieldElementKeys, form: inForm},
	lookupKeyInElementKeys:          {item: fieldKey, index: fieldElementKeys, form: inForm},
	lookupValueKeyInElementKeys:     {item: fieldValueKey, index: fieldElementKeys, form: inForm},
	lookupOwnKeyInElementKeys:       {item: fieldElementOwnKeys, index: fieldElementKeys, form: inForm, compare: compareAny},
	lookupTextKeyInStringKeys:       {item: fieldTextKey, index: fieldElementStringKeys, form: inForm},
	lookupLiteralInElementIndex:     {item: "", index: fieldElementIndex, form: literalDeepAnyForm},
	lookupElementAltsInElementIndex: {item: fieldElementAlts, index: fieldElementIndex, form: deepAnyForm, compare: compareDeepAny},
	lookupLiteralInSubsetIndex:      {item: "", index: fieldSubsetIndex, form: deepAllForm},
	lookupElementAltsInSubsetIndex:  {item: fieldElementAlts, index: fieldSubsetIndex, form: deepAllForm, compare: compareSubset},
	lookupEqAltsInEqIndex:           {item: fieldEqAlts, index: fieldEqIndex, form: eqAllForm, compare: compareEq},
	lookupEqAltsInEqIDs:             {item: fieldEqAlts, index: fieldEqIDs, form: idsForm(false)},
	lookupElementAltsInSubsetIDs:    {item: fieldElementAlts, index: fieldSubsetIDs, form: idsForm(true)},
}

// lookupText returns the Rego texts of the lookup name of x in ix: where x is
// found, where it is not, and the once forms of both, or "" for each where the
// lookup has no kind of nc.list.compare. It panics on a name [lookups] does
// not hold, since every name is a constant of this file.
func lookupText(name string, x lookupItem, ix string) (holds, fails, holdsOnce, failsOnce string) {
	l, ok := lookups[name]
	if !ok {
		panic(fmt.Sprintf("regogen: no lookup %q", name))
	}
	holds, fails = l.form(x, ix)
	if l.compare != "" {
		holdsOnce, failsOnce = regoCompare(l.compare, x.text, ix), regoNotCompare(l.compare, x.text, ix)
	}
	return holds, fails, holdsOnce, failsOnce
}

func inForm(x lookupItem, ix string) (string, string) {
	return x.text + " in " + ix, "not " + x.text + " in " + ix
}

func literalDeepAnyForm(x lookupItem, ix string) (string, string) { return literalDeepAny(x.alts, ix) }

func deepAnyForm(x lookupItem, ix string) (string, string) {
	return regoDeepAny(x.text, ix), regoDeepNone(x.text, ix)
}

func deepAllForm(x lookupItem, ix string) (string, string) {
	return regoDeepAll(x.text, ix), regoDeepNotAll(x.text, ix)
}

func eqAllForm(x lookupItem, ix string) (string, string) {
	return regoEqAll(x.text, ix), regoEqNotAll(x.text, ix)
}

// idsForm returns the form of a lookup of the deeps of x in an idIndex ix:
// it holds where they find every id of ix. With objects set, x is the
// element_alts of a list, and an element whose deep is an object finds none.
func idsForm(objects bool) func(x lookupItem, ix string) (string, string) {
	return func(x lookupItem, ix string) (string, string) {
		found := regoIDsFound(x.text, ix, objects)
		return fmt.Sprintf("%s == %s[0]", found, ix), fmt.Sprintf("%s != %s[0]", found, ix)
	}
}
