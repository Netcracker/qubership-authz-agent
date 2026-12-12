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

	"github.com/open-policy-agent/opa/v1/ast"
)

// A lookup is a way a module finds the value of one side of a comparison in
// an index of the other side, rather than walking the other side. [lookups]
// holds every lookup the generator emits, and a template writes the Rego text
// of a lookup only through [lookupText]. Where the other side is a literal
// set with an index, such as the subset_index of 'zz', 'yy' in IS SUBSET, the
// template renders the row of a record's index with the literal index in
// place of the field. A comparison that builds no index, such as
// text_key in {"a", "b"}, is not a lookup here.
//
// Tests read the lookups back from the text of generated modules, each told
// apart by its fields and the shape of its text, so they see only lookups
// into an index of a record. Over the conditions of the shared-list tests,
// one fails on a lookup no row renders. The growth test of a shared list
// fails on a row that no case's module renders into an index of the growing
// list.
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
// a literal, and the deeps of a literal where the lookup reads them. Where
// text is a variable that a loop binds, walks is the field the loop walks, and
// the once form compares that field rather than the variable.
type lookupItem struct {
	text  string
	alts  [][]deep
	walks string
}

// The names of the rows of [lookups].
const (
	lookupLiteralInElementKeys       = "literal in element_keys"
	lookupKeyInElementKeys           = "key in element_keys"
	lookupValueKeyInElementKeys      = "value_key in element_keys"
	lookupOwnKeyInElementKeys        = "element_own_keys in element_keys"
	lookupTextKeyInStringKeys        = "text_key in element_string_keys"
	lookupLiteralShapeInElementIndex = "literal shape in element_index"
	lookupLiteralDeepsInElementIndex = "literal deeps in element_index"
	lookupElementAltsInElementIndex  = "element_alts in element_index"
	lookupLiteralInSubsetIndex       = "literal in subset_index"
	lookupElementAltsInSubsetIndex   = "element_alts in subset_index"
	lookupEqAltsInEqIndex            = "eq_alts in eq_index"
	lookupEqAltsInEqIDs              = "eq_alts in eq_ids"
	lookupElementAltsInSubsetIDs     = "element_alts in subset_ids"
)

// lookups holds every lookup the generator emits, by name.
var lookups = map[string]lookup{
	lookupLiteralInElementKeys:       {item: "", index: fieldElementKeys, form: inForm},
	lookupKeyInElementKeys:           {item: fieldKey, index: fieldElementKeys, form: inForm},
	lookupValueKeyInElementKeys:      {item: fieldValueKey, index: fieldElementKeys, form: inForm},
	lookupOwnKeyInElementKeys:        {item: fieldElementOwnKeys, index: fieldElementKeys, form: inForm, compare: compareAny},
	lookupTextKeyInStringKeys:        {item: fieldTextKey, index: fieldElementStringKeys, form: inForm},
	lookupLiteralShapeInElementIndex: {item: "", index: fieldElementIndex, form: literalShapeForm},
	lookupLiteralDeepsInElementIndex: {item: "", index: fieldElementIndex, form: literalDeepsForm},
	lookupElementAltsInElementIndex:  {item: fieldElementAlts, index: fieldElementIndex, form: deepAnyForm, compare: compareDeepAny},
	lookupLiteralInSubsetIndex:       {item: "", index: fieldSubsetIndex, form: deepAllForm},
	lookupElementAltsInSubsetIndex:   {item: fieldElementAlts, index: fieldSubsetIndex, form: deepAllForm, compare: compareSubset},
	lookupEqAltsInEqIndex:            {item: fieldEqAlts, index: fieldEqIndex, form: eqAllForm, compare: compareEq},
	lookupEqAltsInEqIDs:              {item: fieldEqAlts, index: fieldEqIDs, form: idsForm(false)},
	lookupElementAltsInSubsetIDs:     {item: fieldElementAlts, index: fieldSubsetIDs, form: idsForm(true)},
}

// lookupText returns the Rego texts of the row name of [lookups] for the
// value x and the index ix: where x is found, where it is not, and the once
// forms of both, or "" for each once form where the row has no kind of
// nc.list.compare. It panics on a name [lookups] does not hold, since every
// name is a constant of this file.
func lookupText(name string, x lookupItem, ix string) (holds, fails, holdsOnce, failsOnce string) {
	l, ok := lookups[name]
	if !ok {
		panic(fmt.Sprintf("regogen: no lookup %q", name))
	}
	holds, fails = l.form(x, ix)
	if l.compare != "" {
		walked := x.text
		if x.walks != "" {
			walked = x.walks
		}
		holdsOnce, failsOnce = regoCompare(l.compare, walked, ix), regoNotCompare(l.compare, walked, ix)
	}
	return holds, fails, holdsOnce, failsOnce
}

// lookupFor returns the name of the row of [lookups] that looks the field item
// up in the field index. It panics where no row does, since a template asks
// only for a pair it emits.
func lookupFor(item, index string) string {
	found := ""
	for name, l := range lookups {
		if l.item == item && l.index == index {
			if found != "" {
				panic(fmt.Sprintf("regogen: lookups %q and %q both look %s up in %s", found, name, item, index))
			}
			found = name
		}
	}
	if found == "" {
		panic(fmt.Sprintf("regogen: no lookup of %s in %s", item, index))
	}
	return found
}

// literalLookup returns the row of [lookups] that looks the literals of alts
// up in an element_index: by their shapes where none has a numeric spelling,
// since such a literal equals an element exactly where the index holds its
// shape, and by their deeps otherwise.
func literalLookup(alts [][]deep) string {
	for _, ds := range alts {
		for _, d := range ds {
			if d.text != "" {
				return lookupLiteralDeepsInElementIndex
			}
		}
	}
	return lookupLiteralShapeInElementIndex
}

func inForm(x lookupItem, ix string) (string, string) {
	return x.text + " in " + ix, "not " + x.text + " in " + ix
}

// literalShapeForm looks the literals of x up in ix by the shapes of their
// deeps, whose spellings it does not read; [literalLookup] chooses it only for
// literals whose deeps have none.
func literalShapeForm(x lookupItem, ix string) (string, string) {
	var shapes []*ast.Term
	for _, ds := range x.alts {
		for _, d := range ds {
			shapes = append(shapes, ast.StringTerm(d.shape))
		}
	}
	if len(shapes) == 1 {
		return fmt.Sprintf("%s[%s]", ix, shapes[0]), fmt.Sprintf("not %s[%s]", ix, shapes[0])
	}
	set := ast.SetTerm(shapes...).String()
	// the comprehension keeps s local, so two such lookups can share a clause
	return fmt.Sprintf("count([s | some s in %s; %s[s]]) > 0", set, ix), fmt.Sprintf("every s in %s { not %s[s] }", set, ix)
}

func literalDeepsForm(x lookupItem, ix string) (string, string) {
	a := altsTerm(x.alts).String()
	return regoDeepAny(a, ix), regoDeepNone(a, ix)
}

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
