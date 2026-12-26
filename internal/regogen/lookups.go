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
)

// A lookup is a way a module finds the value of one side of a comparison in
// an index of the other side, rather than walking the other side. [lookups]
// holds every lookup the generator emits, and a template writes the Rego text
// of a lookup only through [lookupText]. A comparison that builds no index,
// such as text_key in {"a", "b"}, is not a lookup here, and neither is
// nc.list.compare, which finds the elements in Go.
//
// Tests read the lookups back from the text of generated modules, each told
// apart by its fields, so they see only lookups into an index of a record.
// Over the conditions of the shared-list tests, one fails on a lookup no row
// renders. The growth test of a shared list fails on a row that no case's
// module renders into an index of the growing list.
type lookup struct {
	// item is the field of the record whose value is looked up, or "" where
	// the value is a literal of the condition.
	item string
	// index is the field of the record looked up in.
	index string
}

// The names of the rows of [lookups].
const (
	lookupLiteralInElementKeys  = "literal in element_keys"
	lookupKeyInElementKeys      = "key in element_keys"
	lookupValueKeyInElementKeys = "value_key in element_keys"
	lookupTextKeyInStringKeys   = "text_key in element_string_keys"
)

// lookups holds every lookup the generator emits, by name.
var lookups = map[string]lookup{
	lookupLiteralInElementKeys:  {item: "", index: fieldElementKeys},
	lookupKeyInElementKeys:      {item: fieldKey, index: fieldElementKeys},
	lookupValueKeyInElementKeys: {item: fieldValueKey, index: fieldElementKeys},
	lookupTextKeyInStringKeys:   {item: fieldTextKey, index: fieldElementStringKeys},
}

// lookupText returns the Rego texts of the row name of [lookups] for the text
// x of a field or a literal and the index ix: where x is found, and where it
// is not. It panics on a name [lookups] does not hold, since every name is a
// constant of this file.
func lookupText(name, x, ix string) (holds, fails string) {
	if _, ok := lookups[name]; !ok {
		panic(fmt.Sprintf("regogen: no lookup %q", name))
	}
	return x + " in " + ix, "not " + x + " in " + ix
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
