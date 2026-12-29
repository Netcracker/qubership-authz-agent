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
	"authz-agent/internal/regogen/spectables"
)

// subsetTemplate is the template of IS SUBSET over any two values: every
// element of the left equals an element of the right, and the left has one
// (ADR-0083 R7).
func subsetTemplate(L, R *side, b *tb) (tpl, bool) {
	c := pairCls(L, R)
	// the value on the left is compared with every value the right takes
	if L.ref != nil && R.varies() != "" && R.varies() != L.varies() {
		b.use(L, fieldSubsetLeft)
	}
	t, f := b.compare(compareSubset, L, R, c)
	fs := dnf{f}
	if R.row && L.ref != nil && !L.row {
		// a null on the left equals nothing, whatever a row of check/filter
		// holds on the right
		b.use(L, fieldHasNull)
		fs = append(fs, hasNull(L))
	}
	fs = append(fs, b.onlyNulls(R, L)...)
	return tpl{t: dnf{t}, f: fs, fields: b.fields, rules: map[spectables.ValueRule]bool{spectables.RuleSubset: true}},
		true
}

// onlyNulls is where list is a list of nulls alone and other a row of
// check/filter. A null equals nothing, so a comparison that needs an element of
// list to equal one of other is false there on every row.
func (b *tb) onlyNulls(list, other *side) dnf {
	if !other.row || list.ref == nil || list.row {
		return dnfFalse
	}
	b.use(list, fieldList)
	return dnf{conj(list.bind(), clause{list.check(fieldList, regoCompare(compareEq, "%s", "[null]"), vfact(list), nil)})}
}

// varies names what the value of the side may differ between in one request:
// the items of a bulk request, the operations of an item, the passes of the
// scope, or "" for nothing.
func (s *side) varies() string {
	switch {
	case s.ref == nil || !perItem(s.ref):
		return ""
	case s.ref.Pass:
		return "pass"
	case s.ref.Kind == spectables.KindOperation:
		return "operation"
	}
	return "item"
}
