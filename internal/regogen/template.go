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
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// tpl is the template of a value-dependent cell: the true and the false rows
// of the comparison of two values, and the record fields the true rows read of
// each side.
type tpl struct {
	t, f   dnf
	fields map[*side]map[string]bool
	// u holds where a value leaves the comparison on neither rail, which the
	// specification calls ERR; it is false where every value decides.
	u dnf
	// rules are the value rules the template implements; a cell that names
	// another rule is not this template's.
	rules map[spectables.ValueRule]bool
}

// fieldClasses lists the classes of the domain of s whose record carries
// every field the true rows read of s, as [record] writes them.
func (t tpl) fieldClasses(s *side) []spectables.Class {
	var out []spectables.Class
	for _, cl := range s.ref.domain.Classes {
		ok := true
		for f := range t.fields[s] {
			if !fieldOf(f, cl) {
				ok = false
			}
		}
		if ok {
			out = append(out, cl)
		}
	}
	return out
}

// fieldOf reports whether [record] writes field f, which the module reads,
// for a value of class cl: key, match_key, and number for s and n; value_key
// for s; element_keys, element_own_keys, and element_string_keys for every
// class but z; text and the segments for s; text_key, eq_alts, eq_index, and
// eq_ids for the lists and the object.
// Any other field, such as has_null, keeps the check of the class.
func fieldOf(f string, cl spectables.Class) bool {
	switch f {
	case fieldKey, fieldNumber, fieldMatchKey:
		return cl == spectables.ClassString || cl == spectables.ClassScalar
	case fieldValueKey:
		return cl == spectables.ClassString
	case fieldElementKeys, fieldElementOwnKeys, fieldElementStringKeys:
		return cl != spectables.ClassNull
	case fieldText, fieldSegments:
		return cl == spectables.ClassString
	case fieldTextKey, fieldEqAlts, fieldEqIndex, fieldEqIDs:
		return cl == spectables.ClassList || cl == spectables.ClassPIPList || isStructure(cl)
	}
	return false
}

// isStructureOrList reports whether cl is a list or an object.
func isStructureOrList(cl spectables.Class) bool {
	return isListClass(cl) || cl == spectables.ClassObject
}

// isListClass reports whether cl is a list.
func isListClass(cl spectables.Class) bool {
	return cl == spectables.ClassList || cl == spectables.ClassPIPList || cl == spectables.ClassNullElement ||
		cl == spectables.ClassNested
}

// isStructure reports whether cl is a list with a null, a list or object
// element, or an object.
func isStructure(cl spectables.Class) bool {
	return cl == spectables.ClassNullElement || cl == spectables.ClassNested || cl == spectables.ClassObject
}

func lit(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func setLit(keys []string) string {
	if len(keys) == 0 {
		return "set()"
	}
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	parts := make([]string, len(sorted))
	for i, k := range sorted {
		parts[i] = lit(k)
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

type tb struct {
	fields map[*side]map[string]bool
}

func (b *tb) use(s *side, f string) {
	if s.ref == nil {
		return
	}
	s.ref.read |= fieldBit(f)
	if b.fields[s] == nil {
		b.fields[s] = map[string]bool{}
	}
	b.fields[s][f] = true
}

// key is the key of a scalar side, as a literal or a field.
func (b *tb) key(s *side) string {
	if s.ref == nil {
		return lit(s.lit.key)
	}
	b.use(s, fieldKey)
	return s.field(fieldKey)
}

// elementKeys is the set of element keys of a list side, as a literal or a
// field.
func (b *tb) elementKeys(s *side) string {
	if s.ref == nil {
		return setLit(s.lit.keys)
	}
	b.use(s, fieldElementKeys)
	return s.field(fieldElementKeys)
}

// stringKeys is the set of the keys of the string elements of reference
// side s ([Record.ElementStringKeys]).
func (b *tb) stringKeys(s *side) string {
	b.use(s, fieldElementStringKeys)
	return s.field(fieldElementStringKeys)
}

func vfact(s *side) fact {
	if s.ref == nil {
		return fact{}
	}
	return fact{ref: s.ref.ID, field: factValue}
}

func isScalar(c spectables.Class) bool {
	return c == spectables.ClassString || c == spectables.ClassScalar
}

func isRes(k spectables.Kind) bool {
	return k == spectables.KindResource || k == spectables.KindResPath || k == spectables.KindResNested ||
		k == spectables.KindResJSONPath
}

// negated maps an operator to the one it negates within the value-by-value
// case.
var negated = map[spectables.Operator]spectables.Operator{
	spectables.OpNE: spectables.OpEQ, spectables.OpNotIn: spectables.OpIn,
	spectables.OpNotContains: spectables.OpContains, spectables.OpNotContainsAny: spectables.OpContainsAny,
	spectables.OpNotMatch: spectables.OpMatch, spectables.OpIsNotSubset: spectables.OpIsSubset,
}

// elementRule maps each operator that compares the elements of its two
// sides to the value rule its by_value cells name for that comparison.
var elementRule = map[spectables.Operator]spectables.ValueRule{
	spectables.OpIn:          spectables.RuleInAny,
	spectables.OpContains:    spectables.RuleContainsAny,
	spectables.OpContainsAny: spectables.RuleContainsAny,
}

// template returns the rows of a comparison between a value of class cl on the
// left and one of class cr on the right, and false when no template covers the
// pair. The cells say where a template applies, and the templates say how
// the values decide. pipNulls is set where the cell names the rule
// null_element_ends: a pip_list then may hold a null element, as a GENERAL
// or FILTERED answer of several values does whatever its elements are.
func template(op spectables.Operator, L, R *side, cl, cr spectables.Class, pipNulls bool) (tpl, bool) {
	if _, ok := negated[op]; ok {
		return valueTemplate(op, L, R, cl, cr, pipNulls)
	}
	// A list that may hold a null element (class list_with_null, a SINGLE_ODD
	// list read as one, or a pip_list under pipNulls) fails the comparison
	// (ERR) when it holds one, on one side of a collection operator: the
	// right of IN, the left of CONTAINS, and the left of CONTAINS ANY when
	// the right holds none. Both rails require that side to hold no null
	// element, and u holds where it holds one; elsewhere the null element has
	// no key and the list compares as any other.
	nullable := func(c spectables.Class) bool {
		return c == spectables.ClassNullElement || c == spectables.ClassPIPList && pipNulls
	}
	var ends, unlessNull *side
	switch op {
	case spectables.OpIn:
		if nullable(cr) {
			ends = R
		}
	case spectables.OpContains:
		if nullable(cl) {
			ends = L
		}
	case spectables.OpContainsAny:
		switch {
		case !nullable(cl) || cr == spectables.ClassNullElement:
			// with a null on both sides the values are compared, and a null
			// equals nothing, so the keys without it decide
		case nullable(cr):
			// the left's null ends the comparison where the right holds
			// none; where both hold one, the values decide
			ends, unlessNull = L, R
		default:
			ends = L
		}
	}
	t, ok := valueTemplate(op, L, R, cl, cr, pipNulls)
	if !ok || ends == nil || ends.ref == nil {
		return t, ok
	}
	g := dnf{conj(ends.bind(), clause{{cls: ends.cls(clsCheck), text: "not " + ends.field(fieldHasNull),
		fact: vfact(ends), test: refTest(ends, &test{kind: "non0"})}})}
	u := hasNull(ends)
	if unlessNull != nil && unlessNull.ref != nil {
		g = append(g, hasNull(unlessNull))
		u = conj(u, unlessNull.bind(), clause{{cls: unlessNull.cls(clsCheck),
			text: "not " + unlessNull.field(fieldHasNull), fact: vfact(unlessNull)}})
		markHasNull(t, unlessNull)
	}
	t.t = prod(g, t.t)
	t.f = prod(g, t.f)
	t.u = union(prod(g, t.u), dnf{u})
	markHasNull(t, ends)
	t.rules[spectables.RuleNullElementEnds] = true
	return t, true
}

// markHasNull records that the rows of t read has_null of s.
func markHasNull(t tpl, s *side) {
	if t.fields[s] == nil {
		t.fields[s] = map[string]bool{}
	}
	t.fields[s][fieldHasNull] = true
}

// hasNull is the clause where list s holds a null element.
func hasNull(s *side) clause {
	return conj(s.bind(), clause{{cls: s.cls(clsCheck), text: s.field(fieldHasNull), fact: vfact(s)}})
}

func valueTemplate(op spectables.Operator, L, R *side, cl, cr spectables.Class, pipNulls bool) (tpl, bool) {
	if pos, ok := negated[op]; ok {
		t, ok := template(pos, L, R, cl, cr, pipNulls)
		if !ok {
			return tpl{}, false
		}
		// the true rows of the negation are the false rows of the operator,
		// which carry their own checks; the fields its true rows read are
		// the fields those checks read
		fields := map[*side]map[string]bool{}
		for _, s := range []*side{L, R} {
			if s != nil && s.ref != nil {
				fields[s] = map[string]bool{"guard": true}
			}
		}
		return tpl{t: t.f, f: t.t, fields: fields, u: t.u, rules: t.rules}, true
	}
	if (op == spectables.OpIsEmpty || op == spectables.OpIsNotEmpty) && L.ref != nil && isListClass(cl) {
		// a list in state VALUE is empty by its length: the whole resource
		// [], or a subject list (rule empty)
		empty := conj(L.bind(), clause{{cls: L.cls(clsCheck), text: L.field(fieldLength) + " == 0", fact: vfact(L)}})
		full := conj(L.bind(), clause{{cls: L.cls(clsCheck), text: L.field(fieldLength) + " > 0", fact: vfact(L)}})
		if op == spectables.OpIsNotEmpty {
			empty, full = full, empty
		}
		return tpl{t: dnf{empty}, f: dnf{full}, fields: map[*side]map[string]bool{L: {fieldLength: true}},
			rules: map[spectables.ValueRule]bool{spectables.RuleEmpty: true}}, true
	}
	if R == nil {
		return tpl{}, false
	}
	b := &tb{fields: map[*side]map[string]bool{}}
	out := func(rule spectables.ValueRule, t, f dnf) (tpl, bool) {
		return tpl{t: t, f: f, fields: b.fields, rules: map[spectables.ValueRule]bool{rule: true}}, true
	}
	lref, rref := L.ref != nil, R.ref != nil
	net := lref && L.ref.Network || rref && R.ref.Network
	if op == spectables.OpContains && rref && isRes(R.kind) && isListClass(cr) {
		// a resource attribute on the right is one value, and no element
		// equals a list (right_attribute_one_value,
		// contains_right_attribute_list_false)
		b.use(L, fieldElementKeys)
		return out(spectables.RuleContainsRightAttributeList, dnfFalse, dnf{conj(L.bind(), R.bind())})
	}
	if rule, ok := elementRule[op]; ok && (cl == spectables.ClassNull && lref || cr == spectables.ClassNull && rref) {
		// the rule compares the elements of the two sides, and a null holds
		// no element and equals none, so a null on either side makes the
		// comparison false; a null element on the side that ends the
		// comparison fails it first, which the guard of template decides
		return out(rule, dnfFalse, dnf{conj(L.bind(), R.bind())})
	}
	if op == spectables.OpEQ && (isStructureOrList(cl) && cr == spectables.ClassString && lref ||
		cl == spectables.ClassString && isStructureOrList(cr) && rref) {
		// a list or an object equals a string by its structure text under
		// equalsIgnoreCase: value_op reaches it for a list on the left
		// (structure_text_left), eq for every other order (eq)
		structure, text := L, R
		if !isStructureOrList(cl) {
			structure, text = R, L
		}
		b.use(structure, fieldTextKey)
		bind := conj(L.bind(), R.bind())
		c := clsCheck
		if net {
			c = clsAfterBuilt
		}
		t := conj(bind, clause{{cls: c, text: structure.field(fieldTextKey) + " == " + b.key(text), fact: vfact(structure)}})
		f := conj(bind, clause{{cls: c, text: structure.field(fieldTextKey) + " != " + b.key(text), fact: vfact(structure)}})
		tp, _ := out(spectables.RuleEq, dnf{t}, dnf{f})
		tp.rules[spectables.RuleStructureTextLeft] = true
		return tp, true
	}
	if op == spectables.OpContains && cl == spectables.ClassObject && cr == spectables.ClassString && lref {
		// an object on the left of CONTAINS equals a string by its structure text
		b.use(L, fieldTextKey)
		bind := conj(L.bind(), R.bind())
		c := L.cls(clsCheck)
		if net {
			c = clsAfterBuilt
		}
		t := conj(bind, clause{{cls: c, text: L.field(fieldTextKey) + " == " + b.key(R), fact: vfact(L)}})
		f := conj(bind, clause{{cls: c, text: L.field(fieldTextKey) + " != " + b.key(R), fact: vfact(L)}})
		return out(spectables.RuleStructureTextLeft, dnf{t}, dnf{f})
	}
	if op == spectables.OpContains && cl == spectables.ClassObject && isListClass(cr) && lref && rref &&
		!isRes(R.kind) {
		// an object on the left of CONTAINS contains a string by its text or
		// an equal object, never a list
		return out(spectables.RuleObjectEq, dnfFalse, dnf{conj(L.bind(), R.bind())})
	}
	if op == spectables.OpIn && lref && !rref && (isListClass(cl) || cl == spectables.ClassObject) {
		// a list or an object on the left of IN is in a literal list holding
		// its structure text
		b.use(L, fieldTextKey)
		keys := R.lit.keys
		t := conj(L.bind(), clause{{cls: L.cls(clsCheck), text: L.field(fieldTextKey) + " in " + setLit(keys), fact: vfact(L)}})
		f := conj(L.bind(), clause{{cls: L.cls(clsCheck), text: "not " + L.field(fieldTextKey) + " in " + setLit(keys),
			fact: vfact(L)}})
		return out(spectables.RuleStructureTextLeft, dnf{t}, dnf{f})
	}
	if (op == spectables.OpIn || op == spectables.OpContains || op == spectables.OpEQ) &&
		cl == spectables.ClassObject && cr == spectables.ClassObject && lref && rref {
		// two objects are equal by their members: the same names, each value
		// equal, a list inside in order (ADR-0083 R6)
		t, f := b.eqStructures(L, R, net)
		// IN and CONTAINS reach the comparison through object_eq, == through
		// eq
		tp, _ := out(spectables.RuleObjectEq, t, f)
		tp.rules[spectables.RuleEq] = true
		return tp, true
	}
	switch op {
	case spectables.OpIsSubset:
		return subsetTemplate(L, R, b)
	case spectables.OpLT, spectables.OpLE, spectables.OpGT, spectables.OpGE:
		if !isScalar(cl) || !isScalar(cr) {
			return tpl{}, false
		}
		return relTemplate(op, L, R, b)
	case spectables.OpMatch:
		if cl != spectables.ClassString || !R.isPattern() || !lref {
			return tpl{}, false
		}
		rx, err := matchRegex(R.pattern)
		if err != nil {
			return tpl{}, false
		}
		re, err := regexp.Compile(rx)
		if err != nil {
			return tpl{}, false
		}
		b.use(L, fieldText)
		call := expr{cls: L.cls(clsCheck), text: fmt.Sprintf("regex.match(%s, %s)", lit(rx), L.field(fieldText)),
			fact: vfact(L), test: refTest(L, &test{kind: "match", rx: re})}
		t := conj(L.bind(), clause{call})
		if !L.ref.Network {
			if guards := segmentGuards(R.pattern, L); len(guards) > 0 {
				L.ref.Segments = true
				t = conj(guards, t)
			}
		}
		f := conj(L.bind(), clause{{cls: L.cls(clsCheck),
			text: fmt.Sprintf("not regex.match(%s, %s)", lit(rx), L.field(fieldText)), fact: vfact(L),
			test: refTest(L, &test{kind: "nomatch", rx: re})}})
		return out(spectables.RuleMatch, dnf{t}, dnf{f})
	case spectables.OpEQ:
		// a null element is an element of the set too
		listOrNested := func(c spectables.Class) bool {
			return c == spectables.ClassList || c == spectables.ClassNested || c == spectables.ClassNullElement
		}
		if listOrNested(cl) && listOrNested(cr) && lref && rref {
			// two lists are equal as sets of elements, each compared by
			// value (ADR-0083 R6)
			t, f := b.eqStructures(L, R, net)
			return out(spectables.RuleListEq, t, f)
		}
		if (cl == spectables.ClassScalar || cl == spectables.ClassObject || cl == spectables.ClassNull) &&
			isListClass(cr) && rref {
			// a number, a boolean, an object, or a null equals no list: only a
			// string is compared with a list's structure text
			return out(spectables.RuleEq, dnfFalse, dnf{conj(L.bind(), R.bind())})
		}
		if !isScalar(cl) || !isScalar(cr) || !lref && !rref {
			return tpl{}, false
		}
		if lref && rref {
			c := clsCheck
			if net {
				c = clsAfterBuilt
			}
			t, f := b.eqRefs(L, R, cl, cr, c)
			return out(spectables.RuleEq, t, dnf{f})
		}
		ref, lits, rc := L, R, cl
		if !lref {
			ref, lits, rc = R, L, cr
		}
		t, f := b.eqLiteral(ref, lits.lit.keys, rc)
		return out(spectables.RuleEq, t, dnf{f})
	case spectables.OpIn:
		if (cl == spectables.ClassList || isStructure(cl)) && lref && rref {
			// a list or an object on the left is in the right when a string
			// there equals its structure text; an element of the right that is
			// a list or an object does not match it, whatever its text
			b.use(L, fieldTextKey)
			c := clsCheck
			if net {
				c = clsAfterBuilt
			}
			bind := conj(L.bind(), R.bind())
			holds, fails, _, _ := lookupText(lookupTextKeyInStringKeys, lookupItem{text: L.field(fieldTextKey)}, b.stringKeys(R))
			t := conj(bind, clause{{cls: c, text: holds, fact: vfact(L)}})
			f := conj(bind, clause{{cls: c, text: fails, fact: vfact(L)}})
			return out(spectables.RuleStructureTextLeft, dnf{t}, dnf{f})
		}
		rightOK := isScalar(cr) || cr == spectables.ClassList || cr == spectables.ClassPIPList ||
			isStructure(cr) && rref
		if !isScalar(cl) || !rightOK {
			return tpl{}, false
		}
		if !lref {
			if !rref {
				return tpl{}, false
			}
			// each own token of the literal is a clause of its own, which
			// the OPA rule index files under the token
			var t dnf
			var f clause
			eks := b.elementKeys(R)
			for _, k := range L.lit.own {
				holds, fails, _, _ := lookupText(lookupLiteralInElementKeys, lookupItem{text: lit(k)}, eks)
				t = append(t, conj(R.bind(), clause{{cls: R.cls(clsIndexIn), text: holds, fact: vfact(R),
					test: refTest(R, &test{kind: "has", val: k})}}))
				f = append(f, expr{cls: R.cls(clsCheck), text: fails,
					fact: vfact(R), test: refTest(R, &test{kind: "nothas", val: k})})
			}
			return out(spectables.RuleInAny, t, dnf{conj(R.bind(), f)})
		}
		if !rref {
			t, f := b.eqLiteral(L, R.lit.keys, cl)
			return out(spectables.RuleInAny, t, dnf{f})
		}
		c := clsCheck
		if net {
			c = clsAfterBuilt
		}
		bind := conj(L.bind(), R.bind())
		var t dnf
		var f clause
		for _, lf := range ownFields(cl) {
			b.use(L, lf)
			inref := func(kind string) *test {
				if t := pairTest(kind, L, R); t != nil {
					t.field = scalarField(lf)
					return t
				}
				return nil
			}
			holds, fails, _, _ := lookupText(lookupFor(lf, fieldElementKeys), lookupItem{text: L.field(lf)}, b.elementKeys(R))
			t = append(t, conj(bind, clause{{cls: c, text: holds, fact: vfact(L), test: inref("inref")}}))
			f = append(f, expr{cls: c, text: fails, fact: vfact(L), test: inref("notinref")})
		}
		return out(spectables.RuleInAny, t, dnf{conj(bind, f)})
	case spectables.OpContains, spectables.OpContainsAny:
		listy := func(c spectables.Class) bool {
			return isScalar(c) || c == spectables.ClassList || c == spectables.ClassPIPList || isStructure(c)
		}
		subjectList := cr == spectables.ClassList || cr == spectables.ClassNullElement ||
			cr == spectables.ClassNested
		if op == spectables.OpContains && rref && !isScalar(cr) && cr != spectables.ClassObject &&
			(!subjectList || isRes(R.kind)) {
			// a list on the right of CONTAINS is one value, unless it is a
			// list of class list, list_with_null, or nested_list of the
			// subject or a PIP, whose cells
			// add right_list_scalar_ops: the template then sees a list of at
			// most one value
			return tpl{}, false
		}
		if !listy(cl) || !listy(cr) {
			return tpl{}, false
		}
		structured := func(c spectables.Class) bool {
			return c == spectables.ClassNested || c == spectables.ClassNullElement || c == spectables.ClassObject
		}
		// two PIP answers of several values may each hold a list or an
		// object, whatever their class says: a GENERAL or FILTERED answer
		// may, and a HEADER answer of strings alone compares the same either
		// way
		bothPIPLists := cl == spectables.ClassPIPList && cr == spectables.ClassPIPList
		if structured(cl) || structured(cr) || bothPIPLists {
			// a list or an object takes part, so elements are equal as eq
			// says, which their deeps give (Record.ElementAlts)
			c := clsCheck
			if net {
				c = clsAfterBuilt
			}
			if !lref || !rref {
				// a literal is a scalar or a list of scalars, equal to an
				// element exactly where one of its deeps is in that
				// element's index
				lits, other := L, R
				if lref {
					lits, other = R, L
				}
				b.use(other, fieldElementIndex)
				ix := other.field(fieldElementIndex)
				anyText, noneText, _, _ := lookupText(literalLookup(lits.lit.alts), lookupItem{alts: lits.lit.alts}, ix)
				test := func(kind string) *test { return refTest(other, &test{kind: kind, alts: lits.lit.alts}) }
				t := conj(other.bind(), clause{{cls: other.cls(c), text: anyText, fact: vfact(other),
					test: rightTest(test("deepany"))}})
				f := conj(other.bind(), clause{{cls: other.cls(c), text: noneText, fact: vfact(other),
					test: rightTest(test("deepnone"))}})
				return out(spectables.RuleContainsAny, dnf{t}, dnf{f})
			}
			it, other := walkedSide(L, R)
			b.use(it, fieldElementAlts)
			b.use(other, fieldElementIndex)
			bind := conj(L.bind(), R.bind())
			alts, ix := it.field(fieldElementAlts), other.field(fieldElementIndex)
			holds, fails, holdsOnce, failsOnce := lookupText(lookupElementAltsInElementIndex, lookupItem{text: alts}, ix)
			t := conj(bind, clause{{cls: c, text: holds, fact: vfact(it),
				test: pairTest("deepany", it, other), once: onceText(it, other, holdsOnce)}})
			f := conj(bind, clause{{cls: c, text: fails, fact: vfact(it),
				test: pairTest("deepnone", it, other), once: onceText(it, other, failsOnce)}})
			return out(spectables.RuleContainsAny, dnf{t}, dnf{f})
		}
		// With literals on one side, each literal gets a clause of its own,
		// "k" in element_keys, because the OPA rule index files such a clause
		// under k and skips it for a request whose element_keys lacks k. One
		// clause for all literals, some x in element_keys; x in {...}, is a
		// loop the index cannot file, so every request evaluates it. The
		// false rows look each literal up too, rather than walk the list.
		if !lref || !rref {
			if !lref && !rref {
				return tpl{}, false
			}
			ref, lits := L, R
			if !lref {
				ref, lits = R, L
			}
			ks := b.elementKeys(ref)
			var ts dnf
			var f clause
			for _, k := range lits.lit.own {
				holds, fails, _, _ := lookupText(lookupLiteralInElementKeys, lookupItem{text: lit(k)}, ks)
				ts = append(ts, conj(ref.bind(), clause{{cls: ref.cls(clsIndexIn), text: holds,
					fact: vfact(ref), test: refTest(ref, &test{kind: "has", val: k})}}))
				f = append(f, expr{cls: ref.cls(clsCheck), text: fails, fact: vfact(ref),
					test: refTest(ref, &test{kind: "nothas", val: k})})
			}
			return out(spectables.RuleContainsAny, union(ts), dnf{conj(ref.bind(), f)})
		}
		c := clsCheck
		if net {
			c = clsAfterBuilt
		}
		v := "x_" + L.ref.Var + "_" + R.ref.Var
		bind := conj(L.bind(), R.bind())
		it, other := walkedSide(L, R)
		b.use(it, fieldElementOwnKeys)
		own := it.field(fieldElementOwnKeys)
		keys := b.elementKeys(other)
		pair := func(kind string) *test {
			if t := pairTest(kind, it, other); t != nil {
				t.field = fieldElementOwnKeys
				return t
			}
			return nil
		}
		holds, fails, holdsOnce, failsOnce := lookupText(lookupOwnKeyInElementKeys, lookupItem{text: v, walks: own}, keys)
		anyOnce, noneOnce := onceText(it, other, holdsOnce), onceText(it, other, failsOnce)
		t := conj(bind, clause{{cls: c, text: fmt.Sprintf("some %s in %s", v, own), fact: vfact(it),
			test: pair("overlap"), once: anyOnce},
			{cls: c, text: holds, fact: vfact(other), test: pairTest("noop", it, other), once: anyOnce}})
		f := conj(bind, clause{{cls: c, fact: vfact(it), test: pair("disjoint"),
			text: fmt.Sprintf("every %s in %s { %s }", v, own, fails), once: noneOnce}})
		return out(spectables.RuleContainsAny, dnf{t}, dnf{f})
	}
	return tpl{}, false
}

// walkedSide orders the references of CONTAINS ANY as its loop takes them:
// the loop walks the elements of the side it returns first and looks each up
// in the other. CONTAINS ANY holds where an element of one side equals one of
// the other, so either order gives the same outcome. The walked side is R
// where R alone differs per bulk item ([sharedLeft]): the value the items
// share is then looked up by key rather than walked once per item.
func walkedSide(L, R *side) (it, other *side) {
	if sharedLeft(L, R) {
		return R, L
	}
	return L, R
}

// matchRegex is the [policyir.Pattern.Anchored] of a MATCH pattern.
func matchRegex(pattern string) (string, error) {
	return policyir.Pattern{Text: pattern}.Anchored()
}

// segmentGuards are equalities the value of s must satisfy to match the
// pattern: its literal path segments, counted from the start up to the first
// segment that can span a slash and from the end after the last one, and the
// number of segments when no segment can. The index of OPA uses each of them.
// The regular expression of the pattern implies every guard, so a guard's
// group test holds whatever the value.
func segmentGuards(pattern string, s *side) clause {
	const most = 3
	isMeta := func(s string) bool { return strings.ContainsAny(s, `*?().[]{}+^$|\`) }
	breaks := func(s string) bool { return strings.Contains(s, "**") || strings.Contains(s, ".") }
	if strings.ContainsAny(pattern, `[]{}+^$|\`) {
		return nil
	}
	segs := strings.Split(pattern, "/")
	first, last := -1, -1
	for i, seg := range segs {
		if breaks(seg) {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	var out clause
	guard := func(text string) {
		out = append(out, expr{cls: clsIndexEq, text: text, test: refTest(s, &test{kind: "noop"})})
	}
	if first < 0 {
		guard(fmt.Sprintf("%s == %d", s.field(fieldSegmentCount), len(segs)))
	}
	head := segs
	if first >= 0 {
		head = segs[:first]
	}
	n := 0
	for i := len(head) - 1; i >= 0 && n < most; i-- {
		if head[i] != "" && !isMeta(head[i]) {
			guard(fmt.Sprintf("%s[%d] == %s", s.field(fieldSegments), i, lit(head[i])))
			n++
		}
	}
	if last >= 0 {
		tail := segs[last+1:]
		for j := 0; j < len(tail) && len(out) < most+1; j++ {
			x := tail[len(tail)-1-j]
			if x != "" && !isMeta(x) {
				guard(fmt.Sprintf("%s[%d] == %s", s.field(fieldSegmentsFromEnd), j, lit(x)))
			}
		}
	}
	return out
}

// refTest returns t for the reference of s, or nil when the group evaluator
// cannot read s: a literal or a network PIP.
func refTest(s *side, t *test) *test {
	if s.ref == nil || s.ref.Network {
		return nil
	}
	t.ref = s.ref.ID
	return t
}

// eqLiteral returns the rows where the scalar reference s of class cl equals
// a literal whose match tokens are match, and the clause where it does not:
// where the own tokens of s, its key and value_key, meet match.
func (b *tb) eqLiteral(s *side, match []string, cl spectables.Class) (dnf, clause) {
	keys, values := splitTokens(match, cl == spectables.ClassString)
	var t dnf
	var f clause
	for _, g := range []struct {
		field  string
		tokens []string
	}{{fieldKey, keys}, {fieldValueKey, values}} {
		if len(g.tokens) == 0 {
			continue
		}
		b.use(s, g.field)
		x, tf := s.field(g.field), scalarField(g.field)
		if len(g.tokens) == 1 {
			t = append(t, conj(s.bind(), clause{{cls: s.cls(clsIndexEq), text: x + " == " + lit(g.tokens[0]), fact: vfact(s),
				test: refTest(s, &test{kind: "eq", val: g.tokens[0], field: tf})}}))
			f = append(f, expr{cls: s.cls(clsCheck), text: x + " != " + lit(g.tokens[0]), fact: vfact(s),
				test: refTest(s, &test{kind: "ne", val: g.tokens[0], field: tf})})
			continue
		}
		t = append(t, conj(s.bind(), clause{{cls: s.cls(clsIndexIn), text: x + " in " + setLit(g.tokens), fact: vfact(s),
			test: refTest(s, &test{kind: "in", set: g.tokens, field: tf})}}))
		f = append(f, expr{cls: s.cls(clsCheck), text: "not " + x + " in " + setLit(g.tokens), fact: vfact(s),
			test: refTest(s, &test{kind: "notin", set: g.tokens, field: tf})})
	}
	return t, conj(s.bind(), f)
}

// eqRefs returns the rows where the scalar references L, of class cl, and R,
// of class cr, are equal, and the clause where they are not: where the own
// tokens of L meet the match tokens of R. Two values of one class compare by
// key alone: the N token a number owns never meets the S token another number
// matches, nor does the S token a string owns meet the N token another string
// matches.
func (b *tb) eqRefs(L, R *side, cl, cr spectables.Class, c int) (dnf, clause) {
	bind := conj(L.bind(), R.bind())
	b.use(L, fieldKey)
	b.use(R, fieldKey)
	t := dnf{conj(bind, clause{{cls: c, text: L.field(fieldKey) + " == " + R.field(fieldKey), fact: vfact(L),
		test: pairTest("eqref", L, R)}})}
	f := clause{{cls: c, text: L.field(fieldKey) + " != " + R.field(fieldKey), fact: vfact(L), test: pairTest("neref", L, R)}}
	if cl != cr {
		lf := fieldKey
		if cl == spectables.ClassString {
			lf = fieldValueKey
		}
		b.use(L, lf)
		b.use(R, fieldMatchKey)
		pair := func(kind string) *test {
			if t := pairTest(kind, L, R); t != nil {
				t.field, t.rightField = scalarField(lf), fieldMatchKey
				return t
			}
			return nil
		}
		x := L.field(lf) + " == " + R.field(fieldMatchKey)
		t = append(t, conj(bind, clause{{cls: c, text: x, fact: vfact(L), test: pair("eqref")}}))
		f = append(f, expr{cls: c, text: "not " + x, fact: vfact(L), test: pair("noteqref")})
	}
	return t, conj(bind, f)
}

// ownFields are the fields of the own tokens of a scalar of class cl: key,
// and value_key for a string.
func ownFields(cl spectables.Class) []string {
	if cl == spectables.ClassString {
		return []string{fieldKey, fieldValueKey}
	}
	return []string{fieldKey}
}

// scalarField is the field a test names for a scalar field f of a record:
// empty for key, which a test reads by default.
func scalarField(f string) string {
	if f == fieldKey {
		return ""
	}
	return f
}

// eqStructures returns the rows where two references are equal as == compares
// two lists or two objects, each element of one equal to some element of the
// other, and the rows where they are not; net marks a side from the network.
func (b *tb) eqStructures(L, R *side, net bool) (dnf, dnf) {
	c := clsCheck
	if net {
		c = clsAfterBuilt
	}
	bind := conj(L.bind(), R.bind())
	lt, lf, ltOnce, lfOnce := b.eqAll(L, R)
	rt, rf, rtOnce, rfOnce := b.eqAll(R, L)
	t := conj(bind, clause{{cls: c, text: lt, fact: vfact(L), once: ltOnce}, {cls: c, text: rt, fact: vfact(R), once: rtOnce}})
	return dnf{t}, dnf{
		conj(bind, clause{{cls: c, text: lf, fact: vfact(L), once: lfOnce}}),
		conj(bind, clause{{cls: c, text: rf, fact: vfact(R), once: rfOnce}}),
	}
}

// eqAll returns t, the Rego text where each deep of the reference x has an
// equal one in the reference y, and f, the text where one has none. Where x
// is shared by the items of a bulk and y differs per item ([sharedLeft]), the
// deeps of y are looked up in the eq_ids of x, which costs the item's list
// rather than x per item; otherwise the deeps of x are walked. tOnce and fOnce
// are the once forms of the walk where neither side differs per item
// ([sharedWalk]), and empty otherwise.
func (b *tb) eqAll(x, y *side) (t, f, tOnce, fOnce string) {
	if sharedLeft(x, y) {
		b.use(x, fieldEqIDs)
		b.use(y, fieldEqAlts)
		t, f, _, _ = lookupText(lookupEqAltsInEqIDs, lookupItem{text: y.field(fieldEqAlts)}, x.field(fieldEqIDs))
		return t, f, "", ""
	}
	b.use(x, fieldEqAlts)
	b.use(y, fieldEqIndex)
	t, f, tOnce, fOnce = lookupText(lookupEqAltsInEqIndex, lookupItem{text: x.field(fieldEqAlts)}, y.field(fieldEqIndex))
	return t, f, onceText(x, y, tOnce), onceText(x, y, fOnce)
}

// rightTest moves the reference of a test of refTest to the right: a test
// of deepany or deepnone reads the alternatives of a literal and the index of
// the reference.
func rightTest(t *test) *test {
	if t != nil {
		t.rightRef, t.ref = t.ref, ""
	}
	return t
}

// pairTest is a test over two references.
func pairTest(kind string, L, R *side) *test {
	if L.ref == nil || R.ref == nil || L.ref.Network || R.ref.Network {
		return nil
	}
	return &test{kind: kind, ref: L.ref.ID, rightRef: R.ref.ID}
}
