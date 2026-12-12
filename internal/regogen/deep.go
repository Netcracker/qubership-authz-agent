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
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
)

// deep holds a value's shape and, for a numeric string, its folded spelling.
// Two values match if their shapes agree and either spelling is empty or
// both spellings agree. Thus "5.0" and "5.00" each match 5 but do not match
// each other (ADR-0083 R2 to R5). A numeric string is never empty.
//
// A shape is # and the numeric value for numbers and numeric strings, t:
// and the quoted folded text for other strings and booleans, null for null,
// and the exact shape of a list or object ([exactOf], R6).
type deep struct {
	shape string
	text  string
}

// deepOf returns the deep of v; num gives the value of a number.
func deepOf(v jsonvalue.Value, num numberValue) deep {
	switch x := v.(type) {
	case []jsonvalue.Value, *jsonvalue.Object:
		return exactOf(x, num)
	case nil:
		return deep{shape: "null"}
	case bool:
		return deep{shape: textShape(strconv.FormatBool(x))}
	case jsonvalue.Number:
		return deep{shape: "#" + num(x)}
	case string:
		if n, ok := jsonvalue.ParseBigDecimal(x); ok {
			return deep{shape: "#" + n.String(), text: legacyvalue.Fold(x)}
		}
		return deep{shape: textShape(x)}
	}
	panic(fmt.Sprintf("regogen: %T is not a Value", v))
}

// exactOf returns the deep of v that equals only the deep of a value of the
// same shape: a list in order, an object by its member names with case in
// name order, a number as # and its value, a string as s: and its text
// quoted with case, a boolean as b: and its text, and null as null. It has
// no spelling. A list or an object, and an element of a list == compares, is
// written so (ADR-0083 R6).
func exactOf(v jsonvalue.Value, num numberValue) deep {
	var b strings.Builder
	writeExact(&b, v, num)
	return deep{shape: b.String()}
}

func writeExact(b *strings.Builder, v jsonvalue.Value, num numberValue) {
	switch x := v.(type) {
	case []jsonvalue.Value:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeExact(b, e, num)
		}
		b.WriteByte(']')
	case *jsonvalue.Object:
		b.WriteByte('{')
		for i, k := range slices.Sorted(slices.Values(x.Keys())) {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Quote(k))
			b.WriteByte(':')
			e, _ := x.Get(k)
			writeExact(b, e, num)
		}
		b.WriteByte('}')
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString("b:" + strconv.FormatBool(x))
	case jsonvalue.Number:
		b.WriteString("#" + num(x))
	case string:
		b.WriteString("s:" + strconv.Quote(x))
	default:
		panic(fmt.Sprintf("regogen: %T is not a Value", x))
	}
}

// textShape is the shape of a text that BigDecimal does not read.
func textShape(s string) string { return "t:" + strconv.Quote(legacyvalue.Fold(s)) }

// structureAlias is the deep a list or an object e has as its
// [legacyvalue.StructureText], which a string equals it by (ADR-0083 R8), on
// the left of a comparison;
// stringAlias is the deep a string s on the right offers it. The two share
// the prefix x:, which no shape has, so the texts of two structures never
// meet.
func structureAlias(e jsonvalue.Value) deep {
	return deep{shape: "x:" + strconv.Quote(legacyvalue.Fold(legacyvalue.StructureText(e)))}
}

func stringAlias(s string) deep { return deep{shape: "x:" + strconv.Quote(legacyvalue.Fold(s))} }

// deepIndex maps each shape to the numeric spellings that can match it.
// An empty spelling matches any spelling of the shape. A shape needs a
// set only when several numeric strings spell the same number.
type deepIndex map[string]spellings

type spellings struct {
	one  string
	many map[string]bool
}

// maxLookup bounds the steps of one lookup in an [idIndex], one for the
// shape and one per id it returns ([idIndex.overShape]).
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxLookup = 16

func (ix deepIndex) add(d deep) {
	s, ok := ix[d.shape]
	switch {
	case !ok || d.text == "":
		ix[d.shape] = spellings{one: d.text}
	case s.many != nil:
		s.many[d.text] = true
	case s.one != "" && s.one != d.text:
		ix[d.shape] = spellings{many: map[string]bool{s.one: true, d.text: true}}
	}
}

func (ix deepIndex) has(d deep) bool {
	s, ok := ix[d.shape]
	if !ok || d.text == "" {
		return ok
	}
	if s.many != nil {
		return s.many[d.text]
	}
	return s.one == "" || s.one == d.text
}

// leastOver returns the least of shapes whose cost is over maxLookup, so
// that the error that names it does not depend on the order of a map.
func leastOver(shapes iter.Seq[string], cost func(string) int) (string, bool) {
	least, over := "", false
	for shape := range shapes {
		if (!over || shape < least) && cost(shape) > maxLookup {
			least, over = shape, true
		}
	}
	return least, over
}

// sharingShape returns the elements of v, read as a list, that an index
// files under shape ([indexDeeps]): elements equal to one another that are
// written differently, or that spell one text.
func sharingShape(v jsonvalue.Value, shape string) []jsonvalue.Value {
	var out []jsonvalue.Value
	for _, e := range asList(v) {
		if slices.ContainsFunc(indexDeeps(e, inputNumberValue), func(d deep) bool { return d.shape == shape }) {
			out = append(out, e)
		}
	}
	return out
}

// deepAny reports whether a deep of some element of alts is in ix; deepAll
// whether one of each element is.
func deepAny(alts [][]deep, ix deepIndex) bool {
	return slices.ContainsFunc(alts, func(ds []deep) bool { return slices.ContainsFunc(ds, ix.has) })
}

func deepAll(alts [][]deep, ix deepIndex) bool {
	return !slices.ContainsFunc(alts, func(ds []deep) bool { return !slices.ContainsFunc(ds, ix.has) })
}

// elementAlts returns each distinct choice of lookup keys for IN, CONTAINS,
// CONTAINS ANY and IS SUBSET. A scalar offers its deep, a list or object
// also its structure text, and null no keys because it matches nothing.
// Objects with the same deep can have different structure texts.
func elementAlts(v jsonvalue.Value, num numberValue) [][]deep {
	out := [][]deep{}
	seen := map[[2]deep]bool{}
	for _, e := range asList(v) {
		var ds []deep
		switch e.(type) {
		case nil:
			ds = []deep{}
		case []jsonvalue.Value, *jsonvalue.Object:
			ds = []deep{deepOf(e, num), structureAlias(e)}
		default:
			ds = []deep{deepOf(e, num)}
		}
		key := elementPair(ds)
		if !seen[key] {
			seen[key] = true
			out = append(out, ds)
		}
	}
	return out
}

// elementIndex returns the index the elements of v, read as a list, offer to
// the elementAlts of the other side, each element under its [indexDeeps].
// Null equals nothing and is left out, and so is an object unless objects is
// set.
func elementIndex(v jsonvalue.Value, num numberValue, objects bool) deepIndex {
	ix := deepIndex{}
	for _, e := range asList(v) {
		if _, ok := e.(*jsonvalue.Object); ok && !objects {
			continue
		}
		for _, d := range indexDeeps(e, num) {
			ix.add(d)
		}
	}
	return ix
}

// indexDeeps returns the deeps an element e of a list is filed under in the
// index that the [elementAlts] of the other side's elements look up, one for
// each way such an element can equal e:
//   - a number or a boolean: its deep;
//   - a string: its deep, and its stringAlias, which the structure text of a
//     list or an object meets, so "[1]" meets [1];
//   - a list or an object: its deep, and its structure text as the shape of
//     a string, which a string meets, so [1] meets "[1]" and {"k": "v"}
//     meets "{k=v}";
//   - null: none, since null equals nothing.
func indexDeeps(e jsonvalue.Value, num numberValue) []deep {
	switch x := e.(type) {
	case nil:
		return nil
	case []jsonvalue.Value, *jsonvalue.Object:
		return []deep{deepOf(x, num), {shape: textShape(legacyvalue.StructureText(x))}}
	case string:
		return []deep{deepOf(x, num), stringAlias(x)}
	}
	return []deep{deepOf(e, num)}
}

// eqElements returns the distinct exact deeps of a list's elements, null
// included, or of an object as the one element, and their index: == compares
// two lists as sets of elements and two objects as one element each, exactly
// (ADR-0083 R6).
func eqElements(v jsonvalue.Value, num numberValue) ([]deep, deepIndex) {
	ds := []deep{}
	ix := deepIndex{}
	for _, e := range asList(v) {
		d := exactOf(e, num)
		if _, ok := ix[d.shape]; !ok {
			ds = append(ds, d)
			ix.add(d)
		}
	}
	return ds, ix
}

func asList(v jsonvalue.Value) []jsonvalue.Value {
	if l, ok := v.([]jsonvalue.Value); ok {
		return l
	}
	return []jsonvalue.Value{v}
}

func deepsTerm(ds []deep) *ast.Term { return newTermPool().deepsTerm(ds) }

func (p *termPool) deepsTerm(ds []deep) *ast.Term {
	ts := make([]*ast.Term, len(ds))
	for i, d := range ds {
		ts[i] = p.deep(d)
	}
	return ast.ArrayTerm(ts...)
}

func altsTerm(alts [][]deep) *ast.Term { return newTermPool().altsTerm(alts) }

func (p *termPool) altsTerm(alts [][]deep) *ast.Term {
	ts := make([]*ast.Term, len(alts))
	for i, ds := range alts {
		ts[i] = p.deepsTerm(ds)
	}
	return ast.ArrayTerm(ts...)
}

// term maps each shape to the empty string, one numeric spelling, or a
// set of spellings. The empty string matches every spelling of that shape.
func (ix deepIndex) term() *ast.Term { return ix.termIn(newTermPool()) }

func (ix deepIndex) termIn(p *termPool) *ast.Term {
	o := ast.NewObject()
	for _, shape := range slices.Sorted(maps.Keys(ix)) {
		s := ix[shape]
		if s.many == nil {
			o.Insert(p.str(shape), p.str(s.one))
		} else {
			o.Insert(p.str(shape), p.keysTerm(slices.Sorted(maps.Keys(s.many))))
		}
	}
	return ast.NewTerm(o)
}

// deepHit is the Rego text that holds where the index ix has a deep equal to
// the deep a, as deepIndex.has decides; deepMiss its negation. Both call
// deepFunctions.
func deepHit(a, ix string) string { return fmt.Sprintf("%s(%s, %s)", deepHitName, a, ix) }

func deepMiss(a, ix string) string { return "not " + deepHit(a, ix) }

const deepHitName = "deep_hit"

// deep_hit follows [deepIndex.has]. A deep is [shape, spelling].
const deepFunctions = `
deep_hit(a, ix) if {
	a[1] == ""
	ix[a[0]]
}

deep_hit(a, ix) if {
	ix[a[0]] == ""
}

deep_hit(a, ix) if {
	ix[a[0]] == a[1]
}

deep_hit(a, ix) if {
	ix[a[0]][a[1]]
}
`

// The Rego texts of deepAny, its negation, deepAll, and its negation over
// alternatives alts and an index ix.
func regoDeepAny(alts, ix string) string {
	return fmt.Sprintf("count([a | some d in %s; some a in d; %s]) > 0", alts, deepHit("a", ix))
}

func regoDeepNone(alts, ix string) string {
	return fmt.Sprintf("every d in %s { every a in d { %s } }", alts, deepMiss("a", ix))
}

func regoDeepAll(alts, ix string) string {
	return fmt.Sprintf("every d in %s { some a in d; %s }", alts, deepHit("a", ix))
}

func regoDeepNotAll(alts, ix string) string {
	return fmt.Sprintf("count([d | some d in %s; every a in d { %s }]) > 0", alts, deepMiss("a", ix))
}

// regoEqAll is the Rego text that holds where each of the deeps ds has an
// equal deep in ix; regoEqNotAll its negation.
func regoEqAll(ds, ix string) string {
	return fmt.Sprintf("every a in %s { %s }", ds, deepHit("a", ix))
}

func regoEqNotAll(ds, ix string) string {
	return fmt.Sprintf("count([a | some a in %s; %s]) > 0", ds, deepMiss("a", ix))
}
