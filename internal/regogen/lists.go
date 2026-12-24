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
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/regogen/spectables"
)

// list is a value read as a list, as nc.list.compare compares it. Its index
// is built at the first comparison.
type list struct {
	v jsonvalue.Value
	// literal is set for a list of the module, whose numbers have the value
	// of their own text.
	literal bool
	// rightOnly is set for a scalar answer that only the right side of IS
	// SUBSET reads as a list.
	rightOnly bool
	// owner is what the value belongs to in a bulk request. It is ofRequest
	// for the value of a pass too, which pass marks.
	owner owner
	// pass is the JSON text of the value of a pass, empty for any other.
	pass string
	// number is the number [lists.term] has given the list, nil before.
	number *ast.Term

	once sync.Once
	ix   *listIndex
	eq   sync.Once
	raw  []int32
}

// owner tells how many items of a bulk request read one value.
type owner uint8

const (
	ofRequest   owner = iota // every item
	ofResource               // the operations of one resource
	ofOperation              // one operation of a resource
)

// ownerOf returns the owner of the values of r.
func ownerOf(r *Ref) owner {
	switch {
	case r.Pass || !perItem(r):
		return ofRequest
	case r.Kind == spectables.KindOperation || r.Kind == spectables.KindResourceType:
		return ofOperation
	}
	return ofResource
}

func newList(v jsonvalue.Value) *list { return &list{v: v} }

func literalOf(v jsonvalue.Value) *list { return &list{v: v, literal: true} }

func (l *list) num(n jsonvalue.Number) string {
	if l.literal {
		return literalNumberValue(n)
	}
	return inputNumberValue(n)
}

// lists holds the values that the module of one decision request compares as
// lists. The input names each by its number, so a rule cannot read the
// elements, and only nc.list.compare finds them. The items of a bulk request
// and the goroutines that decide them share it.
type lists struct {
	// mu guards every field, and the answers of each [resourceView] of the
	// request.
	mu  sync.Mutex
	all []*list
	// passes holds the number of the value of a pass by its JSON text, so
	// that passes of equal values are equal arguments of a function.
	passes map[string]*ast.Term
	// passCost is the sum of the costs of the lists of passes.
	passCost int
	// literals holds the lists of the module that a comparison has read.
	literals map[*ast.Array]*list
	answers  map[comparison]bool
	// ids holds a number for each text an element of an indexed list is
	// equal by, so that comparing two elements reads no text.
	ids map[elementKey]int32
}

// comparison names a call of nc.list.compare: the kind and the two sides,
// each the number of a list, a literal list of the module, or the regular
// expression of MATCH.
type comparison struct {
	kind string
	x, y any
}

// term returns the number of l, the same one at each call; for the value of a
// pass, that of the first equal value.
func (t *lists) term(l *list) *ast.Term {
	t.mu.Lock()
	defer t.mu.Unlock()
	if l.number != nil {
		return l.number
	}
	if n, ok := t.passes[l.pass]; ok {
		return n
	}
	t.all = append(t.all, l)
	n := ast.InternedTerm(len(t.all))
	l.number = n
	if l.pass != "" {
		if t.passes == nil {
			t.passes = map[string]*ast.Term{}
		}
		t.passes[l.pass] = n
		t.passCost += l.cost() + len(l.pass)
	}
	return n
}

func (t *lists) get(n int) *list {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n < 1 || n > len(t.all) {
		return nil
	}
	return t.all[n-1]
}

// answer returns the answer of the comparison k from the map kept, and
// computes and keeps it where the map has none. A nil kept keeps nothing. Two
// goroutines that miss at once compute the answer twice.
func (t *lists) answer(kept *map[comparison]bool, k comparison, compute func() (bool, error)) (bool, error) {
	if kept == nil {
		return compute()
	}
	t.mu.Lock()
	holds, ok := (*kept)[k]
	t.mu.Unlock()
	if ok {
		return holds, nil
	}
	holds, err := compute()
	if err != nil {
		return false, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if *kept == nil {
		*kept = map[comparison]bool{}
	}
	(*kept)[k] = holds
	return holds, nil
}

// answersOf returns the map that keeps the answer of a comparison of a and b
// for the input in, nil for an answer nothing keeps; b is nil for MATCH. An
// answer for the value of a pass lasts as long as what the other value belongs
// to: with the view of a resource, whose operations read it again, and not at
// all for an operation or a type, one string that costs a lookup to compare.
// Any other answer lasts as long as the request. The answers a request keeps
// therefore grow with the sum of its items and passes.
func (t *lists) answersOf(in *Input, a, b *list) *map[comparison]bool {
	if in.view == nil || b == nil || a.pass == "" && b.pass == "" {
		return &t.answers
	}
	switch max(a.owner, b.owner) {
	case ofOperation:
		return nil
	case ofResource:
		return &in.view.compared
	}
	return &t.answers
}

// dropPasses forgets the values of the passes, which the lists after the
// first n are.
func (t *lists) dropPasses(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.all[n:])
	t.all, t.passes, t.passCost = t.all[:n], nil, 0
}

// cost estimates from above the heap of the value and its index for the
// memory of the answers of a request.
func (l *list) cost() int {
	n := recordObject
	for _, e := range asList(l.v) {
		n += l.elementCost(e)
	}
	return n
}

// The heap, in bytes, that [list.elementCost] counts for an element beside its
// value: placeRoom for its numbers in the index, and keyRoom for each key
// beside its text, since a map that has just grown keeps about 90 bytes for a
// key.
const (
	placeRoom = 16
	keyRoom   = 96
)

// elementCost counts the value of an element of l and each of its distinct
// [list.keys], a new kind of key included.
func (l *list) elementCost(e jsonvalue.Value) int {
	n := valueCost(e) + placeRoom
	ks := l.keys(e)
	all := [...]elementKey{ks.files[0], ks.files[1], ks.finds[0], ks.finds[1], ks.exact}
	for i, k := range all {
		if k.kind != keyNone && !slices.Contains(all[:i], k) {
			n += keyRoom + len(k.text)
		}
	}
	return n
}

// valueCost counts recordElement for each value in v, and the bytes of its
// strings, its numbers, and the names of its members.
func valueCost(v jsonvalue.Value) int {
	n := recordElement
	switch x := v.(type) {
	case string:
		n += len(x)
	case jsonvalue.Number:
		n += len(x)
	case []jsonvalue.Value:
		for _, m := range x {
			n += valueCost(m)
		}
	case *jsonvalue.Object:
		n = 4 * recordElement
		for _, k := range x.Keys() {
			m, _ := x.Get(k)
			n += 2*recordElement + len(k) + valueCost(m)
		}
	}
	return n
}

// elementKey is a text an element of a list is equal to another by
// (ADR-0083 R2 to R8).
type elementKey struct {
	kind keyKind
	text string
}

type keyKind uint8

const (
	keyNone       keyKind = iota // no key
	keyText                      // a string or a boolean, folded
	keyNumber                    // the value of a number
	keySpelled                   // the value of a string that spells a number
	keyList                      // the exact shape of a list
	keyListText                  // the structure text of a list, folded
	keyObject                    // the exact shape of an object
	keyObjectText                // the structure text of an object, folded
	keyRaw                       // a string as == compares an element
)

// elementKeys holds every key that the indexes of a list keep for an element:
// what it is filed by, what it finds its equals by, and what == compares. The
// element equals another exactly where that one is filed by a key that it finds.
type elementKeys struct {
	files, finds [2]elementKey
	exact        elementKey
}

// keys returns the keys of the element e; null has none.
func (l *list) keys(e jsonvalue.Value) elementKeys {
	exact := l.exactKey(e)
	structure := func(text keyKind) elementKeys {
		t := legacyvalue.Fold(legacyvalue.StructureText(e))
		return elementKeys{[2]elementKey{exact, {text, t}}, [2]elementKey{exact, {keyText, t}}, exact}
	}
	switch x := e.(type) {
	case nil:
		return elementKeys{}
	case bool:
		return elementKeys{[2]elementKey{exact}, [2]elementKey{exact}, exact}
	case jsonvalue.Number:
		return elementKeys{[2]elementKey{exact}, [2]elementKey{exact, {keySpelled, exact.text}}, exact}
	case string:
		t := elementKey{keyText, legacyvalue.Fold(x)}
		ks := elementKeys{[2]elementKey{t}, [2]elementKey{t}, exact}
		if n, ok := jsonvalue.ParseBigDecimal(x); ok {
			v := n.String()
			ks.files[1], ks.finds[1] = elementKey{keySpelled, v}, elementKey{keyNumber, v}
		} else if strings.HasPrefix(x, "[") {
			ks.finds[1] = elementKey{keyListText, t.text}
		} else if strings.HasPrefix(x, "{") {
			ks.finds[1] = elementKey{keyObjectText, t.text}
		}
		return ks
	case []jsonvalue.Value:
		return structure(keyListText)
	}
	return structure(keyObjectText)
}

// exactKey returns the key == compares the element e by, none for null.
func (l *list) exactKey(e jsonvalue.Value) elementKey {
	switch x := e.(type) {
	case nil:
		return elementKey{}
	case bool:
		return elementKey{keyText, strconv.FormatBool(x)}
	case jsonvalue.Number:
		return elementKey{keyNumber, l.num(x)}
	case string:
		return elementKey{keyRaw, x}
	case []jsonvalue.Value:
		return elementKey{keyList, exactOf(e, l.num)}
	}
	return elementKey{keyObject, exactOf(e, l.num)}
}

// id returns the number of k in the request, above zero; that of a key of an
// object is below zero, and that of keyNone is 0. The caller holds t.mu.
func (t *lists) id(k elementKey) int32 {
	if k.kind == keyNone {
		return 0
	}
	countListWork(1, len(k.text))
	n, ok := t.ids[k]
	if !ok {
		if t.ids == nil {
			t.ids = map[elementKey]int32{}
		}
		n = int32(len(t.ids) + 1)
		if k.kind == keyObject || k.kind == keyObjectText {
			n = -n
		}
		t.ids[k] = n
	}
	return n
}

// element holds the numbers of the keys of an element, 0 for none.
type element struct{ files, finds [2]int32 }

// listIndex holds the distinct elements of a list, and in filed the keys they
// are filed by.
type listIndex struct {
	null     bool
	elements []element
	filed    map[int32]struct{}
}

func (l *list) index(t *lists) *listIndex {
	l.once.Do(func() {
		es := asList(l.v)
		ix := &listIndex{elements: make([]element, 0, len(es)), filed: map[int32]struct{}{}}
		seen := map[[2]int32]struct{}{}
		for _, v := range es {
			if v == nil {
				ix.null = true
				continue
			}
			ks := l.keys(v)
			var e element
			t.mu.Lock()
			for i, k := range ks.files {
				e.files[i] = t.id(k)
			}
			for i, k := range ks.finds {
				e.finds[i] = t.id(k)
			}
			t.mu.Unlock()
			if _, ok := seen[e.files]; ok {
				continue
			}
			seen[e.files] = struct{}{}
			for _, k := range e.files {
				if k != 0 {
					ix.filed[k] = struct{}{}
				}
			}
			ix.elements = append(ix.elements, e)
		}
		l.ix = ix
	})
	return l.ix
}

// has reports whether an element equals e. Without objects an object equals
// nothing.
func (ix *listIndex) has(e element, objects bool) bool {
	countListWork(len(e.finds), 0)
	for _, k := range e.finds {
		if _, ok := ix.filed[k]; ok && (objects || k > 0) {
			return true
		}
	}
	return false
}

// maxLookup bounds what one element of the list on the right of IS SUBSET adds
// to a comparison, where the list on the left is compared with many lists of
// the request: one step for the element and one for each element of the left
// that equals it and is written differently ([crowded]).
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxLookup = 16

// crowds returns the keys whose elements one element of another list can equal
// together with e: a number and the strings that spell it, a string and the
// structures of its text, and the lists of one exact shape.
func crowds(e jsonvalue.Value) [2]elementKey {
	files := newList(e).keys(e).files
	for i, k := range files {
		switch k.kind {
		case keySpelled:
			return [2]elementKey{{keyNumber, k.text}}
		case keyListText, keyObjectText:
			files[i].kind = keyText
		}
	}
	return files
}

// crowded returns the least key of [crowds] that a lookup would read more than
// maxLookup steps for: one step for the key and one for each element.
func crowded(v jsonvalue.Value) (elementKey, bool) {
	es := asList(v)
	// all strings of one text are one element, so without 15 numbers, strings
	// that spell one, or structures no key has more than 16 steps
	crowding := 0
	for _, e := range es {
		switch x := e.(type) {
		case nil, bool:
		case string:
			if _, ok := jsonvalue.ParseBigDecimal(x); ok {
				crowding++
			}
		default:
			crowding++
		}
	}
	if crowding < maxLookup-1 {
		return elementKey{}, false
	}
	seen, count := map[[2]elementKey]bool{}, map[elementKey]int{}
	least, over := elementKey{}, false
	for _, e := range es {
		own := newList(e).keys(e).files
		if e == nil || seen[own] {
			continue
		}
		seen[own] = true
		for _, k := range crowds(e) {
			if k.kind == keyNone {
				continue
			}
			count[k]++
			if 1+count[k] > maxLookup && (!over || k.text < least.text) {
				least, over = k, true
			}
		}
	}
	return least, over
}

// crowd returns the elements of v that crowd k.
func crowd(v jsonvalue.Value, k elementKey) []jsonvalue.Value {
	var out []jsonvalue.Value
	for _, e := range asList(v) {
		if own := crowds(e); slices.Contains(own[:], k) {
			out = append(out, e)
		}
	}
	return out
}

// The kinds of nc.list.compare.
const (
	compareMatch  = "match"
	compareSubset = "subset"
	compareAny    = "any"
	compareEq     = "eq"
)

// compareKinds decides each kind over two lists. compareMatch compares a
// string with a regular expression.
var compareKinds = map[string]func(t *lists, x, y *list) bool{
	compareSubset: func(t *lists, x, y *list) bool {
		a, b := x.index(t), y.index(t)
		if len(a.elements) == 0 || a.null {
			return false
		}
		// a longer than b ends at the first element that b lacks: an element of
		// b equals fewer than maxLookup of a that is compared with many lists
		return !slices.ContainsFunc(a.elements, func(e element) bool { return !b.has(e, false) })
	},
	compareAny: func(t *lists, x, y *list) bool {
		a, b := x.index(t), y.index(t)
		if len(a.elements) > len(b.elements) {
			a, b = b, a
		}
		return slices.ContainsFunc(a.elements, func(e element) bool { return b.has(e, true) })
	},
	compareEq: func(t *lists, x, y *list) bool {
		a, b := x.exact(t), y.exact(t)
		if len(a) != len(b) {
			return false
		}
		countListWork(len(a), 0)
		return slices.Equal(a, b)
	},
}

// exact returns the numbers of the distinct elements of the list as ==
// compares them, by [list.exactKey], and 0 for null.
func (l *list) exact(t *lists) []int32 {
	l.eq.Do(func() {
		es := asList(l.v)
		l.raw = make([]int32, 0, len(es))
		for _, e := range es {
			k := l.exactKey(e)
			t.mu.Lock()
			l.raw = append(l.raw, t.id(k))
			t.mu.Unlock()
		}
		slices.Sort(l.raw)
		l.raw = slices.Compact(l.raw)
	})
	return l.raw
}

func regoCompare(kind, x, y string) string {
	return fmt.Sprintf("%s(%s, %s, %s)", ListCompareDecl.Name, lit(kind), x, y)
}

func regoNotCompare(kind, x, y string) string { return regoCompare(kind, x, y) + " == false" }

// ListCompareDecl declares nc.list.compare as generated modules call it: kind
// over x and y. Each is the list field of a record or a literal list; for the
// kind match, y is the regular expression.
var ListCompareDecl = &ast.Builtin{
	Name: "nc.list.compare",
	Decl: types.NewFunction(types.Args(
		types.Named("kind", types.S), types.Named("x", types.A), types.Named("y", types.A)),
		types.Named("holds", types.B)),
}

// listCompareFunction is the implementation of nc.list.compare, which finds
// the lists and the answers in the projection of the request. A list matches no
// pattern. A call is undefined where a side is a scalar answer anywhere but on
// the right of IS SUBSET.
func listCompareFunction() func(*rego.Rego) {
	return rego.Function3(&rego.Function{Name: ListCompareDecl.Name, Decl: ListCompareDecl.Decl},
		func(bctx rego.BuiltinContext, kind, x, y *ast.Term) (*ast.Term, error) {
			in, _ := bctx.Context.Value(inputKey{}).(*Input)
			if in == nil || in.records == nil {
				return nil, rego.NewHaltError(fmt.Errorf("%s: missing projection", ListCompareDecl.Name))
			}
			t := &in.records.lists
			name, _ := kind.Value.(ast.String)
			k := comparison{kind: string(name)}
			a, key, err := t.side(x)
			if err != nil {
				return nil, err
			}
			k.x = key
			var b *list
			var compute func() (bool, error)
			if k.kind == compareMatch {
				s, ok := a.v.(string)
				if !ok {
					return ast.InternedTerm(false), nil
				}
				k.y = y.Value
				compute = func() (bool, error) { return regexMatches(bctx, y, s) }
			} else {
				if b, k.y, err = t.side(y); err != nil {
					return nil, err
				}
				if a.rightOnly || b.rightOnly && k.kind != compareSubset {
					return nil, nil
				}
				compute = func() (bool, error) { return compareKinds[k.kind](t, a, b), nil }
			}
			holds, err := t.answer(t.answersOf(in, a, b), k, compute)
			if err != nil {
				return nil, err
			}
			return ast.InternedTerm(holds), nil
		})
}

// regexMatches is regex.match of the pattern rx and the text s, which keeps
// the compiled patterns of the query.
func regexMatches(bctx rego.BuiltinContext, rx *ast.Term, s string) (holds bool, err error) {
	countListWork(1, len(s))
	err = topdown.GetBuiltin(ast.RegexMatch.Name)(bctx, []*ast.Term{rx, ast.StringTerm(s)}, func(t *ast.Term) error {
		holds = t.Equal(ast.InternedTerm(true))
		return nil
	})
	return holds, err
}

// side returns the list that x, an argument of nc.list.compare, names, and
// what names it in a [comparison]. A number that names no list halts the
// evaluation, since the comparison and its negation would both be undefined.
func (t *lists) side(x *ast.Term) (*list, any, error) {
	switch v := x.Value.(type) {
	case *ast.Array:
		t.mu.Lock()
		defer t.mu.Unlock()
		l, ok := t.literals[v]
		if !ok {
			if t.literals == nil {
				t.literals = map[*ast.Array]*list{}
			}
			l = literalList(v)
			t.literals[v] = l
		}
		return l, v, nil
	case ast.Number:
		if i, ok := v.Int(); ok {
			if l := t.get(i); l != nil {
				return l, i, nil
			}
		}
	}
	return nil, nil, rego.NewHaltError(fmt.Errorf("%s: %v names no list of the request", ListCompareDecl.Name, x))
}

// literalList reads the array of a literal in the module.
func literalList(a *ast.Array) *list {
	out := make([]jsonvalue.Value, 0, a.Len())
	a.Foreach(func(e *ast.Term) {
		switch v := e.Value.(type) {
		case ast.String:
			out = append(out, string(v))
		case ast.Number:
			out = append(out, jsonvalue.Number(v))
		case ast.Boolean:
			out = append(out, bool(v))
		default:
			out = append(out, nil)
		}
	})
	return literalOf(out)
}

// list is the side s as an argument of nc.list.compare.
func (b *tb) list(s *side) string {
	if s.ref == nil {
		return jsonvalue.Encode(asList(s.lit.value))
	}
	b.use(s, fieldList)
	return s.field(fieldList)
}

// compare returns the row where the comparison kind of L and R holds, and
// the row where it does not.
func (b *tb) compare(kind string, L, R *side, c int) (t, f clause) {
	bind := conj(L.bind(), R.bind())
	x, y := b.list(L), b.list(R)
	ref := L
	if L.ref == nil {
		ref = R
	}
	row := func(text, testKind string) clause {
		return conj(bind, clause{{cls: c, text: text, fact: vfact(ref), test: compareTest(kind, testKind, L, R)}})
	}
	return row(regoCompare(kind, x, y), "list"), row(regoNotCompare(kind, x, y), "nolist")
}

// compareTest is the group test of a row of [tb.compare]; nil when a side is
// a network PIP.
func compareTest(kind, testKind string, L, R *side) *test {
	t := &test{kind: testKind, val: kind}
	for i, s := range []*side{L, R} {
		if s.ref != nil && s.ref.Network {
			return nil
		}
		switch {
		case s.ref == nil:
			t.lits[i] = asList(s.lit.value)
		case i == 0:
			t.ref = s.ref.ID
		default:
			t.rightRef = s.ref.ID
		}
	}
	return t
}

// listHolds answers a test of compareTest as its row does.
func (t *test) listHolds(e *groupEval) bool {
	var ls [2]*list
	for i, ref := range []int{t.refIndex, t.rightRefIndex} {
		if t.lits[i] != nil {
			ls[i] = literalOf(t.lits[i])
			continue
		}
		r, ok := e.rec(ref)
		if !ok || r.List == nil || r.List.rightOnly && (i == 0 || t.val != compareSubset) {
			return false
		}
		ls[i] = r.List
	}
	return compareKinds[t.val](e.table(), ls[0], ls[1]) == (t.kind == "list")
}

// table is the table of the lists of the request, or one of the evaluation's
// own where it runs over no projection of a request.
func (e *groupEval) table() *lists {
	if e.lists == nil {
		e.lists = &lists{}
		if e.in != nil && e.in.records != nil {
			e.lists = &e.in.records.lists
		}
	}
	return e.lists
}
