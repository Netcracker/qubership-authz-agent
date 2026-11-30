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
	"maps"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
)

// == and IS SUBSET with a list of the subject or a PIP on the left and the
// resource on the right hold where every element of the left list equals an
// element of the item's list. Walking the left list costs its length for
// every bulk item, so the module walks the item's list instead and looks each
// element up in an index of the left list, built once per request, that
// returns the numbers of the left elements it equals. The comparison holds
// where the numbers found cover every left element.

// idIndex finds the elements of a list that equal a deep: by shape, then in
// groups by the leaves that have texts, as [deepIndex] does, where each
// entry carries the numbers of the elements it stands for. Elements with
// equal deeps share a number, so need is the count of numbers, and a lookup
// returns each number once whatever the duplicates.
type idIndex struct {
	need   int
	shapes map[string][]*idGroup
}

// idGroup holds the deeps of one shape that have texts at the same leaves:
// by maps the join of a subset of the leaves to the texts at that subset, and
// those to the numbers of the deeps that have them. It holds every subset for
// a group of at most maxSubsetLeaves leaves, the whole set for a larger one.
type idGroup struct {
	leaves []string
	by     map[string]map[string]*idEntry
}

type idEntry struct {
	texts []string
	ids   map[int]bool
}

// add files the element number id under each deep of ds.
func (ix *idIndex) add(id int, ds []deep) {
	for _, d := range ds {
		gs := ix.shapes[d.shape]
		if len(gs) > maxLookup {
			// tooBig already holds, and the index is never read; looking
			// the group up would cost the number of groups per deep
			continue
		}
		leaves := slices.Sorted(maps.Keys(d.texts))
		i := slices.IndexFunc(gs, func(g *idGroup) bool { return slices.Equal(g.leaves, leaves) })
		if i < 0 {
			gs = append(gs, &idGroup{leaves: leaves, by: map[string]map[string]*idEntry{}})
			ix.shapes[d.shape] = gs
			i = len(gs) - 1
		}
		g := gs[i]
		if len(leaves) > maxSubsetLeaves {
			g.put(leaves, d, id)
			continue
		}
		for mask := range 1 << len(leaves) {
			var sub []string
			for j, l := range leaves {
				if mask>>j&1 == 1 {
					sub = append(sub, l)
				}
			}
			g.put(sub, d, id)
		}
	}
}

func (g *idGroup) put(sub []string, d deep, id int) {
	texts := make([]string, len(sub))
	for j, l := range sub {
		texts[j] = d.texts[l]
	}
	k, tk := textsKey(sub), textsKey(texts)
	if g.by[k] == nil {
		g.by[k] = map[string]*idEntry{}
	}
	e := g.by[k][tk]
	if e == nil {
		e = &idEntry{texts: texts, ids: map[int]bool{}}
		g.by[k][tk] = e
	}
	e.ids[id] = true
}

// tooBig reports whether a lookup in ix may read more than maxLookup groups
// and numbers of one shape, which a value of a request that holds ix fails
// on, as [deepIndex.tooBig] decides for a deepIndex; a record without the
// index has none to look up. A lookup reads every group of the shape, and
// returns up to every number filed in a group, each of which the entries of
// all its leaves hold. Deeps of one shape are numerically equal and differ
// only in how a numeric string spells its number, so a list that holds no
// two spellings of one number has one number per shape, unless elements
// that differ share a text: a string, a list, and an object with the same
// structure text, or true and "true".
func (ix *idIndex) tooBig() bool {
	if ix == nil {
		return false
	}
	for _, gs := range ix.shapes {
		read := len(gs)
		for _, g := range gs {
			for _, e := range g.by[textsKey(g.leaves)] {
				read += len(e.ids)
			}
		}
		if read > maxLookup {
			return true
		}
	}
	return false
}

// newIDIndex numbers the elements by the text of keys, so that elements
// with the same keys share a number, and files each element's keys.
func newIDIndex(keys [][]deep) *idIndex {
	ix := &idIndex{shapes: map[string][]*idGroup{}}
	ids := map[string]int{}
	for _, ds := range keys {
		k := deepsTerm(ds).String()
		id, ok := ids[k]
		if !ok {
			id = len(ids)
			ids[k] = id
		}
		ix.add(id, ds)
	}
	ix.need = len(ids)
	return ix
}

// eqIDs is the idIndex == looks the eq_alts of the item's list up in: each
// element of v, read as a list, null included, by its deep.
func eqIDs(v jsonvalue.Value, num numberValue) *idIndex {
	var keys [][]deep
	for _, e := range asList(v) {
		keys = append(keys, []deep{deepOf(e, num)})
	}
	return newIDIndex(keys)
}

// subsetIDs is the idIndex IS SUBSET looks the element_alts of the item's
// list up in. An element of v equals an element of the item's list as
// [elementAlts] on the left and [elementIndex] without objects on the right
// decide, and each element of v is filed under the deeps of the item's
// element_alts that pair meets: a scalar under its deep, a string also under
// its stringAlias, which the structure text of a list on the item's side
// meets, and a list or an object under the shape of its structure text,
// which a string on the item's side meets, a list also under its deep. An
// object on the item's side equals nothing, so the module skips it, and null
// on either side equals nothing.
func subsetIDs(v jsonvalue.Value, num numberValue) *idIndex {
	var keys [][]deep
	for _, e := range asList(v) {
		switch x := e.(type) {
		case nil:
			keys = append(keys, []deep{})
		case *jsonvalue.Object:
			keys = append(keys, []deep{{shape: textShape(legacyvalue.StructureText(x))}})
		case []jsonvalue.Value:
			keys = append(keys, []deep{deepOf(x, num), {shape: textShape(legacyvalue.StructureText(x))}})
		case string:
			keys = append(keys, []deep{deepOf(x, num), stringAlias(x)})
		default:
			keys = append(keys, []deep{deepOf(x, num)})
		}
	}
	return newIDIndex(keys)
}

// term writes ix as the pair of need and the index: each shape as a list of
// its groups, a group as the pair of its leaves and the object from a subset
// of them, a list, to the object from the texts there to the set of numbers.
func (ix *idIndex) term() *ast.Term {
	o := ast.NewObject()
	for _, shape := range slices.Sorted(maps.Keys(ix.shapes)) {
		gs := ix.shapes[shape]
		ts := make([]*ast.Term, len(gs))
		for i, g := range gs {
			by := ast.NewObject()
			for _, k := range slices.Sorted(maps.Keys(g.by)) {
				at := ast.NewObject()
				for _, tk := range slices.Sorted(maps.Keys(g.by[k])) {
					e := g.by[k][tk]
					set := ast.NewSet()
					for _, id := range slices.Sorted(maps.Keys(e.ids)) {
						set.Add(ast.IntNumberTerm(id))
					}
					at.Insert(strsTerm(e.texts), ast.NewTerm(set))
				}
				var sub []string
				if k != "" {
					sub = strings.Split(k, "\x00\x01")
				}
				by.Insert(strsTerm(sub), ast.NewTerm(at))
			}
			ts[i] = ast.ArrayTerm(strsTerm(g.leaves), ast.NewTerm(by))
		}
		o.Insert(ast.StringTerm(shape), ast.ArrayTerm(ts...))
	}
	return ast.ArrayTerm(ast.IntNumberTerm(ix.need), ast.NewTerm(o))
}

// regoIDsFound is the Rego text of the count of numbers in the idIndex ids
// that a deep of alts finds; with objects set, alts are the element_alts of a
// list, and an element whose deep is an object is skipped.
func regoIDsFound(alts, ids string, objects bool) string {
	if objects {
		return fmt.Sprintf(`count({i | some ds in %s; not startswith(ds[0][0], "{"); some a in ds; some i in %s(a, %s[1])})`,
			alts, deepIDsName, ids)
	}
	return fmt.Sprintf("count({i | some a in %s; some i in %s(a, %s[1])})", alts, deepIDsName, ids)
}

const deepIDsName = "deep_ids"

// deepIDFunctions is the Rego text of deep_ids, which returns the numbers of
// the elements of an idIndex that have a deep equal to a, as deep_hit decides
// equality: the first clause of deep_group_ids probes the texts at the leaves
// where a has texts, the second scans a large group.
const deepIDFunctions = `
deep_ids(a, ix) := {i |
	some g in object.get(ix, a[0], [])
	some i in deep_group_ids(a[1], g)
}

deep_group_ids(t, g) := ids if {
	s := [i | some i in g[0]; t[i]]
	at := g[1][s]
	ids := {i | some i in at[[t[j] | some j in s]]}
}

deep_group_ids(t, g) := {i |
	some k, ids in g[1][g[0]]
	every j, l in g[0] { object.get(t, l, k[j]) == k[j] }
	some i in ids
} if {
	not g[1][[i | some i in g[0]; t[i]]]
}
`
