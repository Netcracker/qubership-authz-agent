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
)

// == and IS SUBSET with a list shared by the items of a bulk on the left and
// a list that differs per item on the right ([sharedLeft]) hold where every
// element of the left list equals an element of the item's list. Walking the
// left list costs its length for every bulk item, so the module walks the
// item's list instead and looks each element up in an index of the left
// list, built once per request, that returns the ids of the left elements it
// equals. The comparison holds where the ids found cover every left element.

// idIndex finds the elements of a list that equal a deep. It is a
// [deepIndex] whose entries carry the ids of the elements filed under them,
// and bare, the ids of the elements filed under a deep without texts by its
// shape: such a deep equals any deep of its shape, so it needs no group, as
// in a deepIndex, and an element without numeric strings, which most are,
// costs one id in bare per deep. Elements filed under the same deeps share
// an id, so need is the count of ids, and a lookup returns each id once
// whatever the duplicates.
type idIndex struct {
	need   int
	groups deepIndex
	bare   map[string][]int
}

// add files the element id id under each deep of ds.
func (ix *idIndex) add(id int, ds []deep) {
	for _, d := range ds {
		if len(d.texts) > 0 {
			ix.groups.file(d, id)
			continue
		}
		if b := ix.bare[d.shape]; len(b) == 0 || b[len(b)-1] != id {
			ix.bare[d.shape] = append(b, id)
		}
	}
}

// overShape returns the least shape of ix whose lookup may read more than
// maxLookup groups and ids, and whether there is one; a value of a request
// that holds such an index fails. A nil ix has no shape over the bound. A
// lookup reads the bare ids of the shape and every group of it, and returns
// every bare id and up to every id filed in a group, each of which the
// entries of all its leaves hold. It costs one step for each group it reads,
// or one for the shape where it has no group, and one for each id; a shape
// has at most one group, as a deep has a text only under "0", so 16 elements
// equal to one value are over the bound, whether a number among them is
// written as a number or as a string. Deeps of one shape are numerically
// equal and differ only in how a numeric string spells its number, so a list
// that holds no two spellings of one number has one id per shape, unless
// elements that differ share a shape: a string, a list, and an object with
// the same structure text, true and "true", or objects whose members come in
// other orders.
func (ix *idIndex) overShape() (string, bool) {
	if ix == nil {
		return "", false
	}
	cost := func(shape string) int {
		gs, b := ix.groups[shape], ix.bare[shape]
		read := idsCost(gs) + len(b)
		if len(gs) == 0 && len(b) > 0 {
			// the read of a shape that has no group
			read++
		}
		return read
	}
	shapes := func(yield func(string) bool) {
		for shape := range ix.groups {
			if !yield(shape) {
				return
			}
		}
		for shape := range ix.bare {
			if !yield(shape) {
				return
			}
		}
	}
	return leastOver(shapes, cost)
}

// newIDIndex gives the elements ids by the text of keys, so that elements
// with the same keys share an id, and files each element's keys once.
func newIDIndex(keys [][]deep) *idIndex {
	ix := &idIndex{groups: deepIndex{}, bare: map[string][]int{}}
	ids := map[string]int{}
	for _, ds := range keys {
		k := deepsTerm(ds).String()
		if _, ok := ids[k]; ok {
			continue
		}
		id := len(ids)
		ids[k] = id
		ix.add(id, ds)
	}
	ix.need = len(ids)
	return ix
}

// eqIDs is the idIndex == looks the eq_alts of the item's list up in: each
// element of v, read as a list, null included, by its exact deep.
func eqIDs(v jsonvalue.Value, num numberValue) *idIndex {
	var keys [][]deep
	for _, e := range asList(v) {
		keys = append(keys, []deep{exactOf(e, num)})
	}
	return newIDIndex(keys)
}

// subsetIDs is the idIndex IS SUBSET looks the elementAlts of the item's
// list up in: each element of v, read as a list, under its [indexDeeps],
// which the elementAlts of an element of the item's list meet where the two
// are equal, so a string such as "[1]" in v is found by the list [1] on the
// item's side. An object on the item's side equals nothing, so the module
// skips it, and an object in v is filed only under its structure text, which
// a string on the item's side meets. A null in v gets an id and no deep, so
// that a list holding it is a subset of nothing.
func subsetIDs(v jsonvalue.Value, num numberValue) *idIndex {
	var keys [][]deep
	for _, e := range asList(v) {
		ds := indexDeeps(e, num)
		if _, ok := e.(*jsonvalue.Object); ok {
			ds = ds[1:]
		}
		keys = append(keys, ds)
	}
	return newIDIndex(keys)
}

// term writes ix as [need, groups, bare]: groups as [deepIndex.term] writes
// them, with the object from the texts at a subset of a group's leaves to the
// list of their ids in place of the set of those texts, and bare as the
// object from a shape to the list of its bare ids.
func (ix *idIndex) term() *ast.Term { return ix.termIn(newTermPool()) }

func (ix *idIndex) termIn(p *termPool) *ast.Term {
	groups := ast.NewObject()
	for _, shape := range slices.Sorted(maps.Keys(ix.groups)) {
		gs := ix.groups[shape]
		ts := make([]*ast.Term, len(gs))
		for i, g := range gs {
			by := ast.NewObject()
			for _, k := range slices.Sorted(maps.Keys(g.by)) {
				at := ast.NewObject()
				for _, tk := range slices.Sorted(maps.Keys(g.by[k])) {
					e := g.by[k][tk]
					at.Insert(p.strsTerm(e.texts), p.idsTerm(e.ids))
				}
				var sub []string
				if k != "" {
					sub = strings.Split(k, "\x00\x01")
				}
				by.Insert(p.strsTerm(sub), ast.NewTerm(at))
			}
			ts[i] = ast.ArrayTerm(p.strsTerm(g.leaves), ast.NewTerm(by))
		}
		groups.Insert(p.str(shape), ast.ArrayTerm(ts...))
	}
	bare := ast.NewObject()
	for _, shape := range slices.Sorted(maps.Keys(ix.bare)) {
		bare.Insert(p.str(shape), p.idsTerm(ix.bare[shape]))
	}
	return ast.ArrayTerm(p.int(ix.need), ast.NewTerm(groups), ast.NewTerm(bare))
}

func (p *termPool) idsTerm(ids []int) *ast.Term {
	ts := make([]*ast.Term, len(ids))
	for i, id := range ids {
		ts[i] = p.int(id)
	}
	return ast.ArrayTerm(ts...)
}

// regoIDsFound is the Rego text of the count of ids in the idIndex ids that
// a deep of alts finds; with objects set, alts are the element_alts of a
// list, and an element whose deep is an object is skipped.
func regoIDsFound(alts, ids string, objects bool) string {
	if objects {
		return fmt.Sprintf(`count({i | some ds in %s; not startswith(ds[0][0], "{"); some a in ds; some i in %s(a, %s)})`,
			alts, deepIDsName, ids)
	}
	return fmt.Sprintf("count({i | some a in %s; some i in %s(a, %s)})", alts, deepIDsName, ids)
}

const deepIDsName = "deep_ids"

// deepIDFunctions is the Rego text of deep_ids, which returns the ids of the
// elements of an idIndex that have a deep equal to a, as deep_hit decides
// equality: the bare ids of the shape of a, and those of the groups of the
// shape, which deep_group_ids finds as deep_group_hit does, by probing the
// texts at the leaves where a has texts.
// deep_group_ids and deep_group_hit keep their own probes because a Rego
// function returns one value: a probe both could call would build the set of
// the entries it finds, and deep_hit, which runs for every element a list
// comparison looks up and stops at the first entry it finds, would pay for
// that set.
const deepIDFunctions = `
deep_ids(a, ix) := {i | some i in object.get(ix[2], a[0], [])} | {i |
	some g in object.get(ix[1], a[0], [])
	some i in deep_group_ids(a[1], g)
}

deep_group_ids(t, g) := {i | some i in at[[t[j] | some j in s]]} if {
	s := [i | some i in g[0]; t[i]]
	at := g[1][s]
}
`
