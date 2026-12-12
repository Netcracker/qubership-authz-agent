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

// idIndex finds the ids of list elements that match a deep. A lookup
// always returns the bare ids of the shape. A numeric string also finds
// its own spelling, and a number finds all spellings of that shape.
type idIndex struct {
	need    int
	bare    map[string][]int
	spelled map[deep][]int
}

func (ix *idIndex) add(id int, ds []deep) {
	for _, d := range ds {
		if d.text == "" {
			if ids := ix.bare[d.shape]; len(ids) == 0 || ids[len(ids)-1] != id {
				ix.bare[d.shape] = append(ids, id)
			}
			continue
		}
		ix.spelled[d] = append(ix.spelled[d], id)
		all := deep{shape: d.shape}
		ix.spelled[all] = append(ix.spelled[all], id)
	}
}

// overShape returns the least shape whose lookup can exceed maxLookup.
// One step reads the shape and one reads each id. A number finds every
// spelling, so the cost includes all their ids. Distinct elements can
// also share a folded structure text, such as ["a"], ["A"], and "[a]".
func (ix *idIndex) overShape() (string, bool) {
	if ix == nil {
		return "", false
	}
	cost := func(shape string) int {
		return 1 + len(ix.bare[shape]) + len(ix.spelled[deep{shape: shape}])
	}
	shapes := func(yield func(string) bool) {
		for d := range ix.spelled {
			if d.text == "" && !yield(d.shape) {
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

// Each element has at most two keys, its deep and a structure alias.
// No shape is empty, so missing keys and a null element stay distinct
// from every element that has a key.
func elementPair(ds []deep) [2]deep {
	var pair [2]deep
	copy(pair[:len(ds)], ds)
	return pair
}

// newIDIndex gives the elements ids by their keys, so that elements
// with the same keys share an id, and files each element's keys once.
func newIDIndex(keys [][]deep) *idIndex {
	ix := &idIndex{spelled: map[deep][]int{}, bare: map[string][]int{}}
	ids := map[[2]deep]int{}
	for _, ds := range keys {
		k := elementPair(ds)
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

// term writes ix as [need, spelled, bare]. A deep looks up its pair
// in spelled and its shape in bare.
func (ix *idIndex) term() *ast.Term { return ix.termIn(newTermPool()) }

func (ix *idIndex) termIn(p *termPool) *ast.Term {
	spelled := ast.NewObject()
	for d, ids := range ix.spelled {
		spelled.Insert(p.deep(d), p.idsTerm(ids))
	}
	bare := ast.NewObject()
	for _, shape := range slices.Sorted(maps.Keys(ix.bare)) {
		bare.Insert(p.str(shape), p.idsTerm(ix.bare[shape]))
	}
	return ast.ArrayTerm(p.int(ix.need), ast.NewTerm(spelled), ast.NewTerm(bare))
}

func (p *termPool) idsTerm(ids []int) *ast.Term {
	if len(ids) == 1 {
		id := ids[0]
		if t := p.singletons[id]; t != nil {
			return t
		}
		if p.singletons == nil {
			p.singletons = map[int]*ast.Term{}
		}
		t := ast.ArrayTerm(p.int(id))
		p.singletons[id] = t
		return t
	}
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

// deep_ids returns all matching bare ids and the ids of the matching
// numeric spellings, as [idIndex.add] files them.
const deepIDFunctions = `
deep_ids(a, ix) := {i | some i in ix[2][a[0]]} | {i | some i in ix[1][a]}
`
