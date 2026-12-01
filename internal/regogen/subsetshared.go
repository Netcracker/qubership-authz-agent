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
	"errors"
	"fmt"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// Where the items of a bulk request share both lists of IS SUBSET or
// CONTAINS ANY, the comparison has one answer for every item, yet the module
// evaluates it per item, and a walk of either list per item costs the bulk
// its items times the list. Where neither list comes from the network, the
// subject groups decide it once per request. Otherwise the module calls
// nc.list.compare, whose result the items of a bulk share.

// perItem reports whether the value of the side may differ between the items
// of a bulk: a resource attribute, a lazily read resource path, the value an
// iterate's pass binds, and a GENERAL or FILTERED PIP whose call reads the
// item's resource ([pipReadsItem]). A literal, a value of the subject, and
// any other PIP are one value for every item.
func (s *side) perItem() bool {
	if s.ref == nil {
		return false
	}
	return s.readsResource() || s.ref.Path != "" || s.ref.Pass || s.ref.pip != nil && pipReadsItem(s.ref.pip)
}

// pipReadsItem reports whether the call of the PIP decl carries the item's
// resource: a requestAttribute that is one placeholder of the resource, as
// [mapAttrPlaceholders] finds them. The url of a call carries ${subject.id}
// alone ([callURL]), and ${resourceType} stays as written.
func pipReadsItem(decl *policyir.PIP) bool {
	reads := false
	for _, raw := range decl.RequestAttributes {
		v, err := jsonvalue.Decode([]byte(raw))
		if err != nil {
			// the call fails alike for every item ([pipCall])
			continue
		}
		mapAttrPlaceholders(v, func(expr string) jsonvalue.Value {
			if strings.HasPrefix(expr, "resource") && expr != "resourceType" {
				reads = true
			}
			return nil
		})
	}
	return reads
}

// sharedLeft reports whether the left reference is one value for every item
// of a bulk while the right one differs per item, so that the module walks
// the right list and looks its elements up in an index of the left one.
func sharedLeft(L, R *side) bool {
	return L.ref != nil && R.ref != nil && !L.perItem() && R.perItem()
}

// sharedPair reports whether both references are one value for every item of
// a bulk and one of them comes from the network, which the subject groups do
// not read, so that the module calls nc.list.compare.
func sharedPair(L, R *side) bool {
	return L.ref != nil && R.ref != nil && !L.perItem() && !R.perItem() && (L.ref.Network || R.ref.Network)
}

// The comparisons nc.list.compare decides: IS SUBSET over the element_alts of
// the left side and the subset_index of the right one, and CONTAINS ANY over
// the element_own_keys of one side and the element_keys of the other.
const (
	compareSubset = "subset"
	compareAny    = "any"
)

// regoCompare is the Rego text of nc.list.compare of kind over the fields x
// and y, which holds where the comparison does; regoNotCompare holds where it
// does not. Both are undefined where a field is missing, as the walk is.
func regoCompare(kind, x, y string) string {
	return fmt.Sprintf("%s(%s, %s, %s)", ListCompareDecl.Name, lit(kind), x, y)
}

func regoNotCompare(kind, x, y string) string { return regoCompare(kind, x, y) + " == false" }

// ListCompareDecl declares nc.list.compare as generated modules call it.
var ListCompareDecl = &ast.Builtin{
	Name: "nc.list.compare",
	Decl: types.NewFunction(types.Args(
		types.Named("kind", types.S), types.Named("x", types.A), types.Named("y", types.A)),
		types.Named("holds", types.B)),
}

// compareKey keys a result of nc.list.compare in a [Bulk]: the kind and the
// identity of the two fields, which the items of a bulk share where the
// records are shared.
type compareKey struct {
	kind string
	x, y ast.Value
}

// listCompareFunction is the implementation of nc.list.compare. For an item
// of a bulk request it keeps the result in the Bulk by the identity of its
// arguments, so the items that read the same records share it; elsewhere
// each call computes it.
func listCompareFunction() func(*rego.Rego) {
	return rego.Function3(&rego.Function{Name: ListCompareDecl.Name, Decl: ListCompareDecl.Decl},
		func(bctx rego.BuiltinContext, kind, x, y *ast.Term) (*ast.Term, error) {
			k, ok := kind.Value.(ast.String)
			if !ok {
				return nil, fmt.Errorf("nc.list.compare: the kind %v is not a string", kind)
			}
			in, _ := bctx.Context.Value(inputKey{}).(*Input)
			if in == nil || in.bulk == nil || !identified(x.Value) || !identified(y.Value) {
				b, err := listCompare(string(k), x, y)
				return ast.BooleanTerm(b), err
			}
			return in.bulk.compare(compareKey{string(k), x.Value, y.Value}, func() (bool, error) {
				return listCompare(string(k), x, y)
			})
		})
}

// identified reports whether v is a collection, whose identity is a pointer.
func identified(v ast.Value) bool {
	switch v.(type) {
	case *ast.Array, ast.Object, ast.Set:
		return true
	}
	return false
}

// compare returns the result of nc.list.compare that key names, which answer
// computes at the first item that calls it and the items then share. Items
// that call it at the same time before any result is kept each compute it,
// and get the same result.
func (b *Bulk) compare(key compareKey, answer func() (bool, error)) (*ast.Term, error) {
	b.mu.Lock()
	holds, ok := b.compared[key]
	b.mu.Unlock()
	if !ok {
		var err error
		if holds, err = answer(); err != nil {
			return nil, err
		}
		b.mu.Lock()
		if b.compared == nil {
			b.compared = map[compareKey]bool{}
		}
		b.compared[key] = holds
		b.mu.Unlock()
	}
	return ast.BooleanTerm(holds), nil
}

var errNotAField = errors.New("nc.list.compare: an argument is not a field of a record")

// listCompare decides the comparison kind over the fields x and y as the walk
// of the module does.
func listCompare(kind string, x, y *ast.Term) (bool, error) {
	switch kind {
	case compareSubset:
		alts, err := altsOf(x)
		if err != nil {
			return false, err
		}
		ix, err := deepIndexOf(y)
		if err != nil {
			return false, err
		}
		return len(alts) > 0 && deepAll(alts, ix), nil
	case compareAny:
		own, ok := x.Value.(ast.Set)
		keys, ok2 := y.Value.(ast.Set)
		if !ok || !ok2 {
			return false, errNotAField
		}
		return own.Until(keys.Contains), nil
	}
	return false, fmt.Errorf("nc.list.compare: unknown kind %q", kind)
}

// altsOf reads the term of an element_alts field ([altsTerm]) back.
func altsOf(t *ast.Term) ([][]deep, error) {
	a, ok := t.Value.(*ast.Array)
	if !ok {
		return nil, errNotAField
	}
	out := make([][]deep, 0, a.Len())
	var err error
	a.Foreach(func(e *ast.Term) {
		ds, ok := e.Value.(*ast.Array)
		if !ok {
			err = errNotAField
			return
		}
		alt := make([]deep, 0, ds.Len())
		ds.Foreach(func(d *ast.Term) {
			x, e := deepFromTerm(d)
			if e != nil {
				err = e
			}
			alt = append(alt, x)
		})
		out = append(out, alt)
	})
	return out, err
}

// deepFromTerm reads the term of a deep ([deep.term]) back.
func deepFromTerm(t *ast.Term) (deep, error) {
	a, ok := t.Value.(*ast.Array)
	if !ok || a.Len() != 2 {
		return deep{}, errNotAField
	}
	shape, ok := a.Elem(0).Value.(ast.String)
	texts, ok2 := a.Elem(1).Value.(ast.Object)
	if !ok || !ok2 {
		return deep{}, errNotAField
	}
	d := deep{shape: string(shape)}
	if texts.Len() > 0 {
		d.texts = make(map[string]string, texts.Len())
		texts.Foreach(func(k, v *ast.Term) {
			ks, _ := k.Value.(ast.String)
			vs, _ := v.Value.(ast.String)
			d.texts[string(ks)] = string(vs)
		})
	}
	return d, nil
}

// deepIndexOf reads the term of a deepIndex ([deepIndex.term]) back.
func deepIndexOf(t *ast.Term) (deepIndex, error) {
	o, ok := t.Value.(ast.Object)
	if !ok {
		return nil, errNotAField
	}
	ix := deepIndex{}
	var err error
	o.Foreach(func(k, v *ast.Term) {
		shape, _ := k.Value.(ast.String)
		gs, ok := v.Value.(*ast.Array)
		if !ok {
			err = errNotAField
			return
		}
		gs.Foreach(func(gt *ast.Term) {
			g, e := textGroupOf(gt)
			if e != nil {
				err = e
				return
			}
			if len(g.leaves) == 0 {
				ix[string(shape)] = noTextsShape
				return
			}
			ix[string(shape)] = append(ix[string(shape)], g)
		})
	})
	return ix, err
}

// textGroupOf reads the term of a group of a deepIndex back.
func textGroupOf(t *ast.Term) (*textGroup, error) {
	pair, ok := t.Value.(*ast.Array)
	if !ok || pair.Len() != 2 {
		return nil, errNotAField
	}
	leaves, err := stringsOf(pair.Elem(0))
	if err != nil {
		return nil, err
	}
	by, ok := pair.Elem(1).Value.(ast.Object)
	if !ok {
		return nil, errNotAField
	}
	g := &textGroup{leaves: leaves, by: map[string]map[string]*textEntry{}}
	by.Foreach(func(k, v *ast.Term) {
		sub, e := stringsOf(k)
		set, ok := v.Value.(ast.Set)
		if e != nil || !ok {
			err = errNotAField
			return
		}
		at := map[string]*textEntry{}
		set.Foreach(func(tt *ast.Term) {
			texts, e := stringsOf(tt)
			if e != nil {
				err = e
				return
			}
			at[textsKey(texts)] = &textEntry{texts: texts}
		})
		g.by[textsKey(sub)] = at
	})
	return g, err
}

func stringsOf(t *ast.Term) ([]string, error) {
	a, ok := t.Value.(*ast.Array)
	if !ok {
		return nil, errNotAField
	}
	out := make([]string, 0, a.Len())
	var err error
	a.Foreach(func(e *ast.Term) {
		s, ok := e.Value.(ast.String)
		if !ok {
			err = errNotAField
		}
		out = append(out, string(s))
	})
	return out, err
}
