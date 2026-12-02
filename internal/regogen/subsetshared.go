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
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// A comparison whose operands read nothing that differs between the items
// of a bulk request has one answer for every item, yet the module evaluates
// it per item, and a walk of a list per item costs the bulk its items times
// the list. Every template that walks the list of one side and looks its
// elements up in the other therefore chooses its form by [perItem] alone:
//
//   - where one side differs per item and the other does not, the walk takes
//     the side that differs ([walkedSide], [sharedLeft]), and the shared one
//     is looked up by key or through its ids (subsetByIDs, eqAll);
//   - where neither side differs per item ([sharedWalk]), the walk carries
//     the call of nc.list.compare, whose result the items share, as its once
//     form, and the leaf decides: the subject groups answer a leaf whose
//     every expression has a group test, and any other leaf takes the once
//     form of each walk ([answerOnce]);
//   - otherwise each item walks its own value.

// perItem reports whether the value of the side may differ between the items
// of a bulk request ([perItem]); a literal is one value for every item.
func (s *side) perItem() bool { return s.ref != nil && perItem(s.ref) }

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
// of a bulk while the right side differs per item, so that the module walks
// the right side and looks its elements up in the left one.
func sharedLeft(L, R *side) bool {
	return L.ref != nil && !L.perItem() && R.perItem()
}

// sharedWalk reports whether the walk of the list of the reference it against
// the side other reads nothing that differs per item, so that its answer is
// one for every item of a bulk request. A walk over a literal costs the
// policy, not the request, and needs no once form.
func sharedWalk(it, other *side) bool {
	return it.ref != nil && !it.perItem() && !other.perItem()
}

// onceText returns text, the once form of a walk of it against other, where
// the walk is shared ([sharedWalk]), and "" otherwise.
func onceText(it, other *side, text string) string {
	if sharedWalk(it, other) {
		return text
	}
	return ""
}

// answerOnce returns d with each expression that has a once form replaced by
// it, for a leaf the subject groups do not answer. Two expressions of one walk
// share their once form, so the clause keeps one of them.
func answerOnce(d dnf) dnf {
	out := make(dnf, 0, len(d))
	for _, c := range d {
		r := make(clause, len(c))
		for i, e := range c {
			if e.once != "" {
				e.text, e.test, e.once = e.once, nil, ""
			}
			r[i] = e
		}
		out = append(out, conj(r))
	}
	return union(out)
}

// The walks nc.list.compare decides, each over the field of the walked side
// first and the field of the side it looks up second: IS SUBSET over
// element_alts and subset_index, CONTAINS ANY over element_own_keys and
// element_keys, or over element_alts and element_index where a list or an
// object takes part, and == over eq_alts and eq_index, which holds where each
// deep of the first has an equal one in the second.
const (
	compareSubset  = "subset"
	compareAny     = "any"
	compareDeepAny = "deepany"
	compareEq      = "eq"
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

// compareKinds decides each kind of nc.list.compare over the fields x and y
// as the walk of the module does. A kind the generator emits is added here,
// and TestBulkCostOfAComparisonWithASharedListIsLinear then fails until its
// cases run the kind on a growing list.
var compareKinds = map[string]func(x, y *ast.Term) (bool, error){
	compareSubset: func(x, y *ast.Term) (bool, error) {
		alts, err := altsOf(x)
		if err != nil {
			return false, err
		}
		ix, err := deepIndexOf(y)
		if err != nil {
			return false, err
		}
		return len(alts) > 0 && deepAll(alts, ix), nil
	},
	compareAny: func(x, y *ast.Term) (bool, error) {
		own, ok := x.Value.(ast.Set)
		keys, ok2 := y.Value.(ast.Set)
		if !ok || !ok2 {
			return false, errNotAField
		}
		return own.Until(keys.Contains), nil
	},
	compareDeepAny: func(x, y *ast.Term) (bool, error) {
		alts, err := altsOf(x)
		if err != nil {
			return false, err
		}
		ix, err := deepIndexOf(y)
		if err != nil {
			return false, err
		}
		return deepAny(alts, ix), nil
	},
	compareEq: func(x, y *ast.Term) (bool, error) {
		ds, err := deepsOf(x)
		if err != nil {
			return false, err
		}
		ix, err := deepIndexOf(y)
		if err != nil {
			return false, err
		}
		return !slices.ContainsFunc(ds, func(d deep) bool { return !ix.has(d) }), nil
	},
}

// listCompare decides the comparison kind over the fields x and y as the walk
// of the module does.
func listCompare(kind string, x, y *ast.Term) (bool, error) {
	decide, ok := compareKinds[kind]
	if !ok {
		return false, fmt.Errorf("nc.list.compare: unknown kind %q", kind)
	}
	return decide(x, y)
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
		ds, e2 := deepsOf(e)
		if e2 != nil {
			err = e2
		}
		out = append(out, ds)
	})
	return out, err
}

// deepsOf reads the term of a list of deeps ([deepsTerm]) back: an element of
// element_alts, or an eq_alts field.
func deepsOf(t *ast.Term) ([]deep, error) {
	a, ok := t.Value.(*ast.Array)
	if !ok {
		return nil, errNotAField
	}
	out := make([]deep, 0, a.Len())
	var err error
	a.Foreach(func(d *ast.Term) {
		x, e := deepFromTerm(d)
		if e != nil {
			err = e
		}
		out = append(out, x)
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
