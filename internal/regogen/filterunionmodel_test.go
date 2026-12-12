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
	"math/rand/v2"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// unionAtoms is the number of atoms a row of the union model assigns; row r
// holds atom i where bit i of r is set.
const unionAtoms = 3

// atomLeaf is the predicate that holds on the rows that hold atom i.
func atomLeaf(i int) *fexpr {
	name := fmt.Sprintf("a%d", i)
	return &fexpr{kind: "leaf", term: &fterm{key: name,
		text: map[policyir.Dialect][]string{policyir.DialectRSQL: {name + "==1"}}}}
}

// holds evaluates x on row r.
func holds(t *testing.T, x *fexpr, r int) bool {
	switch x.kind {
	case "leaf":
		var i int
		if _, err := fmt.Sscanf(x.term.key, "a%d", &i); err != nil {
			t.Fatalf("leaf %q: %v", x.term.key, err)
		}
		return r&(1<<i) != 0
	case "not":
		return !holds(t, x.parts[0], r)
	case "and":
		for _, p := range x.parts {
			if !holds(t, p, r) {
				return false
			}
		}
		return true
	case "or", "grp":
		for _, p := range x.parts {
			if holds(t, p, r) {
				return true
			}
		}
		return false
	}
	t.Fatalf("unknown kind %q", x.kind)
	return false
}

// kleene is a value of Kleene's logic: false, unknown, or true, in that
// order.
type kleene int

const (
	kFalse kleene = iota
	kUnknown
	kTrue
)

func (k kleene) String() string { return [...]string{"false", "unknown", "true"}[k] }

// anyHolds reports whether a predicate of gs holds on row r.
func anyHolds(t *testing.T, gs []*fexpr, r int) bool {
	for _, g := range gs {
		if holds(t, g, r) {
			return true
		}
	}
	return false
}

// member is whether row r is in x: true or false where x names it, and
// unknown on the rows of rowsUnknown outside its exception.
func member(t *testing.T, x rows, r int) kleene {
	switch x.kind {
	case rowsNone:
		return kFalse
	case rowsAll:
		return kTrue
	case rowsSome:
		if anyHolds(t, x.groups, r) {
			return kTrue
		}
		return kFalse
	case rowsNot:
		if anyHolds(t, x.groups, r) {
			return kFalse
		}
		return kTrue
	}
	if anyHolds(t, x.except, r) {
		return kFalse
	}
	return kUnknown
}

func describeRows(x rows) string {
	keys := func(gs []*fexpr) string {
		var out []string
		for _, g := range gs {
			out = append(out, describeExpr(g))
		}
		return strings.Join(out, " | ")
	}
	switch x.kind {
	case rowsNone:
		return "none"
	case rowsAll:
		return "all"
	case rowsSome:
		return "some(" + keys(x.groups) + ")"
	case rowsNot:
		return "not(" + keys(x.groups) + ")"
	}
	return "unknown except(" + keys(x.except) + ")"
}

func describeExpr(x *fexpr) string {
	if x.kind == "leaf" {
		return x.term.key
	}
	var parts []string
	for _, p := range x.parts {
		parts = append(parts, describeExpr(p))
	}
	return x.kind + "(" + strings.Join(parts, ", ") + ")"
}

// randomGroups is one or two predicates over the atoms: an atom, its
// negation, or the AND of two atoms. A pool of a few predicates makes
// operands repeat one another.
func randomGroups(rng *rand.Rand, pool []*fexpr) []*fexpr {
	gs := []*fexpr{pool[rng.IntN(len(pool))]}
	if rng.IntN(2) == 0 {
		gs = append(gs, pool[rng.IntN(len(pool))])
	}
	return gs
}

func randomRows(rng *rand.Rand, pool []*fexpr) rows {
	switch rng.IntN(6) {
	case 0:
		return none
	case 1:
		if rng.IntN(4) == 0 {
			return allRows
		}
		return none
	case 2:
		return rows{kind: rowsSome, groups: randomGroups(rng, pool)}
	case 3:
		return rows{kind: rowsNot, groups: randomGroups(rng, pool)}
	case 4:
		return rows{kind: rowsUnknown}
	}
	return rows{kind: rowsUnknown, except: randomGroups(rng, pool)}
}

// unionRows matches the union of Kleene's logic row by row: a row is in the
// union where it is in an operand, out of it where it is out of every
// operand, and unknown otherwise. A union of kind rowsUnknown may also hold
// as unknown a row that is in it, since rowsUnknown names only the rows it
// excludes; it still excludes exactly the rows out of every operand.
func TestUnionRowsMatchesTheUnionOfKleenesLogicOnEveryRow(t *testing.T) {
	pool := []*fexpr{atomLeaf(0), atomLeaf(1), atomLeaf(2), negate(atomLeaf(0)), negate(atomLeaf(2)),
		andOf([]*fexpr{atomLeaf(0), atomLeaf(1)}), andOf([]*fexpr{atomLeaf(1), negate(atomLeaf(2))})}
	for seed := range uint64(5000) {
		rng := rand.New(rand.NewPCG(seed, 1))
		xs := make([]rows, 1+rng.IntN(5))
		for i := range xs {
			xs[i] = randomRows(rng, pool)
		}
		got := unionRows(xs...)
		for r := range 1 << unionAtoms {
			want := kFalse
			for _, x := range xs {
				want = max(want, member(t, x, r))
			}
			g := member(t, got, r)
			if g == want || got.kind == rowsUnknown && g == kUnknown && want == kTrue {
				continue
			}
			var ops []string
			for _, x := range xs {
				ops = append(ops, describeRows(x))
			}
			t.Fatalf("seed %d: row %03b of unionRows(%s) = %s is %s, want %s", seed, r,
				strings.Join(ops, ", "), describeRows(got), g, want)
		}
	}
}
