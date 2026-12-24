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
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

const (
	childFailing = "subject.bad == 'y'"
	childAnswers = "subject.g CONTAINS 'x'"
)

// childBase holds a set that denies every request and one that denies where
// its failed target holds, so read is denied whatever the failed source would
// answer, and ask, which asks whether read is denied, is allowed. A second
// target that is unknown leaves read, and ask with it, undecided.
func childBase() []string {
	denies := func(id, target string) string {
		return inappSet(id, target, inappDUP, inappPolicy("p"+id, "true", inappDUP, inappRule("r"+id, "true", "false", "ALLOW")))
	}
	return []string{denies("s1", "operation != 'ask'"), denies("s2", "operation != 'ask' AND subject.bad == 'x'"),
		inappSet("s3", "operation == 'ask'", inappDO, inappPolicy("p3", "true", inappDO,
			inappRule("r3", "true", "subject denied 'read' on resource", "ALLOW")))}
}

// childPlaces are the places of a target t that reads a source, above a node
// with the target e. alg combines the children of the node with the target t.
var childPlaces = []struct {
	name string
	// base holds the sets that the request has without the target t
	base  []string
	build func(t, e, alg string) string
}{
	{"a set over a rule", nil, func(t, e, alg string) string {
		return inappSet("s4", t, alg, inappPolicy("p4", "true", inappDO, inappRule("r4", e, "true", "ALLOW")))
	}},
	{"a policy over a rule", nil, func(t, e, alg string) string {
		return inappSet("s4", "true", inappDO, inappPolicy("p4", t, alg, inappRule("r4", e, "true", "ALLOW")))
	}},
	{"a set over a policy", nil, func(t, e, alg string) string {
		return inappSet("s4", t, alg, inappPolicy("p4", e, inappDUP, inappRule("r4", "true", "true", "ALLOW")))
	}},
	{"a set over a set", nil, func(t, e, alg string) string {
		return inappNested(inappSet("s4", t, alg),
			inappSet("s5", e, inappDUP, inappPolicy("p4", "true", inappDUP, inappRule("r4", "true", "true", "ALLOW"))))
	}},
	// an iterate reads the permission scope whatever the nodes below it exclude
	{"a policy in an iterate over a rule", []string{inappIterate(inappSet("s4", "true", inappDO,
		inappPolicy("p4", "resourceType == 'other'", inappDO, inappRule("r4", "true", "true", "ALLOW"))))}, func(t, e, alg string) string {
		return inappIterate(inappSet("s4", "true", inappDO, inappPolicy("p4", t, alg, inappRule("r4", e, "true", "ALLOW"))))
	}},
}

func TestATargetOverChildrenThatCannotApplyLeavesARequestUnchanged(t *testing.T) {
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "ask", `{"a": "x"}`), inappItem(t, "read", `{"a": "x"}`)}}
	for _, place := range childPlaces {
		base := inappLoad(t, slices.Concat(childBase(), place.base))
		for _, target := range []string{childFailing, childAnswers} {
			for _, excluding := range []string{"operation == 'write'", "resourceType == 'zzz'"} {
				added := place.build(target, excluding, inappDO)
				for order, sets := range map[string][]string{
					"first": append([]string{added}, childBase()...),
					"last":  append(childBase(), added),
				} {
					t.Run(fmt.Sprintf("%s for %s, %s, %s", place.name, excluding, target, order), func(t *testing.T) {
						with := inappLoad(t, sets)
						for _, mode := range inappModes {
							for k, v := range inappDiffer(base.answer(t, mode, r), with.answer(t, mode, r)) {
								t.Errorf("%s: the %s with the added set: %s", mode, k, v)
							}
						}
					})
				}
			}
		}
	}
}

func TestAFailedTargetThatMayDecideLeavesTheDecisionUnknown(t *testing.T) {
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"a": "x"}`), inappItem(t, "ask", `{"a": "x"}`)}}
	for _, place := range childPlaces {
		for _, tc := range []struct{ name, excluding, alg string }{
			{"a child applies", "operation == 'read'", inappDO},
			{"the algorithm denies without a child", "operation == 'write'", inappDUP},
			{"the algorithm permits without a child", "operation == 'write'", inappPUD},
		} {
			t.Run(place.name+", "+tc.name, func(t *testing.T) {
				m := inappLoad(t, append(childBase(), place.build(childFailing, tc.excluding, tc.alg)))
				for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
					got := m.answer(t, mode, r).answers
					for i, answer := range got[:len(got)-1] {
						if want := `unknown, sources []`; answer != want {
							t.Errorf("%s: the answer to %s = %s, want %s", mode, r.items[i].Operation, answer, want)
						}
					}
				}
			})
		}
	}
}

// The children of the target t apply to write alone, so the search for the
// targets that are unknown gives the two operations two answers.
func TestABulkRequestCountsAFailedTargetForTheOperationsOfItsChildren(t *testing.T) {
	read, write := inappItem(t, "read", `{"a": "x"}`), inappItem(t, "write", `{"a": "x"}`)
	for _, place := range childPlaces {
		for _, tc := range []struct{ target, write string }{
			{childFailing, `unknown, sources []`},
			{childAnswers, "allow"},
		} {
			m := inappLoad(t, append(childBase(), place.build(tc.target, "operation == 'write'", inappDO)))
			for _, items := range [][]Body{{read, write}, {write, read}} {
				want := map[any]string{"read": "deny", "write": tc.write}
				t.Run(fmt.Sprintf("%s, %s, %s first", place.name, tc.target, items[0].Operation), func(t *testing.T) {
					for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
						got := m.answer(t, mode, inappRequest{claims: inappClaims, items: items}).answers
						for i, answer := range got[:len(got)-1] {
							if op := items[i].Operation; answer != want[op] {
								t.Errorf("%s: the answer to %s = %s, want %s", mode, op, answer, want[op])
							}
						}
					}
				})
			}
		}
	}
}

// childTree draws sets from the four algorithms and from targets and
// conditions over the request, a source that answers, and one that fails.
type childTree struct {
	*rand.Rand
	ids int
}

func (d *childTree) id() string {
	d.ids++
	return fmt.Sprintf("n%d", d.ids)
}

func (d *childTree) pick(of ...string) string { return of[d.IntN(len(of))] }

// target draws a target that may hold for the request.
func (d *childTree) target() string {
	return d.pick("true", "true", inappDoc, "operation == 'read'", "resource.a == 'x'", childFailing, childAnswers,
		"subject.bad == 'z' OR resource.a == 'q'")
}

func (d *childTree) condition() string {
	return d.pick("true", "false", "resource.a == 'x'", childAnswers, "subject.bad IS EMPTY", "subject.h CONTAINS 'q'")
}

func (d *childTree) algorithm() string { return d.pick(inappDO, inappPO, inappDUP, inappPUD) }

func (d *childTree) policy(target string) string {
	var rules []string
	for range 1 + d.IntN(2) {
		rules = append(rules, inappRule(d.id(), d.target(), d.condition(), d.pick("ALLOW", "DENY")))
	}
	return inappPolicy(d.id(), target, d.algorithm(), rules...)
}

func (d *childTree) set() string {
	set := inappSet(d.id(), d.target(), d.algorithm(), d.policy(d.target()), d.policy(d.target()))
	if d.IntN(2) == 0 {
		set = inappNested(set, inappSet(d.id(), d.target(), d.algorithm(), d.policy(d.target())))
	}
	return set
}

// excluded draws a set that cannot apply: each of its branches ends in a node
// whose target excludes the request, below nodes whose algorithm has no
// decision without a child.
func (d *childTree) excluded() string {
	overrides := func() string { return d.pick(inappDO, inappPO) }
	excluding := func() string { return d.pick("operation == 'write'", "resourceType == 'zzz'") }
	branch := func() string {
		if d.IntN(2) == 0 {
			return d.policy(excluding())
		}
		return inappPolicy(d.id(), d.target(), overrides(), inappRule(d.id(), excluding(), d.condition(), d.pick("ALLOW", "DENY")),
			inappRule(d.id(), excluding(), d.condition(), d.pick("ALLOW", "DENY")))
	}
	set := inappSet(d.id(), d.target(), overrides(), branch(), branch())
	if d.IntN(2) == 0 {
		set = inappNested(set, inappSet(d.id(), d.target(), overrides(), branch()))
	}
	return set
}

// The calls stay out of the comparison: the order of the expressions in a body
// decides which of the sources in the input an evaluation still calls once the
// answer is known, and the added set may change that order. So does the request
// of a source that the other sets name: the generator leaves out a read that
// changes no answer, and the added set can make it keep that read.
func TestARandomSetThatCannotApplyLeavesTheDecisionsUnchanged(t *testing.T) {
	const trees, workers = 160, 8
	seed := rand.Uint64()
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "ask", `{"a": "x"}`), inappItem(t, "read", `{"a": "x"}`),
		inappItem(t, "read", `{"a": "y"}`)}}
	decided := func(m *inappModule, mode string) inappSeen {
		seen := m.answer(t, mode, r)
		return inappSeen{answers: seen.answers[:len(seen.answers)-1], prepared: seen.prepared}
	}
	for w := range workers {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			t.Parallel()
			for i := w; i < trees; i += workers {
				d := &childTree{Rand: rand.New(rand.NewPCG(seed, uint64(i)))}
				base := []string{d.set(), d.set(), childBase()[2]}
				added := d.excluded()
				without, with := inappLoad(t, base), inappLoad(t, slices.Insert(slices.Clone(base), d.IntN(3), added))
				changes := map[string]string{}
				named := strings.Join(base, "\n")
				for _, mode := range inappModes {
					want, got := decided(without, mode), decided(with, mode)
					for _, prepared := range slices.Concat(want.prepared, got.prepared) {
						maps.DeleteFunc(prepared, func(k, _ string) bool {
							source, ok := strings.CutPrefix(k, `pip_requests["`)
							return ok && strings.Contains(named, strings.TrimSuffix(source, `"]`))
						})
					}
					for k, v := range inappDiffer(want, got) {
						changes[mode+" | "+k] = v
					}
				}
				for _, k := range slices.Sorted(maps.Keys(changes)) {
					t.Errorf("seed %d, tree %d: %s: %s\nthe sets:\n%s\nthe added set:\n%s", seed, i, k, changes[k],
						strings.Join(base, "\n"), added)
				}
			}
		})
	}
}
