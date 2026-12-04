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
	"reflect"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// isolatedShapes are the trees of tenant t1 whose one top-level node the
// agent does not evaluate for a reason other than its own target, each with
// target as the target of the node it does not evaluate.
func isolatedShapes(target string) []struct {
	name string
	sets []string
} {
	foreign := strings.Replace(railPolicy("other", "true", ""), `"tenantId": "t1"`, `"tenantId": "t2"`, 1)
	return []struct {
		name string
		sets []string
	}{
		{"two top-level sets of one policySetId", []string{
			railSet("dup", target, "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}),
			railSet("dup", target, "DENY_UNLESS_PERMIT", "", []string{railPolicy("other", "true", "")})}},
		{"a set that holds a policy of another tenant", []string{
			railSet("dup", target, "DENY_UNLESS_PERMIT", "", []string{foreign})}},
		{"a set with a blank combiningAlgorithm", []string{
			railSet("blank", target, " ", "", []string{railAllowPolicy})}},
		{"a set with an iterate over subject.roles", []string{
			railSet("it", target, "DENY_UNLESS_PERMIT",
				`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})}},
		{"a policy isolated by its rule's pattern", []string{
			railSet("s", "true", "DENY_UNLESS_PERMIT", "", []string{railPolicy("bad", target, railBadPattern)})}},
	}
}

// A set or a policy the agent does not evaluate for a reason other than its
// own target, whose target holds a form the agent does not translate, rejects
// no tenant: its target is true, so its decision is an unknown value under
// every target. A neighbour that permits decides the resource as it does
// without the node, in check/resource and in check/filter; with nothing else
// that applies, the resource is denied with the decision unknown, and the
// filter is DENY as on a tree with no node at all.
func TestAnUnevaluatedNodeWithAnUntranslatableTargetRejectsNoTenant(t *testing.T) {
	for _, target := range []string{"resource.a[0:2:1] == 'x'", "resourceType  == 'R'"} {
		for _, iso := range isolatedShapes(target) {
			t.Run(target+", "+iso.name, func(t *testing.T) {
				exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(iso.sets, ",\n")+`]}`),
					[]byte(`{"pips": []}`))
				if err != nil {
					t.Fatal(err)
				}
				tree, ok := exp.Trees["t1"]
				if !ok {
					t.Fatalf("no tree of t1: failed %v", exp.Failed)
				}
				if u := tree.Unsupported(); len(u) != 0 {
					t.Errorf("Unsupported() = %v, want none", u)
				}
				for _, c := range []struct {
					name     string
					sets     []string
					allow    bool
					decision string
					filter   string
				}{
					{"beside a set that permits", append([]string{railAllowSet}, iso.sets...), true, "permit",
						FilterAllow},
					{"alone", iso.sets, false, "unknown", FilterDeny},
				} {
					allow, decision, err := railAnswer(t, c.sets, railAnswered)
					if err != nil {
						t.Fatalf("%s: %v", c.name, err)
					}
					if allow != c.allow || decision != c.decision {
						t.Errorf("%s: allow(read) = %v, decision = %v; want %v, %s", c.name, allow, decision,
							c.allow, c.decision)
					}
					fa, _ := filterCalls(t, strings.Join(c.sets, ",\n"), `{"pips": []}`, "doc", "read", nil)
					if fa.Result != c.filter {
						t.Errorf("%s: filter = %s %v, want %s", c.name, fa.Result, fa.Text, c.filter)
					}
				}
			})
		}
	}
}

// A set or a policy the agent does not evaluate, whose target reads a source
// whose declaration the agent refuses, rejects no tenant: its target is true
// (ADR-0100 R15), and the module reads neither that source nor a source the
// target reads before it. The same target on a set the agent evaluates still
// rejects the tenant.
func TestAnUnevaluatedNodeWhoseTargetReadsARefusedSourceRejectsNoTenant(t *testing.T) {
	const target = "subject.g == 'b' AND subject.x == 'a'"
	for _, src := range []struct {
		name string
		pips string // the declarations of subject.x, and of what it reads
	}{
		{"a GENERAL PIP of a jsonPath the agent does not read",
			`{"tenantId": "t1", "name": "subject.x", "pipType": "GENERAL", "url": "http://x", "type": "JSON", ` +
				`"jsonPath": "groups[?(!@.off)].a"}`},
		{"a GENERAL PIP whose requestAttributes read a resource path the agent does not read",
			`{"tenantId": "t1", "name": "subject.x", "pipType": "GENERAL", "url": "http://x", ` +
				`"requestAttributes": {"r": "${resource.a[(@.length-1)]}"}}`},
		{"a TOKEN PIP of a claim the agent does not read",
			`{"tenantId": "t1", "name": "subject.x", "pipType": "TOKEN", "claim": "groups[?(!@.off)].a"}`},
		{"a GENERAL PIP whose requestAttributes read such a TOKEN PIP",
			`{"tenantId": "t1", "name": "subject.x", "pipType": "GENERAL", "url": "http://x", ` +
				`"requestAttributes": {"t": "${subject.t}"}}, ` +
				`{"tenantId": "t1", "name": "subject.t", "pipType": "TOKEN", "claim": "groups[?(!@.off)].a"}`},
	} {
		pips := railPIPg + ", " + src.pips
		for _, iso := range isolatedShapes(target) {
			t.Run(src.name+", "+iso.name, func(t *testing.T) {
				for _, c := range []struct {
					name     string
					sets     []string
					allow    bool
					decision string
					filter   string
				}{
					{"beside a set that permits", append([]string{railAllowSet}, iso.sets...), true, "permit",
						FilterAllow},
					{"alone", iso.sets, false, "unknown", FilterDeny},
				} {
					allow, decision, err := railAnswerOf(t, c.sets, railAnswered, pips, "", railOptions())
					if err != nil {
						t.Fatalf("%s: %v", c.name, err)
					}
					if allow != c.allow || decision != c.decision {
						t.Errorf("%s: allow(read) = %v, decision = %v; want %v, %s", c.name, allow, decision,
							c.allow, c.decision)
					}
					fa, _ := filterCalls(t, strings.Join(c.sets, ",\n"), `{"pips": [`+pips+`]}`, "doc", "read", nil)
					if fa.Result != c.filter {
						t.Errorf("%s: filter = %s %v, want %s", c.name, fa.Result, fa.Text, c.filter)
					}
				}
				m, err := railModule(t, iso.sets, pips, railOptions())
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range m.Refs {
					if r.Key == `["subj","g"]` || r.Key == `["subj","x"]` {
						t.Errorf("the module reads %s, which only the target of the node it does not evaluate reads",
							r.Key)
					}
				}
			})
		}
		t.Run(src.name+", control: a set the agent evaluates", func(t *testing.T) {
			_, err := railModule(t, []string{railSet("s", target, "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy})},
				pips, railOptions())
			if rej := (*RejectedError)(nil); !errors.As(err, &rej) {
				t.Errorf("Generate: err = %v, want a *RejectedError", err)
			}
		})
	}
}

// railScopeIterate is the iterate over the permission scope under
// DENY_UNLESS_PERMIT.
const railScopeIterate = `{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`

// A set or a policy under an iterate that the agent does not evaluate, whose
// target reads subject allowed, which the agent does not translate in a pass
// of an iterate, rejects no tenant: its target is true, as for a form the
// agent does not translate anywhere (ADR-0100 R15). The policy beside it in
// the iterate decides the resource in check/resource and in check/filter. A
// set the agent evaluates with that target still rejects the tenant, and an
// unevaluated set outside an iterate keeps that target.
func TestAnUnevaluatedNodeUnderAnIterateWithSubjectAllowedInItsTargetRejectsNoTenant(t *testing.T) {
	const target = "subject allowed 'write' on resource"
	for _, c := range []struct {
		name     string
		policies []string // the policies of the iterate
		nested   []string // the sets of the iterate
	}{
		{"a set with a blank combiningAlgorithm", []string{railAllowPolicy},
			[]string{railSet("blank", target, " ", "", []string{railAllowPolicy})}},
		{"a set with an iterate over subject.roles", []string{railAllowPolicy},
			[]string{railSet("ro", target, "DENY_UNLESS_PERMIT",
				`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})}},
		{"a policy isolated by its rule's pattern", []string{railAllowPolicy, railPolicy("bad", target, railBadPattern)},
			nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			sets := []string{railSet("it", "resourceType == 'doc'", "DENY_UNLESS_PERMIT", railScopeIterate, c.policies,
				c.nested...)}
			allow, decision, err := railAnswer(t, sets, railAnswered)
			if err != nil {
				t.Fatal(err)
			}
			if !allow || decision != "permit" {
				t.Errorf("allow(read) = %v, decision = %v; want true, permit", allow, decision)
			}
			fa, _ := filterCallsIn(t, sets[0], `{"pips": []}`, "doc", "read", nil,
				&Scope{Passes: []map[string]Resolved{{}}})
			if fa.Result != FilterAllow {
				t.Errorf("filter = %s %v, want %s", fa.Result, fa.Text, FilterAllow)
			}
		})
	}
	t.Run("control: a set the agent evaluates under the iterate", func(t *testing.T) {
		sets := []string{railSet("it", "resourceType == 'doc'", "DENY_UNLESS_PERMIT", railScopeIterate,
			[]string{railAllowPolicy}, railSet("s", target, "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}))}
		_, _, err := railAnswer(t, sets, railAnswered)
		if err == nil || !strings.Contains(err.Error(), "subject allowed or denied inside iterate") {
			t.Errorf("err = %v, want the generator's refusal of subject allowed inside iterate", err)
		}
	})
	t.Run("control: an unevaluated set outside an iterate", func(t *testing.T) {
		exp, err := policyir.FromRegular([]byte(`{"policySets": [`+
			railSet("blank", target, " ", "", []string{railAllowPolicy})+`]}`), []byte(`{"pips": []}`))
		if err != nil {
			t.Fatal(err)
		}
		tree, ok := exp.Trees["t1"]
		if !ok {
			t.Fatalf("no tree of t1: failed %v", exp.Failed)
		}
		if got := tree.Sets[0].Target.Disjuncts; len(got) != 1 || len(got[0]) != 1 {
			t.Fatalf("target = %v, want subject allowed alone", got)
		} else if _, ok := got[0][0].(policyir.Access); !ok {
			t.Errorf("target = %#v, want subject allowed", got[0][0])
		}
	})
}

// A set the agent does not evaluate, whose target is refused, leaves the
// module as a set with the target true leaves it: no reference, no read of a
// field or an index of a reference another node reads, and no copy of the
// tree for subject allowed. The references of the two modules are compared
// field by field.
func TestARefusedTargetOfAnUnevaluatedSetLeavesTheModuleAsTheTargetTrue(t *testing.T) {
	const refused = `{"tenantId": "t1", "name": "subject.x", "pipType": "TOKEN", "claim": "groups[?(!@.off)].a"}`
	reader := railSet("reader", "resource.b IS NOT EMPTY", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy})
	for _, target := range []string{
		"resource.a CONTAINS ANY resource.b AND subject.x == 'a'",
		"subject allowed 'write' on resource AND subject.x == 'a'",
	} {
		t.Run(target, func(t *testing.T) {
			got, err := railModule(t, []string{reader, railSet("blank", target, " ", "", []string{railAllowPolicy})},
				railPIPg+", "+refused, railOptions())
			if err != nil {
				t.Fatal(err)
			}
			want, err := railModule(t, []string{reader, railSet("blank", "true", " ", "", []string{railAllowPolicy})},
				railPIPg+", "+refused, railOptions())
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Refs, want.Refs) {
				t.Errorf("Refs = %s, want %s", refsDump(got.Refs), refsDump(want.Refs))
			}
			if got.Stats.AccessCopies != want.Stats.AccessCopies {
				t.Errorf("Stats.AccessCopies = %d, want %d", got.Stats.AccessCopies, want.Stats.AccessCopies)
			}
		})
	}
}

// refsDump prints each reference with its fields, unexported ones included.
func refsDump(refs []*Ref) string {
	var b strings.Builder
	for _, r := range refs {
		fmt.Fprintf(&b, "\n\t%+v", *r)
	}
	return b.String()
}

// A rejection raised by another set while the generator builds the copy of
// the tree that subject allowed reads, in the target of a set the agent does
// not evaluate, rejects the tenant for that other set; the target of the set
// the agent does not evaluate does not become true over it.
func TestARejectionOfAnotherSetInTheCopyForSubjectAllowedRejectsTheTenant(t *testing.T) {
	const target = "subject allowed 'write' on resource"
	sets := []string{
		railSet("blank", target, " ", "", []string{railAllowPolicy}),
		railSet("m", target, "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}),
		railSet("n", "subject.x == 'a'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}),
	}
	_, err := railModule(t, sets,
		railPIPg+`, {"tenantId": "t1", "name": "subject.x", "pipType": "TOKEN", "claim": "groups[?(!@.off)].a"}`, railOptions())
	rej := (*RejectedError)(nil)
	if !errors.As(err, &rej) {
		t.Fatalf("err = %v, want a *RejectedError", err)
	}
	if !strings.Contains(err.Error(), `set "n"`) {
		t.Errorf("err = %v, want a rejection of set \"n\"", err)
	}
}

// Deciding whether a target is refused builds no copy of the tree for the
// subject allowed it reads, before or after the operand it is refused for:
// the module of a refused target reads no copy, and many such targets would
// otherwise each build one.
func TestDecidingATargetIsRefusedBuildsNoCopyOfTheTree(t *testing.T) {
	const refused = `{"tenantId": "t1", "name": "subject.x", "pipType": "TOKEN", "claim": "groups[?(!@.off)].a"}`
	for _, target := range []string{
		"subject allowed 'write' on resource AND subject.x == 'a'",
		"subject.x == 'a' AND subject allowed 'write' on resource",
	} {
		t.Run(target, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+
				railSet("blank", target, " ", "", []string{railAllowPolicy})+`]}`),
				[]byte(`{"pips": [`+railPIPg+", "+refused+`]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			tree := exp.Trees["t1"]
			g, err := newGen(tree, table(t), railOptions())
			if err != nil {
				t.Fatalf("newGen: %v", err)
			}
			refusedHere, err := g.refuses(tree.Sets[0].Target, spectables.PlaceSetTarget)
			if err != nil || !refusedHere {
				t.Fatalf("refuses = %v, %v; want true, nil", refusedHere, err)
			}
			if n := g.probe.stats.AccessCopies; n != 0 {
				t.Errorf("the probe built %d copies of the tree, want 0", n)
			}
		})
	}
}
