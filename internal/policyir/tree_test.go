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

package policyir

import (
	"strings"
	"testing"
)

// one returns a condition at place with a single conjunction of atoms.
func one(place Place, atoms ...Atom) *Condition {
	return &Condition{Place: place, Disjuncts: [][]Atom{atoms}}
}

var readOp = Compare{Op: OpEQ, Left: Operation{}, Right: String{Value: "READ"}}

// parts is a valid tree before NewTree: one PIP, one simplified group, and a
// top-level set "s1" with iterate var "v" over a policy "p1" with rule "r1" and
// a nested set "s2". A case changes one node and expects NewTree to name it.
type parts struct {
	simplified []*SimplifiedGroup
	sets       []*PolicySet
	pips       []*PIP
}

func validParts() parts {
	return parts{
		pips: []*PIP{{Name: "subject.region", Type: PIPGeneral}},
		simplified: []*SimplifiedGroup{{
			Domain: "d", Component: "c", ResourceType: "uri",
			Policies: []*SimplifiedPolicy{{ID: "sp1", Condition: one(PlaceSimplified, readOp)}},
		}},
		sets: []*PolicySet{{
			ID:        "s1",
			Algorithm: AlgorithmDenyOverrides,
			Target:    one(PlaceSetTarget, readOp),
			Iterate:   &Iterate{Var: "v", Algorithm: AlgorithmPermitOverrides},
			Policies: []*Policy{{
				ID:     "p1",
				Target: one(PlacePolicyTarget, readOp),
				Rules: []*Rule{{
					ID: "r1", Effect: EffectAllow,
					Target:     one(PlaceRuleTarget, readOp),
					Condition:  one(PlaceRuleCondition, Compare{Op: OpEQ, Left: PassValue{Var: "v", Key: "region"}, Right: String{Value: "eu"}}),
					Predicates: Predicates{Text: map[Dialect]PredicateTemplate{DialectRSQL: NewPredicateTemplate("region==eu")}},
				}},
			}},
			Sets: []*PolicySet{{ID: "s2", Target: one(PlaceSetTarget, Compare{Op: OpIsNotNull, Left: PassValue{Var: "v", Key: "k"}})}},
		}},
	}
}

func (p *parts) rule() *Rule { return p.sets[0].Policies[0].Rules[0] }

func TestNewTreeAcceptsAValidTree(t *testing.T) {
	t.Parallel()

	p := validParts()
	if _, err := NewTree(p.simplified, p.sets, p.pips); err != nil {
		t.Fatalf("NewTree(validParts()): %v", err)
	}
}

// The target of the iterating set itself is outside its iterate, so it reads
// the permission scope of the subject.
func TestNewTreeAcceptsThePermissionScopeInTheTargetOfTheIteratingSet(t *testing.T) {
	t.Parallel()

	p := validParts()
	p.sets[0].Target = one(PlaceSetTarget, Compare{Op: OpIsNotNull, Left: Subject{Attr: SubjectPermissionScope, Key: "region"}})
	if _, err := NewTree(p.simplified, p.sets, p.pips); err != nil {
		t.Fatalf("NewTree: %v", err)
	}
}

func TestNewTreeRejects(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		change    func(p *parts)
		wantWhere string
	}{
		{"a set target at the rule target place", func(p *parts) { p.sets[0].Target.Place = PlaceRuleTarget },
			`set "s1" > target`},
		{"a policy target at the set target place", func(p *parts) { p.sets[0].Policies[0].Target.Place = PlaceSetTarget },
			`set "s1" > policy "p1" > target`},
		{"a rule target at the rule condition place", func(p *parts) { p.rule().Target.Place = PlaceRuleCondition },
			`rule "r1" > target`},
		{"a rule condition at the simplified place", func(p *parts) { p.rule().Condition.Place = PlaceSimplified },
			`rule "r1" > condition`},
		{"a simplified condition at the rule condition place", func(p *parts) {
			p.simplified[0].Policies[0].Condition.Place = PlaceRuleCondition
		}, `simplified "d"/"c"/"uri" > policy "sp1" > condition`},
		{"a pass value in a set beside the iterating one", func(p *parts) {
			p.sets = append(p.sets, &PolicySet{ID: "s3", Target: one(PlaceSetTarget, Compare{Op: OpIsNull, Left: PassValue{Var: "v", Key: "k"}})})
		}, `set "s3" > target`},
		{"the permission scope read inside an iterate", func(p *parts) {
			p.rule().Condition = one(PlaceRuleCondition,
				Compare{Op: OpEQ, Left: Subject{Attr: SubjectPermissionScope, Key: "region"}, Right: String{Value: "eu"}})
		}, `rule "r1" > condition`},
		{"a pass value of a var nothing binds", func(p *parts) {
			p.rule().Condition = one(PlaceRuleCondition, Compare{Op: OpIsNull, Left: PassValue{Var: "w", Key: "k"}})
		}, `rule "r1" > condition`},
		{"an iterate var bound twice", func(p *parts) {
			p.sets[0].Sets[0].Iterate = &Iterate{Var: "v", Algorithm: AlgorithmDenyOverrides}
		}, `set "s2"`},
		{"an iterate with no algorithm", func(p *parts) { p.sets[0].Iterate.Algorithm = AlgorithmAbsent }, `set "s1"`},
		{"an iterate with no var", func(p *parts) { p.sets[0].Iterate.Var = "" }, `set "s1"`},
		{"an unknown set algorithm", func(p *parts) { p.sets[0].Algorithm = "FIRST_APPLICABLE" }, `set "s1"`},
		{"an unknown policy algorithm", func(p *parts) { p.sets[0].Policies[0].Algorithm = "FIRST_APPLICABLE" },
			`policy "p1"`},
		{"an unknown effect", func(p *parts) { p.rule().Effect = "PERMIT" }, `rule "r1"`},
		{"an unknown dialect", func(p *parts) { p.rule().Predicates.Text["clang"] = NewPredicateTemplate("x") }, `rule "r1"`},
		{"a set that always fails with a policy", func(p *parts) {
			p.sets[0].Sets[0].AlwaysFails = "foreach"
			p.sets[0].Sets[0].Policies = []*Policy{{ID: "p9"}}
		}, `set "s2"`},
		{"a set that always fails with an iterate", func(p *parts) { p.sets[0].AlwaysFails = "foreach" }, `set "s1"`},
		{"an isolated set with a policy", func(p *parts) {
			p.sets[0].Sets[0].Isolated = "damaged"
			p.sets[0].Sets[0].Policies = []*Policy{{ID: "p9"}}
		}, `set "s2"`},
		{"an isolated set with an iterate", func(p *parts) { p.sets[0].Isolated = "damaged" }, `set "s1"`},
		{"an isolated policy with a rule", func(p *parts) { p.sets[0].Policies[0].Isolated = "refused" },
			`policy "p1": an isolated policy has rules`},
		{"an isolated set that always fails", func(p *parts) {
			p.sets[0].Sets[0].Isolated = "damaged"
			p.sets[0].Sets[0].AlwaysFails = "foreach"
		}, `set "s2"`},
		{"an isolated PIP with a type", func(p *parts) { p.pips[0].Isolated = "declared 2 times" },
			`pip "subject.region": an isolated declaration has other fields`},
		{"an isolated PIP without the types of its declarations", func(p *parts) {
			*p.pips[0] = PIP{Name: "subject.region", Isolated: "declared 2 times"}
		}, `pip "subject.region": an isolated declaration names no type`},
		{"a usable PIP with isolated types", func(p *parts) { p.pips[0].IsolatedTypes = []PIPType{PIPToken} },
			`pip "subject.region": a usable declaration has isolated types`},
		{"a comparison with a list on the left", func(p *parts) {
			p.rule().Condition = one(PlaceRuleCondition, Compare{Op: OpEQ, Left: List{Items: []Literal{String{Value: "a"}}}, Right: String{Value: "x"}})
		}, `rule "r1" > condition`},
		{"a pass value in a simplified condition", func(p *parts) {
			p.simplified[0].Policies[0].Condition = one(PlaceSimplified, Compare{Op: OpIsNull, Left: PassValue{Var: "v", Key: "k"}})
		}, `simplified "d"/"c"/"uri" > policy "sp1" > condition`},
		{"an iterate with an unknown algorithm", func(p *parts) { p.sets[0].Iterate.Algorithm = "FIRST_APPLICABLE" }, `set "s1"`},
		{"an unknown dialect on a simplified policy", func(p *parts) {
			p.simplified[0].Policies[0].Predicates.Text = map[Dialect]PredicateTemplate{"clang": NewPredicateTemplate("x")}
		}, `simplified "d"/"c"/"uri" > policy "sp1"`},
		{"a nil top-level set", func(p *parts) { p.sets = append(p.sets, nil) }, `set 1: nil`},
		{"a nil simplified group", func(p *parts) { p.simplified = append(p.simplified, nil) }, `simplified group 1`},
		{"a nil simplified policy", func(p *parts) { p.simplified[0].Policies = append(p.simplified[0].Policies, nil) },
			`simplified "d"/"c"/"uri"`},
		{"a nil PIP", func(p *parts) { p.pips = append(p.pips, nil) }, `pip 1`},
		{"a nil policy", func(p *parts) { p.sets[0].Policies = append(p.sets[0].Policies, nil) }, `set "s1"`},
		{"a nil nested set", func(p *parts) { p.sets[0].Sets = append(p.sets[0].Sets, nil) }, `set "s1"`},
		{"a nil rule", func(p *parts) { p.sets[0].Policies[0].Rules = append(p.sets[0].Policies[0].Rules, nil) },
			`policy "p1"`},
		{"a PIP named without subject.", func(p *parts) { p.pips[0].Name = "region" }, `pip "region"`},
		{"a PIP declared twice", func(p *parts) { p.pips = append(p.pips, &PIP{Name: "subject.region", Type: PIPToken}) },
			`pip "subject.region"`},
		{"an unknown PIP type", func(p *parts) { p.pips[0].Type = "REGO" }, `pip "subject.region"`},
		{"a defaultValue that is not JSON", func(p *parts) { p.pips[0].DefaultValue = `1 url="u"` },
			`pip "subject.region": defaultValue`},
		{"a defaultValue that is JSON but not compact", func(p *parts) { p.pips[0].DefaultValue = `{"a": 1}` },
			`pip "subject.region": defaultValue`},
		{"a productMapping that is not JSON", func(p *parts) { p.pips[0].ProductMapping = "{\n" },
			`pip "subject.region": productMapping`},
		{"a customMapping that is not JSON", func(p *parts) { p.pips[0].CustomMapping = "x" },
			`pip "subject.region": customMapping`},
		{"a request attribute that is not JSON", func(p *parts) {
			p.pips[0].RequestAttributes = map[string]string{"id": "${subject.id}"}
		}, `pip "subject.region": requestAttributes "id"`},
		{"a customPredicate param without a value", func(p *parts) {
			p.rule().Predicates.Custom = &CustomPredicate{Predicate: "own", Params: map[string]Param{"a": {}}}
		}, `rule "r1": customPredicate param "a" has no value`},
		{"a cacheable that is not JSON", func(p *parts) { p.pips[0].Cacheable = "yes" },
			`pip "subject.region": cacheable: "yes" is not JSON: `},
		{"a cachePeriod that is not compact JSON", func(p *parts) { p.pips[0].CachePeriod = " 5" },
			`pip "subject.region": cachePeriod: " 5" is not compact JSON`},
		{"a requestAttributes value that is not compact JSON", func(p *parts) {
			p.pips[0].RequestAttributes = map[string]string{"a": "{ }"}
		}, `pip "subject.region": requestAttributes "a": "{ }" is not compact JSON`},
		{"a path package jsonpath refuses", func(p *parts) {
			p.rule().Condition = one(PlaceRuleCondition, Compare{Op: OpIsNull, Left: Resource{Path: ".a[?("}})
		}, `rule "r1" > condition`},
		{"a resource pattern with a space", func(p *parts) {
			p.rule().Condition = one(PlaceRuleCondition, Compare{Op: OpMatch, Left: Resource{Path: ".a"},
				Right: Resource{Path: ".a IS_NULL AND resource.b"}})
		}, `rule "r1" > condition`},
		{"a defect in the second of two sets that share an ID", func(p *parts) {
			p.sets = append(p.sets, &PolicySet{ID: "s1", Algorithm: "FIRST_APPLICABLE"})
		}, `set "s1" #1`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := validParts()
			tc.change(&p)
			_, err := NewTree(p.simplified, p.sets, p.pips)
			if err == nil {
				t.Fatalf("NewTree() error = nil, want an error naming %s", tc.wantWhere)
			}
			if !strings.Contains(err.Error(), tc.wantWhere) {
				t.Errorf("NewTree() error = %q, want it to name %s", err, tc.wantWhere)
			}
		})
	}
}

func TestTreePIPReportsAMissingDeclaration(t *testing.T) {
	t.Parallel()

	p := validParts()
	tree, err := NewTree(p.simplified, p.sets, p.pips)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := tree.PIP("subject.region"); !ok || got.Type != PIPGeneral {
		t.Errorf(`PIP("subject.region") = %v, %t, want the GENERAL declaration, true`, got, ok)
	}
	if got, ok := tree.PIP("subject.tier"); ok {
		t.Errorf(`PIP("subject.tier") = %v, true, want nil, false`, got)
	}
}

// TestNewTreeCutsTheTextsItQuotes covers the errors that quote a value of
// the export rather than name an element by its position: each quoted value
// is cut as [Quote] cuts it, so a reason in /health stays short whatever the
// export holds.
func TestNewTreeCutsTheTextsItQuotes(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", 10000)
	cases := []struct {
		name   string
		change func(p *parts)
	}{
		{"a long PIP name declared twice", func(p *parts) {
			p.pips[0].Name = "subject." + long
			p.pips = append(p.pips, &PIP{Name: "subject." + long, Type: PIPToken})
		}},
		{"a long unknown PIP type", func(p *parts) { p.pips[0].Type = PIPType(long) }},
		{"a long request attribute name and value", func(p *parts) {
			p.pips[0].RequestAttributes = map[string]string{long: long}
		}},
		{"a long unknown set algorithm", func(p *parts) { p.sets[0].Algorithm = Algorithm(long) }},
		{"a long unknown effect", func(p *parts) { p.rule().Effect = Effect(long) }},
		{"a long customPredicate param", func(p *parts) {
			p.rule().Predicates.Custom = &CustomPredicate{Predicate: "own", Params: map[string]Param{long: {}}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := validParts()
			tc.change(&p)
			_, err := NewTree(p.simplified, p.sets, p.pips)
			if err == nil {
				t.Fatal("NewTree() error = nil, want an error")
			}
			if msg := err.Error(); len(msg) > 512 || !strings.Contains(msg, `"…`) {
				t.Errorf("NewTree() error has %d bytes, want at most 512 with each long value cut: %.300q", len(msg), msg)
			}
		})
	}
}

func TestAnIsolatedPIPMayBeOfEachTypeBehindIt(t *testing.T) {
	usable := &PIP{Name: "subject.m", Type: PIPMapping}
	isolated := &PIP{Name: "subject.m", Isolated: "declared 2 times", IsolatedTypes: []PIPType{PIPToken, PIPMapping}}
	for _, tc := range []struct {
		name string
		pip  *PIP
		typ  PIPType
		want bool
	}{
		{"a usable PIP of the type", usable, PIPMapping, true},
		{"a usable PIP of another type", usable, PIPToken, false},
		{"an isolated PIP with the type first", isolated, PIPToken, true},
		{"an isolated PIP with the type second", isolated, PIPMapping, true},
		{"an isolated PIP without the type", isolated, PIPHeader, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.pip.MayBe(tc.typ); got != tc.want {
				t.Errorf("MayBe(%s) = %v, want %v", tc.typ, got, tc.want)
			}
		})
	}
}
