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
	"errors"
	"fmt"
	"slices"
)

// Form names a form of the language the agent cannot execute yet: one the
// legacy service executes, or one the specification does not model.
type Form string

// The forms the agent cannot execute yet. A frontend writes FormJSONPath and
// FormSyntax as an [Unsupported] atom or operand; [Tree.Unsupported] finds
// FormNestedIterate and FormNestedSets from the shape of the tree and
// FormPIPExtension from [PIP.Unsupported]. A generator also rejects with
// FormJSONPath a condition that reads a PIP whose jsonPath it does not
// compile.
const (
	// FormJSONPath is a resource path, or the jsonPath of a PIP a condition
	// reads, that package jsonpath does not compile.
	FormJSONPath Form = "jsonpath"
	// FormSyntax is condition text of an export that the agent's parser
	// refuses. The PAP refuses such text too, so its presence means the two
	// parsers disagree.
	FormSyntax Form = "syntax"
	// FormNestedIterate is a set with iterate inside a set with iterate.
	FormNestedIterate Form = "nested-iterate"
	// FormNestedSets is a set nested deeper than [MaxSetDepth]. The legacy
	// service executes a set at any depth; the agent refuses it on purpose.
	FormNestedSets Form = "nested-sets"
	// FormPIPExtension is a PIP declaration with fields of an extension the
	// legacy service does not have.
	FormPIPExtension Form = "pip-extension"
)

var forms = []Form{FormJSONPath, FormSyntax, FormNestedIterate, FormNestedSets, FormPIPExtension}

// MaxSetDepth is the deepest a set may nest, a top-level set being at depth 1.
// A tenant with a deeper set is refused whole, for check/resource and
// check/filter alike (ADR-0100 R14), though the legacy service executes a set
// at any depth; a set the agent does not evaluate counts, and so do the sets
// under it. [FromRegular] reads nothing below a
// top-level set whose status does not apply or that is isolated for its
// policySetId or its tenant, so the sets under such a set do not count. The
// text of a check/filter answer doubles with every two levels whose algorithms
// alternate between one that writes the denied rows into the allowed ones
// (DENY_OVERRIDES) and one that writes the allowed rows into the denied ones
// (PERMIT_OVERRIDES, DENY_UNLESS_PERMIT), so without a bound it grows
// exponentially with the depth. ADR-0099 R12 also has check/filter answer DENY
// past this depth; since the load refuses every deeper set, that DENY fires on
// no loaded tree.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const MaxSetDepth = 8

// Unsupported stands for an atom or an operand the agent cannot execute yet.
// Text is the source text of the form, so the report can quote it.
type Unsupported struct {
	Form Form
	Text string
}

func validateUnsupported(u Unsupported) error {
	if !slices.Contains(forms, u.Form) {
		return fmt.Errorf("unsupported: form %q unknown", u.Form)
	}
	if u.Text == "" {
		return errors.New("unsupported: no source text")
	}
	return nil
}

// Finding is one form of a [Tree] the agent cannot execute yet.
type Finding struct {
	// Where is the path of the node in the tree, such as
	// `set "s1" > policy "p1" > rule "r1" > condition`. A node whose ID a
	// sibling shares also carries its position: `set "s1" #0`.
	Where Text
	Form  Form
	Text  Text
}

// Unsupported lists every form of the tree the agent cannot execute yet: the
// PIP declarations first, then the simplified groups and the sets in tree
// order. A tree with an empty list can be generated in full; a generator
// rejects any other tree as a whole.
func (t *Tree) Unsupported() []Finding {
	var out []Finding
	for _, p := range t.PIPs {
		if p.Unsupported != "" {
			out = append(out, Finding{Where: Textf("pip %s", Quote(p.Name)), Form: FormPIPExtension, Text: Excerpt(p.Unsupported)})
		}
	}
	t.walk(func(where *node, c *Condition) {
		eachUnsupported(c, func(u Unsupported) {
			out = append(out, Finding{Where: where.text(true), Form: u.Form, Text: Excerpt(u.Text)})
		})
	}, func(where *node, s *PolicySet, depth int, iterating bool) {
		if depth == MaxSetDepth+1 {
			out = append(out, Finding{Where: where.text(true), Form: FormNestedSets,
				Text: Textf("a set at depth %d, deeper than %d", depth, MaxSetDepth)})
		}
		if s.Iterate != nil && iterating {
			out = append(out, Finding{Where: where.text(true), Form: FormNestedIterate, Text: Textf("iterate var %s", s.Iterate.Var)})
		}
	}, nil)
	return out
}

// eachUnsupported calls f for each [Unsupported] atom of c and each
// Unsupported operand of a comparison in c, in the order of the text.
func eachUnsupported(c *Condition, f func(Unsupported)) {
	for _, d := range c.Disjuncts {
		for _, a := range d {
			switch v := a.(type) {
			case Unsupported:
				f(v)
			case Compare:
				for _, o := range []Operand{v.Left, v.Right} {
					if u, ok := o.(Unsupported); ok {
						f(u)
					}
				}
			}
		}
	}
}

// WarningKind names why the agent warns of a part of a tree: its author likely
// did not mean what the agent does with it.
type WarningKind string

const (
	// WarnIsM2MComparison is a comparison over subject.isM2M. The agent reads
	// subject.isM2M as absent whatever the token, where the condition
	// subject.isM2M alone tests the M2M token.
	WarnIsM2MComparison WarningKind = "is-m2m-comparison"
	// WarnNoEffect is a rule with no effect, which counts as NOT_APPLICABLE
	// and neither permits nor denies.
	WarnNoEffect WarningKind = "no-effect"
	// WarnEmptiesList is a DENY rule because of which a list can lack rows or
	// check/filter can answer DENY: it has no predicate, or lacks a dialect of
	// another rule.
	WarnEmptiesList WarningKind = "empties-list"
	// WarnLacksDialect is an ALLOW rule with a predicate because of which
	// check/filter can answer DENY: it lacks a dialect of a DENY rule.
	WarnLacksDialect WarningKind = "lacks-dialect"
)

// Warning is a part of a [Tree] whose author likely did not mean what the agent
// does with it. A Warning is comparable; two loads of an export
// compare their warnings by [Warning.Identity].
type Warning struct {
	// Where is the path of the node, as in [Finding].
	Where Text
	// node is Where without the positions of the siblings that share an ID.
	node Text
	Kind WarningKind
	// Atom is the comparison of a WarnIsM2MComparison, as [Clip] cuts it,
	// empty for the other kinds.
	Atom Text
	// Lacks names the predicate fields that the rule of a WarnEmptiesList
	// lacks beside its other predicates, and Rival is the path of a rule that
	// has one of them; both are empty for a rule without a predicate. For a
	// WarnLacksDialect, Lacks names each such field with the path of a DENY rule
	// that has it, and Rival is empty. Both are empty for the other kinds.
	Lacks, Rival Text
}

// String names the node of w and what the agent does with it.
func (w Warning) String() string {
	switch w.Kind {
	case WarnIsM2MComparison:
		return fmt.Sprintf("%s: %s reads subject.isM2M as absent whatever the token; "+
			"the condition subject.isM2M alone tests whether the token is M2M", w.Where, w.Atom)
	case WarnNoEffect:
		return w.Where.String() + ": names no effect, so the rule counts as NOT_APPLICABLE and neither permits nor denies"
	case WarnEmptiesList:
		if w.Lacks == (Text{}) {
			return w.Where.String() + ": the DENY rule depends on the resource and has no predicate, " +
				"so check/filter can answer DENY because of the DENY rule, whatever dialect the client reads"
		}
		return fmt.Sprintf("%s: the DENY rule lacks %s, and the rule %s has such a predicate, "+
			"so the list of a client that reads one of these dialects can lack rows because of the DENY rule, "+
			"and check/filter can answer DENY to the clients of every dialect if nothing else leaves rows in such a dialect",
			w.Where, w.Lacks, w.Rival)
	case WarnLacksDialect:
		return fmt.Sprintf("%s: the ALLOW rule lacks %s, "+
			"so check/filter can answer DENY to the clients of every dialect because of the ALLOW rule", w.Where, w.Lacks)
	}
	return fmt.Sprintf("%s: %s", w.Where, w.Kind)
}

// Identity returns w with the positions of its path, Lacks, and Rival left
// out. A sibling of the same ID inserted ahead of the node changes those
// positions and nothing else, and a change of another rule can change Lacks and
// Rival while the rule of w stays as it is. Siblings that share an ID and a
// warning have one identity, so a caller that compares two loads counts the
// identities of each.
func (w Warning) Identity() Warning {
	w.Where, w.Lacks, w.Rival = w.node, Text{}, Text{}
	return w
}

func warning(where *node, kind WarningKind, atom string) Warning {
	return Warning{Where: where.text(true), node: where.text(false), Kind: kind, Atom: Clip(atom)}
}

// Warnings lists, in tree order, the parts of the tree the agent evaluates
// otherwise than their author likely meant: one [WarnIsM2MComparison] for
// each comparison over subject.isM2M and one [WarnNoEffect] for each rule
// with no effect.
func (t *Tree) Warnings() []Warning {
	var out []Warning
	t.walk(func(where *node, c *Condition) {
		for _, d := range c.Disjuncts {
			for _, a := range d {
				cmp, ok := a.(Compare)
				if !ok || cmp.Left != Operand(Subject{Attr: SubjectIsM2M}) && cmp.Right != Operand(Subject{Attr: SubjectIsM2M}) {
					continue
				}
				out = append(out, warning(where, WarnIsM2MComparison, formatAtom(cmp, false)))
			}
		}
	}, nil, func(where *node, r *Rule) {
		if r.Effect == EffectAbsent {
			out = append(out, warning(where, WarnNoEffect, ""))
		}
	})
	return out
}

// walk calls cond for every condition of the tree with its place: the
// conditions of the simplified groups, then those of the sets in tree order.
// It calls set, where set is not nil, for every set before its conditions,
// with its depth, a top-level set being at depth 1, and whether a set above it
// has iterate; and rule, where rule is not nil, for every rule of a set, after
// the conditions of the rule.
//
// Of a set deeper than [MaxSetDepth], which refuses its tenant whole, walk
// calls set alone and visits nothing inside it, so no path it passes holds
// more than MaxSetDepth+1 sets. Under a set with [PolicySet.Isolated] or
// [PolicySet.AlwaysFails], walk calls set for each set of [PolicySet.Nested]
// and for the sets in it, which hold no condition or rule.
func (t *Tree) walk(cond func(where *node, c *Condition), set func(where *node, s *PolicySet, depth int, iterating bool),
	rule func(where *node, r *Rule)) {
	visit := func(where *node, c *Condition) {
		if c != nil {
			cond(where, c)
		}
	}
	groups := labels(t.Simplified, groupLabel)
	for i, g := range t.Simplified {
		group := (*node)(nil).at(groups[i])
		policies := labels(g.Policies, simplifiedPolicyLabel)
		for j, p := range g.Policies {
			visit(group.at(policies[j]).child("condition"), p.Condition)
		}
	}
	var visitSet func(here *node, s *PolicySet, depth int, iterating bool)
	visitSet = func(here *node, s *PolicySet, depth int, iterating bool) {
		if set != nil {
			set(here, s, depth, iterating)
		}
		if depth > MaxSetDepth {
			return
		}
		visit(here.child("target"), s.Target)
		policies := labels(s.Policies, policyLabel)
		for i, p := range s.Policies {
			pp := here.at(policies[i])
			visit(pp.child("target"), p.Target)
			rules := labels(p.Rules, ruleLabel)
			for j, r := range p.Rules {
				rp := pp.at(rules[j])
				visit(rp.child("target"), r.Target)
				visit(rp.child("condition"), r.Condition)
				if rule != nil {
					rule(rp, r)
				}
			}
		}
		sets := slices.Concat(s.Sets, s.Nested)
		children := labels(sets, setLabel)
		for i, c := range sets {
			visitSet(here.at(children[i]), c, depth+1, iterating || s.Iterate != nil)
		}
	}
	top := labels(t.Sets, setLabel)
	for i, s := range t.Sets {
		visitSet((*node)(nil).at(top[i]), s, 1, false)
	}
}

// PredicateSite places the filter predicates of a simplified policy or of a
// rule. Set, Policy, and Rule are the whole IDs of the export, as the tree
// holds them.
type PredicateSite struct {
	// Set is the ID of the simplified group, or of the innermost set that
	// holds the rule.
	Set string
	// Policy is the ID of the policy.
	Policy string
	// Rule is the ID of the rule, empty for a simplified policy.
	Rule string
	// Iterate is set where the set of the rule, or a set above it, has
	// iterate.
	Iterate bool
	at      *node
}

// Where returns the path [Tree.Unsupported] gives the simplified policy or
// the rule, followed by "predicate".
func (s PredicateSite) Where() Text { return s.at.text(true) }

// EachPredicates calls f with the filter predicates of every simplified
// policy and every rule of the tree and their place, in the order of
// [Tree.Unsupported]. As [Tree.Unsupported] does, it visits nothing inside a
// set deeper than [MaxSetDepth], which refuses its tenant whole.
func (t *Tree) EachPredicates(f func(at PredicateSite, p Predicates)) {
	groups := labels(t.Simplified, groupLabel)
	for i, g := range t.Simplified {
		group := (*node)(nil).at(groups[i])
		policies := labels(g.Policies, simplifiedPolicyLabel)
		for j, p := range g.Policies {
			f(PredicateSite{Set: g.ID, Policy: p.ID, at: group.at(policies[j]).child("predicate")}, p.Predicates)
		}
	}
	var set func(here *node, s *PolicySet, depth int, iterate bool)
	set = func(here *node, s *PolicySet, depth int, iterate bool) {
		if depth > MaxSetDepth {
			return
		}
		iterate = iterate || s.Iterate != nil
		policies := labels(s.Policies, policyLabel)
		for i, p := range s.Policies {
			pp := here.at(policies[i])
			rules := labels(p.Rules, ruleLabel)
			for j, r := range p.Rules {
				f(PredicateSite{Set: s.ID, Policy: p.ID, Rule: r.ID, Iterate: iterate,
					at: pp.at(rules[j]).child("predicate")}, r.Predicates)
			}
		}
		children := labels(s.Sets, setLabel)
		for i, c := range s.Sets {
			set(here.at(children[i]), c, depth+1, iterate)
		}
	}
	top := labels(t.Sets, setLabel)
	for i, s := range t.Sets {
		set((*node)(nil).at(top[i]), s, 1, false)
	}
}

// sibling is a node of the tree among the nodes of its parent: its label,
// and its position among them where another of them shares the label, or -1.
type sibling struct {
	label string
	pos   int
}

// String returns the label, followed by " #" and the position where s has
// one, such as `set "s" #0`.
func (s sibling) String() string {
	if s.pos < 0 {
		return s.label
	}
	return fmt.Sprintf("%s #%d", s.label, s.pos)
}

// labels names each of the sibling nodes by label, and gives the position of
// a node whose label another sibling shares, so a path names one node.
func labels[T any](nodes []T, label func(T) string) []sibling {
	out := make([]sibling, len(nodes))
	seen := map[string]int{}
	for i, n := range nodes {
		out[i] = sibling{label: label(n), pos: -1}
		seen[out[i].label]++
	}
	for i := range out {
		if seen[out[i].label] > 1 {
			out[i].pos = i
		}
	}
	return out
}

// The label functions name a node by its kind and its ID, as [quoted] cuts
// the ID.

func groupLabel(g *SimplifiedGroup) string {
	return "simplified " + quoted(g.Domain) + "/" + quoted(g.Component) + "/" + quoted(g.ResourceType)
}

func simplifiedPolicyLabel(p *SimplifiedPolicy) string { return "policy " + quoted(p.ID) }
func setLabel(s *PolicySet) string                     { return "set " + quoted(s.ID) }
func policyLabel(p *Policy) string                     { return "policy " + quoted(p.ID) }
func ruleLabel(r *Rule) string                         { return "rule " + quoted(r.ID) }
