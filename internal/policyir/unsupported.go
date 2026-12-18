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
// FormNestedIterate from the shape of the tree and FormPIPExtension from
// [PIP.Unsupported].
const (
	// FormJSONPath is a resource path that package jsonpath does not compile.
	FormJSONPath Form = "jsonpath"
	// FormSyntax is condition text of an export that the agent's parser
	// refuses. The PAP refuses such text too, so its presence means the two
	// parsers disagree.
	FormSyntax Form = "syntax"
	// FormNestedIterate is a set with iterate inside a set with iterate.
	FormNestedIterate Form = "nested-iterate"
	// FormPIPExtension is a PIP declaration with fields of an extension the
	// legacy service does not have.
	FormPIPExtension Form = "pip-extension"
)

var forms = []Form{FormJSONPath, FormSyntax, FormNestedIterate, FormPIPExtension}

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
	Where string
	Form  Form
	Text  string
}

// Unsupported lists every form of the tree the agent cannot execute yet: the
// PIP declarations first, then the simplified groups and the sets in tree
// order. A tree with an empty list can be generated in full; a generator
// rejects any other tree as a whole.
func (t *Tree) Unsupported() []Finding {
	var out []Finding
	t.VisitUnsupported(0, func(f Finding) bool {
		out = append(out, f)
		return true
	})
	return out
}

// VisitUnsupported calls visit for each form of the tree the agent cannot
// execute yet, in the same order as [Tree.Unsupported], and stops as soon as
// visit returns false. When maxLabelBytes is positive, each label component
// (PIP name, simplified domain/component/resourceType, and set/policy/rule ID)
// is truncated on a UTF-8 rune boundary to at most maxLabelBytes bytes before
// formatting [Finding.Where].
func (t *Tree) VisitUnsupported(maxLabelBytes int, visit func(Finding) bool) {
	emit := visit

	for _, p := range t.PIPs {
		if p.Unsupported != "" {
			if !emit(Finding{
				Where: fmt.Sprintf("pip %q", truncateLabel(p.Name, maxLabelBytes)),
				Form:  FormPIPExtension,
				Text:  p.Unsupported,
			}) {
				return
			}
		}
	}
	cond := func(where *node, c *Condition) bool {
		if c == nil {
			return true
		}
		for _, d := range c.Disjuncts {
			for _, a := range d {
				switch v := a.(type) {
				case Unsupported:
					if !emit(Finding{Where: where.String(), Form: v.Form, Text: v.Text}) {
						return false
					}
				case Compare:
					for _, o := range []Operand{v.Left, v.Right} {
						if u, ok := o.(Unsupported); ok {
							if !emit(Finding{Where: where.String(), Form: u.Form, Text: u.Text}) {
								return false
							}
						}
					}
				}
			}
		}
		return true
	}

	groups := labels(t.Simplified, func(g *SimplifiedGroup) string { return groupLabelBounded(g, maxLabelBytes) })
	for i, g := range t.Simplified {
		group := (*node)(nil).child(groups[i])
		policies := labels(g.Policies, func(p *SimplifiedPolicy) string { return simplifiedPolicyLabelBounded(p, maxLabelBytes) })
		for j, p := range g.Policies {
			if !cond(group.child(policies[j]).child("condition"), p.Condition) {
				return
			}
		}
	}

	setLbl := func(s *PolicySet) string { return setLabelBounded(s, maxLabelBytes) }
	policyLbl := func(p *Policy) string { return policyLabelBounded(p, maxLabelBytes) }
	ruleLbl := func(r *Rule) string { return ruleLabelBounded(r, maxLabelBytes) }

	var set func(here *node, s *PolicySet, iterating bool) bool
	set = func(here *node, s *PolicySet, iterating bool) bool {
		if s.Iterate != nil && iterating {
			if !emit(Finding{Where: here.String(), Form: FormNestedIterate, Text: "iterate var " + s.Iterate.Var}) {
				return false
			}
		}
		if !cond(here.child("target"), s.Target) {
			return false
		}
		policies := labels(s.Policies, policyLbl)
		for i, p := range s.Policies {
			pp := here.child(policies[i])
			if !cond(pp.child("target"), p.Target) {
				return false
			}
			rules := labels(p.Rules, ruleLbl)
			for j, r := range p.Rules {
				rp := pp.child(rules[j])
				if !cond(rp.child("target"), r.Target) {
					return false
				}
				if !cond(rp.child("condition"), r.Condition) {
					return false
				}
			}
		}
		children := labels(s.Sets, setLbl)
		for i, c := range s.Sets {
			if !set(here.child(children[i]), c, iterating || s.Iterate != nil) {
				return false
			}
		}
		return true
	}
	top := labels(t.Sets, setLbl)
	for i, s := range t.Sets {
		if !set((*node)(nil).child(top[i]), s, false) {
			return
		}
	}
}

// labels names each of the sibling nodes by label, and adds the position of a
// node whose label another sibling shares, so a path names one node.
func labels[T any](nodes []T, label func(T) string) []string {
	out := make([]string, len(nodes))
	seen := map[string]int{}
	for i, n := range nodes {
		out[i] = label(n)
		seen[out[i]]++
	}
	for i, l := range out {
		if seen[l] > 1 {
			out[i] = fmt.Sprintf("%s #%d", l, i)
		}
	}
	return out
}

func truncateLabel(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		n := 0
		for i := range s {
			if i > maxBytes {
				break
			}
			n = i
		}
		return s[:n]
	}
	limit := maxBytes - len(ellipsis)
	n := 0
	for i := range s {
		if i > limit {
			break
		}
		n = i
	}
	return s[:n] + ellipsis
}

func groupLabel(g *SimplifiedGroup) string           { return groupLabelBounded(g, 0) }
func simplifiedPolicyLabel(p *SimplifiedPolicy) string { return simplifiedPolicyLabelBounded(p, 0) }
func setLabel(s *PolicySet) string                   { return setLabelBounded(s, 0) }
func policyLabel(p *Policy) string                   { return policyLabelBounded(p, 0) }
func ruleLabel(r *Rule) string                       { return ruleLabelBounded(r, 0) }

func groupLabelBounded(g *SimplifiedGroup, maxBytes int) string {
	return fmt.Sprintf("simplified %q/%q/%q",
		truncateLabel(g.Domain, maxBytes),
		truncateLabel(g.Component, maxBytes),
		truncateLabel(g.ResourceType, maxBytes))
}

func simplifiedPolicyLabelBounded(p *SimplifiedPolicy, maxBytes int) string {
	return fmt.Sprintf("policy %q", truncateLabel(p.ID, maxBytes))
}

func setLabelBounded(s *PolicySet, maxBytes int) string {
	return fmt.Sprintf("set %q", truncateLabel(s.ID, maxBytes))
}

func policyLabelBounded(p *Policy, maxBytes int) string {
	return fmt.Sprintf("policy %q", truncateLabel(p.ID, maxBytes))
}

func ruleLabelBounded(r *Rule, maxBytes int) string {
	return fmt.Sprintf("rule %q", truncateLabel(r.ID, maxBytes))
}
