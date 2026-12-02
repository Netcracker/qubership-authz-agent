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
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Regexp returns the regular expression that p.Text stands for, without
// anchors: ** any characters of a URI, * and ? such characters other than /,
// any number of them for * and one for ?, () one or more of them, and every
// other character as itself in a regular expression, so a metacharacter
// such as . or | keeps its meaning. The wildcards are read left to right.
func (p Pattern) Regexp() string {
	const any = `[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]`
	const noSlash = `[A-Za-z0-9\-._~:?#\[\]@!$&'()*+,;=%]`
	text := p.Text
	var b strings.Builder
	for i := 0; i < len(text); {
		switch {
		case strings.HasPrefix(text[i:], "**"):
			b.WriteString(any + "*")
			i += 2
		case text[i] == '*':
			b.WriteString(noSlash + "*")
			i++
		case strings.HasPrefix(text[i:], "()"):
			b.WriteString(noSlash + "+")
			i += 2
		case text[i] == '?':
			b.WriteString(noSlash)
			i++
		default:
			b.WriteByte(text[i])
			i++
		}
	}
	return b.String()
}

// Anchored returns [Pattern.Regexp] anchored at both ends, which a value
// matches whole, or the error package regexp gives: for the expression
// without the anchors, which would otherwise balance a pattern such as
// a)|(b, and then for the anchored one. A \Q that no \E closes quotes the
// rest of the pattern, so the expression closes it before the anchor.
func (p Pattern) Anchored() (string, error) {
	body := p.Regexp()
	if _, err := regexp.Compile(body); err != nil {
		return "", err
	}
	rx := "^(?:" + body + ")$"
	_, err := regexp.Compile(rx)
	if err == nil {
		return rx, nil
	}
	quoted := "^(?:" + body + `\E)$`
	if _, qerr := regexp.Compile(quoted); qerr == nil {
		return quoted, nil
	}
	return "", err
}

// patternRefused returns why the agent does not evaluate the MATCH pattern
// text, or "" when it does: the agent refuses a pattern that
// [Pattern.Anchored] refuses.
func patternRefused(text string) string {
	if _, err := (Pattern{Text: text}).Anchored(); err != nil {
		return fmt.Sprintf("MATCH pattern %s is not a valid regular expression: %s", quoted(text), clip(err.Error()))
	}
	return ""
}

// conditionRefused returns why the agent refuses c. When c has no
// disjuncts, the reason is that its text is blank. Otherwise it is the reason
// [patternRefused] gives for the first MATCH or NOT MATCH pattern of c it
// refuses, or the reason for the first [RefusedSubject] operand; "" when c
// holds none of these. A nil c holds none.
func conditionRefused(c *Condition) string {
	if c == nil {
		return ""
	}
	if len(c.Disjuncts) == 0 {
		return blankReason(c.Place.field())
	}
	for _, d := range c.Disjuncts {
		for _, a := range d {
			cmp, ok := a.(Compare)
			if !ok {
				continue
			}
			for _, o := range []Operand{cmp.Left, cmp.Right} {
				if r, ok := o.(RefusedSubject); ok {
					return r.Reason()
				}
			}
			if cmp.Op != OpMatch && cmp.Op != OpNotMatch {
				continue
			}
			if p, ok := cmp.Right.(Pattern); ok {
				if why := patternRefused(p.Text); why != "" {
					return why
				}
			}
		}
	}
	return ""
}

// trueCondition is the condition true at place: the target an isolated node
// gets when its own target holds the form that isolates it.
func trueCondition(place Place) *Condition {
	return &Condition{Place: place, Disjuncts: [][]Atom{{Const{Value: true}}}}
}

// isolatedTarget is the target at place of a set or a policy the agent does
// not evaluate, whose own target c is kept: c, or the condition true where c
// holds a form that [conditionRefused] refuses or [Tree.Unsupported] would
// list, or, in a node under an iterate (inIterate), subject allowed or
// subject denied, which the generator does not translate in a pass. The
// node's decision is then an unknown value under every target, so the form
// rejects no tenant.
func isolatedTarget(c *Condition, place Place, inIterate bool) *Condition {
	untranslated := conditionRefused(c) != ""
	if c != nil {
		eachUnsupported(c, func(Unsupported) { untranslated = true })
		if inIterate {
			for _, d := range c.Disjuncts {
				untranslated = untranslated || slices.ContainsFunc(d, func(a Atom) bool {
					_, ok := a.(Access)
					return ok
				})
			}
		}
	}
	if untranslated {
		return trueCondition(place)
	}
	return c
}
