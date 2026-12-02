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
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/policyir"
)

// This file compares check/filter with check/resource asked about each row,
// on generated trees and on named ones. The rows that a filter answer admits
// are those check/resource allows when the predicate of each rule is its
// condition on the row (ADR-0099 R1), so the comparison folds every predicate
// into its rule's condition and asks the folded tree about each row. It is the
// check of F138.

// diffBad is a predicate whose placeholder no source renders: the tenant
// declares no PIP nosuch.
var diffBad = genPredicate{"bad", `b==${nosuch}`, `b = '${nosuch}'`, `"b": "${nosuch}"`, `b.eq("${nosuch}")`}

// diffPredicates are the predicates the generated trees of this file carry.
var diffPredicates = append(slices.Clone(genPredicates), diffBad)

// diffFold is the condition each predicate stands for on a row. The rows of a
// predicate that cannot be rendered are unknown, and a filter may admit only
// the rows it admits whatever they are: it folds to false under ALLOW here and
// to true under DENY in [genTree.folded].
var diffFold = map[string]*genCond{
	"a==y":         genAtom("resource.a == 'y'"),
	"a==y or b==y": {op: "or", l: genAtom("resource.a == 'y'"), r: genAtom("resource.b == 'y'")},
	"b!=y":         genAtom("resource.b != 'y'"),
	"c in x,q":     genAtom("resource.c IN 'x', 'q'"),
	"a==id":        genAtom("resource.a == subject.id"),
	"bad":          genAtom("false"),
}

// diffRow is one row: the columns a, b, and c hold the values the predicates
// compare in lower case, so the comparison of the check, which ignores case,
// and that of a store agree; d, which only conditions read, may be absent.
type diffRow struct {
	name string
	cols map[string]string
}

var diffRows = func() []diffRow {
	var out []diffRow
	for _, a := range []string{"y", "z"} {
		for _, b := range []string{"y", "n"} {
			for _, c := range []string{"x", "q"} {
				for _, d := range []string{"y", "z", ""} {
					cols := map[string]string{"a": a, "b": b, "c": c}
					name := fmt.Sprintf("a=%s b=%s c=%s", a, b, c)
					if d != "" {
						cols["d"] = d
						name += " d=" + d
					}
					out = append(out, diffRow{name, cols})
				}
			}
		}
	}
	return out
}()

func (r diffRow) values(t *testing.T) map[string]Resolved {
	out := map[string]Resolved{}
	for _, col := range []string{"a", "b", "c", "d"} {
		if v, ok := r.cols[col]; ok {
			out[`["res",".`+col+`"]`] = resolved(t, "VALUE", strconv.Quote(v))
		} else {
			out[`["res",".`+col+`"]`] = resolved(t, "ABSENT", "")
		}
	}
	return out
}

func (r diffRow) text() textRow {
	out := textRow{}
	for k, v := range r.cols {
		out[k] = v
	}
	return out
}

// diffSubject is a subject a tree is asked about: g and h hold "x", "y",
// null, or failed; roles holds x, z, or failed.
type diffSubject struct {
	g, h, roles string
	mmSubject
}

// failedSource names a source the subject's call failed for, by the
// prefix a condition reads it with.
func (s diffSubject) failed() []string {
	var out []string
	for name, st := range map[string]string{"subject.g": s.g, "subject.h": s.h, "subject.roles": s.roles} {
		if st == "ERROR" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func newDiffSubject(t *testing.T, g, h, roles string) diffSubject {
	t.Helper()
	pip := func(v string) Resolved {
		switch v {
		case "ERROR", "PIP_NULL":
			return resolved(t, v, "")
		}
		return resolved(t, "VALUE", strconv.Quote(v))
	}
	s := diffSubject{g: g, h: h, roles: roles}
	s.name = fmt.Sprintf("g=%s h=%s roles=%s", g, h, roles)
	s.values = map[string]Resolved{`["subj","g"]`: pip(g), `["subj","h"]`: pip(h),
		`["subj","id"]`: resolved(t, "VALUE", `"y"`)}
	if roles == "ERROR" {
		s.values[`["subj","roles"]`] = resolved(t, "ERROR", "")
	} else {
		s.values[`["subj","roles"]`] = resolved(t, "VALUE", `["`+roles+`"]`)
		s.mmSubject.roles = []string{roles}
	}
	return s
}

// diffSubjects are the subjects every tree is asked about.
func diffSubjects(t *testing.T) []diffSubject {
	var out []diffSubject
	for _, g := range []string{"x", "y", "ERROR", "PIP_NULL"} {
		for _, h := range []string{"x", "ERROR"} {
			for _, ro := range []string{"x", "z", "ERROR"} {
				out = append(out, newDiffSubject(t, g, h, ro))
			}
		}
	}
	return out
}

// answered is s with each failed source given each value it could have
// held.
func (s diffSubject) answered(t *testing.T) []diffSubject {
	out := []diffSubject{s}
	for _, field := range []string{"g", "h", "roles"} {
		var next []diffSubject
		for _, c := range out {
			alts := []string{c.g, c.h, c.roles}[slices.Index([]string{"g", "h", "roles"}, field)]
			vals := []string{alts}
			if alts == "ERROR" {
				vals = []string{"x", "y", "PIP_NULL"}
				if field == "roles" {
					vals = []string{"x", "z"}
				}
			}
			for _, v := range vals {
				g, h, ro := c.g, c.h, c.roles
				switch field {
				case "g":
					g = v
				case "h":
					h = v
				default:
					ro = v
				}
				next = append(next, newDiffSubject(t, g, h, ro))
			}
		}
		out = next
	}
	return out
}

// folded is tr with the predicate of each rule as its condition on the row.
// The predicate stands for the part of the condition that reads the resource
// (ADR-0099 R3, R11), so a rule with a predicate keeps of its condition the
// part over the subject: an atom over the resource reads as true there, which
// in a condition without negation is the row of R3 for a condition unknown
// through the resource. With readOnly, a predicate restricts its rule only
// where the operation asked is read, so a decision for write that subject
// allowed or subject denied reads ignores it; ADR-0099 does not say which of
// the two readings a decision for another operation takes, and the
// comparison holds a filter to the wider.
func (tr *genTree) folded(readOnly bool) *genTree {
	c := tr.clone()
	c.eachSet(func(s *genSet) {
		for _, p := range s.policies {
			for _, r := range p.rules {
				if r.pred == nil {
					continue
				}
				f := diffFold[r.pred.name]
				if r.pred.name == "bad" && r.effect == "DENY" {
					f = genAtom("true")
				}
				if readOnly {
					f = &genCond{op: "or", l: f, r: genAtom("operation == 'write'")}
				}
				if r.cond != nil {
					f = &genCond{op: "and", l: r.cond.overSubject(), r: f}
				}
				r.cond, r.pred = f, nil
			}
		}
	})
	return c
}

// overSubject is c with every atom over the resource replaced by true.
func (c *genCond) overSubject() *genCond {
	switch {
	case c.op == "atom" && strings.HasPrefix(c.atom, "resource."):
		return genAtom("true")
	case c.op == "atom":
		return c
	}
	return &genCond{op: c.op, l: c.l.overSubject(), r: c.r.overSubject()}
}

// reads reports whether some condition or target of tr contains text.
func (tr *genTree) reads(text string) bool {
	found := false
	tr.eachSet(func(s *genSet) {
		found = found || strings.Contains(s.target, text)
		for _, p := range s.policies {
			found = found || strings.Contains(p.target, text)
			for _, r := range p.rules {
				found = found || strings.Contains(r.target, text) || strings.Contains(r.cond.text(), text)
			}
		}
	})
	return found
}

// targetHolds is the value of a target the generator draws for the subject
// s; definite is false where the target reads the resource or a source the
// subject has no value of.
func targetHolds(target string, s diffSubject) (holds, definite bool) {
	switch target {
	case "true", "resourceType == 'doc'", "operation == 'read'":
		return true, true
	case "operation == 'write'", "operation == 'none'", "false":
		return false, true
	case "subject.g == 'x'":
		switch s.g {
		case "x":
			return true, true
		case "y":
			return false, true
		}
	case genRoleTargets[0], genRoleTargets[1]:
		if s.roles != "ERROR" {
			return s.roles == "x", true
		}
	}
	return false, false
}

// reachedFailure names a part of tr that fails as a source and that the
// subject reaches through targets that hold, or "" for none: a rule with a
// predicate no source renders (ADR-0099 R6: the term of every policy and
// rule whose targets hold is built before its condition is read), and a set
// whose iterate the agent never executes, which the agent profile of the
// specification reads as a source that always fails.
func (tr *genTree) reachedFailure(s diffSubject) string {
	var walk func(set *genSet) string
	walk = func(set *genSet) string {
		if ok, def := targetHolds(set.target, s); !ok || !def {
			return ""
		}
		if set.iterate != "" {
			return "set " + set.id + " with iterate " + set.iterate
		}
		for _, p := range set.policies {
			if ok, def := targetHolds(p.target, s); !ok || !def {
				continue
			}
			for _, r := range p.rules {
				if ok, def := targetHolds(r.target, s); ok && def && r.pred != nil && r.pred.name == "bad" {
					return "rule " + r.id + " with predicate " + r.pred.rsql
				}
			}
		}
		for _, n := range set.nested {
			if why := walk(n); why != "" {
				return why
			}
		}
		return ""
	}
	for _, set := range tr.sets {
		if why := walk(set); why != "" {
			return why
		}
	}
	if tr.failure != nil {
		return tr.failure(s)
	}
	return ""
}

// deniesOverFailure reports whether a rule of tr with a predicate has a
// condition that reads a source failed for s, directly or through a decision
// for another operation: the rule denies the rows of its predicate (ADR-0098
// R11, ADR-0099 R9), and the agent denies the whole list instead, which awaits
// an owner decision; an ALLOW rule denies there as a DENY rule does.
func (tr *genTree) deniesOverFailure(s diffSubject) bool {
	failed := s.failed()
	found := false
	tr.eachSet(func(set *genSet) {
		for _, p := range set.policies {
			for _, r := range p.rules {
				if r.pred == nil || r.cond == nil {
					continue
				}
				c := r.cond.text()
				found = found || slices.ContainsFunc(failed, func(f string) bool { return strings.Contains(c, f) }) ||
					len(failed) > 0 && strings.Contains(c, "on resource")
			}
		}
	})
	return found
}

// withFailedTargets is tr with the target of each set and policy that reads
// a source of failed replaced by value, and reports whether it replaced any.
func (tr *genTree) withFailedTargets(failed []string, value string) (*genTree, bool) {
	reads := func(text string) bool {
		return slices.ContainsFunc(failed, func(f string) bool { return strings.Contains(text, f) })
	}
	c, replaced := tr.clone(), false
	c.eachSet(func(set *genSet) {
		if reads(set.target) {
			set.target, replaced = value, true
		}
		for _, p := range set.policies {
			if reads(p.target) {
				p.target, replaced = value, true
			}
		}
	})
	return c, replaced
}

// checksOf generates check/resource of each folded reading of tr, and reports
// false where the generator refuses one.
func checksOf(t *testing.T, tr *genTree) ([]diffCheck, bool) {
	t.Helper()
	var checks []diffCheck
	readings := []bool{false}
	if tr.reads("on resource") {
		readings = append(readings, true)
	}
	for _, readOnly := range readings {
		ft, err := tr.folded(readOnly).export()
		if err != nil {
			t.Fatalf("export of the folded tree: %v\n%s", err, tr.folded(readOnly).policySets())
		}
		m, err := Generate(ft, table(t), DefaultOptions())
		if err != nil {
			return nil, false
		}
		checks = append(checks, diffCheck{m, prepareAllow(t, m)})
	}
	return checks, true
}

// diffFilter is a generated module of check/filter with its query.
type diffFilter struct {
	m  *Module
	pq rego.PreparedEvalQuery
}

// admits reports whether the answer of f for s admits r in d.
func (f diffFilter) admits(t *testing.T, s diffSubject, d policyir.Dialect, r diffRow) bool {
	t.Helper()
	fa := evalFilter(t, f.m, f.pq, Request{Body: Body{Operation: "read", ResourceType: "doc"},
		Values: s.values, Roles: s.mmSubject.roles})
	g, ok, err := answerFormula(fa, d)
	if err != nil || !ok {
		return false
	}
	admits, err := compileFormula(g, func(a string) (rowPredicate, error) { return compileAtom(d, a) })
	return err == nil && admits(r.text()) == isTrue
}

// narrowsOnlyThroughAFailedTarget reports whether tr has a set or policy
// target that reads a source failed for s, and the filter of tr with every
// such target true and the filter with every such target false both admit r
// in d. The filter cannot name the rows such a node gives and leaves them
// out, which awaits an owner decision; a narrowing that stays once the target
// is known comes from another node. cache holds the two filters by the
// sources that failed.
func (tr *genTree) narrowsOnlyThroughAFailedTarget(t *testing.T, cache map[string][]diffFilter, s diffSubject,
	d policyir.Dialect, r diffRow) bool {
	t.Helper()
	failed := s.failed()
	key := strings.Join(failed, ",")
	filters, ok := cache[key]
	if !ok {
		for _, v := range []string{"true", "false"} {
			c, replaced := tr.withFailedTargets(failed, v)
			if !replaced {
				break
			}
			tree, err := c.export()
			if err != nil {
				t.Fatalf("export: %v\n%s", err, c.policySets())
			}
			m, err := GenerateFilter(tree, table(t), DefaultOptions())
			if err != nil {
				filters = nil
				break
			}
			filters = append(filters, diffFilter{m, prepareFilter(t, m)})
		}
		cache[key] = filters
	}
	return len(filters) == 2 &&
		!slices.ContainsFunc(filters, func(f diffFilter) bool { return !f.admits(t, s, d, r) })
}

// diffCheck is a generated module of check/resource with its query.
type diffCheck struct {
	m  *Module
	pq rego.PreparedEvalQuery
}

func (c diffCheck) allows(t *testing.T, s diffSubject, r diffRow) bool {
	values := r.values(t)
	maps.Copy(values, s.values)
	return evalAllow(t, c.m, c.pq, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Values: values,
		Roles: s.mmSubject.roles})
}

// The relations the comparison checks, by the name a known failure lists.
const (
	relWider    = "wider"    // the filter admits a row the folded check denies
	relNarrower = "narrower" // the filter leaves out a row the check allows whatever the failed sources held
	// relNarrowerPending is relNarrower where a rule denies over a failed
	// source ([genTree.deniesOverFailure]) or goes once the targets that read
	// one are known ([genTree.narrowsOnlyThroughAFailedTarget]), which awaits an
	// owner decision
	relNarrowerPending = relNarrower + " (owner decision pending)"
	relUnreadable      = "unreadable"   // the text of the filter is not one the dialect evaluators read
	relFailureDeny     = "failure-deny" // a part that fails as a source is reached, and the filter is not DENY
)

// checkFilterViolations asks tr about every subject and returns, by relation,
// the first difference between check/filter and check/resource; ok is false
// where tr or its folded copy does not generate.
//
// The filter is wider where, in some dialect, its text admits a row on which
// check/resource of the folded tree denies read. A tree that reads a decision
// for another operation is folded both ways ([genTree.folded]), and the
// filter is wider only where both deny.
//
// The filter is narrower where it leaves out a row that check/resource of the
// folded tree allows for the subject and for every subject that differs only
// in holding a value where the subject's source failed. Only a tree whose
// conditions and targets do not read the resource, and that has no predicate
// no source renders, is held to it: elsewhere the agent narrows by design
// (ADR-0099 R5, R6, R9, R14).
func checkFilterViolations(t *testing.T, tr *genTree, subjects []diffSubject) (map[string]string, bool) {
	t.Helper()
	tree, err := tr.export()
	if err != nil {
		t.Fatalf("export: %v\n%s", err, tr.policySets())
	}
	filter, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		return nil, false
	}
	checks, ok := checksOf(t, tr)
	if !ok {
		return nil, false
	}
	// the filters of tr with the targets that read a source failed for a
	// subject known, by the sources that failed
	targeted := map[string][]diffFilter{}
	fq := prepareFilter(t, filter)
	narrowing := !tr.reads("resource.") && !tr.hasPredicate("bad")
	// A simplified set has no QueryDSL predicate, so its rows have no
	// QueryDSL text (ADR-0099 R5).
	simplifiedPredicate := false
	tr.eachSet(func(set *genSet) {
		for _, p := range set.policies {
			for _, r := range p.rules {
				simplifiedPredicate = simplifiedPredicate || set.simplified && r.pred != nil
			}
		}
	})
	out := map[string]string{}
	note := func(rel, d string) {
		if _, ok := out[rel]; !ok {
			out[rel] = d
		}
	}
	for _, s := range subjects {
		fa := evalFilter(t, filter, fq, Request{Body: Body{Operation: "read", ResourceType: "doc"},
			Values: s.values, Roles: s.mmSubject.roles})
		if why := tr.reachedFailure(s); why != "" && fa.Result != FilterDeny {
			note(relFailureDeny, fmt.Sprintf("for %s, %s is reached, and check/filter(read) = %s, want %s",
				s.name, why, filterText(fa, policyir.DialectRSQL), FilterDeny))
		}
		var answered []diffSubject
		allowed := make([][]bool, len(checks))
		for i, c := range checks {
			for _, r := range diffRows {
				allowed[i] = append(allowed[i], c.allows(t, s, r))
			}
		}
		for _, d := range filterDialects {
			f, ok, err := answerFormula(fa, d)
			if err != nil {
				note(relUnreadable, fmt.Sprintf("for %s in %s: %v", s.name, d, err))
				continue
			}
			admits := func(textRow) truth { return isFalse }
			if ok {
				if admits, err = compileFormula(f, func(a string) (rowPredicate, error) { return compileAtom(d, a) }); err != nil {
					note(relUnreadable, fmt.Sprintf("for %s in %s: %v", s.name, d, err))
					continue
				}
			}
			for ri, r := range diffRows {
				in := admits(r.text()) == isTrue
				some, all := false, true
				for i := range checks {
					some, all = some || allowed[i][ri], all && allowed[i][ri]
				}
				switch {
				case in && !some:
					note(relWider, fmt.Sprintf("for %s, %s: check/filter(read) = %s admits it in %s; "+
						"check/resource(read) of the folded tree denies it", s.name, r.name, filterText(fa, d), d))
				case !in && all && narrowing && (d != policyir.DialectQueryDSL || !simplifiedPredicate):
					if answered == nil {
						answered = s.answered(t)
					}
					if slices.ContainsFunc(answered, func(a diffSubject) bool {
						return !slices.ContainsFunc(checks, func(c diffCheck) bool { return c.allows(t, a, r) })
					}) {
						continue
					}
					rel := relNarrower
					if tr.deniesOverFailure(s) || tr.narrowsOnlyThroughAFailedTarget(t, targeted, s, d, r) {
						rel = relNarrowerPending
					}
					note(rel, fmt.Sprintf("for %s, %s: check/filter(read) = %s leaves it out in %s; "+
						"check/resource(read) of the folded tree allows it whatever the failed sources %v held",
						s.name, r.name, filterText(fa, d), d, s.failed()))
				}
			}
		}
	}
	return out, true
}

// hasPredicate reports whether a rule of tr carries the predicate named name.
func (tr *genTree) hasPredicate(name string) bool {
	found := false
	tr.eachSet(func(s *genSet) {
		for _, p := range s.policies {
			for _, r := range p.rules {
				found = found || r.pred != nil && r.pred.name == name
			}
		}
	})
	return found
}

// checkFilterNamedTrees are the trees of the findings this comparison
// stands for, beside trees that differ from them in one respect.
func checkFilterNamedTrees() map[string]*genTree {
	rule := func(id, target, effect string, cond *genCond, pred *genPredicate) *genRule {
		return &genRule{id: id, target: target, effect: effect, cond: cond, pred: pred}
	}
	policy := func(id, target, alg string, rules ...*genRule) *genPolicy {
		return &genPolicy{id: id, target: target, alg: alg, rules: rules}
	}
	set := func(id, target, alg string, policies ...*genPolicy) *genSet {
		return &genSet{id: id, target: target, alg: alg, policies: policies}
	}
	doc := "resourceType == 'doc'"
	allowAll := set("all", doc, "DENY_UNLESS_PERMIT", policy("pall", "true", "DENY_UNLESS_PERMIT",
		rule("rall", "true", "ALLOW", nil, nil)))
	bNotY, aOrB := &genPredicates[2], &genPredicates[1]
	readIfWriteDenied := set("r", doc, "DENY_UNLESS_PERMIT", policy("rp", "operation == 'read'",
		"DENY_UNLESS_PERMIT", rule("rr", "true", "ALLOW", genAtom("subject denied 'write' on resource"), nil)))
	writeWhere := func(setTarget, policyTarget, ruleTarget string) *genSet {
		return set("w", setTarget, "DENY_OVERRIDES", policy("wp", policyTarget, "PERMIT_OVERRIDES",
			rule("wr", ruleTarget, "ALLOW", nil, nil)))
	}
	permitOverridesUnderG := func(alg string) *genSet {
		return set("s", doc, alg, policy("p", "true", "PERMIT_OVERRIDES",
			rule("r1", "true", "ALLOW", nil, bNotY), rule("r2", "subject.g == 'x'", "DENY", nil, nil)))
	}
	simplified := func(policies ...*genPolicy) *genSet {
		s := set("ss", doc, "DENY_UNLESS_PERMIT", policies...)
		s.simplified = true
		return s
	}
	simplePolicy := func(id string, pred *genPredicate) *genPolicy {
		return policy(id, "operation == 'read'", "DENY_UNLESS_PERMIT", rule(id+"r", genRoleTargets[0], "ALLOW", nil, pred))
	}
	iterateBeside := func(iterate string) *genTree {
		a := &genSet{id: "a", target: "true", alg: "DENY_UNLESS_PERMIT", iterate: iterate}
		return &genTree{sets: []*genSet{a, allowAll}}
	}
	return map[string]*genTree{
		"subject denied over a decision whose policy target reads the resource": {sets: []*genSet{
			readIfWriteDenied, writeWhere(doc, "resource.d == 'y'", "operation == 'write'")}},
		"subject denied over a decision whose set target reads the resource": {sets: []*genSet{
			readIfWriteDenied, writeWhere("resource.d == 'y'", "operation == 'write'", "true")}},
		"subject denied over a decision whose rule target reads the resource": {sets: []*genSet{
			readIfWriteDenied, writeWhere(doc, "operation == 'write'", "resource.d == 'y'")}},
		"subject denied over a decision whose rule condition reads the resource": {sets: []*genSet{
			readIfWriteDenied, set("w", doc, "DENY_OVERRIDES", policy("wp", "operation == 'write'",
				"PERMIT_OVERRIDES", rule("wr", "true", "ALLOW", genAtom("resource.d == 'y'"), nil)))}},
		"an unknown denial under PERMIT_OVERRIDES in a PERMIT_UNLESS_DENY set": {sets: []*genSet{
			permitOverridesUnderG("PERMIT_UNLESS_DENY")}},
		"an unknown denial under PERMIT_OVERRIDES in a DENY_UNLESS_PERMIT set": {sets: []*genSet{
			permitOverridesUnderG("DENY_UNLESS_PERMIT")}},
		"an unknown denial under PERMIT_OVERRIDES in a nested set of a DENY_OVERRIDES set": {sets: []*genSet{{
			id: "s", target: doc, alg: "DENY_OVERRIDES",
			policies: []*genPolicy{policy("p0", "true", "DENY_UNLESS_PERMIT", rule("r0", "true", "ALLOW", nil, nil))},
			nested: []*genSet{{id: "n", target: "true", alg: "PERMIT_OVERRIDES", policies: []*genPolicy{
				policy("p1", "true", "DENY_UNLESS_PERMIT", rule("r1", "true", "ALLOW", nil, aOrB)),
				policy("p2", "subject.g == 'x'", "DENY_UNLESS_PERMIT", rule("r2", "true", "DENY", nil, nil))}}}}}},
		"an unrenderable simplified predicate after a policy that allows every row": {sets: []*genSet{
			simplified(simplePolicy("q1", nil), simplePolicy("q2", &diffBad))}},
		"an unrenderable simplified predicate before a policy that allows every row": {sets: []*genSet{
			simplified(simplePolicy("q2", &diffBad), simplePolicy("q1", nil))}},
		"an unrenderable predicate of a DENY rule whose condition is false": {sets: []*genSet{
			set("s", doc, "DENY_OVERRIDES", policy("p", "true", "DENY_OVERRIDES",
				rule("r0", "true", "ALLOW", nil, nil),
				rule("r1", "operation == 'read'", "DENY", genAtom("false"), &diffBad)))}},
		"an unrenderable predicate of a DENY rule of another operation": {sets: []*genSet{
			set("s", doc, "DENY_OVERRIDES", policy("p", "true", "DENY_OVERRIDES",
				rule("r0", "true", "ALLOW", nil, nil),
				rule("r1", "operation == 'write'", "DENY", nil, &diffBad)))}},
		"an unrenderable predicate of a DENY rule under a policy target over the resource": {sets: []*genSet{
			set("s", doc, "PERMIT_UNLESS_DENY",
				policy("p0", "true", "PERMIT_OVERRIDES", rule("r0", "true", "ALLOW", nil, nil)),
				policy("p1", "resource.d == 'y'", "PERMIT_UNLESS_DENY", rule("r1", "true", "DENY", nil, &diffBad)))}},
		"an unrenderable predicate of a DENY rule under a set target over the resource": {sets: []*genSet{{
			id: "s", target: doc, alg: "PERMIT_UNLESS_DENY",
			policies: []*genPolicy{policy("p0", "true", "PERMIT_OVERRIDES", rule("r0", "true", "ALLOW", nil, nil))},
			nested: []*genSet{set("s1", "resource.d == 'y'", "PERMIT_UNLESS_DENY",
				policy("p1", "true", "PERMIT_UNLESS_DENY", rule("r1", "true", "DENY", nil, &diffBad)))}}}},
		"an iterate over the roles beside a set that allows": iterateBeside(
			`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`),
		"an iterate over the permission scope without an algorithm beside a set that allows": iterateBeside(
			`{"foreach": "subject.permissionScope"}`),
		"subject allowed over a decision that reads a failed source beside a set that allows": {failure: func(s diffSubject) string {
			if s.g == "ERROR" {
				return "rule r1 reads subject allowed 'write', whose rule w1 reads subject.g, which failed,"
			}
			return ""
		}, sets: []*genSet{
			set("w", "operation == 'write'", "DENY_UNLESS_PERMIT", policy("wp", "true", "DENY_UNLESS_PERMIT",
				rule("w1", "true", "ALLOW", genAtom("subject.g == 'x'"), nil))),
			set("r", "operation == 'read'", "DENY_UNLESS_PERMIT", policy("rp", "true", "DENY_UNLESS_PERMIT",
				rule("r1", "true", "ALLOW", genAtom("subject allowed 'write' on resource"), nil))),
			set("c", "operation == 'read'", "DENY_UNLESS_PERMIT", policy("cp", "true", "DENY_UNLESS_PERMIT",
				rule("c1", "true", "ALLOW", nil, bNotY)))}},
	}
}

// The rows check/filter admits are those check/resource allows for the same
// subject when the predicate of each rule is its condition on the row
// (ADR-0099 R1): never more, and no fewer where no rule of the agent's own
// narrows them. The trees are the named shapes and the ones seed 1 draws; a
// difference is listed in testdata/known-failures/checkfilter.txt by tree and
// relation. REGOGEN_CHECKFILTER_TREES sets how many trees are generated.
func TestTheFilterAdmitsTheRowsTheCheckAllows(t *testing.T) {
	trees := 48
	if s := os.Getenv("REGOGEN_CHECKFILTER_TREES"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("REGOGEN_CHECKFILTER_TREES=%q: %v", s, err)
		}
		trees = v
	} else if testing.Short() {
		trees = 8
	}
	var cases []checkFilterCase
	named := checkFilterNamedTrees()
	for _, name := range slices.Sorted(mapKeys(named)) {
		cases = append(cases, checkFilterCase{"named/" + name, named[name], true})
	}
	cases = append(cases, generatedCheckFilterCases(1, trees)...)

	known := loadKnownFailures(t, "checkfilter")
	found, ran := checkFilterCases(t, cases, func(c checkFilterCase, key string) bool {
		_, listed := known.entries[key]
		return !listed && !c.named
	})
	for _, key := range slices.Sorted(maps.Keys(ran)) {
		known.report(t, key, found[key])
	}
	known.checkListed(t, "named/")
	if !testing.Short() && os.Getenv("REGOGEN_CHECKFILTER_TREES") == "" {
		known.checkListed(t, "generated/")
	}
}

// checkFilterRandomTrees is how many trees a run of
// [TestTheFilterAdmitsTheRowsTheCheckAllowsOnTreesOfARandomSeed] draws: a
// few seconds of work.
const checkFilterRandomTrees = 48

// The relation of [TestTheFilterAdmitsTheRowsTheCheckAllows] holds on the
// trees of a seed that each run draws anew, so that the runs together search
// trees the corpus of seed 1 does not hold. REGOGEN_CHECKFILTER_SEED repeats
// the trees of a seed, and REGOGEN_CHECKFILTER_TREES sets how many are drawn.
// A tree narrower where a rule denies over a failed source, or narrower only
// while a target that reads one is unknown ([relNarrowerPending]), awaits the
// owner's decision and is logged;
// any other difference fails the run, with its seed and its shrunk tree.
func TestTheFilterAdmitsTheRowsTheCheckAllowsOnTreesOfARandomSeed(t *testing.T) {
	if testing.Short() {
		t.Skip("draws trees for seconds")
	}
	seed := rand.Uint64()
	if s := os.Getenv("REGOGEN_CHECKFILTER_SEED"); s != "" {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("REGOGEN_CHECKFILTER_SEED=%q: %v", s, err)
		}
		seed = v
	}
	trees := checkFilterRandomTrees
	if s := os.Getenv("REGOGEN_CHECKFILTER_TREES"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("REGOGEN_CHECKFILTER_TREES=%q: %v", s, err)
		}
		trees = v
	}
	t.Logf("REGOGEN_CHECKFILTER_SEED=%d repeats this run", seed)
	pending := func(key string) bool { return strings.HasSuffix(key, "/"+relNarrowerPending) }
	found, _ := checkFilterCases(t, generatedCheckFilterCases(seed, trees),
		func(_ checkFilterCase, key string) bool { return !pending(key) })
	for _, key := range slices.Sorted(maps.Keys(found)) {
		if pending(key) {
			t.Logf("REGOGEN_CHECKFILTER_SEED=%d %s: %s", seed, key, found[key])
			continue
		}
		t.Errorf("REGOGEN_CHECKFILTER_SEED=%d %s: %s", seed, key, found[key])
	}
}

// FuzzCheckFilter holds one tree to the relation of
// [TestTheFilterAdmitsTheRowsTheCheckAllows]: the generator draws it from the
// fuzzer's bytes, and once they run out, from a source the bytes seed. A
// difference other than the one awaiting the owner's decision fails it.
// make fuzz-checkfilter runs it; go test runs the seeds below alone.
func FuzzCheckFilter(f *testing.F) {
	for _, seed := range [][]byte{nil, []byte("PARITY_A"), {0, 1, 2, 3, 4, 5, 6, 7, 8}, {0xff, 0x10, 0x7f, 0x3c}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		subjects := diffSubjects(t)
		g := &treeGen{rnd: rand.New(newByteSource(data)), preds: diffPredicates}
		g.subjectOnly = len(data) > 0 && data[0]&1 == 1
		tr := g.tree()
		vs, ok := checkFilterViolations(t, tr, subjects)
		if !ok {
			return
		}
		for _, rel := range slices.Sorted(maps.Keys(vs)) {
			if rel == relNarrowerPending {
				continue
			}
			small, d := shrinkDiffTree(t, tr, subjects, rel, vs[rel])
			t.Errorf("%s: %s\nshrunk tree:\n%s", rel, d, small.policySets())
		}
	})
}

// byteSource is a [rand.Source] that returns the bytes of data eight at a
// time, and then the values of a PCG seeded by a hash of data, so that the
// fuzzer's bytes steer the first draws of the generator and any data draws a
// whole tree.
type byteSource struct {
	data []byte
	rest *rand.PCG
}

func newByteSource(data []byte) *byteSource {
	h := fnv.New64a()
	h.Write(data)
	s := h.Sum64()
	return &byteSource{data: data, rest: rand.NewPCG(s, s^0x9e3779b97f4a7c15)}
}

func (b *byteSource) Uint64() uint64 {
	if len(b.data) == 0 {
		return b.rest.Uint64()
	}
	var buf [8]byte
	n := copy(buf[:], b.data)
	b.data = b.data[n:]
	return binary.LittleEndian.Uint64(buf[:])
}

// checkFilterCase is a tree [checkFilterCases] asks about, under the key its
// differences are reported by.
type checkFilterCase struct {
	key   string
	tree  *genTree
	named bool
}

// generatedCheckFilterCases draws n trees from seed, keyed generated/<i>.
// Half of them keep the resource out of conditions and targets, so that the
// relation narrower holds them.
func generatedCheckFilterCases(seed uint64, n int) []checkFilterCase {
	g := newTreeGen(seed)
	g.preds = diffPredicates
	var cases []checkFilterCase
	for i := range n {
		g.subjectOnly = i%2 == 1
		cases = append(cases, checkFilterCase{fmt.Sprintf("generated/%d", i), g.tree(), false})
	}
	return cases
}

// checkFilterCases asks about each case on eight workers and returns the
// differences by <key>/<relation>, with the tree, shrunk where shrink says
// so; ran holds every key and relation asked about.
func checkFilterCases(t *testing.T, cases []checkFilterCase,
	shrink func(c checkFilterCase, key string) bool) (found map[string]string, ran map[string]bool) {
	t.Helper()
	subjects := diffSubjects(t)
	var mu sync.Mutex
	found, ran = map[string]string{}, map[string]bool{}
	t.Run("trees", func(t *testing.T) {
		const workers = 8
		for w := range workers {
			t.Run(fmt.Sprint(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(cases); i += workers {
					c := cases[i]
					vs, ok := checkFilterViolations(t, c.tree, subjects)
					if !ok {
						if c.named {
							t.Errorf("%s does not generate:\n%s", c.key, c.tree.policySets())
						}
						continue
					}
					out := map[string]string{}
					for rel, d := range vs {
						key := c.key + "/" + rel
						if !shrink(c, key) {
							out[key] = fmt.Sprintf("%s\ntree:\n%s", d, c.tree.policySets())
							continue
						}
						small, sd := shrinkDiffTree(t, c.tree, subjects, rel, d)
						out[key] = fmt.Sprintf("%s\nshrunk tree:\n%s", sd, small.policySets())
					}
					mu.Lock()
					maps.Copy(found, out)
					for _, rel := range []string{relWider, relNarrower, relNarrowerPending, relUnreadable,
						relFailureDeny} {
						ran[c.key+"/"+rel] = true
					}
					mu.Unlock()
				}
			})
		}
	})
	return found, ran
}

// shrinkDiffTree removes parts of tr while the relation rel still fails, in
// at most 200 edits, and returns the smallest tree it reached with the
// difference in that tree; d is the difference in tr.
func shrinkDiffTree(t *testing.T, tr *genTree, subjects []diffSubject, rel, d string) (*genTree, string) {
	t.Helper()
	steps := 0
	for changed := true; changed && steps < 200; {
		changed = false
		for _, edit := range treeEdits(tr) {
			if steps++; steps > 200 {
				break
			}
			c := edit(tr.clone())
			if vs, ok := checkFilterViolations(t, c, subjects); ok && vs[rel] != "" {
				tr, d, changed = c, vs[rel], true
				break
			}
		}
	}
	return tr, d
}

// A placeholder that fails under a target over the resource gives its node
// denied rows that are unknown (ADR-0099 R6, R9), not the DENY of the whole
// filter: a DENY_UNLESS_PERMIT set keeps the rows a sibling policy allows,
// and a PERMIT_UNLESS_DENY set has no rows left.
func TestAFailedPlaceholderUnderATargetOverTheResourceDeniesOnlyItsNode(t *testing.T) {
	const sets = `{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": %q, "tenantId": "t1", "policies": [
		{"policyId": "p0", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r0", "target": "true", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==\"y\""}]},
		{"policyId": "p1", "target": "resource.c == 'q'", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1",
			"rules": [{"ruleId": "r1", "target": "true", "effect": "DENY", "tenantId": "t1",
			"rsqlPredicate": "b==${subject.nope}"}]}]}`
	for _, tt := range []struct {
		alg, want, text string
	}{
		{"DENY_UNLESS_PERMIT", FilterCondition, `a=="y"`},
		{"PERMIT_UNLESS_DENY", FilterDeny, ""},
	} {
		t.Run(tt.alg, func(t *testing.T) {
			got := filterOfRead(t, fmt.Sprintf(sets, tt.alg), nil)
			if got.Result != tt.want || got.Text[policyir.DialectRSQL] != tt.text {
				t.Errorf("check/filter(read) = %s %q, want %s %q", got.Result, got.Text[policyir.DialectRSQL],
					tt.want, tt.text)
			}
		})
	}
}

// diffFailing is a predicate whose placeholder names the declared GENERAL PIP
// subject.h, so it fails at request time where the call for h fails, while
// [diffBad] fails for every request.
var diffFailing = genPredicate{"failing", `b==${subject.h}`, `b = '${subject.h}'`, `"b": "${subject.h}"`,
	`b.eq("${subject.h}")`}

// A predicate whose PIP call fails at request time denies the filter where
// its rule is reached, and under a target over the resource gives its rule
// the rows of ADR-0099 R9, which the algorithms combine with its siblings'
// (R6, R9), as a predicate no source renders does. Each named
// tree of that shape is asked again with [diffFailing] in place of [diffBad]
// and every PIP call answered with an error.
func TestAPredicateWhosePIPFailsAtRequestTimeDeniesWhereItIsReached(t *testing.T) {
	named := checkFilterNamedTrees()
	known := loadKnownFailures(t, "checkfilter")
	for _, tt := range []struct {
		tree, want, text string
	}{
		{"an unrenderable simplified predicate after a policy that allows every row", FilterDeny, ""},
		{"an unrenderable simplified predicate before a policy that allows every row", FilterDeny, ""},
		{"an unrenderable predicate of a DENY rule whose condition is false", FilterDeny, ""},
		{"an unrenderable predicate of a DENY rule of another operation", FilterAllow, ""},
		{"an unrenderable predicate of a DENY rule under a policy target over the resource", FilterDeny, ""},
	} {
		t.Run(tt.tree, func(t *testing.T) {
			tr := named[tt.tree].clone()
			replaced := 0
			tr.eachSet(func(s *genSet) {
				for _, p := range s.policies {
					for _, r := range p.rules {
						if r.pred != nil && r.pred.name == diffBad.name {
							r.pred = &diffFailing
							replaced++
						}
					}
				}
			})
			if replaced == 0 {
				t.Fatalf("tree %q has no predicate %s to replace", tt.tree, diffBad.name)
			}
			tree, err := tr.export()
			if err != nil {
				t.Fatalf("export: %v", err)
			}
			m, err := GenerateFilter(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("GenerateFilter: %v\n%s", err, tr.policySets())
			}
			s := newDiffSubject(t, "x", "ERROR", "x")
			failed := resolved(t, "ERROR", "")
			got := placeholderAnswer(t, m, placeholderSetup{answer: &failed,
				req: Request{Values: s.values, Roles: s.mmSubject.roles}})
			failure := ""
			if got.Result != tt.want || got.Text[policyir.DialectRSQL] != tt.text {
				failure = fmt.Sprintf("check/filter(read) = %s %q, want %s %q\ntree:\n%s", got.Result,
					got.Text[policyir.DialectRSQL], tt.want, tt.text, tr.policySets())
			}
			known.report(t, "request-time/"+tt.tree, failure)
		})
	}
	known.checkListed(t, "request-time/")
}

// A DENY rule under a target over the resource whose predicate substitutes a
// PIP whose call fails gives its node unknown denied rows (ADR-0099 R6, R9),
// so a DENY_UNLESS_PERMIT set keeps the rows a sibling policy allows. Where
// the rule's condition fails as well, ADR-0099 R9 item 1 asks for the same
// rows, and the agent denying the whole list there awaits an owner decision.
func TestAPredicateOverAFailedPIPUnderATargetOverTheResourceDeniesOnlyItsNode(t *testing.T) {
	const sets = `{"policySets": [{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [
		{"policyId": "p0", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r0", "target": "true", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==\"y\""}]},
		{"policyId": "p1", "target": "resource.c == 'q'", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1",
			"rules": [{"ruleId": "r1", "target": "true", "effect": "DENY", "tenantId": "t1"%s,
			"rsqlPredicate": "b==${subject.h}"}]}]}]}`
	known := loadKnownFailures(t, "checkfilter")
	for _, tt := range []struct{ name, cond string }{
		{"no condition", ""},
		{"a condition over another source", `, "condition": "subject.g == 'x'"`},
		{"a condition over the same PIP", `, "condition": "subject.h == 'x'"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(fmt.Sprintf(sets, tt.cond)), []byte(`{"pips": [
				{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
				{"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "url": "http://h"}]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := GenerateFilter(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("GenerateFilter: %v", err)
			}
			// Every PIP call fails, so subject.g reads as failed too: the
			// first case holds the condition unknown through a source other
			// than the one the predicate substitutes.
			failed := resolved(t, "ERROR", "")
			got := placeholderAnswer(t, m, placeholderSetup{answer: &failed})
			failure := ""
			if got.Result != FilterCondition || got.Text[policyir.DialectRSQL] != `a=="y"` {
				failure = fmt.Sprintf("check/filter(read) = %s %q, want %s %q", got.Result,
					got.Text[policyir.DialectRSQL], FilterCondition, `a=="y"`)
			}
			known.report(t, "failed-pip-under-unknown-target/"+tt.name, failure)
		})
	}
	known.checkListed(t, "failed-pip-under-unknown-target/")
}

// A narrowing is the owner's to decide only on a row that the filters with
// the failed target known, true and false, both admit; a row one of them
// leaves out is left out for another reason.
func TestANarrowingAwaitsTheOwnerOnlyWhereTheFiltersWithTheTargetKnownAdmitTheRow(t *testing.T) {
	pred := genPredicates[0] // a==y
	tr := &genTree{sets: []*genSet{{id: "s1", target: "resourceType == 'doc'", alg: "PERMIT_UNLESS_DENY",
		policies: []*genPolicy{{id: "p1", target: "subject.g == 'x'", alg: "DENY_UNLESS_PERMIT",
			rules: []*genRule{{id: "r1", target: "operation == 'read'", effect: "ALLOW", pred: &pred}}}}}}}
	s := newDiffSubject(t, "ERROR", "x", "x")
	row := func(a string) diffRow { return diffRow{"a=" + a, map[string]string{"a": a, "b": "y", "c": "x"}} }
	for _, tc := range []struct {
		row  diffRow
		want bool
	}{
		{row("y"), true},  // the policy allows it, and without the policy the set does
		{row("z"), false}, // with the target true, the policy leaves it out
	} {
		if got := tr.narrowsOnlyThroughAFailedTarget(t, map[string][]diffFilter{}, s, policyir.DialectRSQL,
			tc.row); got != tc.want {
			t.Errorf("narrowsOnlyThroughAFailedTarget(%s) = %v, want %v\n%s", tc.row.name, got, tc.want,
				tr.policySets())
		}
	}
}
