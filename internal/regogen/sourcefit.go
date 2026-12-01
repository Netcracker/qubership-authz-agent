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
	"slices"
	"strings"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
)

// pipSource checks decl, the declaration of a PIP that a condition of the
// set set reads, and the TOKEN PIPs that its requestAttributes put into its
// request ([attrPIP]).
//
// A part that fails the PIP on every request that reaches its call is a
// [Failure] of that PIP under set: a blank claim, which [tokenPIP]
// reads as ERROR, and a url that [pipCall] never calls, because it reads the
// resource or [callURL] refuses it whatever the subject's id: it holds
// another placeholder than ${subject.id}, holds ${subject.id} before its path,
// in its fragment, or right after a %, or [regobuiltins.CheckURL] refuses
// it. A jsonPath, a claim,
// or a resource path of requestAttributes outside the subset package
// jsonpath reads is a rejection placed at where: legacy reads a value there
// and the agent cannot.
func (g *gen) pipSource(decl *policyir.PIP, set, where string) []Rejection {
	return g.pipSourceOf(decl, set, where, true)
}

// pipSourceOf is [gen.pipSource] for a request that carries a resource or
// not. A filter request carries none, so a predicate passes resource false:
// the agent and legacy both send null for a resource path of
// requestAttributes, inside the subset or not.
func (g *gen) pipSourceOf(decl *policyir.PIP, set, where string, resource bool) []Rejection {
	var out []Rejection
	reject := func(err error) {
		out = append(out, Rejection{Where: where, Form: policyir.FormJSONPath, Text: err.Error()})
	}
	token := func(decl *policyir.PIP) {
		switch p, err := claimPath(decl); {
		case err != nil:
			reject(err)
		case p == nil:
			g.fail(Failure{Set: set, PIP: decl.Name, Reason: "the claim is blank", Filter: !resource})
		}
	}
	switch decl.Type {
	case policyir.PIPToken:
		token(decl)
		return out
	case policyir.PIPGeneral, policyir.PIPFiltered, "":
	default:
		return nil
	}
	if _, err := pipPath(decl); err != nil {
		reject(err)
	}
	switch {
	case decl.URL == "":
	case urlResourceRE.MatchString(decl.URL):
		g.fail(Failure{Set: set, PIP: decl.Name, Reason: "the url reads the resource, which a call never puts in",
			Filter: !resource})
	default:
		// only ${subject.id} gets a value, of unreserved characters that
		// complete no escape, so a url that fails on one value fails on
		// every value
		if _, err := callURL(decl.URL, g.urlValue); err != nil {
			g.fail(Failure{Set: set, PIP: decl.Name, Reason: err.Error(), Filter: !resource})
		}
	}
	var exprs []string
	for _, k := range slices.Sorted(maps.Keys(decl.RequestAttributes)) {
		v, err := jsonvalue.Decode([]byte(decl.RequestAttributes[k]))
		if err != nil {
			continue
		}
		mapAttrPlaceholders(v, func(expr string) jsonvalue.Value {
			if p, ok := strings.CutPrefix(expr, "resource"); resource && ok && p != "" && expr != "resourceType" {
				if _, err := regobuiltins.CompilePath(readPath(p)); err != nil {
					reject(fmt.Errorf("requestAttributes %q of PIP %s: ${%s}: %w", k, decl.Name, expr, err))
				}
			}
			exprs = append(exprs, expr)
			return nil
		})
	}
	seen := map[string]bool{}
	for _, expr := range exprs {
		if p, ok := attrPIP(expr, g.tree.PIP); ok && p.Type == policyir.PIPToken && !seen[expr] {
			seen[expr] = true
			token(p)
		}
	}
	return out
}

// urlValue returns a value that the placeholder expr of a url may put in on
// some request, as [callURL] gets it from [subjectPlaceholder]: the subject's
// id, read from a token that holds the claim sub, whatever PIP the tenant
// declares under that name. [callURL] asks it only for ${subject.id}.
func (g *gen) urlValue(expr string) jsonvalue.Value {
	req := &Request{}
	claims := jsonvalue.NewObject()
	claims.Set("sub", "v")
	SubjectOf(claims, false, SubjectRules{}).Apply(req)
	v, _ := subjectPlaceholder(expr, req)
	return v
}

// predicateSources checks the sources that the filter predicates of the tree
// read, by a placeholder of a template or by the first word of a parameter of
// a customPredicate, as [substituter] reads them. A source that fails the
// filter on every request is a [Failure] under the innermost set of the
// predicate, a simplified group's for a simplified policy: a placeholder that
// reads neither the subject nor resourceType, a permission scope key outside
// an iterate, a PIP the tenant does not declare or that is isolated, a
// MAPPING or PERMISSION_SCOPE PIP named as itself, and subject.permissions
// where the tenant declares no MAPPING PIP. A GENERAL, FILTERED, or
// TOKEN PIP goes through [gen.pipSourceOf], whose rejections it returns, placed
// where [policyir.Tree.EachPredicates] places the predicate.
func (g *gen) predicateSources() []Rejection {
	// the set and the iterate of each predicate, in the order of
	// EachPredicates: the simplified groups, then each set's rules before its
	// child sets
	type scope struct {
		set, policy, rule string
		iterate           bool
	}
	var scopes []scope
	for _, sg := range g.tree.Simplified {
		for _, p := range sg.Policies {
			scopes = append(scopes, scope{set: sg.ID, policy: p.ID})
		}
	}
	var walk func(s *policyir.PolicySet, iterate bool)
	walk = func(s *policyir.PolicySet, iterate bool) {
		iterate = iterate || s.Iterate != nil
		for _, p := range s.Policies {
			for _, r := range p.Rules {
				scopes = append(scopes, scope{set: s.ID, policy: p.ID, rule: r.ID, iterate: iterate})
			}
		}
		for _, c := range s.Sets {
			walk(c, iterate)
		}
	}
	for _, s := range g.tree.Sets {
		walk(s, false)
	}
	var out []Rejection
	i := 0
	g.tree.EachPredicates(func(where string, p policyir.Predicates) {
		sc := scopes[i]
		i++
		out = append(out, g.predicateSource(p, sc.set, where, sc.iterate)...)
		g.customParams(p, sc.set, sc.policy, sc.rule)
	})
	return out
}

// customParams records a [Failure] of the policy policy of the set set for
// each parameter of the customPredicate of p, of the rule rule or of a
// simplified policy where rule is empty, that denies every row of the filter
// whatever the request holds ([substituter.param]): a parameter that is not
// JSON, a list or an object, and text whose first word is empty.
func (g *gen) customParams(p policyir.Predicates, set, policy, rule string) {
	if p.Custom == nil {
		return
	}
	of := ""
	if rule != "" {
		of = fmt.Sprintf(" of rule %s", rule)
	}
	for _, k := range slices.Sorted(maps.Keys(p.Custom.Params)) {
		var why string
		switch v, err := jsonvalue.Decode([]byte(p.Custom.Params[k])); x := v.(type) {
		case nil:
			if err != nil {
				why = "is not JSON"
			}
		case []jsonvalue.Value:
			why = "is a list"
		case *jsonvalue.Object:
			why = "is an object"
		case string:
			if word, _, _ := strings.Cut(x, " "); word == "" {
				why = "has an empty first word, which names no source"
			}
		}
		if why != "" {
			g.fail(Failure{Set: set, Policy: policy, Filter: true, Reason: fmt.Sprintf(
				"the customPredicate parameter %s%s %s, so the filter denies every row", k, of, why)})
		}
	}
}

// predicateSource checks the sources of the predicates p of a rule or a
// simplified policy of the set set, placed at where, inside an iterate or not,
// as [gen.predicateSources] describes.
func (g *gen) predicateSource(p policyir.Predicates, set, where string, iterate bool) []Rejection {
	var out []Rejection
	seen := map[string]bool{}
	check := func(name string, template bool) {
		if seen[name] {
			return
		}
		seen[name] = true
		fail := func(reason string) { g.fail(Failure{Set: set, PIP: name, Reason: reason, Filter: true}) }
		attr, ok := strings.CutPrefix(name, "subject.")
		switch {
		case name == "resourceType":
			return
		case !ok:
			if template {
				fail("a placeholder of a predicate reads the subject or resourceType, not " + name)
			}
			return
		case attr == "id" || attr == "name" || attr == "type" || attr == "roles" || attr == "scopes":
			return
		case attr == "permissions":
			if !slices.ContainsFunc(g.tree.PIPs, func(p *policyir.PIP) bool {
				return p.Type == policyir.PIPMapping && p.Isolated == ""
			}) {
				fail("the tenant declares no MAPPING PIP to give the permissions")
			}
			return
		case strings.HasPrefix(attr, "permissionScope."):
			if !iterate {
				fail("a permission scope key gives a value only inside an iterate")
			}
			return
		}
		decl, ok := g.tree.PIP(name)
		switch {
		case !ok:
			fail("not declared")
		case decl.Isolated != "":
			fail("isolated: " + decl.Isolated)
		case decl.Type == policyir.PIPMapping || decl.Type == policyir.PIPPermissionScope:
			fail(fmt.Sprintf("a predicate reads a %s PIP by its name, which gives no value", decl.Type))
		default:
			out = append(out, g.pipSourceOf(decl, set, where, false)...)
		}
	}
	for _, d := range slices.Sorted(maps.Keys(p.Text)) {
		_, _ = fillTemplate(p.Text[d], func(name string) (string, error) {
			check(name, true)
			return "", nil
		})
	}
	if p.Custom != nil {
		for _, k := range slices.Sorted(maps.Keys(p.Custom.Params)) {
			v, err := jsonvalue.Decode([]byte(p.Custom.Params[k]))
			if err != nil {
				continue
			}
			if s, ok := v.(string); ok {
				word, _, _ := strings.Cut(s, " ")
				check(word, false)
			}
		}
	}
	return out
}
