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
// set set reads, and the TOKEN PIPs that its url and its requestAttributes
// put into its request.
//
// A part that fails the PIP on every request that reaches its call is a
// [Failure] of that PIP under set: a blank claim, which [tokenPIP]
// reads as ERROR, and a url that [pipCall] never calls, because it reads the
// resource, puts a placeholder before its path, or keeps a text that a url
// refuses, such as the placeholder of another source. A jsonPath, a claim,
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
			g.fail(Failure{Set: set, PIP: decl.Name, Reason: "the claim is blank"})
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
	if urlResourceRE.MatchString(decl.URL) {
		g.fail(Failure{Set: set, PIP: decl.Name, Reason: "the url reads the resource, which a call never puts in"})
	}
	path := urlPathStart(decl.URL)
	var exprs []string
	// the url with a value in place of each placeholder pipCall fills
	literal := placeholderRE.ReplaceAllStringFunc(decl.URL, func(m string) string {
		// ${resourceType} stays as written in a url (placeholderValue)
		expr := m[2 : len(m)-1]
		if expr != "resourceType" && (strings.HasPrefix(expr, "subject.") || strings.HasPrefix(expr, "resource")) {
			return "v"
		}
		return m
	})
	if decl.URL != "" && (strings.ContainsAny(literal, urlRefused) || strings.Count(literal, "#") > 1) {
		g.fail(Failure{Set: set, PIP: decl.Name, Reason: "the url keeps a text a url refuses, such as " +
			"a placeholder of another source"})
	}
	for _, loc := range placeholderRE.FindAllStringSubmatchIndex(decl.URL, -1) {
		expr := decl.URL[loc[2]:loc[3]]
		if strings.HasPrefix(expr, "subject.") || strings.HasPrefix(expr, "resource") {
			switch {
			case loc[0] < path && !strings.Contains(decl.URL, "://"):
				g.fail(Failure{Set: set, PIP: decl.Name,
					Reason: fmt.Sprintf("the url has no scheme and host, so no value is put in, ${%s} included", expr)})
			case loc[0] < path:
				g.fail(Failure{Set: set, PIP: decl.Name,
					Reason: fmt.Sprintf("the placeholder ${%s} is in the host of the url, where no value is put", expr)})
			}
			exprs = append(exprs, expr)
		}
	}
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
		if p, ok := g.tree.PIP(expr); ok && p.Type == policyir.PIPToken && !seen[expr] {
			seen[expr] = true
			token(p)
		}
	}
	return out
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
		set     string
		iterate bool
	}
	var scopes []scope
	for _, sg := range g.tree.Simplified {
		for range sg.Policies {
			scopes = append(scopes, scope{set: sg.ID})
		}
	}
	var walk func(s *policyir.PolicySet, iterate bool)
	walk = func(s *policyir.PolicySet, iterate bool) {
		iterate = iterate || s.Iterate != nil
		for _, p := range s.Policies {
			for range p.Rules {
				scopes = append(scopes, scope{set: s.ID, iterate: iterate})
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
	})
	return out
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
		fail := func(reason string) { g.fail(Failure{Set: set, PIP: name, Reason: reason}) }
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
