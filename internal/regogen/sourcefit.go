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
func (g *gen) pipSource(decl *policyir.PIP, set string, where policyir.Text) []Rejection {
	return g.pipSourceOf(decl, set, where, true)
}

// pipSourceOf is [gen.pipSource] for a request that carries a resource or
// not. A filter request carries none, so a predicate passes resource false:
// the agent and legacy both send null for a resource path of
// requestAttributes, inside the subset or not. Of a declaration outside the
// subset it returns one rejection, which names every part outside it.
//
// It checks each declaration once for each value of resource, however many
// conditions read it, and each of those conditions gets a rejection of at
// most [policyir.MaxText] bytes.
func (g *gen) pipSourceOf(decl *policyir.PIP, set string, where policyir.Text, resource bool) []Rejection {
	key := pipFitKey{decl: decl, resource: resource}
	fit, ok := g.pipFits[key]
	if !ok {
		fit = g.fitPIP(decl, resource)
		if g.pipFits == nil {
			g.pipFits = map[pipFitKey]pipFit{}
		}
		g.pipFits[key] = fit
	}
	for _, f := range fit.fails {
		f.Set = policyir.Clip(set)
		g.fail(f)
	}
	if fit.refused == "" {
		return nil
	}
	return []Rejection{{Where: where, Form: policyir.FormJSONPath, Text: fit.refused}}
}

type pipFitKey struct {
	decl     *policyir.PIP
	resource bool
}

// pipFit is what [gen.fitPIP] finds in a PIP declaration: the parts outside
// the subset package jsonpath reads, joined by "; ", and the failures of the
// PIP and of the TOKEN PIPs its requestAttributes read, with no Set.
type pipFit struct {
	refused policyir.Text
	fails   []Failure
}

// fitPIP checks decl for [gen.pipSourceOf].
func (g *gen) fitPIP(decl *policyir.PIP, resource bool) pipFit {
	var out pipFit
	var refused []policyir.Text
	reject := func(t policyir.Text) { refused = append(refused, t) }
	fail := func(name string, reason policyir.Text) {
		out.fails = append(out.fails, Failure{PIP: policyir.Clip(name), Reason: reason, Filter: !resource})
	}
	token := func(decl *policyir.PIP) {
		switch p, err := claimPath(decl); {
		case err != nil:
			reject(policyir.Excerpt(err.Error()))
		case p == nil:
			fail(decl.Name, "the claim is blank")
		}
	}
	switch decl.Type {
	case policyir.PIPToken:
		token(decl)
		out.refused = policyir.Join("; ", refused...)
		return out
	case policyir.PIPGeneral, policyir.PIPFiltered, "":
	default:
		return out
	}
	if _, err := pipPath(decl); err != nil {
		reject(policyir.Excerpt(err.Error()))
	}
	switch {
	case decl.URL == "":
	case urlResourceRE.MatchString(decl.URL):
		fail(decl.Name, "the url reads the resource, which a call never puts in")
	default:
		// only ${subject.id} gets a value, of unreserved characters that
		// complete no escape, so a url that fails on one value fails on
		// every value
		if _, err := callURL(decl.URL, g.urlValue); err != nil {
			fail(decl.Name, policyir.Excerpt(err.Error()))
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
					reject(policyir.Textf("requestAttributes %s of PIP %s: ${%s}: %s", policyir.Quote(k), decl.Name, expr, err))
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
	out.refused = policyir.Join("; ", refused...)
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
	var out []Rejection
	g.tree.EachPredicates(func(at policyir.PredicateSite, p policyir.Predicates) {
		out = append(out, g.predicateSource(p, at)...)
		g.customParams(p, at.Set, at.Policy, at.Rule)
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
	var of policyir.Text
	if rule != "" {
		of = policyir.Textf(" of rule %s", rule)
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
			g.fail(Failure{Set: policyir.Clip(set), Policy: policyir.Clip(policy), Filter: true, Reason: policyir.Textf(
				"the customPredicate parameter %s%s %s, so the filter denies every row", k, of, why)})
		}
	}
}

// predicateSource checks the sources of the predicates p of the rule or the
// simplified policy at, as [gen.predicateSources] describes.
func (g *gen) predicateSource(p policyir.Predicates, at policyir.PredicateSite) []Rejection {
	set := at.Set
	var out []Rejection
	seen := map[string]bool{}
	check := func(name string, template bool) {
		if seen[name] {
			return
		}
		seen[name] = true
		fail := func(reason policyir.Text) {
			g.fail(Failure{Set: policyir.Clip(set), PIP: policyir.Clip(name), Reason: reason, Filter: true})
		}
		attr, ok := strings.CutPrefix(name, "subject.")
		switch {
		case name == "resourceType":
			return
		case !ok:
			if template {
				fail(policyir.Textf("a placeholder of a predicate reads the subject or resourceType, not %s", name))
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
			if !at.Iterate {
				fail("a permission scope key gives a value only inside an iterate")
			}
			return
		}
		decl, ok := g.tree.PIP(name)
		switch {
		case !ok:
			fail("not declared")
		case decl.Isolated != "":
			fail(policyir.Excerpt("isolated: " + decl.Isolated))
		case decl.Type == policyir.PIPMapping || decl.Type == policyir.PIPPermissionScope:
			fail(policyir.Textf("a predicate reads a %s PIP by its name, which gives no value", decl.Type))
		default:
			out = append(out, g.pipSourceOf(decl, set, at.Where(), false)...)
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
