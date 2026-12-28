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
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// This file decides, from the declarations of a tenant alone, whether a
// source that the tenant reads can give a value on some request. Each reader
// of a source at request time has a declaration half, a function of the
// declarations that returns the state the source has on every request where
// they decide one: [declSource] for a PIP read by its name, [placeholderSource]
// for a placeholder of a filter predicate, [mappingKeySource] for the key of a
// mapping table, [claimPath] for the claim of a TOKEN PIP, [planCall] and
// [callURL] for the call of a GENERAL or FILTERED PIP, [bodySource] for a
// placeholder of its requestAttributes, and [scopeFault] for the permission
// scope. The reader calls its half on every request, and the load calls the
// same half at every place of the tree that reads the source: a condition's
// operand, a placeholder of a filter predicate, a parameter of a
// customPredicate, a placeholder of the requestAttributes or the url of a
// PIP, the key of a mapping table, and the permission scope of an iterate.
// The load names what the half decides: a state that fails the reader is a
// [Failure], and a claim, jsonPath, or resource path outside the subset
// package jsonpath reads is a [Rejection], since legacy reads a value there
// and the agent cannot.

// sourceFit is what the declarations of a tenant decide about the source a
// name reads.
type sourceFit struct {
	// src tells the source apart for [noValue].
	src nvSource
	// state is the state of the source on every request, "" where the
	// request decides it.
	state spectables.State
	// why says why state holds on every request.
	why policyir.Text
	// refused is set where a call whose requestAttributes read the source is
	// not made. A source that gives no value for another reason goes into the
	// call as null.
	refused bool
	// decl is the declaration of the PIP the name reads, nil for none.
	decl *policyir.PIP
}

// resolved is the value of the source where fit decides its state on every
// request, refused ([Resolved.refusedBy]) where fit.refused is set.
func (fit sourceFit) resolved() Resolved {
	v := Resolved{State: fit.state}
	if fit.refused {
		v.refusedBy = readRefusal{kind: refusedDeclaration, words: fit.why.String()}
	}
	return v
}

// declSource returns what the declarations decide about the PIP that a reader
// finds under name: ABSENT where the tenant declares none, ERROR for an
// isolated declaration ([policyir.PIP.Isolated]), ABSENT for a MAPPING PIP,
// which gives subject.permissions and no value under its own name, and ERROR
// for a PERMISSION_SCOPE PIP, which gives its grants to an iterate and a
// value only by a key. A HEADER, TOKEN, GENERAL, or FILTERED PIP leaves the
// state to the request; the faults of its own declaration are [claimPath]'s
// and [planCall]'s.
func declSource(name string, pips func(string) (*policyir.PIP, bool)) sourceFit {
	var decl *policyir.PIP
	if pips != nil {
		decl, _ = pips(name)
	}
	switch {
	case decl == nil:
		return sourceFit{src: nvUndeclared, state: spectables.StateAbsent, why: policyir.Textf("not declared")}
	case decl.Isolated != "":
		return sourceFit{src: nvUndeclared, state: spectables.StateError, why: policyir.Excerpt("isolated: " + decl.Isolated),
			refused: true, decl: decl}
	}
	switch decl.Type {
	case policyir.PIPHeader:
		return sourceFit{src: nvHeader, decl: decl}
	case policyir.PIPToken:
		return sourceFit{src: nvToken, decl: decl}
	case policyir.PIPGeneral, policyir.PIPFiltered, "":
		return sourceFit{src: nvRemote, decl: decl}
	case policyir.PIPMapping:
		return sourceFit{src: nvUndeclared, state: spectables.StateAbsent, decl: decl,
			why: policyir.Textf("a MAPPING PIP gives no value by its own name")}
	case policyir.PIPPermissionScope:
		return sourceFit{src: nvUndeclared, state: spectables.StateError, decl: decl,
			why: policyir.Textf("a PERMISSION_SCOPE PIP gives a value only by a key, as subject.permissionScope.<key>")}
	}
	return sourceFit{src: nvUndeclared, state: spectables.StateError, decl: decl,
		why: policyir.Textf("a PIP of type %s gives no value", decl.Type)}
}

// placeholderSource is the declaration half of [substituter.resolve]: what the
// declarations decide about the source that the placeholder expr of a filter
// predicate reads, and the kind its value renders as. iterate is set inside
// an iterate. A placeholder that reads neither the subject nor resourceType is
// ABSENT, and a permission scope key is SCOPE_OUTSIDE outside an iterate; any other name of
// the subject that is not one of its own attributes reads the PIP
// [declSource] finds.
func placeholderSource(expr string, iterate bool, pips func(string) (*policyir.PIP, bool)) (sourceFit, valueKind) {
	if expr == "resourceType" {
		return sourceFit{src: nvResourceType}, valScalar
	}
	name, ok := strings.CutPrefix(expr, "subject.")
	switch {
	case !ok:
		return sourceFit{src: nvUndeclared, state: spectables.StateAbsent,
			why: policyir.Textf("a placeholder of a predicate reads the subject or resourceType, not %s", expr)}, valScalar
	case name == "id" || name == "name" || name == "type":
		return sourceFit{src: nvSubjectScalar}, valScalar
	case name == "roles":
		return sourceFit{src: nvSubjectRoles}, valList
	case name == "scopes":
		return sourceFit{src: nvSubjectScopes}, valList
	case name == "permissions":
		return sourceFit{src: nvPermissions}, valUUID
	case strings.HasPrefix(name, "permissionScope.") && !iterate:
		return sourceFit{src: nvScopeKey, state: spectables.StateScopeOutside,
			why: policyir.Textf("a permission scope key gives a value only inside an iterate")}, valList
	case strings.HasPrefix(name, "permissionScope."):
		return sourceFit{src: nvScopeKey}, valList
	}
	fit := declSource(expr, pips)
	if fit.src == nvUndeclared {
		return fit, valScalar
	}
	return fit, valUUID
}

// mappingKeySource returns what the declarations alone determine about
// the attribute a mapping key names ([Module.mappingKeyValues]). A key
// that lacks the subject. prefix or names subject.permissions itself
// grants nothing, so read is false (mapping_self_key=EMPTY).
// A permission scope key is SCOPE_OUTSIDE because the agent reads
// mappings outside any pass of an iterate. The request determines the
// state of a built-in subject attribute. Any other name reads the PIP
// [declSource] finds, and a GENERAL or FILTERED PIP there is ERROR and
// refused, since a key reads no PIP the agent calls.
func mappingKeySource(key string, pips func(string) (*policyir.PIP, bool)) (fit sourceFit, read bool) {
	name, ok := strings.CutPrefix(key, "subject.")
	if !ok || name == "permissions" || strings.HasPrefix(name, "permissions.") {
		return sourceFit{}, false
	}
	if o, ok := policyir.SubjectOperand(key).(policyir.Subject); ok {
		if o.Key != "" {
			return sourceFit{src: nvScopeKey, state: spectables.StateScopeOutside,
				why: policyir.Textf("a permission scope key has no value outside an iterate")}, true
		}
		return sourceFit{src: nvSubjectOther}, true
	}
	fit = declSource(key, pips)
	if fit.src == nvRemote {
		fit.state, fit.refused = spectables.StateError, true
		fit.why = policyir.Textf("a key of a mapping table reads no %s PIP", typeOf(fit.decl))
	}
	return fit, true
}

// typeOf is the type of the PIP decl as the export names it, GENERAL where
// the export leaves it out.
func typeOf(decl *policyir.PIP) policyir.PIPType {
	if decl.Type == "" {
		return policyir.PIPGeneral
	}
	return decl.Type
}

// readSite is a place of the tree that reads a source: the set a failure of
// the source goes under, where a rejection is placed, whether only
// check/filter reads it ([Failure.Filter]), and whether it puts the value
// into the body of a call. A value the agent does not have goes into a body
// as null and the call is made, so a body site lists only the values that keep
// the call from being made ([gen.readMappings]).
type readSite struct {
	predicate predicateID
	set       string
	where     policyir.Text
	filter    bool
	body      bool
}

// conditionSite is the site of the condition the generator translates.
func (g *gen) conditionSite() readSite {
	return readSite{set: g.where.set, where: g.whereText()}
}

// failAt records a failure of the source named pip at s.
func (g *gen) failAt(s readSite, pip string, why policyir.Text) {
	g.fail(Failure{Set: policyir.Clip(s.set), PIP: policyir.Clip(pip), Reason: why, Filter: s.filter})
}

// readOperand checks the PIP named name that a reference of the condition
// the generator translates reads. Where the tenant does not declare the PIP,
// declares it isolated, or [declSource] gives ERROR for it, the condition
// reads a failed value, and declared is false. A TOKEN, GENERAL, or FILTERED PIP goes
// through [gen.pipSource]. fit is what [declSource] gives.
func (g *gen) readOperand(name string) (fit sourceFit, declared bool, rej []Rejection) {
	fit = declSource(name, g.tree.PIP)
	g.checkDefault(g.conditionSite(), fit.decl)
	if fit.state == spectables.StateError || fit.state != "" && fit.decl == nil {
		g.failAt(g.conditionSite(), name, fit.why)
		return fit, false, nil
	}
	if fit.src == nvToken || fit.src == nvRemote {
		rej = g.pipSource(fit.decl, g.where.set, g.whereText())
	}
	return fit, true, rej
}

// pipSource checks decl, the declaration of a TOKEN, GENERAL, or FILTERED
// PIP that a condition of the set set reads, and what its requestAttributes
// read, as [gen.fitPIP] describes. Its failures go under set, and its
// rejections are placed at where.
func (g *gen) pipSource(decl *policyir.PIP, set string, where policyir.Text) []Rejection {
	return g.pipSourceOf(decl, readSite{set: set, where: where}, true)
}

// pipSourceOf is [gen.pipSource] for a request that carries a resource or
// not, at the site s. A filter request carries none, so a predicate passes
// resource false: the agent and legacy both send null for a resource path of
// requestAttributes, inside the subset or not. Of a declaration outside the
// subset it returns one rejection, which names every part outside it, and,
// where its requestAttributes read ${subject.permissions}, the rejection of
// the mapping keys ([gen.readMappings]). A GENERAL or FILTERED PIP read at a
// filter's site joins the PIPs whose placeholders the module resolves.
//
// It checks each declaration once for each value of resource, however many
// places read it, and each rejection it returns holds at most
// [policyir.MaxText] bytes.
func (g *gen) pipSourceOf(decl *policyir.PIP, s readSite, resource bool) []Rejection {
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
		g.fail(Failure{Set: policyir.Clip(s.set), PIP: f.PIP, Reason: f.Reason, Filter: s.filter, Default: f.Default})
	}
	if s.filter && decl.Type != policyir.PIPToken {
		if g.predicateCalls == nil {
			g.predicateCalls = map[predicateID][]*policyir.PIP{}
		}
		g.predicateCalls[s.predicate] = append(g.predicateCalls[s.predicate], decl)
		if !slices.Contains(g.filterPIPs, decl) {
			g.filterPIPs = append(g.filterPIPs, decl)
		}
	}
	var out []Rejection
	if fit.permissions {
		body := s
		body.body = true
		out = g.readMappings(body)
	}
	if fit.refused != (policyir.Text{}) {
		out = append(out, Rejection{Where: s.where, Form: policyir.FormJSONPath, Text: fit.refused})
	}
	return out
}

type pipFitKey struct {
	decl     *policyir.PIP
	resource bool
}

// pipFit is what [gen.fitPIP] finds in a PIP declaration.
type pipFit struct {
	// refused joins the parts outside the subset package jsonpath reads by
	// "; ".
	refused policyir.Text
	// fails lists the failures of the PIP itself and of a PIP its
	// requestAttributes read that is isolated or whose defaultValue a limit
	// refuses. Any other PIP they read that has no value goes into the body as
	// null, so it fails nothing.
	fails []Failure
	// inBody is the part of fails that keeps a call whose requestAttributes
	// read the source from being made, which a place that reads them lists.
	// Only fitMappings sets it.
	inBody []Failure
	// permissions is set where its requestAttributes read
	// ${subject.permissions}.
	permissions bool
}

// fitPIP checks decl, a TOKEN, GENERAL, or FILTERED PIP, for
// [gen.pipSourceOf]. A TOKEN PIP fails where [claimPath] gives no path, and
// is refused where it gives an error. A GENERAL or FILTERED PIP fails where
// [planCall] refuses every call or [callURL] refuses the url whatever the
// subject's id, and is refused for a jsonPath outside the subset
// ([compileReplyPath]). The placeholders of its requestAttributes are checked only
// where a call sends them ([callPlan].body), through [bodySource], the half
// [placeholderValue] reads them by: a resource path outside the subset is
// refused where the request carries a resource, a TOKEN claim outside the
// subset is refused, and a source that gives no value fails nothing, since it
// goes in as null and the call is made. A placeholder [bodySource] refuses is a
// failure, since no request makes the call: of the isolated PIP it names, and
// of decl where it names a PIP of a type that requestAttributes do not read.
// So is a defaultValue over a limit: a request that needs it makes no call.
func (g *gen) fitPIP(decl *policyir.PIP, resource bool) pipFit {
	var out pipFit
	var refused []policyir.Text
	fail := func(name string, reason policyir.Text) {
		out.fails = append(out.fails, Failure{PIP: policyir.Clip(name), Reason: reason})
	}
	if decl.Type == policyir.PIPToken {
		switch path, err := claimPath(decl); {
		case err != nil:
			refused = append(refused, policyir.Excerpt(err.Error()))
		case path == nil:
			fail(decl.Name, policyir.Textf("the claim is blank"))
		}
		out.refused = policyir.Join("; ", refused...)
		return out
	}
	plan := g.plan(decl)
	if plan.replyErr != nil {
		refused = append(refused, policyir.Excerpt(plan.replyErr.Error()))
	}
	switch {
	case plan.refused != "":
		fail(decl.Name, policyir.Excerpt(plan.refused))
	case plan.urlErr != nil:
		fail(decl.Name, policyir.Excerpt(plan.urlErr.Error()))
	}
	seen := map[string]bool{}
	for _, a := range plan.body {
		mapAttrPlaceholders(a.value, func(expr string) jsonvalue.Value {
			if seen[expr] {
				return nil
			}
			seen[expr] = true
			ph := plan.sources[expr]
			if src := g.locals[ph.fit.decl]; src.failsWithoutLookup() {
				out.fails = append(out.fails,
					Failure{PIP: policyir.Clip(ph.fit.decl.Name), Reason: src.fault(), Default: true})
			}
			switch {
			case !ph.fit.refused:
			case ph.fit.decl.Isolated != "":
				fail(ph.fit.decl.Name, ph.fit.why)
			default:
				fail(decl.Name, policyir.Textf("${%s} in requestAttributes: %s", expr, ph.fit.why))
			}
			switch {
			case ph.kind == bodySubject:
				out.permissions = out.permissions || expr == pipNamePermissions
			case ph.kind == bodyResource && !resource:
			case ph.kind == bodyResource && ph.err != nil:
				refused = append(refused,
					policyir.Textf("requestAttributes %s of PIP %s: ${%s}: %s", policyir.Quote(a.key), decl.Name, expr, ph.err))
			case ph.err != nil:
				refused = append(refused, policyir.Excerpt(ph.err.Error()))
			}
			return nil
		})
	}
	out.refused = policyir.Join("; ", refused...)
	return out
}

// anyURLValue returns a value that the placeholder expr of a url may put in
// on some request, as [callURL] gets it from [urlID]: the subject's id, read
// from a token that holds the claim sub, whatever PIP the tenant declares
// under that name. [callURL] asks it only for ${subject.id}.
func anyURLValue(expr string) jsonvalue.Value {
	req := &Request{}
	claims := jsonvalue.NewObject()
	claims.Set("sub", "v")
	SubjectOf(claims, false, SubjectRules{}).Apply(req)
	return urlID(req)
}

// readMappings checks the tenant's MAPPING PIPs for a place s that reads
// subject.permissions: the declarations, whose failures are those of
// [mappingDeclFaults], and the keys of their tables, as [mappingKeySource] and
// [claimPath] decide. A key whose state makes subject.permissions fail on every request
// ([mappingErrorStates]) is a failure of the MAPPING PIP whose table holds
// it. A refused default is a fault of the same key, though a request can
// still supply its value. A place that reads requestAttributes lists only the
// faults that keep the call from being made ([pipFit].inBody), since other
// permissions without a value go into the body as null. A TOKEN claim outside
// the subset is a rejection that names that PIP. The tables are checked once,
// whatever the number of places.
//
// A fault of a key is one failure per MAPPING PIP whose table holds the key.
// The failures are listed once, under the set of the first place that reads
// them; a place in another set adds one failure of subject.permissions that
// names their count and that set, so the failures grow with the sets and the
// keys, not with their product. Where they are listed does not decide who
// reads them: they are failures of check/resource as soon as any place of
// check/resource reads subject.permissions, in whatever set.
func (g *gen) readMappings(s readSite) []Rejection {
	if g.mapFit == nil {
		g.mapFit = g.fitMappings()
	}
	fails, listed := g.mapFit.fails, &g.mapListed
	if s.body {
		fails, listed = g.mapFit.inBody, &g.mapListedByBody
	}
	if len(fails) > 0 {
		switch {
		case listed.detail == nil:
			listed.set = s.set
			for _, f := range fails {
				listed.detail = append(listed.detail, g.fail(Failure{Set: policyir.Clip(s.set), PIP: f.PIP,
					Reason: f.Reason, Filter: s.filter, Default: f.Default}))
			}
		case listed.set != s.set:
			unit := "faults"
			if len(fails) == 1 {
				unit = "fault"
			}
			g.fail(Failure{Set: policyir.Clip(s.set), PIP: policyir.Clip(pipNamePermissions),
				Reason: policyir.Textf("%d %s of its MAPPING PIPs, listed under set %s",
					len(fails), unit, policyir.Quote(listed.set)),
				Filter:  s.filter,
				Default: !slices.ContainsFunc(fails, func(f Failure) bool { return !f.Default })})
		}
		if !s.filter {
			for _, i := range listed.detail {
				g.failures[i].Filter = false
				g.note(g.failures[i])
			}
		}
	}
	if g.mapFit.refused == (policyir.Text{}) {
		return nil
	}
	return []Rejection{{Where: s.where, Form: policyir.FormJSONPath, Text: g.mapFit.refused}}
}

// fitMappings checks the tenant's MAPPING PIPs for [gen.readMappings].
func (g *gen) fitMappings() *pipFit {
	out := &pipFit{}
	var refused []policyir.Text
	var faults []mappingFault
	ix := g.mappingIndex()
	for i, attr := range ix.attrs {
		fit, read := mappingKeySource(attr, g.tree.PIP)
		if !read {
			continue
		}
		fail := func(why policyir.Text, limited bool) {
			for _, owner := range ix.owners[i] {
				faults = append(faults, mappingFault{owner: owner, attr: attr, why: why, limited: limited, inBody: limited || fit.refused})
			}
		}
		if fit.state != "" {
			if mappingErrorStates[fit.state] {
				fail(fit.why, false)
			}
			continue
		}
		if fit.src == nvToken {
			switch path, err := claimPath(fit.decl); {
			case err != nil:
				refused = append(refused, policyir.Excerpt(err.Error()))
				continue
			case path == nil:
				fail(policyir.Textf("the claim is blank"), false)
				continue
			}
		}
		if src := g.locals[fit.decl]; src.failsWithoutLookup() {
			fail(src.fault(), true)
		}
	}
	out.fails = mappingDeclFaults(g.tree.PIPs)
	out.inBody = slices.Clone(out.fails)
	for i, f := range mappingFailures(faults) {
		out.fails = append(out.fails, f)
		if faults[i].inBody {
			out.inBody = append(out.inBody, f)
		}
	}
	out.refused = policyir.Join("; ", refused...)
	return out
}

// mappingFault is a fault of the key attr of the table of the MAPPING PIP
// owner, for why.
type mappingFault struct {
	owner, attr string
	why         policyir.Text
	// limited is set where a limit refuses the value of the key, and inBody
	// where a call whose requestAttributes read the permissions is not made.
	limited, inBody bool
}

// mappingListing is the faults of the tenant's MAPPING PIPs that the places of
// one kind have listed: their indices in failures, and the set they are listed under.
type mappingListing struct {
	detail []int
	set    string
}

// mappingFailures returns the failure of each of faults, one per pair of a
// MAPPING PIP and a key, in order. A name the cut of [policyir.Clip] shortens
// carries a hash of the whole name ([distinctName]): 8 hex digits, and more
// for the faults whose failures would otherwise read the same, until each
// pair reads apart. [gen.fail] merges failures by their text, so two pairs
// that read the same would be listed as one.
func mappingFailures(faults []mappingFault) []Failure {
	digits := make([]int, len(faults))
	for i := range digits {
		digits[i] = 8
	}
	for {
		out := make([]Failure, len(faults))
		same := map[Failure][]int{}
		for i, f := range faults {
			out[i] = Failure{PIP: distinctName(f.owner, digits[i]),
				Reason:  policyir.Textf("the key %s of its table: %s", distinctName(f.attr, digits[i]), f.why),
				Default: f.limited}
			same[out[i]] = append(same[out[i]], i)
		}
		longer := false
		for _, is := range same {
			for _, i := range is {
				if len(is) > 1 && digits[i] < 2*sha256.Size {
					digits[i], longer = 2*digits[i], true
				}
			}
		}
		if !longer {
			return out
		}
	}
}

// distinctName returns s cut as [policyir.Clip] cuts it and, where the cut
// leaves part of s out, the first digits hex digits of the SHA-256 of s
// after it, so that two names the cut makes equal read apart.
func distinctName(s string, digits int) policyir.Text {
	if !policyir.Clips(s) {
		return policyir.Clip(s)
	}
	sum := sha256.Sum256([]byte(s))
	return policyir.Textf("%s (sha256 %s)", s, hex.EncodeToString(sum[:])[:digits])
}

// mappingIndex returns the index of the tenant's mapping tables, built once
// for the load and the module.
func (g *gen) mappingIndex() *mappingIndex {
	if g.mapIx == nil {
		g.mapIx = newMappingIndex(mappingPIPs(g.tree.PIPs))
	}
	return g.mapIx
}

// readScope checks the permission scope that the iterate of the set set
// reads: where [scopeFault] gives a reason, it is a failure of
// subject.permissionScope under set. The failure is no part of the condition
// the generator translates: a copy of the tree for subject allowed holds the
// iterates of every resource type, and [Project] names the scope in the reason
// of a denial only where an iterate may apply to the request.
func (g *gen) readScope(set string) {
	if why, _ := scopeFault(scopePIPOf(g.tree.PIPs)); why != "" {
		g.record(Failure{Set: policyir.Clip(set), PIP: policyir.Clip(ScopePIP), Reason: policyir.Excerpt(why)})
	}
}

// predicateSources checks the sources that the filter predicates of the tree
// read, by a placeholder of a template or by the first word of a parameter of
// a customPredicate, as [substituter] reads them ([gen.readPlaceholder]), and
// each parameter of a customPredicate as [policyir.NewParam] reads it: a parameter
// that fails the filter wherever its rule is reached is a [Failure] of the
// policy, which names the rule and the parameter. Its failures go under the
// innermost set of the predicate, a simplified group's for a simplified
// policy, and its rejections are placed where
// [policyir.Tree.EachPredicates] places the predicate.
func (g *gen) predicateSources() []Rejection {
	var out []Rejection
	g.tree.EachPredicates(func(at policyir.PredicateSite, p policyir.Predicates) {
		s := readSite{set: at.Set, where: at.Where(), filter: true, predicate: predicateID{at.Set, at.Policy, at.Rule}}
		seen := map[string]bool{}
		read := func(name string) {
			if !seen[name] {
				seen[name] = true
				out = append(out, g.readPlaceholder(name, s, at.Iterate)...)
			}
		}
		for _, d := range slices.Sorted(maps.Keys(p.Text)) {
			for _, x := range p.Text[d].Parts() {
				if x.Placeholder != "" {
					read(x.Placeholder)
				}
			}
		}
		if p.Custom == nil {
			return
		}
		var of policyir.Text
		if at.Rule != "" {
			of = policyir.Textf(" of rule %s", at.Rule)
		}
		for _, k := range slices.Sorted(maps.Keys(p.Custom.Params)) {
			x := p.Custom.Params[k]
			switch {
			case x.Fault() != "":
				g.fail(Failure{Set: policyir.Clip(at.Set), Policy: policyir.Clip(at.Policy), Filter: true,
					Reason: policyir.Textf("the customPredicate parameter %s%s %s", k, of, x.Fault())})
			case x.Placeholder() != "":
				read(x.Placeholder())
			}
		}
	})
	return out
}

// readPlaceholder checks the source the placeholder name of a filter
// predicate reads at s, inside an iterate where iterate is set, as
// [placeholderSource] decides: a state that fails the filter ([noValue]) is
// a failure of the source, subject.permissions reads the mapping tables
// ([gen.readMappings]), and a TOKEN, GENERAL, or FILTERED PIP goes through
// [gen.pipSourceOf].
func (g *gen) readPlaceholder(name string, s readSite, iterate bool) []Rejection {
	fit, _ := placeholderSource(name, iterate, g.tree.PIP)
	g.checkDefault(s, fit.decl)
	switch {
	case fit.state != "":
		if noValue(fit.src, fit.state, inFilter) == formFail {
			g.failAt(s, name, fit.why)
		}
	case fit.src == nvPermissions:
		return g.readMappings(s)
	case fit.src == nvToken || fit.src == nvRemote:
		return g.pipSourceOf(fit.decl, s, false)
	}
	return nil
}
