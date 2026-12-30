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
	"slices"

	"authz-agent/internal/policyir"
)

// The filter returns the rows that a check of each row would allow, where a
// rule's predicate stands for its condition on the row. A node is described by
// two sets of rows, each a guarantee: a, rows it allows for certain, and n, rows
// it does not deny for certain. n holds every row but those of the denied set D
// of ADR-0099 R2, and an algorithm combines the pairs of its children:
//
//	DENY_OVERRIDES      a = ∪a ∩ ∩n  n = ∩n
//	PERMIT_OVERRIDES    a = ∪a       n = ∩n ∪ ∪a
//	DENY_UNLESS_PERMIT  a = ∪a       n = ∪a
//	PERMIT_UNLESS_DENY  a = ∩n       n = ∩n
//
// Both operations are monotone: a set that holds fewer rows than it could,
// because the agent cannot name or write them, only shrinks the answer, so the
// filter never returns a row the check would deny. A denial the agent cannot
// name is n without rows. The only negation is that of the predicate of a DENY
// rule.
//
// The answer is a of the root, the union of the top-level nodes' a: empty is
// DENY, all rows ALLOW, anything else USE_FILTER_CONDITION with its text, or
// DENY where a dialect that a rule declares would have none.
// Where the condition of a rule that applies is unknown on some row because a
// value it reads failed, the check denies that resource whole, whatever the
// algorithms give: a veto. The vetoes are collected by a walk of their own
// over every node whose target is not false, the way check/resource denies a
// resource whose applicable rule's condition failed, so neither the
// algorithms nor the order of the nodes decides which of them apply. The
// agent writes no text derived from a condition or a target (ADR-0099 R14),
// so a veto that denies any row ([rowsVal]) makes the answer DENY; one that
// the subject part leaves without rows denies nothing.

// rowKind is what a set of rows is.
type rowKind int

const (
	rowsNone rowKind = iota
	rowsAll          // every row
	rowsSome         // the rows of any of groups
)

// rows is a set of rows. groups are the predicates of rowsSome, joined by OR,
// each rendered as one group of the answer.
type rows struct {
	kind   rowKind
	groups []*fexpr
	// allowed marks the rows a node does not deny because it allows them. An AND
	// writes them before the negations of its siblings.
	allowed bool
	// lacks holds, by the index of [outputs], a DENY rule for a dialect in which
	// the rows have no text, nil for none. The rows get a text there once the
	// DENY rules without a predicate in the dialect, the held one among them,
	// have one.
	lacks lackingRules
}

// lackingRules holds, by the index of [outputs], a DENY rule that has no
// predicate in the dialect.
type lackingRules [len(outputs)]*fnode

// obstacles gathers the lacks of an intersection from its operands without a
// text. The intersection has a text only where every operand does, so one
// operand that no predicate of a DENY rule would give a text leaves the
// dialect without a rule.
type obstacles struct {
	first lackingRules
	// other marks the dialects with such an operand.
	other [len(outputs)]bool
}

// add counts an operand without a text in the dialect at index i, whose lacks
// hold r there.
func (o *obstacles) add(i int, r *fnode) {
	switch {
	case r == nil:
		o.other[i], o.first[i] = true, nil
	case o.first[i] == nil && !o.other[i]:
		o.first[i] = r
	}
}

// canWrite reports whether x has a text in d or needs none.
func (x rows) canWrite(d policyir.Dialect) bool {
	return x.kind == rowsAll || slices.ContainsFunc(x.groups, func(g *fexpr) bool { return g.canWrite(d) })
}

// orLacks sets the lacks of x, the union of xs: a text of one of them is a
// text of x, so one rule is enough.
func (x rows) orLacks(xs ...rows) rows {
	x.lacks = lackingRules{}
	for i, d := range outputs {
		if x.canWrite(d) {
			continue
		}
		for _, y := range xs {
			if x.lacks[i] == nil {
				x.lacks[i] = y.lacks[i]
			}
		}
	}
	return x
}

// andLacks sets the lacks of x, the intersection of xs, as [obstacles] gives
// them.
func (x rows) andLacks(xs ...rows) rows {
	var o obstacles
	for i, d := range outputs {
		for _, y := range xs {
			if !y.canWrite(d) {
				o.add(i, y.lacks[i])
			}
		}
	}
	x.lacks = o.first
	return x
}

// pair is what a node guarantees on the rows: a, those it allows, and n, those
// it does not deny. The zero pair guarantees nothing: a node that denies rows
// the filter cannot name.
type pair struct{ a, n rows }

var (
	none          = rows{}
	allRows       = rows{kind: rowsAll}
	notApplicable = pair{n: allRows}
)

// errDenyAll ends the evaluation: the whole filter is DENY, as where a
// predicate's placeholder reads a source that failed. [filterEval.policy]
// does not pass it on at or below a target that is unknown, where a rule
// whose predicate it cannot write gets the rows of ADR-0099 R9 instead.
var errDenyAll = errors.New("filter: deny all")

// failedSource is the errDenyAll of a predicate whose placeholder, which it
// holds, reads a source that failed.
type failedSource string

func (e failedSource) Error() string { return "PIP resolution failed: " + string(e) }

func (failedSource) Is(target error) bool { return target == errDenyAll }

// uncalledSource is the errDenyAll of a predicate whose placeholder, which it
// holds, reads a PIP in [stateUncalled].
type uncalledSource string

func (e uncalledSource) Error() string {
	return "${" + string(e) + "} reads a PIP that depends on the resource, which check/filter does not have"
}

func (uncalledSource) Is(target error) bool { return target == errDenyAll }

// unionRows is the union of xs, without the repeats of a group. Its cost
// follows the groups of xs.
func unionRows(xs ...rows) rows {
	var gs []*fexpr
	for _, x := range xs {
		if x.kind == rowsAll {
			return allRows
		}
		gs = append(gs, x.groups...)
	}
	if len(gs) == 0 {
		return none.orLacks(xs...)
	}
	return rows{kind: rowsSome, groups: distinct(gs)}.orLacks(xs...)
}

// intersectRows is the intersection of xs, as one AND. Its cost follows the
// groups of xs.
func intersectRows(xs ...rows) rows {
	var first, parts []*fexpr
	last := allRows
	for _, x := range xs {
		switch {
		case x.kind == rowsNone:
			return none.andLacks(xs...)
		case x.kind == rowsAll:
			continue
		case x.allowed:
			first = append(first, groupOf(x.groups))
		default:
			parts = append(parts, groupOf(x.groups))
		}
		last = x
	}
	if parts = append(first, parts...); len(parts) < 2 {
		return last
	}
	return rows{kind: rowsSome, groups: []*fexpr{andOf(parts)}, allowed: len(first) > 0}.andLacks(xs...)
}

// filterEval holds what one evaluation of the filter reads.
type filterEval struct {
	m   *Module
	req *Request
	st  *Statuses
	// vetoAll is set where a failed condition denies some row.
	vetoAll bool
	// unknown is the greatest [Unknown] of the targets and the conditions read
	// so far.
	unknown Unknown
	// approx is [Options.FirstApproximation]: a child that denies rows the
	// filter can name counts as denying every row ([filterEval.combine]).
	approx bool
	sub    *substituter
	// belowUnknown is set while a node whose target is unknown is evaluated.
	belowUnknown bool
	// declared marks, by the index of [outputs], the dialects in which a rule
	// that counts has a predicate (ADR-0099 R5). An ALLOW or a DENY rule of a
	// set counts where it gives the rows of its predicate and no target above
	// it is unknown, also where a combining algorithm then leaves its rows
	// without effect. A simplified policy needs no mark: its rows are part of
	// the answer in every dialect of its predicate.
	declared [len(outputs)]bool
	// once holds the pair of each node marked [fnode.passFree], from the
	// first pass that evaluated it. Later passes reuse the pair.
	once map[*fnode]pair
	// vetoed holds the nodes marked passFree whose vetoes have been
	// collected. Later passes skip them.
	vetoed map[*fnode]bool
	// kidsVetoed holds the nodes whose children have had their vetoes collected
	// in some pass, after which a pass visits only their passKids.
	kidsVetoed map[*fnode]bool
	// passFreeRules holds, for each policy evaluated in a pass, what its
	// rules marked [fnode.passFree] give, which the other passes reuse.
	passFreeRules map[*fnode]ruleRows
	// fixedKids holds, for each set evaluated in a pass, what
	// [filterEval.passFreeKids] returns.
	fixedKids map[*fnode]pair
}

// tri is a three-valued status: true, false, or unknown. veto, of a
// condition, is the rows where a failed source leaves it unknown; v is then
// 1 where the condition is true on every other row, 0 where it is true on
// none, and -1 otherwise. unknown is the rows where the condition is unknown
// whatever the leaves over the resource give on the row, because another leaf
// is unknown on the request: an ALLOW rule then allows no row, and a DENY rule
// denies them. Either is [rowsFalse] where it holds no row.
type tri struct {
	v       int8 // 1 true, 0 false, -1 unknown
	veto    rowsF
	unknown rowsF
}

func (e *filterEval) status(s status, pass int) tri {
	if s.key == "" {
		if s.konst {
			return tri{v: 1}
		}
		return tri{}
	}
	switch {
	case e.inT(s.key, pass):
		return tri{v: 1}
	case !s.three || !e.inNF(s.key, pass):
		return tri{}
	}
	return tri{v: -1}
}

// target is the status of the target s, whose unknown value it notes in
// e.unknown.
func (e *filterEval) target(s status, pass int) tri {
	t := e.status(s, pass)
	switch {
	case t.v != -1:
	case !s.resource:
		e.unknown = UnknownCertain
	case s.source:
		e.unknown = max(e.unknown, UnknownWithSource)
	}
	return t
}

// cond is the status of the condition s, with its rows where a failed source
// leaves it unknown and its rows where it is unknown for another reason. It
// notes either in e.unknown.
func (e *filterEval) cond(s status, pass int) tri {
	c := e.condRows(s, pass)
	if c.veto != rowsFalse || c.unknown != rowsFalse {
		e.unknown = UnknownCertain
	}
	return c
}

// condRows returns the status of the condition s, with the rows where it is
// unknown. It does not change e.unknown.
func (e *filterEval) condRows(s status, pass int) tri {
	c := e.status(s, pass)
	if c.v != -1 {
		return c
	}
	if s.leaves == nil || s.leaves[0][0].whole {
		// no leaf of the condition is read row by row
		if s.leaves != nil && e.inT(s.leaves[0][0].key+"e", pass) {
			c.v, c.veto = 0, rowsTrue
			return c
		}
		if !s.resource {
			c.unknown = rowsTrue
		}
		return c
	}
	r, opaque := e.rows(s, pass)
	switch r.t {
	case rowsTrue:
		c.v = 1
	case rowsFalse:
		c.v = 0
	}
	c.veto = r.e
	if opaque {
		c.unknown = fAnd(r.u, fNot(r.e))
	}
	return c
}

// inT reports whether key is true in pass, as [Statuses] holds it: in tp for
// a key the module answers per pass, in t for any other.
func (e *filterEval) inT(key string, pass int) bool {
	if e.m.filter.perPass[key] {
		return e.st.tp[passKey{key, pass}]
	}
	return e.st.t[key]
}

// inNF reports whether the three-valued key is not false in pass, as inT does
// for true.
func (e *filterEval) inNF(key string, pass int) bool {
	if e.m.filter.perPass[key] {
		return e.st.nfp[passKey{key, pass}]
	}
	return e.st.nf[key]
}

// rows is the condition s on the rows by Kleene's logic: a leaf over the
// resource is true on the rows it matches where no rail decides it, a leaf a
// failed source leaves unknown is failed on every row, and any other leaf has
// its status on every row: true, false, or unknown. opaque reports a leaf
// unknown on the request though no source failed, which the check reads as
// unknown on any resource of the row.
func (e *filterEval) rows(s status, pass int) (acc rowsVal, opaque bool) {
	for i, grp := range s.leaves {
		var g rowsVal
		for j, l := range grp {
			v := rowsVal{t: rowsFalse, u: rowsFalse, e: rowsFalse}
			switch {
			case l.fails && e.inT(l.key+"e", pass):
				v.u, v.e = rowsTrue, rowsTrue
			case l.key != "" && e.inT(l.key, pass):
				v.t = rowsTrue
			case l.row && (l.key == "" || e.inNF(l.key, pass)):
				v.t = rowsDepend
			case l.three && e.inNF(l.key, pass):
				v.u, opaque = rowsTrue, true
			}
			if j == 0 {
				g = v
			} else {
				g = kleeneAnd(g, v)
			}
		}
		if i == 0 {
			acc = g
		} else {
			acc = kleeneOr(acc, g)
		}
	}
	return acc, opaque
}

// veto denies the rows u, where a failed source leaves a condition unknown.
// The filter has no text for them (ADR-0099 R14), so it denies every row
// unless u holds none.
func (e *filterEval) veto(u rowsF) {
	if u != rowsFalse {
		e.vetoAll = true
	}
}

// top returns a of the root.
func (e *filterEval) top(plan *filterPlan) (rows, error) {
	for _, n := range plan.tops {
		e.collectVetoes(n, -1)
	}
	if e.vetoAll {
		// a veto denies every row: return before a predicate calls the PIPs
		// of its placeholders
		return none, nil
	}
	var as []rows
	for _, n := range plan.tops {
		var p pair
		var err error
		if n.kind == kindSimplified {
			p.a, err = e.simplified(n)
		} else {
			p, err = e.node(n, -1, "")
		}
		if err != nil {
			return none, err
		}
		as = append(as, p.a)
	}
	return unionRows(as...), nil
}

// collectVetoes registers the veto of every condition at or below n that
// applies in pass (-1 outside an iterate): under targets that are not false,
// in each pass of an iterate, and in a simplified policy whose resource type,
// operation, and roles match. A node under such targets that fails as a
// source by itself on the request vetoes every row.
func (e *filterEval) collectVetoes(n *fnode, pass int) {
	if n.passFree && pass >= 0 {
		// registers the same vetoes in every pass
		if e.vetoed[n] {
			return
		}
		if e.vetoed == nil {
			e.vetoed = map[*fnode]bool{}
		}
		e.vetoed[n] = true
	}
	switch n.kind {
	case kindSimplified:
		for _, s := range n.simp {
			if e.status(s.match, -1).v != 1 {
				continue
			}
			e.veto(e.cond(s.cond, -1).veto)
		}
		return
	case kindRule:
		if !n.vetoes {
			return
		}
		if e.status(n.tgt, pass).v == 0 {
			return
		}
		e.veto(e.cond(n.cond, pass).veto)
		return
	}
	if !n.vetoes {
		return
	}
	if e.status(n.tgt, pass).v == 0 {
		return
	}
	if e.failsAt(n.own) {
		e.vetoAll, e.unknown = true, UnknownCertain
		return
	}
	if n.kind == kindIterate {
		for i := range e.req.Scope.Passes {
			e.collectVetoes(n.kids[0], i)
		}
		return
	}
	kids := n.kids
	if pass >= 0 && e.kidsVetoed[n] {
		// a later pass: the children marked passFree registered theirs
		kids = n.passKids
	} else if pass >= 0 {
		if e.kidsVetoed == nil {
			e.kidsVetoed = map[*fnode]bool{}
		}
		e.kidsVetoed[n] = true
	}
	for _, k := range kids {
		e.collectVetoes(k, pass)
	}
}

// failsAt reports whether a node whose own failure is own has an unknown
// decision by itself on the request, as [node.failsAt] gives in the check.
func (e *filterEval) failsAt(own *ownFailure) bool {
	switch own {
	case nil:
		return false
	case failsWithTheScope:
		return e.req.Scope == nil || e.req.Scope.Failed
	}
	return true
}

// simplified returns the rows that the policies of one operation of a
// simplified group allow.
// The sources of the predicate of every policy whose resource type, operation,
// and roles match are read before its condition and before a policy that allows
// every row decides the answer, so a placeholder no source renders denies
// whatever the order of the policies and their conditions.
func (e *filterEval) simplified(n *fnode) (rows, error) {
	var terms []*fexpr
	all := false
	for _, s := range n.simp {
		if e.status(s.match, -1).v != 1 {
			continue
		}
		if s.tmpl != nil {
			if err := e.sub.check(s.tmpl, -1); err != nil {
				return none, err
			}
		}
		c := e.cond(s.cond, -1)
		switch {
		case c.unknown != rowsFalse:
			// the filter cannot write the rows apart from those where the
			// condition is unknown, so the policy allows no row
		case s.tmpl != nil:
			if c.v != 0 {
				terms = append(terms, e.sub.term(s.tmpl, s.id, -1))
			}
		case c.v == 1:
			all = true
		}
	}
	switch {
	case all:
		return allRows, nil
	case len(terms) == 0:
		return none, nil
	}
	return rows{kind: rowsSome, groups: []*fexpr{orOf(terms)}}, nil
}

// node evaluates a set, an iterate, or a policy in pass (-1 outside an
// iterate). prefix starts the custom keys of the rules of a policy that a
// pass evaluates.
//
// A node whose target is unknown, over a failed source or over the resource,
// is evaluated as if its target held. Where its predicates deny some row, it
// denies rows the filter cannot name; otherwise it does not apply. On each
// row, the check gives such a node either its answer or not applicable.
func (e *filterEval) node(n *fnode, pass int, prefix string) (pair, error) {
	if !n.passFree || pass < 0 {
		return e.nodeIn(n, pass, prefix)
	}
	if p, ok := e.once[n]; ok {
		return p, nil
	}
	// no predicate at or below n, so nothing below it substitutes a
	// placeholder or fails
	p, err := e.nodeIn(n, pass, prefix)
	if err != nil {
		return pair{}, err
	}
	if e.once == nil {
		e.once = map[*fnode]pair{}
	}
	e.once[n] = p
	return p, nil
}

// nodeIn evaluates n in pass as node describes, without reusing a pass.
func (e *filterEval) nodeIn(n *fnode, pass int, prefix string) (pair, error) {
	t := e.target(n.tgt, pass)
	if t.v == 0 {
		return notApplicable, nil
	}
	if t.v == 1 {
		return e.body(n, pass, prefix)
	}
	saved := e.belowUnknown
	e.belowUnknown = true
	p, err := e.body(n, pass, prefix)
	e.belowUnknown = saved
	if err == nil && p.n.kind == rowsAll {
		return notApplicable, nil
	}
	return pair{}, err
}

// body evaluates node n as node does where its target holds.
func (e *filterEval) body(n *fnode, pass int, prefix string) (pair, error) {
	if e.failsAt(n.own) {
		e.unknown = UnknownCertain
		// the node's decision is unknown on every row, so its denied rows
		// are unknown and its parent's algorithm combines them as such
		// (ADR-0099 R9); a node whose unknown value is a failed one also
		// vetoes every row ([filterEval.collectVetoes])
		return pair{}, nil
	}
	switch n.kind {
	case kindPolicy:
		return e.policy(n, pass, prefix)
	case kindIterate:
		return e.iterate(n)
	}
	all := n.kids
	var fixed []pair
	if pass >= 0 {
		// the children marked passFree give the same pair in every pass, and the
		// algorithms read the pairs of the children only together, as
		// [filterEval.passFreeKids] joins them
		p, err := e.passFreeKids(n, pass, prefix)
		if err != nil {
			return pair{}, err
		}
		all, fixed = n.passKids, []pair{p}
	}
	kids := make([]pair, 0, len(fixed)+len(all))
	kids = append(kids, fixed...)
	for _, k := range all {
		kp := ""
		if k.kind == kindPolicy {
			kp = prefix
		}
		p, err := e.node(k, pass, kp)
		if err != nil {
			return pair{}, err
		}
		kids = append(kids, p)
	}
	return e.combine(n.alg, kids), nil
}

// iterate evaluates the set of iterate n once per pass of the subject's
// permission scope and combines the passes by the iterate's algorithm. The
// groups of the passes form one group of the answer. body calls it only
// where the scope was read.
func (e *filterEval) iterate(n *fnode) (pair, error) {
	sc := e.req.Scope
	each := n.kids[0]
	passes := make([]pair, 0, len(sc.Passes))
	for i := range sc.Passes {
		p, err := e.node(each, i, fmt.Sprintf("%s_%d_", each.setID, i))
		if err != nil {
			return pair{}, err
		}
		if p.a.kind == rowsSome && len(p.a.groups) > 1 {
			p.a.groups = []*fexpr{{kind: "grp", parts: p.a.groups}}
		}
		passes = append(passes, p)
	}
	out := e.combine(n.alg, passes)
	if out.a.kind == rowsSome && len(out.a.groups) > 1 {
		out.a.groups = []*fexpr{{kind: "grp", parts: out.a.groups}}
	}
	return out, nil
}

// policy evaluates the rules of policy n. The allowed predicates of a policy
// form one group of the answer.
func (e *filterEval) policy(n *fnode, pass int, prefix string) (pair, error) {
	var acc ruleRows
	if pass >= 0 {
		// a rule marked passFree has no predicate, so it gives only flags,
		// the same in every pass
		fixed, ok := e.passFreeRules[n]
		if !ok {
			for _, r := range n.kids {
				if r.passFree {
					if err := e.rule(r, pass, prefix, &fixed); err != nil {
						return pair{}, err
					}
				}
			}
			if e.passFreeRules == nil {
				e.passFreeRules = map[*fnode]ruleRows{}
			}
			e.passFreeRules[n] = fixed
		}
		acc = fixed
	}
	rules := n.kids
	if pass >= 0 {
		rules = n.passKids
	}
	for _, r := range rules {
		if err := e.rule(r, pass, prefix, &acc); err != nil {
			return pair{}, err
		}
	}
	a := none
	switch {
	case acc.allowAll:
		a = allRows
	case len(acc.allow) > 0:
		a = rows{kind: rowsSome, groups: []*fexpr{orOf(acc.allow)}}
	}
	kept := allRows
	switch {
	case acc.denyAll:
		kept = none
	case len(acc.deny) > 0:
		kept = rows{kind: rowsSome, groups: []*fexpr{andOf(negations(acc.deny))}}
	}
	kept.lacks = acc.kept.first
	return e.combine(n.alg, []pair{{a: a, n: kept}}), nil
}

// passFreeKids is what the children of n marked [fnode.passFree] guarantee
// together, computed in the first pass that asks for it.
func (e *filterEval) passFreeKids(n *fnode, pass int, prefix string) (pair, error) {
	if p, ok := e.fixedKids[n]; ok {
		return p, nil
	}
	var as, ns []rows
	for _, k := range n.kids {
		if !k.passFree {
			continue
		}
		kp := ""
		if k.kind == kindPolicy {
			kp = prefix
		}
		p, err := e.node(k, pass, kp)
		if err != nil {
			return pair{}, err
		}
		as, ns = append(as, p.a), append(ns, p.n)
	}
	p := pair{a: unionRows(as...), n: intersectRows(ns...)}
	if e.fixedKids == nil {
		e.fixedKids = map[*fnode]pair{}
	}
	e.fixedKids[n] = p
	return p, nil
}

// ruleRows gathers what the rules of a policy give: the predicates of the
// rows they allow and deny, and whether they allow every row, or deny every
// row or rows the filter cannot name.
type ruleRows struct {
	allow, deny       []*fexpr
	allowAll, denyAll bool
	// kept gathers the lacks of the rows that the DENY rules leave.
	kept obstacles
}

// denyEvery adds a DENY rule that denies every row or rows the filter cannot
// name. r is the rule where it denies them for want of a predicate, and nil
// otherwise.
func (acc *ruleRows) denyEvery(r *fnode) {
	acc.denyAll = true
	for i := range outputs {
		acc.kept.add(i, r)
	}
}

// denyRows adds the DENY rule r, which denies the rows of term.
func (acc *ruleRows) denyRows(r *fnode, term *fexpr) {
	acc.deny = append(acc.deny, term)
	for i, d := range outputs {
		switch {
		case !r.tmpl.hasDialect(d, false):
			acc.kept.add(i, r)
		case !r.tmpl.hasDialect(d, true):
			// the dialect cannot write the negation of the predicate
			acc.kept.add(i, nil)
		}
	}
}

// declare marks in e.declared the dialects of the predicate of r, which gives
// the rows of that predicate, unless a target above r is unknown.
func (e *filterEval) declare(r *fnode) {
	if e.belowUnknown {
		return
	}
	for i, d := range outputs {
		e.declared[i] = e.declared[i] || r.tmpl.hasDialect(d, false)
	}
}

// rule adds to acc what rule r gives in pass.
func (e *filterEval) rule(r *fnode, pass int, prefix string, acc *ruleRows) error {
	known := e.unknown
	t := e.target(r.tgt, pass)
	if t.v == 0 {
		return nil
	}
	c := e.cond(r.cond, pass)
	if c.v == 0 && c.unknown == rowsFalse {
		// the rule gives nothing, whatever its target is
		e.unknown = known
	}
	if t.v == -1 {
		// the filter cannot name the rows where the target holds, so an
		// ALLOW rule allows none, and a DENY rule whose condition is not
		// false denies by its predicate, which may deny rows the check
		// allows, or denies rows the filter cannot name
		if r.effect != "DENY" || c.v == 0 && c.unknown == rowsFalse {
			return nil
		}
		if c.unknown != rowsFalse {
			acc.denyEvery(nil)
			return nil
		}
		if r.tmpl == nil {
			acc.denyEvery(r)
			return nil
		}
		err := e.sub.check(r.tmpl, pass)
		switch {
		case errors.Is(err, errDenyAll):
			// the rule's own target is unknown (ADR-0099 R6)
			acc.denyEvery(nil)
		case err != nil:
			return err
		default:
			e.declare(r)
			acc.denyRows(r, e.sub.term(r.tmpl, prefix+r.ruleID, pass))
		}
		return nil
	}
	if r.effect != "ALLOW" && r.effect != "DENY" {
		return nil
	}
	// the sources of the predicate of a rule whose target holds are
	// read before its condition decides whether the rule gives rows
	unwritten := false
	if r.tmpl != nil {
		err := e.sub.check(r.tmpl, pass)
		switch {
		case errors.Is(err, errDenyAll) && e.belowUnknown:
			// a target above the rule is unknown (ADR-0099 R6)
			unwritten = true
		case err != nil:
			return err
		}
	}
	if c.unknown != rowsFalse {
		// the filter cannot write the rows apart from those where the
		// condition is unknown whatever the resource: an ALLOW rule allows
		// no row, and a DENY rule denies every row where it may hold
		if r.effect == "DENY" {
			acc.denyEvery(nil)
		}
		return nil
	}
	if unwritten {
		// the rule's rows are unknown: a DENY rule denies them, an ALLOW
		// rule allows none
		if r.effect == "DENY" && c.v != 0 {
			acc.denyEvery(nil)
		}
		return nil
	}
	if r.tmpl != nil {
		if c.v == 0 {
			return nil
		}
		e.declare(r)
		term := e.sub.term(r.tmpl, prefix+r.ruleID, pass)
		if r.effect == "ALLOW" {
			acc.allow = append(acc.allow, term)
		} else {
			acc.denyRows(r, term)
		}
		return nil
	}
	switch {
	case c.v == 1 && r.effect == "ALLOW":
		acc.allowAll = true
	case c.v != 0 && r.effect == "DENY":
		acc.denyEvery(r)
	}
	return nil
}

// combine applies algorithm alg to the pairs of the children.
func (e *filterEval) combine(alg policyir.Algorithm, kids []pair) pair {
	as, ns := make([]rows, len(kids)), make([]rows, len(kids))
	for i, k := range kids {
		as[i], ns[i] = k.a, k.n
		if e.approx && k.n.kind == rowsSome {
			ns[i] = none
		}
	}
	a, n := unionRows(as...), intersectRows(ns...)
	a.allowed = a.kind == rowsSome
	switch alg {
	case policyir.AlgorithmDenyOverrides:
		return pair{a: intersectRows(a, n), n: n}
	case policyir.AlgorithmPermitOverrides:
		return pair{a: a, n: eitherRows(n, a)}
	case policyir.AlgorithmDenyUnlessPermit:
		return pair{a: a, n: a}
	case policyir.AlgorithmPermitUnlessDeny:
		return pair{a: n, n: n}
	}
	return pair{}
}

// eitherRows is the union of n and a as one OR rather than as groups.
func eitherRows(n, a rows) rows {
	switch {
	case n.kind == rowsAll || a.kind == rowsAll:
		return allRows
	case n.kind == rowsNone:
		return a.orLacks(n, a)
	case a.kind == rowsNone:
		return n.orLacks(n, a)
	}
	return rows{kind: rowsSome, groups: []*fexpr{anyOf(append(slices.Clone(n.groups), a.groups...))}}.orLacks(n, a)
}

// groupOf is the groups gs as one operand of an AND: the group alone, a
// predicate wrapped in a group of one so that it keeps its parentheses, or
// a group of groups.
func groupOf(gs []*fexpr) *fexpr {
	if len(gs) > 1 {
		return &fexpr{kind: "grp", parts: gs}
	}
	if gs[0].kind == "leaf" {
		return &fexpr{kind: "or", parts: gs}
	}
	return gs[0]
}

// negations are the negations of the predicates gs of DENY rules.
func negations(gs []*fexpr) []*fexpr {
	out := make([]*fexpr, len(gs))
	for i, g := range gs {
		out[i] = &fexpr{kind: "not", parts: []*fexpr{g}}
	}
	return out
}
