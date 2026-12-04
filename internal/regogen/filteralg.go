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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"authz-agent/internal/policyir"
)

// The filter returns the rows that a check of each row would allow, where a
// rule's predicate stands for its condition on the row. A node on a row
// permits, denies, or does not apply, so it is described by two sets of rows:
// those it allows (A) and those it denies (D). An algorithm combines the pairs
// of its children:
//
//	DENY_OVERRIDES      A = ∪A ∖ ∪D   D = ∪D
//	PERMIT_OVERRIDES    A = ∪A        D = ∪D ∖ ∪A
//	DENY_UNLESS_PERMIT  A = ∪A        D = all rows ∖ ∪A
//	PERMIT_UNLESS_DENY  A = all ∖ ∪D  D = ∪D
//
// The answer is A of the root, the union of the top-level nodes' A: empty is
// DENY, all rows ALLOW, anything else USE_FILTER_CONDITION with its text.
// Where the condition of a rule that applies is unknown on some row because a
// value it reads failed, the check denies that resource whole, whatever the
// algorithms give: a veto. The vetoes are collected by a walk of their own
// over every node whose target is not false, the way check/resource denies a
// resource whose applicable rule's condition failed, so neither the
// algorithms nor the order of the nodes decides which of them apply. The
// agent writes no text derived from a condition or a target (ADR-0099 R14),
// so a veto that denies any row ([rowsVal]) makes the answer DENY; one that
// the subject part leaves without rows denies nothing.
//
// A set the agent cannot write as a predicate shrinks A and never grows it,
// so the filter never returns a row the check would deny. D may grow for the
// same reason: a D the agent cannot write is unknown. Subtracting an unknown
// D from A leaves only the rows of A that the exception of D names ([rows]),
// and leaves no row where D has no exception.

// rowKind is what a set of rows is.
type rowKind int

const (
	rowsNone    rowKind = iota
	rowsAll             // every row
	rowsSome            // the rows of any of groups
	rowsNot             // every row but those of any of groups
	rowsUnknown         // rows the agent cannot name, none of them in except
)

// rows is a set of rows. groups are the predicates of rowsSome and rowsNot,
// joined by OR, each rendered as one group of the answer. except, of
// rowsUnknown, are predicates joined by OR whose rows the set does not hold:
// the rows a sibling allows under PERMIT_OVERRIDES, which an unknown denial
// cannot reach.
type rows struct {
	kind   rowKind
	groups []*fexpr
	except []*fexpr
}

// pair is what a node gives on the rows: those it allows and those it denies.
type pair struct{ a, d rows }

var (
	none    = rows{}
	allRows = rows{kind: rowsAll}
)

// errDenyAll ends the evaluation: the whole filter is DENY, as where a
// predicate's placeholder reads a source that failed. [filterEval.policy]
// does not pass it on at or below a target that is unknown, where a rule
// whose predicate it cannot write gets the rows of ADR-0099 R9 instead.
var errDenyAll = errors.New("filter: deny all")

// unionRows is the union of xs. Every row but those of g, joined with the
// rows of h or with every row but those of h, stays every row but some:
// (all ∖ g) ∪ h = all ∖ (g ∖ h) and (all ∖ g) ∪ (all ∖ h) = all ∖ (g ∩ h).
// Rows that are unknown but for those of an exception E, joined with the rows
// of G, with every row but those of G, or with rows unknown but for those of
// F, are unknown but for E ∖ G, E ∩ G, or E ∩ F; where E or F is empty, the
// union has no exception. Its cost follows the groups of xs: each group is
// added once, and the AND of a result is built once.
func unionRows(xs ...rows) rows {
	var u rowsUnion
	for _, x := range xs {
		if x.kind == rowsAll {
			return allRows
		}
		u.add(x)
	}
	return u.rows()
}

// rowsUnion is the union [unionRows] builds. Its kind is rowsNone, rowsSome,
// rowsNot, or rowsUnknown; a union of every row returns from [unionRows]
// before it reaches the builder.
//
// For rowsSome, groups holds the distinct groups of the operands.
//
// For rowsNot or rowsUnknown, first holds the operand that gave the union
// this kind, while it is the only such operand. Once another operand joins,
// parts holds the operands of an AND: for rowsNot, the sets of rows that
// each operand leaves out; for rowsUnknown, the exception of each operand.
//
// noExcept marks a union of kind rowsUnknown that has no exception. No
// operand added after it changes the union.
type rowsUnion struct {
	kind     rowKind
	groups   []*fexpr
	seen     map[string]bool
	first    *rows
	firstKey string
	parts    []*fexpr
	noExcept bool
}

func (u *rowsUnion) add(x rows) {
	switch x.kind {
	case rowsNone:
	case rowsSome:
		switch u.kind {
		case rowsNone, rowsSome:
			u.kind = rowsSome
			for _, g := range x.groups {
				if u.seen == nil {
					u.seen = map[string]bool{}
				}
				if k := g.key(); !u.seen[k] {
					u.seen[k] = true
					u.groups = append(u.groups, g)
				}
			}
		default:
			u.addParts(negations(x.groups)...)
		}
	case rowsNot:
		switch u.kind {
		case rowsNone:
			u.kind, u.first = rowsNot, &x
		case rowsSome:
			u.kind, u.parts = rowsNot, append([]*fexpr{groupOf(x.groups)}, negations(u.groups)...)
			u.groups, u.seen = nil, nil
		case rowsNot:
			if !u.sameAsFirst(x.groups) {
				u.addParts(groupOf(x.groups))
			}
		default:
			u.addParts(groupOf(x.groups))
		}
	case rowsUnknown:
		if len(x.except) == 0 {
			*u = rowsUnion{kind: rowsUnknown, noExcept: true}
			return
		}
		switch u.kind {
		case rowsNone:
			u.kind, u.first = rowsUnknown, &x
		case rowsSome:
			u.kind, u.parts = rowsUnknown, append([]*fexpr{groupOf(x.except)}, negations(u.groups)...)
			u.groups, u.seen = nil, nil
		case rowsNot:
			// the rows the union of every row but some leaves out, which
			// [rowsUnion.rows] would write as one AND, are its parts
			u.toParts()
			u.kind, u.parts = rowsUnknown, append([]*fexpr{groupOf(x.except)}, u.parts...)
		default:
			if !u.sameAsFirst(x.except) {
				u.addParts(groupOf(x.except))
			}
		}
	}
}

// addParts adds ps to the AND of a union of rowsNot or rowsUnknown.
func (u *rowsUnion) addParts(ps ...*fexpr) {
	if u.noExcept {
		return
	}
	u.toParts()
	u.parts = append(u.parts, ps...)
}

// toParts turns the first operand of a union of rowsNot or rowsUnknown into
// the first part of its AND.
func (u *rowsUnion) toParts() {
	if u.first == nil {
		return
	}
	gs := u.first.groups
	if u.kind == rowsUnknown {
		gs = u.first.except
	}
	u.parts, u.first = []*fexpr{groupOf(gs)}, nil
}

// sameAsFirst reports whether gs are the groups of the first operand, or of
// its exception, while that operand is still the whole union.
func (u *rowsUnion) sameAsFirst(gs []*fexpr) bool {
	if u.first == nil {
		return false
	}
	if u.firstKey == "" {
		own := u.first.groups
		if u.kind == rowsUnknown {
			own = u.first.except
		}
		u.firstKey = groupsKey(own)
	}
	return u.firstKey == groupsKey(gs)
}

func (u *rowsUnion) rows() rows {
	switch {
	case u.kind == rowsSome:
		return rows{kind: rowsSome, groups: u.groups}
	case u.noExcept:
		return rows{kind: rowsUnknown}
	case u.first != nil:
		return rows{kind: u.first.kind, groups: slices.Clone(u.first.groups), except: u.first.except}
	case u.kind == rowsNot:
		return rows{kind: rowsNot, groups: []*fexpr{andOf(u.parts)}}
	case u.kind == rowsUnknown:
		return rows{kind: rowsUnknown, except: []*fexpr{andOf(u.parts)}}
	}
	return none
}

// negations are the negations of gs.
func negations(gs []*fexpr) []*fexpr {
	out := make([]*fexpr, len(gs))
	for i, g := range gs {
		out[i] = negate(g)
	}
	return out
}

// filterEval holds what one evaluation of the filter reads.
type filterEval struct {
	m   *Module
	ctx context.Context
	req *Request
	st  *Statuses
	// vetoAll is set where a failed condition denies some row.
	vetoAll bool
	// approx is [Options.FirstApproximation]: a node's A loses every row once
	// any of its children denies a row it can name.
	approx bool
	sub    *substituter
	// belowUnknown is set while a node whose target is unknown is evaluated.
	belowUnknown bool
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
	// fixedKids holds, for each set evaluated in a pass, the union of what
	// its children marked passFree give ([filterEval.passFreeKids]).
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
	t, f := e.inT(s.key, pass), e.inF(s.key, pass)
	switch {
	case t:
		return tri{v: 1}
	case f || !s.three:
		return tri{}
	}
	return tri{v: -1}
}

// cond is the status of the condition s, with its rows where a failed source
// leaves it unknown and its rows where it is unknown for another reason.
func (e *filterEval) cond(s status, pass int) tri {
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

// inF reports whether key is false in pass, as inT does for true.
func (e *filterEval) inF(key string, pass int) bool {
	if e.m.filter.perPass[key] {
		return e.st.fp[passKey{key, pass}]
	}
	return e.st.f[key]
}

// rows is the condition s on the rows by Kleene's logic: a leaf over the
// resource is true on the rows it matches, a leaf a failed source leaves
// unknown is failed on every row, and any other leaf has its status on every
// row: true, false, or unknown. opaque reports a leaf unknown on the request
// though no source failed, which the check reads as unknown on any resource
// of the row.
func (e *filterEval) rows(s status, pass int) (acc rowsVal, opaque bool) {
	for i, grp := range s.leaves {
		var g rowsVal
		for j, l := range grp {
			v := rowsVal{t: rowsFalse, u: rowsFalse, e: rowsFalse}
			switch {
			case l.fails && e.inT(l.key+"e", pass):
				v.u, v.e = rowsTrue, rowsTrue
			case l.row:
				v.t = rowsDepend
			case e.inT(l.key, pass):
				v.t = rowsTrue
			case l.three && !e.inF(l.key, pass):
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

// top returns A of the root.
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
			p, err = e.simplified(n)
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
		e.vetoAll = true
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

// simplified evaluates the policies of one operation of a simplified group.
// The predicate of every policy whose resource type, operation, and roles
// match is substituted before its condition is read and before a policy that
// allows every row decides the answer, so a placeholder no source renders
// denies whatever the order of the policies and their conditions.
func (e *filterEval) simplified(n *fnode) (pair, error) {
	var terms []*fexpr
	all := false
	for _, s := range n.simp {
		if e.status(s.match, -1).v != 1 {
			continue
		}
		var term *fexpr
		if hasPredicate(s.preds) {
			var err error
			if term, err = e.sub.term(s.preds, s.id, -1); err != nil {
				return pair{}, err
			}
		}
		c := e.cond(s.cond, -1)
		switch {
		case c.unknown != rowsFalse:
			// the filter cannot write the rows apart from those where the
			// condition is unknown, so the policy allows no row
		case term != nil:
			if c.v != 0 {
				terms = append(terms, term)
			}
		case c.v == 1:
			all = true
		}
	}
	switch {
	case all:
		return pair{a: allRows}, nil
	case len(terms) == 0:
		return pair{}, nil
	}
	return pair{a: rows{kind: rowsSome, groups: []*fexpr{orOf(terms)}}}, nil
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
	t := e.status(n.tgt, pass)
	if t.v == 0 {
		return pair{}, nil
	}
	if t.v == 1 {
		return e.body(n, pass, prefix)
	}
	saved := e.belowUnknown
	e.belowUnknown = true
	p, err := e.body(n, pass, prefix)
	e.belowUnknown = saved
	switch {
	case err != nil:
		return pair{}, err
	case p.d.kind == rowsNone:
		return pair{}, nil
	}
	return pair{d: rows{kind: rowsUnknown}}, nil
}

// body evaluates node n as node does where its target holds.
func (e *filterEval) body(n *fnode, pass int, prefix string) (pair, error) {
	if e.failsAt(n.own) {
		// the node's decision is unknown on every row, so its denied rows
		// are unknown and its parent's algorithm combines them as such
		// (ADR-0099 R9); a node whose unknown value is a failed one also
		// vetoes every row ([filterEval.collectVetoes])
		return pair{d: rows{kind: rowsUnknown}}, nil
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
		// algorithms read only the union of the children's rows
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
	d := none
	switch {
	case acc.denyAll:
		d = allRows
	case acc.denyUnknown:
		d = rows{kind: rowsUnknown}
	case len(acc.deny) > 0:
		d = rows{kind: rowsSome, groups: acc.deny}
	}
	return e.combine(n.alg, []pair{{a: a}, {d: d}}), nil
}

// passFreeKids is the union of the pairs that the children of n marked
// [fnode.passFree] give, computed in the first pass that asks for it.
func (e *filterEval) passFreeKids(n *fnode, pass int, prefix string) (pair, error) {
	if p, ok := e.fixedKids[n]; ok {
		return p, nil
	}
	var as, ds []rows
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
		as, ds = append(as, p.a), append(ds, p.d)
	}
	p := pair{a: unionRows(as...), d: unionRows(ds...)}
	if e.fixedKids == nil {
		e.fixedKids = map[*fnode]pair{}
	}
	e.fixedKids[n] = p
	return p, nil
}

// ruleRows gathers what the rules of a policy give: the predicates of the
// rows they allow and deny, and whether they allow every row, deny every
// row, or deny rows the filter cannot name.
type ruleRows struct {
	allow, deny                    []*fexpr
	allowAll, denyAll, denyUnknown bool
}

// rule adds to acc what rule r gives in pass.
func (e *filterEval) rule(r *fnode, pass int, prefix string, acc *ruleRows) error {
	t := e.status(r.tgt, pass)
	if t.v == 0 {
		return nil
	}
	c := e.cond(r.cond, pass)
	if t.v == -1 {
		// the filter cannot name the rows where the target holds, so an
		// ALLOW rule allows none, and a DENY rule whose condition is not
		// false denies by its predicate, which may deny rows the check
		// allows, or denies rows the filter cannot name
		if r.effect != "DENY" || c.v == 0 && c.unknown == rowsFalse {
			return nil
		}
		if c.unknown != rowsFalse {
			acc.denyUnknown = true
			return nil
		}
		if !hasPredicate(r.preds) {
			acc.denyUnknown = true
			return nil
		}
		term, err := e.sub.ruleTerm(r, prefix+r.ruleID, pass)
		switch {
		case errors.Is(err, errDenyAll):
			// the rule's own target is unknown (ADR-0099 R6)
			acc.denyUnknown = true
		case err != nil:
			return err
		default:
			acc.deny = append(acc.deny, term)
		}
		return nil
	}
	if r.effect != "ALLOW" && r.effect != "DENY" {
		return nil
	}
	// the sources of the predicate of a rule whose target holds are
	// read before its condition decides whether the rule gives rows, and
	// the predicate is written only where it does
	var term *fexpr
	unwritten := false
	if hasPredicate(r.preds) {
		var err error
		if c.unknown == rowsFalse && c.v != 0 {
			term, err = e.sub.ruleTerm(r, prefix+r.ruleID, pass)
		} else {
			err = e.sub.ruleCheck(r, pass)
		}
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
		switch {
		case r.effect == "ALLOW":
		case c.unknown == rowsTrue:
			acc.denyAll = true
		default:
			acc.denyUnknown = true
		}
		return nil
	}
	if unwritten {
		// the rule's rows are unknown: a DENY rule denies them, an ALLOW
		// rule allows none
		if r.effect == "DENY" && c.v != 0 {
			acc.denyUnknown = true
		}
		return nil
	}
	if term != nil {
		if c.v == 0 {
			return nil
		}
		if r.effect == "ALLOW" {
			acc.allow = append(acc.allow, term)
		} else {
			acc.deny = append(acc.deny, term)
		}
		return nil
	}
	switch {
	case c.v == 1 && r.effect == "ALLOW":
		acc.allowAll = true
	case c.v == 1:
		acc.denyAll = true
	case c.v == -1 && r.effect == "DENY":
		acc.denyUnknown = true
	}
	return nil
}

// combine applies algorithm alg to the pairs of the children.
func (e *filterEval) combine(alg policyir.Algorithm, kids []pair) pair {
	as, ds := make([]rows, len(kids)), make([]rows, len(kids))
	for i, k := range kids {
		as[i], ds[i] = k.a, k.d
	}
	A, D := unionRows(as...), unionRows(ds...)
	switch alg {
	case policyir.AlgorithmDenyOverrides:
		return pair{a: e.subtract(A, D), d: D}
	case policyir.AlgorithmPermitOverrides:
		return pair{a: A, d: e.denied(D, A)}
	case policyir.AlgorithmDenyUnlessPermit:
		return pair{a: A, d: complement(A)}
	case policyir.AlgorithmPermitUnlessDeny:
		return pair{a: e.subtract(allRows, D), d: D}
	}
	return pair{a: A, d: D}
}

// denied is d ∖ a, the rows d denies that a does not allow. An unknown d
// stays unknown, but not on the rows of a. Where the predicates cannot write
// d ∖ a, it is d whole: a d that grows only shrinks the allowed rows of an
// ancestor.
func (e *filterEval) denied(d, a rows) rows {
	switch {
	case a.kind == rowsAll:
		return none
	case a.kind == rowsNone || d.kind == rowsNone:
		return d
	case d.kind == rowsUnknown && a.kind == rowsSome && !e.approx:
		return rows{kind: rowsUnknown, except: distinct(append(slices.Clone(d.except), a.groups...))}
	case a.kind == rowsUnknown || d.kind == rowsUnknown || d.kind == rowsNot || e.approx:
		return d
	}
	return e.subtract(d, a)
}

// complement is every row but those of x.
func complement(x rows) rows {
	switch x.kind {
	case rowsNone:
		return allRows
	case rowsAll:
		return none
	case rowsSome:
		return rows{kind: rowsNot, groups: x.groups}
	case rowsNot:
		return rows{kind: rowsSome, groups: x.groups}
	}
	return rows{kind: rowsUnknown}
}

// subtract is a ∖ d, or what of it the predicates can write: an unknown d
// leaves the rows of a it does not hold, those of its exception, and any d
// under the first approximation leaves nothing.
func (e *filterEval) subtract(a, d rows) rows {
	switch {
	case d.kind == rowsNone || a.kind == rowsNone:
		return a
	case d.kind == rowsUnknown && len(d.except) > 0 && !e.approx:
		// a ∖ d holds a ∩ except, as d ⊆ all ∖ except
		return e.subtract(a, rows{kind: rowsNot, groups: d.except})
	case d.kind == rowsAll || d.kind == rowsUnknown || e.approx:
		return none
	}
	var parts []*fexpr
	if a.kind == rowsSome {
		parts = append(parts, groupOf(a.groups))
	}
	if d.kind == rowsNot {
		// a ∖ (all ∖ g) = a ∩ g
		parts = append(parts, groupOf(d.groups))
	} else {
		for _, g := range d.groups {
			parts = append(parts, negate(g))
		}
	}
	if len(parts) == 1 {
		return rows{kind: rowsSome, groups: parts}
	}
	return rows{kind: rowsSome, groups: []*fexpr{andOf(parts)}}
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

func groupsKey(gs []*fexpr) string {
	keys := make([]string, len(gs))
	for i, g := range gs {
		keys[i] = g.key()
	}
	return strings.Join(keys, "\x02")
}
