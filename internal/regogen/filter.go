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

// check/filter answers which rows of a resource type the subject may read,
// as predicates over the row. The request has no resource, so every
// comparison that reads the resource is unknown, and the rest of a target or
// a condition is computed as for check/resource. The module of the filter
// computes only that: for each target and condition the tree holds, whether it
// is true, false, or unknown on this request ([Statuses]). Go then walks the
// tree with those statuses, combines the rules' predicates by the algorithms
// (filteralg.go), and renders the answer in the dialects (filtertext.go).

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// status is how Go reads one target or condition from the answer of the
// module of the filter.
type status struct {
	// key is the key of the status in the sets of the module; empty for a
	// constant, whose value is konst.
	key   string
	konst bool
	// three is set when the status may be unknown.
	three bool
	// resource is set when a leaf reads the resource, so that the status may
	// be unknown because of the row alone.
	resource bool
	// source is set when the status may be unknown because of a value other
	// than one of the resource.
	source bool
	// leaves are the statuses of the leaves, by disjunct, from which the
	// filter reads the value on each row: of a condition that a failed source
	// may leave unknown, or that reads the resource beside a leaf that may be
	// unknown on every row.
	leaves [][]leafStatus
}

// fnode is a node of the plan that [GenerateFilter] builds. The plan is
// read-only once generation returns. Each call to [Module.Filter] keeps
// the results of its walk in its own filterEval.
type fnode struct {
	kind nodeKind
	alg  policyir.Algorithm
	tgt  status
	kids []*fnode
	// vetoes is set where a condition in the subtree, or a node with a
	// failed value by itself ([ownFailure.failed]), may veto rows.
	vetoes bool
	// own is the failure of the node itself, as [node.own].
	own *ownFailure

	// a rule
	cond   status
	effect string
	tmpl   *predTemplate // nil where the rule has no predicate
	ruleID string

	// a simplified group: one part per operation, each a top-level node
	simp []fsimp

	// setID names the set of an iterate, which prefixes the keys of the
	// custom predicates of its passes. setID and policyID of a rule name the
	// innermost set and the policy that hold it.
	setID, policyID string
	// passFree is set where no pass of an iterate above the node changes what
	// it gives: no status of the node or below it is answered per pass, and
	// no rule at or below it has a predicate, whose custom key names its pass.
	passFree bool
	// passKids are the children not marked passFree, the only ones whose result
	// differs from one pass to the next.
	passKids []*fnode
}

// fsimp is a simplified policy: match is its resource type, operation, and
// roles, cond its condition.
type fsimp struct {
	match, cond status
	op          string
	id          string
	tmpl        *predTemplate
}

// filterPlan is the tree of the filter in the order of the export.
type filterPlan struct {
	tops []*fnode
	// approx is [Options.FirstApproximation].
	approx bool
	// perPass holds the keys the module answers per pass, in tp and fp.
	perPass map[string]bool
}

// GenerateFilter translates the policy tree of a tenant into the module that
// check/filter evaluates, as [Generate] does for check/resource. Its package
// is opt.Package; its rule st holds the statuses that [ReadStatuses] reads.
// [Options.Groups] and [Options.Decision] do not apply to it.
func GenerateFilter(tree *policyir.Tree, tab *spectables.Table, opt Options) (*Module, error) {
	opt.Groups, opt.Decision = false, false
	g, err := newGen(tree, tab, opt)
	if err != nil {
		return &Module{Stats: g.stats}, err
	}
	return newFilterGen(g).filter()
}

// newFilterGen returns a generator of the filter that takes the tree and the
// options from g.
func newFilterGen(g *gen) *filterGen {
	g.filter = true
	return &filterGen{g: g, t: map[string]dnf{}, nf: map[string]dnf{}, templates: templates{}}
}

// filter returns the module that [GenerateFilter] describes.
func (fg *filterGen) filter() (*Module, error) {
	g := fg.g
	tree, opt := g.tree, g.opt
	plan := &filterPlan{approx: opt.FirstApproximation}
	labels := newSetLabels(tree)
	var tops []*node
	for _, sg := range tree.Simplified {
		n, err := g.simplified(sg, labels.label(sg.ID))
		if err != nil {
			return &Module{Stats: g.stats}, err
		}
		tops = append(tops, n)
		plan.tops = append(plan.tops, fg.simplified(n, sg)...)
	}
	for _, s := range tree.Sets {
		n, err := g.set(s, labels.label(s.ID), "")
		if err != nil {
			return &Module{Stats: g.stats}, err
		}
		tops = append(tops, n)
		plan.tops = append(plan.tops, fg.set(n, s, dnfTrue))
	}
	if err := g.decisions(); err != nil {
		return nil, err
	}
	plan.perPass = fg.passKeys()
	for _, n := range plan.tops {
		readsPassBelow(n, plan.perPass)
	}
	m := g.newModule()
	m.Text = fg.module(opt.Package, plan.perPass)
	if g.names.clash != nil {
		return &Module{Stats: g.stats}, g.names.clash
	}
	g.selectReads(m, tops)
	g.stats.Bytes = len(m.Text)
	m.Stats = g.stats
	m.filter = plan
	return m, nil
}

// filterGen collects the clauses of each status: t and nf by key, in order.
type filterGen struct {
	g     *gen
	t, nf map[string]dnf
	order []string
	// inIterate marks the keys recorded inside an iterate.
	inIterate map[string]bool
	templates templates
}

// status records the clauses where condition c, under the ancestors' targets
// prefix, is true and, for a three-valued one, not false.
func (fg *filterGen) status(key string, prefix dnf, c *cond) status {
	if c.isTrue != nil {
		return status{konst: *c.isTrue && !prefix.isFalse()}
	}
	g := fg.g
	s := status{key: key, three: c.undefined, resource: anyLeaf(c, func(l leafRails) bool { return l.row }),
		source: anyLeaf(c, func(l leafRails) bool { return !l.row && l.undefined() || l.undecided || !l.failed.isFalse() })}
	fg.record(key, g.product(prefix, c.T()))
	if s.three {
		fg.nf[key] = g.product(prefix, c.notF())
	}
	return s
}

// condStatus is the status of condition c, as status records it, with the
// leaves the filter reads row by row where a failed source may leave c
// unknown, or where c reads the resource beside a leaf that may be unknown
// on every row. A target has no such leaves: the filter reads it only on
// the request. The leaves are recorded under prefix as well, so that the
// module evaluates a leaf, and calls the PIP it reads, only where the
// targets above the condition are not false.
func (fg *filterGen) condStatus(key string, prefix dnf, c *cond) status {
	s := fg.status(key, prefix, c)
	if s.key != "" && (c.fails || s.resource && anyLeaf(c, func(l leafRails) bool { return !l.row && l.undefined() })) {
		s.leaves = fg.leaves(key, prefix, c)
	}
	return s
}

// anyLeaf reports whether a leaf of condition c satisfies p.
func anyLeaf(c *cond, p func(leafRails) bool) bool {
	return slices.ContainsFunc(c.groups, func(grp []leafRails) bool { return slices.ContainsFunc(grp, p) })
}

// dnfStatus records d, a two-valued disjunction, as a status.
func (fg *filterGen) dnfStatus(key string, d dnf) status {
	switch {
	case d.isTrue():
		return status{konst: true}
	case d.isFalse():
		return status{}
	}
	fg.record(key, d)
	return status{key: key}
}

// simplified returns the nodes of simplified group n, translated from sg: one
// per operation, in the order the operations first appear.
func (fg *filterGen) simplified(n *node, sg *policyir.SimplifiedGroup) []*fnode {
	var out []*fnode
	parts := map[string]*fnode{}
	for i, k := range n.simp {
		p := sg.Policies[i]
		alts := dnf{}
		for _, r := range k.roles {
			alts = append(alts, conj(k.match, r))
		}
		alts = union(alts)
		fs := fsimp{op: p.Operation, id: p.ID, tmpl: fg.templates.of(p.Predicates),
			match: fg.dnfStatus(fmt.Sprintf("%s.m%d", n.id, i), alts),
			cond:  fg.condStatus(fmt.Sprintf("%s.c%d", n.id, i), alts, k.c)}
		part, ok := parts[p.Operation]
		if !ok {
			part = &fnode{kind: kindSimplified}
			parts[p.Operation] = part
			out = append(out, part)
		}
		part.simp = append(part.simp, fs)
	}
	return out
}

// set returns the node of set n, translated from s, under the ancestors'
// targets prefix.
func (fg *filterGen) set(n *node, s *policyir.PolicySet, prefix dnf) *fnode {
	g := fg.g
	f := &fnode{kind: n.kind, alg: n.alg, setID: s.ID, tgt: fg.status(n.id+".t", g.targetRegion(n, prefix), n.tgt),
		own: n.own, vetoes: n.own != nil && n.own.failed}
	switch n.kind {
	case kindUnknown:
		return f
	case kindIterate:
		inner := g.product(prefix, n.tgt.notF())
		saved := g.pass
		g.pass = true
		f.kids = []*fnode{fg.set(n.kids[0], s, inner)}
		g.pass = saved
		f.inheritVetoes()
		return f
	}
	inner := g.product(prefix, n.tgt.notF())
	for i, k := range n.kids {
		if i < len(s.Policies) {
			f.kids = append(f.kids, fg.policy(k, s.Policies[i], s.ID, inner))
		} else {
			f.kids = append(f.kids, fg.set(k, s.Sets[i-len(s.Policies)], inner))
		}
	}
	f.inheritVetoes()
	return f
}

// inheritVetoes marks f where a condition below it may veto rows.
func (f *fnode) inheritVetoes() {
	for _, k := range f.kids {
		f.vetoes = f.vetoes || k.vetoes
	}
}

// policy returns the node of policy n, translated from p, in the set setID.
func (fg *filterGen) policy(n *node, p *policyir.Policy, setID string, prefix dnf) *fnode {
	if n.kind == kindUnknown {
		return &fnode{kind: kindUnknown, tgt: fg.status(n.id+".t", fg.g.targetRegion(n, prefix), n.tgt), own: n.own}
	}
	f := &fnode{kind: kindPolicy, alg: n.alg, tgt: fg.status(n.id+".t", fg.g.targetRegion(n, prefix), n.tgt)}
	inner := fg.g.product(prefix, n.tgt.notF())
	for j, k := range n.kids {
		r := p.Rules[j]
		// the filter reads a rule's condition only where its target is not
		// false
		rule := &fnode{kind: kindRule, effect: k.effect, tmpl: fg.templates.of(r.Predicates), ruleID: r.ID,
			setID: setID, policyID: p.ID,
			tgt:  fg.status(k.id+".t", inner, k.tgt),
			cond: fg.condStatus(k.id+".c", fg.g.product(inner, k.tgt.notF()), k.cond)}
		rule.vetoes = k.cond.fails
		f.kids = append(f.kids, rule)
	}
	f.inheritVetoes()
	return f
}

// readsPassBelow reports whether the pass of an iterate above n may change
// what n gives. It sets [fnode.passFree] of n and of every node below it to
// the opposite, and [fnode.passKids] to the children for which it reports true.
func readsPassBelow(n *fnode, perPass map[string]bool) bool {
	own := n.tmpl != nil
	for _, s := range []status{n.tgt, n.cond} {
		own = own || perPass[s.key]
		for _, grp := range s.leaves {
			for _, l := range grp {
				own = own || perPass[l.key] || perPass[l.key+"e"]
			}
		}
	}
	below := false
	n.passKids = nil
	for _, k := range n.kids {
		if readsPassBelow(k, perPass) {
			below = true
			n.passKids = append(n.passKids, k)
		}
	}
	reads := own || below
	if n.kind == kindIterate {
		// the nodes below an iterate read its own passes, never those of an
		// iterate above it
		reads = own
	}
	n.passFree = !reads
	return reads
}

// module writes the text of the module of the filter in package pkg, with
// the keys of perPass answered per pass.
func (fg *filterGen) module(pkg string, perPass map[string]bool) string {
	g := fg.g
	var b strings.Builder
	b.WriteString("package " + pkg + "\n\n")
	b.WriteString("st := {\"t\": t, \"nf\": nf, \"tp\": tp, \"nfp\": nfp}\n\n")
	for _, set := range []string{"t", "nf", "tp", "nfp"} {
		b.WriteString(set + " contains \"\" if false\n")
	}
	type head struct {
		set, key string
		clauses  dnf
	}
	var heads []*head
	var all dnf
	var clauses []*dnf
	for _, key := range fg.order {
		hs := []*head{{set: "t", key: key, clauses: fg.t[key]}}
		if d, ok := fg.nf[key]; ok {
			hs = append(hs, &head{set: "nf", key: key, clauses: d})
		}
		for _, h := range hs {
			heads, all, clauses = append(heads, h), append(all, h.clauses...), append(clauses, &h.clauses)
		}
	}
	defer g.finish(all, clauses...)()
	all = nil
	for _, h := range heads {
		text := fmt.Sprintf("%s contains %q", h.set, h.key)
		if perPass[h.key] {
			text = fmt.Sprintf("%sp contains [%q, i]", h.set, h.key)
		}
		for _, c := range h.clauses {
			all = append(all, c)
			if fg.inIterate[h.key] {
				c = g.inPasses(c, perPass[h.key])
			}
			b.WriteString("\n" + text + " if {\n")
			for _, e := range g.ordered(c) {
				g.write(&b, e)
				b.WriteString("\n")
			}
			if len(c) == 0 {
				b.WriteString("\ttrue\n")
			}
			b.WriteString("}\n")
		}
	}
	all = union(all)
	used := g.used(all)
	cm := &commenter{g: g, b: &b, printed: map[string]bool{}}
	g.stats.Rules = len(used)
	g.stats.Clauses = len(all) + g.writeRules(&b, cm, used)
	return b.String()
}

// inPasses returns the clause c of a status inside an iterate with the walk
// over the passes: each of them, i, where each is set, and otherwise only
// whether there is one, so that a subject with no pass reads no source of the
// iterate. An expression that reads the pass follows the walk.
func (g *gen) inPasses(c clause, each bool) clause {
	if !each {
		return append(clause{{cls: clsWalk, text: "count(input." + memberScopePasses + ") > 0"}}, c...)
	}
	pass := "_"
	c = g.ordered(c)
	for i, e := range c {
		if g.exprReadsPass(e.text) {
			pass = string(passVar)
			if g.class(e) < clsWalk {
				c[i].cls = clsWalk
			}
		}
	}
	return append(clause{{cls: clsWalk, text: "some i, " + pass + " in input." + memberScopePasses}}, c...)
}

// FilterQuery is the query of the module of the filter in package pkg,
// whose one value [ReadStatuses] reads.
func FilterQuery(pkg string) string { return "data." + pkg + ".st" }

// Statuses are the statuses the module of the filter answered, each a key in
// one of four sets:
//
//	t    the keys of the targets and conditions that are true
//	nf   the keys of the three-valued ones that are true or unknown
//	tp   [key, i]: true in pass i of an iterate
//	nfp  [key, i]: true or unknown in pass i
//
// tp and nfp hold only the keys whose clauses read the pass; a key inside an
// iterate that reads none has one value in every pass and is in t or nf. A
// key is in t only where no target of its ancestors is false, which lets the
// rule index of OPA skip the subtrees of other resource types. Below a target
// that is unknown the keys are still answered, so Go can tell whether the
// node denies some row where its target holds. Go reads a status only below
// ancestors whose targets are not false. A status in neither set is false, so
// a node the request excludes writes nothing.
type Statuses struct {
	t, nf   map[string]bool
	tp, nfp map[passKey]bool
}

type passKey struct {
	key  string
	pass int
}

// ReadStatuses reads the value of [FilterQuery] as the evaluation returns
// it: an object of four sets, of keys and of [key, pass] pairs.
func ReadStatuses(v any) (*Statuses, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("filter statuses: %T is not an object", v)
	}
	st := &Statuses{t: map[string]bool{}, nf: map[string]bool{}, tp: map[passKey]bool{}, nfp: map[passKey]bool{}}
	for name, set := range map[string]map[string]bool{"t": st.t, "nf": st.nf} {
		l, ok := o[name].([]any)
		if !ok {
			return nil, fmt.Errorf("filter statuses: %s is not a set", name)
		}
		for _, k := range l {
			key, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("filter statuses: %s holds %v", name, k)
			}
			set[key] = true
		}
	}
	for name, set := range map[string]map[passKey]bool{"tp": st.tp, "nfp": st.nfp} {
		l, ok := o[name].([]any)
		if !ok {
			return nil, fmt.Errorf("filter statuses: %s is not a set", name)
		}
		for _, e := range l {
			p, ok := e.([]any)
			if !ok || len(p) != 2 {
				return nil, fmt.Errorf("filter statuses: %s holds %v", name, e)
			}
			key, ok := p[0].(string)
			if !ok {
				return nil, fmt.Errorf("filter statuses: %s holds %v", name, e)
			}
			i, err := passIndex(p[1])
			if err != nil {
				return nil, fmt.Errorf("filter statuses: %s holds %v: %w", name, e, err)
			}
			set[passKey{key, i}] = true
		}
	}
	return st, nil
}

func passIndex(v any) (int, error) {
	switch x := v.(type) {
	case interface{ Int64() (int64, error) }:
		n, err := x.Int64()
		return int(n), err
	case float64:
		return int(x), nil
	case int:
		return x, nil
	}
	return 0, fmt.Errorf("%T is not a pass index", v)
}

// Filter returns the answer of check/filter for req from st, the statuses
// the module of [GenerateFilter] answered for the projection of req. ctx
// carries the calls of the request ([regobuiltins.WithCalls]), which a
// GENERAL PIP of a placeholder shares with the module. The error is a
// defect of the module, not a denial.
func (m *Module) Filter(ctx context.Context, st *Statuses, req *Request) (FilterAnswer, error) {
	if m.filter == nil {
		return FilterAnswer{}, errors.New("the module answers check/resource, not check/filter")
	}
	e := &filterEval{m: m, req: req, st: st, approx: m.filter.approx,
		sub: &substituter{m: m, ctx: ctx, req: req, general: map[string]generalValue{}}}
	a, err := e.top(m.filter)
	if failed, ok := errors.AsType[failedSource](err); ok {
		return FilterAnswer{Result: FilterDeny, Reason: failed.Error()}, nil
	}
	if uncalled, ok := errors.AsType[uncalledSource](err); ok {
		return FilterAnswer{Result: FilterDeny, Reason: uncalled.Error()}, nil
	}
	if errors.Is(err, errDenyAll) {
		return FilterAnswer{Result: FilterDeny}, nil
	}
	if errors.Is(err, errFilterTooLong) {
		return tooLongFilter, nil
	}
	if err != nil {
		return FilterAnswer{}, err
	}
	if a.kind == rowsSome {
		if unwritten := a.unwritten(e.declared); len(unwritten) > 0 {
			return FilterAnswer{Result: FilterDeny, Reason: e.unwrittenReason(unwritten)}, nil
		}
	}
	out := filterAnswer(a)
	if out.Result == FilterDeny && out.Reason == "" {
		out.Unknown = e.unknown
	}
	return out, nil
}

// leafStatus is the status of one leaf of a condition: keys of the module that
// hold where the leaf is true, not false, and unknown because a value it reads
// failed. A leaf over the resource (row) has its outcome on every row in them,
// and no key where its outcome differs from row to row for every request.
type leafStatus struct {
	row          bool
	key          string
	three, fails bool
	// whole marks the one leaf of a condition that does not read the
	// resource.
	whole bool
}

// leaves records what the filter reads of condition c on the rows, under
// key and below the targets prefix. A condition that reads the resource gets the status of each leaf; one
// that does not has the same value on every row, and gets one leaf, whole,
// unknown where the check denies over a failed value and false elsewhere:
// where it is not unknown, the filter reads its status alone.
func (fg *filterGen) leaves(key string, prefix dnf, c *cond) [][]leafStatus {
	if !anyLeaf(c, func(l leafRails) bool { return l.row }) {
		k := key + ".w"
		if c.fails {
			fg.record(k+"e", fg.g.product(prefix, c.failedU()))
		}
		return [][]leafStatus{{{key: k, fails: c.fails, whole: true}}}
	}
	out := make([][]leafStatus, len(c.groups))
	for i, grp := range c.groups {
		out[i] = make([]leafStatus, len(grp))
		for j, l := range grp {
			if l.row && l.t.isFalse() && l.f.isFalse() && l.failed.isFalse() {
				out[i][j] = leafStatus{row: l.row}
				continue
			}
			k := fmt.Sprintf("%s.l%d.%d", key, i, j)
			ls := leafStatus{row: l.row, key: k, three: l.undefined(), fails: !l.failed.isFalse()}
			fg.record(k, fg.g.product(prefix, l.t))
			if ls.three {
				fg.nf[k] = fg.g.product(prefix, fg.g.refRule(l.f, prefixRailF, true))
			}
			if ls.fails {
				fg.record(k+"e", fg.g.product(prefix, l.failed))
			}
			out[i][j] = ls
		}
	}
	return out
}

// record adds key with the clauses d to the true set. A key is recorded once:
// the generation fails where a second status takes it ([names.report]).
func (fg *filterGen) record(key string, d dnf) {
	if _, ok := fg.t[key]; ok {
		fg.g.names.report(key, policyir.Clip("two statuses of the filter"))
		return
	}
	fg.order = append(fg.order, key)
	fg.t[key] = d
	if fg.g.pass {
		if fg.inIterate == nil {
			fg.inIterate = map[string]bool{}
		}
		fg.inIterate[key] = true
	}
}

// passKeys returns the keys that the module answers per pass: those inside
// an iterate whose true or false clauses read the pass. Any other key has one
// value in every pass, so the module answers it once.
func (fg *filterGen) passKeys() map[string]bool {
	out := map[string]bool{}
	for key := range fg.inIterate {
		if fg.g.readsPass(fg.t[key]) || fg.g.readsPass(fg.nf[key]) {
			out[key] = true
		}
	}
	return out
}

// readsScopeKey reports whether the placeholder name reads a key of the
// permission scope, whose value differs from one pass to the next.
func readsScopeKey(name string) bool { return strings.HasPrefix(name, "subject.permissionScope.") }
