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
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonpath"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// Options select how the generator writes a module and which modules and
// records it adds beside it. The zero value is not the default; use
// [DefaultOptions].
type Options struct {
	// Package is the Rego package of the module; data.<Package>.allow is
	// whether the request is allowed. [Options.Decision] adds a second module
	// in the package <Package>_decision.
	Package string
	// Flat inlines a positive flag of a child into its parent, so that an
	// ALLOW rule under neutral ancestors becomes one clause of allow. Without
	// it every node's flag is a rule of its own.
	Flat bool
	// ProductLimit is the budget of a product of two disjunctions: a larger
	// product moves one factor into a helper rule.
	ProductLimit int
	// RefFanout is the most clauses a reference to a node's rule is copied
	// into; a larger product moves the other factor into a helper rule.
	RefFanout int
	// SharedClauses is the threshold over which a factor of a product becomes a
	// rule that every product of the module over the same clauses reads. It
	// does not bound the copies: a product keeps a longer factor inline where
	// only that factor has clauses the rule index can use, and [gen.once]
	// writes back a rule that few clauses read. A condition that compares two
	// operands is a rule below the threshold too ([gen.ruleRail]).
	SharedClauses int
	// AliasClauses is the most clauses of a rule that other clauses reference
	// directly; a larger rule gets a one-clause alias.
	AliasClauses int
	// Groups moves the subject-only part of each condition into a subject
	// group that Go evaluates before Eval.
	Groups bool
	// FirstApproximation makes the filter of [GenerateFilter] give no rows
	// for a node any of whose children denies some rows by a predicate,
	// instead of subtracting the predicate.
	FirstApproximation bool
	// AccessDepth is the deepest level of a decision that subject allowed or
	// denied names and a copy of the tree answers; the decision that a request
	// asks for is at level 0. The leaf that names a deeper one is an unknown
	// value (ADR-0098 R32).
	AccessDepth int
	// Report fills [Module.Report].
	Report bool
	// Decision fills [Module.DecisionText], a second module that a denial
	// evaluates, so that the module of allow keeps its size. Its package is
	// <Package>_decision, and it holds allow, maybe, and decision. maybe
	// holds where any of these holds:
	//   - some top-level node may permit;
	//   - the root may permit in a case of a target over a failed source
	//     ([regions.permit]): the root is on the failed rail, or such a
	//     target is on a node that may deny and the root may permit once
	//     each such target is false, or two or more such targets are unknown;
	//   - whether the root denies is unknown ([regions.deny]): the root may
	//     deny and cannot once each target over a failed source is false.
	// decision is permit where allow holds; unknown where it does not but
	// maybe does, so the denial depends on a value or a source the agent
	// could not read, a part of [Module.Failures] included; deny otherwise.
	Decision bool
	// negateNotF makes every three-valued condition read where it is not
	// false as the negation of its false rail ([cond.notF]), so that a test
	// can compare that rail with the rails of the leaves.
	negateNotF bool
}

// maxAccessLevel is the deepest level at which the agent evaluates a decision
// that subject allowed or subject denied names (ADR-0098 R32). The decision a
// request asks for is at level 0, and a nested one is one level deeper than the
// decision that reads it.
// The Limits section of components/authz-agent/README.md lists this limit.
const maxAccessLevel = 5

// DefaultOptions returns flat clauses, a product limit of 16, at most 8
// clauses per rule reference or rule, and access copies to level 5. Subject
// groups, the first approximation of the filter, the report, and the decision
// module are off.
func DefaultOptions() Options {
	return Options{Package: "gen", Flat: true, ProductLimit: 16, SharedClauses: 4, RefFanout: 8, AliasClauses: 8, AccessDepth: maxAccessLevel}
}

// Module holds generated Rego and the data Go needs to evaluate it.
// Callers may evaluate a module returned by [Generate] or [GenerateFilter]
// concurrently. Evaluation leaves it unchanged. Once shared, callers must
// not modify its fields or the data they refer to. Call [Module.ReleaseSource]
// before sharing the module if the queries no longer need the source.
type Module struct {
	index   *readIndex
	keyRefs [2]*Ref // resource type and operation, in the order used by keyClauses
	// keys holds what [Module.ForEntries] read of the types and the operations
	// of its request; nil for a module of [Generate] or [GenerateFilter].
	keys *keyReads
	// network holds the operands whose record a built-in function returns, by ID.
	network map[string]*Ref
	locals  localSources
	// Text is the Rego source.
	Text string
	// Refs are the operands the module reads, in the order they were
	// assigned.
	Refs []Read
	// Iterates is set when the module reads the passes of an iterate over
	// subject.permissionScope, which [Project] takes from [Request.Scope].
	Iterates bool
	// DecisionText is the decision module, empty without
	// [Options.Decision].
	DecisionText string
	// Groups are the subject groups of the module, by ID.
	Groups map[string]Group
	// Stats counts what the generator produced.
	Stats Stats
	// Report holds the [LeafReport] of every comparison, when
	// [Options.Report] is set.
	Report []LeafReport
	// Failures lists the parts of the tenant the module cannot evaluate on
	// any request, in the order the generator met them; [Failure] says how
	// each decides a resource.
	Failures []Failure

	// pips holds the tenant's PIP declarations, which the request of a
	// GENERAL or FILTERED PIP reads, and placeholders the keys of the
	// subject's operands those requests put into them.
	pips         func(string) (*policyir.PIP, bool)
	placeholders []string
	// permissionsFail is set where the declarations of the tenant's MAPPING
	// PIPs fail subject.permissions on every request ([mappingDeclFaults]), and
	// scopePIP decides the permission scope that [Module.ReadScope] reads
	// ([scopePIPOf]); nil for none.
	permissionsFail bool
	scopePIP        *policyir.PIP
	// mapIx indexes the tenant's mapping tables, nil where no request of the
	// module reads subject.permissions, and ix the subject groups; both are
	// built with the module, so a request only reads them.
	mapIx *mappingIndex
	ix    *groupIndex
	// groupSets hold the groups of ix that a request may read.
	groupSets []*groupSet
	// readsRoles is set where a simplified policy of the module names a role:
	// the module then reads the roles of the request, and [Project] checks
	// them ([checkRoles]).
	readsRoles bool
	// plans holds the plan of the call of each GENERAL or FILTERED PIP a
	// condition or a filter predicate of the tenant reads ([gen.plan]); a module
	// of [Generate] holds the plans of PIPs only a predicate reads too, and
	// never calls them.
	plans      map[*policyir.PIP]*callPlan
	replyPaths map[string]*jsonpath.Path

	// filter is the tree a module of [GenerateFilter] answers the statuses
	// of; nil for a module of [Generate].
	filter *filterPlan
	// shared holds the rules over iterate passes that the items of a bulk
	// request share; nil for none.
	shared *sharedPasses
	// narrowed is set on a view that [Module.forPairs] selected, whose
	// failing holds [Module.ApplicableParts].
	narrowed bool
	failing  []string
	// unevaluated holds the names that [Module.UnevaluatedOperations] returns.
	unevaluated []string
}

// Stats counts what the generator produced. Clauses, AllowClauses,
// UnguardedAllow, Rules, and Bytes describe [Module.Text], the module of
// allow.
type Stats struct {
	Leaves, ThreeValuedConds, Lookups            int
	Clauses, AllowClauses, UnguardedAllow, Rules int
	Materialized, AccessCopies, Iterates, Bytes  int
	// DecisionClauses counts the clauses of [Module.DecisionText].
	DecisionClauses int
	NoTemplate      map[string]int
}

type nodeKind int

const (
	kindRule nodeKind = iota
	kindPolicy
	kindSet
	kindSimplified
	kindUnknown // a set or a policy the agent never executes: it has no children, and its decision is unknown everywhere
	kindIterate // an iterate set: its only kid is the set evaluated in one pass
)

type node struct {
	kind   nodeKind
	id     string
	alg    policyir.Algorithm
	tgt    *cond
	kids   []*node
	cond   *cond
	effect string // ALLOW, DENY, NA
	simp   []simpKid
	// pred names the rule as the custom predicates of a filter name it.
	pred predicateID
	// own is where the node's decision is unknown by itself: [unknownAlways]
	// or [failsWithTheScope], nil for a node whose decision its children give.
	own *ownFailure
	// underFailed is set where the target of the node or of a node above it
	// may read a failed source. There [gen.unknownBelow] counts the node,
	// unless [anyNode] skips it, where its target or condition
	// [readsUndecided], and dependsOnUnknown carries that unknown value up.
	underFailed bool
	// failing is the [Failure.Part] of an isolated set or policy, empty for
	// any other node.
	failing string
}

// ownFailure holds where a node's decision is an unknown value by itself, and
// where it is not. Where it is, the node's bounds are [deny, permit] under its
// target. Where failed is set, the unknown value is also a failed value of
// ADR-0098, so the node is on the failed rail there and denies the resource
// whatever the other nodes give (R11); otherwise R2 alone decides the
// resource.
type ownFailure struct {
	at, not dnf
	failed  bool
}

// failsAt is where n's decision is unknown by itself.
func (n *node) failsAt() dnf {
	if n.own == nil {
		return dnfFalse
	}
	return n.own.at
}

// failedAt is where n is on the failed rail by itself: where [node.failsAt]
// holds, for a node whose unknown decision is a failed value.
func (n *node) failedAt() dnf {
	if n.own == nil || !n.own.failed {
		return dnfFalse
	}
	return n.own.at
}

// runs is where n does not fail by itself, so its children decide it.
func (n *node) runs() dnf {
	if n.own == nil {
		return dnfTrue
	}
	return n.own.not
}

type simpKid struct {
	match clause
	roles dnf
	c     *cond
	// keys are the resource type and the operation that match compares.
	keys readKey
	pred predicateID
}

type groupOwner struct {
	condition *policyir.Condition
	// A simplified policy can match roles without a condition.
	roles *policyir.SimplifiedPolicy
}

type gen struct {
	targets   map[*policyir.Condition][][]leafRails
	groupUses map[groupOwner]map[string]bool
	locals    localSources
	operands  map[*policyir.Condition][]*side
	tab       *spectables.Table
	tree      *policyir.Tree
	opt       Options
	nodes     spectables.Nodes
	// readsRoles is set once a simplified policy names a role
	// ([Module.readsRoles]).
	readsRoles bool

	refs    map[string]*Ref
	refList []*Ref
	// vars maps the [Ref.Var] of each reference to its ID.
	vars map[string]string

	rules map[string]dnf
	// classes memoizes [gen.ruleClass].
	classes map[string]int
	// bounds memoizes [gen.ruleBound]; [gen.finish], which rewrites the rules,
	// starts it anew.
	bounds map[boundKey]ruleBound
	// passFrees memoizes what [gen.passFreeExpr] returns for a rule, until
	// [gen.finish] rewrites the rules.
	passFrees map[boundKey]dnf
	// factors names the rules [gen.factor] returns a reference to.
	factors map[string]bool
	// elements holds, for a set or a function of a number, what follows the
	// name in the head of each clause.
	elements  map[string][]string
	order     []string
	memo      map[string]string
	counters  map[string]int
	anyBodies map[anyKey]anyBody
	condMemo  map[string]*cond
	// outsides holds [gen.outside] of each reference, in a pass and out of one.
	outsides map[outsideKey]outsideRead
	// applies holds [gen.childrenApply] of each node.
	applies map[*node]dnf
	// read holds the conditions whose rails the generator took. A false
	// entry means only the cases under [gen.failedDenialBelow] read it.
	read map[*policyir.Condition]bool
	// forFailedDenial marks reads needed only where a node may deny
	// under a target over a failed source ([regions.permit], [regions.deny]).
	forFailedDenial bool

	fixedOp    *string
	fixedDepth int
	decNames   map[string]string
	decRoots   map[string]*node
	decOrder   []string
	// unevaluated holds the [operationPart] of each operation whose decision
	// lies deeper than [Options.AccessDepth].
	unevaluated map[string]bool
	// asks maps a condition, and then an operation, to the operations whose
	// decisions the decision for that operation reads in the condition. The
	// copies of the tree for the operation give them, without a decision that
	// the copy excludes ([gen.excluded]).
	asks map[*policyir.Condition]map[string]map[string]bool
	// copyPrefix starts the node IDs of the copy of the tree a decision for
	// another operation reads: the decision's name and _; empty in the tree
	// itself.
	copyPrefix string
	names      names
	// light holds the rules that are not a node's or a product's: condition
	// rails and decisions for another operation.
	light map[string]bool

	groups   map[string]Group
	groupIDs map[string]string
	// factorIDs numbers the factors of the groups by their keys.
	factorIDs map[string]int

	// sources holds what the comments say of each node, by label; shared
	// holds the rules several nodes may read, and ruleHeads the comment
	// lines of a condition rail: the condition and the outcome it holds at.
	sources   map[string]nodeSource
	shared    map[string]bool
	ruleHeads map[string][]string

	stats Stats
	// pass is set while the generator translates the subtree of an iterate
	// set, whose rules are functions of the pass p.
	pass bool
	// underFailed is set while the generator translates the subtree of a
	// node whose target may read a failed source ([node.underFailed]).
	underFailed bool
	// excluded is set while the generator translates a part of a copy of the
	// tree that no request of the copy reaches: the nodes below a target that
	// is false for the operation of the copy, and a disjunct with a comparison
	// that is. subject allowed or denied there reads no decision.
	excluded bool
	// sharedPasses names the rules <node>_any_<flag> that the items of a bulk
	// request may share ([gen.anyPass]); [gen.sharedPassesOf] keeps those
	// the emitted text calls.
	sharedPasses []string
	// params holds the rules that are functions of the pass.
	params map[string]bool

	where    whereNow
	report   []LeafReport
	failures []Failure
	// failureAt indexes failures by the Failure with Filter unset.
	failureAt map[Failure]int
	// pipFits holds what fitPIP found in each declaration, and mapFit what
	// fitMappings found in the MAPPING PIPs, nil until a place reads them.
	pipFits map[pipFitKey]pipFit
	mapFit  *pipFit
	// plans holds the plan of each declaration's call ([gen.plan]).
	plans map[*policyir.PIP]*callPlan
	// filterPIPs holds the GENERAL and FILTERED PIPs a filter predicate or a
	// parameter of a customPredicate reads, whose placeholders the module
	// resolves as it does those of the PIPs a condition reads.
	filterPIPs     []*policyir.PIP
	predicateCalls map[predicateID][]*policyir.PIP
	// mapListed holds the faults of mapFit once a place lists them
	// ([gen.readMappings]).
	mapListed mappingListing
	// mapIx indexes the tenant's mapping tables ([gen.mappingIndex]).
	mapIx *mappingIndex

	uncertainMemo    map[*node]bool
	failsMemo        map[*node]bool
	unknownMemo      map[*node]bool
	failedDenialMemo map[*node]bool
	openTargetMemo   map[*node]bool
	denyMemo         map[denyKey]dnf
	flagItemMemo     map[flagItemKey]bool
	// textReads memoizes [gen.readsOf] by the text of an expression, and
	// written holds the text of each expression a module holds ([gen.write]).
	textReads map[string]exprReads
	written   map[string]bool
	// passRules memoizes [gen.ruleReadsPass]
	passRules map[string]bool

	// taken holds the rails that the module reads of each condition
	// ([cond.takes]), and excluding the clauses of [gen.excludes].
	taken     map[*policyir.Condition][]dnf
	excluding []dnf

	// filter is set while the generator translates the tree for
	// check/filter, where a comparison that reads the resource is unknown.
	filter bool
	// probe is the generator [gen.refuses] translates targets in; nothing
	// reads its output. probing is set in it.
	probe   *gen
	probing bool
	// failing holds the parts that [gen.note] appended and no condition has
	// taken yet. condFailing holds the parts that the translation of each
	// condition noted.
	failing     []string
	condFailing map[*policyir.Condition][]string
}

// Generate translates the policy tree of a tenant into one Rego module that
// answers check/resource as the profile agent of the specification does. The
// leaves come from the agent profile of tab. A tree with a form the agent
// cannot execute gives a [*RejectedError]; any other error is a defect of the
// export or the generator. With a [*RejectedError] the module carries only
// the statistics gathered up to it; with any other error it may be nil. A part
// of the tree the agent cannot evaluate still generates, and
// [Module.Failures] lists it.
func Generate(tree *policyir.Tree, tab *spectables.Table, opt Options) (*Module, error) {
	g, err := newGen(tree, tab, opt)
	if err != nil {
		return &Module{Stats: g.stats}, err
	}
	return g.check()
}

// check returns the module that [Generate] describes.
func (g *gen) check() (*Module, error) {
	tops, err := g.tops()
	if err != nil {
		return &Module{Stats: g.stats}, err
	}
	if err := g.decisions(); err != nil {
		return nil, err
	}
	allows := make([]dnf, len(tops))
	for i, t := range tops {
		d, err := g.flag(t, surePermit)
		if err != nil {
			return nil, err
		}
		allows[i] = d
	}
	failed := make([]dnf, len(tops))
	for i, t := range tops {
		d, err := g.flag(t, onFailedRail)
		if err != nil {
			return nil, err
		}
		failed[i] = d
	}
	// a rule that applies with a condition over a failed value denies the
	// resource whatever the other rules give
	// allow reads the rule even where it has no clause, so that an edit of
	// one set that makes it fail changes no line of another
	anyFailed := union(failed...)
	if !anyFailed.isFalse() {
		g.rule(ruleFailed, anyFailed)
	}
	allow := union(allows...)
	maybe := dnfFalse
	if g.opt.Decision {
		maybes := make([]dnf, len(tops))
		for i, t := range tops {
			d, err := g.flag(t, mayPermit)
			if err != nil {
				return nil, err
			}
			maybes[i] = d
		}
		root := &node{kind: kindSet, id: g.names.node("tops", nodePlace{}), alg: policyir.AlgorithmPermitOverrides, tgt: g.constCond(true),
			kids: tops}
		// maybe reads the failed rail through the rule allow reads it by
		r := regions{g: g, root: root, read: func(f nodeFlag) (dnf, error) {
			if f == onFailedRail {
				if anyFailed.isFalse() {
					return dnfFalse, nil
				}
				return failedRef, nil
			}
			return g.flag(root, f)
		}}
		deny, err := r.deny()
		if err != nil {
			return nil, err
		}
		permit, err := r.permit()
		if err != nil {
			return nil, err
		}
		maybe = union(append(maybes, deny, permit)...)
	}
	m := g.newModule()
	if g.opt.Decision {
		m.DecisionText, g.stats.DecisionClauses = g.module(g.opt.Package+"_decision", allow, maybe, true)
	}
	m.Text, g.stats.Clauses = g.module(g.opt.Package, allow, nil, false)
	if g.names.clash != nil {
		return &Module{Stats: g.stats}, g.names.clash
	}
	g.selectReads(m, tops)
	m.shared = g.sharedPassesOf(m)
	g.stats.Bytes = len(m.Text)
	g.stats.AllowClauses = len(allow)
	for _, c := range allow {
		if !guarded(dnf{c}) {
			g.stats.UnguardedAllow++
		}
	}
	m.Stats = g.stats
	return m, nil
}

// newGen returns a generator of the tree under opt, or a [*RejectedError]
// when the tree holds a form the agent cannot execute; the generator then
// carries only its statistics.
func newGen(tree *policyir.Tree, tab *spectables.Table, opt Options) (*gen, error) {
	g := &gen{taken: map[*policyir.Condition][]dnf{}, targets: map[*policyir.Condition][][]leafRails{},
		groupUses: map[groupOwner]map[string]bool{}, operands: map[*policyir.Condition][]*side{}, tab: tab, tree: tree, opt: opt, refs: map[string]*Ref{}, vars: map[string]string{}, rules: map[string]dnf{}, classes: map[string]int{}, bounds: map[boundKey]ruleBound{}, passFrees: map[boundKey]dnf{}, factors: map[string]bool{}, elements: map[string][]string{},
		memo: map[string]string{}, counters: map[string]int{}, anyBodies: map[anyKey]anyBody{},
		condMemo: map[string]*cond{}, outsides: map[outsideKey]outsideRead{}, applies: map[*node]dnf{}, read: map[*policyir.Condition]bool{}, decNames: map[string]string{}, unevaluated: map[string]bool{}, asks: map[*policyir.Condition]map[string]map[string]bool{}, decRoots: map[string]*node{},
		groups: map[string]Group{}, groupIDs: map[string]string{}, factorIDs: map[string]int{},
		params: map[string]bool{}, uncertainMemo: map[*node]bool{}, failsMemo: map[*node]bool{},
		unknownMemo: map[*node]bool{}, failedDenialMemo: map[*node]bool{}, openTargetMemo: map[*node]bool{},
		sources: map[string]nodeSource{}, shared: map[string]bool{}, ruleHeads: map[string][]string{}, light: map[string]bool{},
		names: newNames()}
	g.stats.NoTemplate = map[string]int{}
	g.locals = prepareLocalSources(tree.PIPs)
	rej := &RejectedError{}
	for _, f := range tree.Unsupported() {
		rej.Rejections = append(rej.Rejections, Rejection{Where: f.Where, Form: f.Form, Text: f.Text})
	}
	rej.Rejections = append(rej.Rejections, g.predicateSources()...)
	if len(rej.Rejections) > 0 {
		return g, rej
	}
	g.nodes = tab.Nodes()
	return g, nil
}

// regions are where the decision of the request itself is unknown, so that its
// denial names a source ([Options.Decision]). The root is a PERMIT_OVERRIDES
// set with a true target over the top-level nodes of the tree, and read gives
// a flag of it. Each target over a failed source is read in two cases, as
// ADR-0099 R10 reads it and as false; the decision is unknown where the two
// cases give different outcomes, or where a node or a rule over a failed
// value applies (ADR-0098 R4). subject allowed and subject denied read
// mayPermitAnyValue instead ([gen.access]).
type regions struct {
	g    *gen
	root *node
	read func(nodeFlag) (dnf, error)
}

// permit returns where the root may permit in a case of [regions]: where it
// may permit once each target over a failed source is false
// (mayPermitSkipFailed), where two or more such targets are unknown and the
// decision of a case where some hold and others do not is not read
// ([gen.manyFailedTargets]), and where the root is on the failed rail. It
// also holds where the root permits for sure, so whether the root permits is
// unknown where it holds and surePermit does not. Where no such target is on
// a node that may deny, the two cases are one, and only the failed rail
// remains.
func (r regions) permit() (dnf, error) {
	failed, err := r.read(onFailedRail)
	if err != nil || !r.g.failedDenialBelow(r.root) {
		return failed, err
	}
	r.g.forFailedDenial = true
	defer func() { r.g.forFailedDenial = false }()
	skip, err := r.read(mayPermitSkipFailed)
	if err != nil {
		return nil, err
	}
	return union(skip, r.g.manyFailedTargets(r.root), failed), nil
}

// deny returns where the root may deny (mayDeny) and cannot once each target
// over a failed source is false (mayDenySkipFailed): whether it denies
// depends on that target.
func (r regions) deny() (dnf, error) {
	if !r.g.failedDenialBelow(r.root) {
		return dnfFalse, nil
	}
	r.g.forFailedDenial = true
	defer func() { r.g.forFailedDenial = false }()
	lo, err := r.read(mayDeny)
	if err != nil {
		return nil, err
	}
	known, err := r.read(mayDenySkipFailed)
	if err != nil || lo.isFalse() || known.isTrue() {
		return dnfFalse, err
	}
	return r.g.product(lo, r.g.refRule(known, prefixAnd, true)), nil
}

// decBody returns the clauses of flag f of the decision for another operation
// name: some top-level node of its copy of the tree has f. The root has no
// target of its own, and as in [gen.check], a permit or a failure of any
// top-level node is one of the root.
func (g *gen) decBody(name string, f nodeFlag) (dnf, error) {
	return g.anyKid(g.decRoots[name], f, false)
}

// decFlag returns the rule that flag f of the copy name
// reads, or "" where f is false whatever the request: onFailedRail where no
// value of the copy may fail. mayPermitAnyValue of a copy no unknown value
// reaches is its surePermit.
func (g *gen) decFlag(name string, f nodeFlag) string {
	root := g.decRoots[name]
	switch {
	case f == onFailedRail && !g.fails(root):
		return ""
	case f == mayPermitAnyValue && !g.mayDiffer(root, f.targets):
		f = surePermit
	}
	rule := name + "_" + f.String()
	g.light[rule] = true
	return rule
}

// ruleRef is a reference to rule r, or its negation.
func ruleRef(r string, neg bool) dnf {
	t := r
	if neg {
		t = "not " + r
	}
	return dnf{{{cls: clsCheck, text: t, rule: r}}}
}

// decisions adds the rules of the bounds of each decision for another
// operation that a subject allowed or denied leaf reads.
func (g *gen) decisions() error {
	for _, name := range g.decOrder {
		for _, f := range []nodeFlag{surePermit, mayPermitAnyValue, onFailedRail} {
			rule := g.decFlag(name, f)
			if rule == "" || f != surePermit && rule == g.decFlag(name, surePermit) {
				continue
			}
			body, err := g.decBody(name, f)
			if err != nil {
				return err
			}
			g.rule(rule, body)
		}
	}
	return nil
}

// newModule returns the module of the references the generator assigned,
// without its text and without what a request reads of them
// ([gen.selectReads]).
func (g *gen) newModule() *Module {
	tree := g.tree
	// Keep the first declaration of each name, as Tree.PIP does. A method
	// value of tree.PIP would keep every policy alive after compilation.
	declarations := make(map[string]*policyir.PIP, len(tree.PIPs))
	for _, p := range tree.PIPs {
		if _, seen := declarations[p.Name]; !seen {
			declarations[p.Name] = p
		}
	}
	lookup := func(name string) (*policyir.PIP, bool) { p, ok := declarations[name]; return p, ok }
	m := &Module{locals: g.locals, network: map[string]*Ref{}, Iterates: g.stats.Iterates > 0, Groups: g.groups, Report: g.report,
		Failures: g.failures, pips: lookup, permissionsFail: len(mappingDeclFaults(tree.PIPs)) > 0, scopePIP: scopePIPOf(tree.PIPs),
		ix: newGroupIndex(g.groups), readsRoles: g.readsRoles,
		unevaluated: slices.Sorted(maps.Keys(g.unevaluated))}
	if m.ix != nil {
		m.groupSets = []*groupSet{m.ix.whole()}
	}
	var decls []*policyir.PIP
	for _, r := range g.refList {
		m.Refs = append(m.Refs, r.whole())
		if r.Network {
			m.network[r.ID] = r
		}
		if r.pip != nil {
			decls = append(decls, r.pip)
		}
	}
	if g.filter {
		// only check/filter calls the PIPs a filter predicate reads
		decls = append(decls, g.filterPIPs...)
	}
	for _, decl := range decls {
		for _, k := range pipPlaceholders(decl, g.plan(decl)) {
			if !slices.Contains(m.placeholders, k) {
				m.placeholders = append(m.placeholders, k)
			}
		}
	}
	if g.readsPermissions(m) {
		m.mapIx = g.mappingIndex()
	}
	m.plans = g.plans
	for _, plan := range m.plans {
		plan.inFilter = g.filter
		if plan.reply != nil {
			if m.replyPaths == nil {
				m.replyPaths = make(map[string]*jsonpath.Path)
			}
			m.replyPaths[plan.jp] = plan.reply
		}
	}
	return m
}

// readsPermissions reports whether a request of m may read
// subject.permissions, which [Module.permissions] gives from the mapping
// index: an operand of m reads it, or a
// place of check/filter read the mapping tables at the load
// ([gen.readMappings]), as a placeholder of a filter predicate does.
func (g *gen) readsPermissions(m *Module) bool {
	return g.filter && g.mapFit != nil ||
		slices.ContainsFunc(m.Refs, func(r Read) bool { return r.Kind == spectables.KindSubjPermissions })
}

// plan returns the plan of the call of decl ([planCall]), made once per
// declaration.
func (g *gen) plan(decl *policyir.PIP) *callPlan {
	if p, ok := g.plans[decl]; ok {
		return p
	}
	if g.plans == nil {
		g.plans = map[*policyir.PIP]*callPlan{}
	}
	p := planCall(decl, g.tree.PIP)
	g.plans[decl] = p
	return p
}

func (g *gen) fresh(p string) string {
	g.counters[p]++
	return fmt.Sprintf("%s%d", p, g.counters[p])
}

// -- tree -------------------------------------------------------------------

// nodeID returns the ID of the node with label, which starts the names of its
// rules. The node is the one that g.where names.
func (g *gen) nodeID(label string) string {
	at := g.here()
	at.place = ""
	return g.names.node(g.copyPrefix+label, at)
}

// tops translates the top-level sets and simplified groups into nodes in the
// order of their labels.
func (g *gen) tops() ([]*node, error) {
	var tops []*node
	labels := newSetLabels(g.tree)
	for _, sg := range g.tree.Simplified {
		n, err := g.simplified(sg, labels.label(sg.ID))
		if err != nil {
			return nil, err
		}
		if n != nil {
			tops = append(tops, n)
		}
	}
	for _, s := range g.tree.Sets {
		n, err := g.set(s, labels.label(s.ID), "")
		if err != nil {
			return nil, err
		}
		tops = append(tops, n)
	}
	// the module lists the sets by label, so where a set stands depends
	// on its label alone, not on the sets before it or on whether it is
	// simplified
	slices.SortStableFunc(tops, func(a, b *node) int { return naturalCompare(a.id, b.id) })
	return tops, nil
}

// naturalCompare orders a and b as strings, but a run of digits by its
// number: set_x_p2 before set_x_p10. Strings that differ only in leading
// zeros stand in byte order.
func naturalCompare(a, b string) int {
	if c := naturalRuns(a, b); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func naturalRuns(a, b string) int {
	for a != "" && b != "" {
		da, db := digitRun(a), digitRun(b)
		if da > 0 && db > 0 {
			na, nb := strings.TrimLeft(a[:da], "0"), strings.TrimLeft(b[:db], "0")
			if c := cmp.Compare(len(na), len(nb)); c != 0 {
				return c
			}
			if c := strings.Compare(na, nb); c != 0 {
				return c
			}
			a, b = a[da:], b[db:]
			continue
		}
		if a[0] != b[0] {
			return cmp.Compare(a[0], b[0])
		}
		a, b = a[1:], b[1:]
	}
	return cmp.Compare(len(a), len(b))
}

func digitRun(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

func (g *gen) fold(s string) string {
	l, _ := literal(policyir.String{Value: s})
	return l.key
}

// simplified translates a simplified group whose node has label.
func (g *gen) simplified(sg *policyir.SimplifiedGroup, label string) (*node, error) {
	saved := g.where
	defer func() { g.where = saved }()
	g.where = inSet(sg.ID, label)
	n := &node{kind: kindSimplified, id: g.nodeID(label)}
	g.source(label, "", fmt.Sprintf("simplified %q %q, resourceType %q", sg.ID, commentLine(sg.Name), sg.ResourceType))
	for i, p := range sg.Policies {
		pl := fmt.Sprintf("%s_p%d", label, i+1)
		g.where = g.where.inPolicy(p.ID, pl)
		g.source(pl, label, fmt.Sprintf("simplified policy %q, operation %q, roles %q", p.ID, p.Operation, p.Roles),
			"condition: "+condText(p.Condition))
		simpSrc := func(atom string) *exprSrc { return &exprSrc{node: pl, atom: atom} }
		// a simplified group is never global: [policyir.SimplifiedGroup]
		// names one resource type, ALL included
		r, err := g.ref(policyir.ResourceType{}, spectables.KindResourceType, false)
		if err != nil {
			return nil, err
		}
		r.read |= fieldBit(fieldKey)
		m := clause{{cls: clsTargetEq, text: "input." + fieldKey + refIndex(r.ID) + " == " + lit(g.fold(sg.ResourceType)),
			src: simpSrc("resourceType == " + lit(sg.ResourceType))}}
		op := p.Operation
		if g.fixedOp != nil {
			if op != "ALL" && g.fold(op) != g.fold(*g.fixedOp) {
				continue
			}
		} else if op != "ALL" {
			r, err := g.ref(policyir.Operation{}, spectables.KindOperation, false)
			if err != nil {
				return nil, err
			}
			r.read |= fieldBit(fieldKey)
			m = conj(m, clause{{cls: clsTargetEq, text: "input." + fieldKey + refIndex(r.ID) + " == " + lit(g.fold(op)),
				src: simpSrc("operation == " + lit(op))}})
		}
		var roles dnf
		keys, err := g.roleKeys(p.Roles)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			g.readsRoles = true
			roles = append(roles, clause{{cls: clsIndexIn, text: lit(k) + " in input." + memberRoleKeys,
				test: &test{kind: "has", ref: memberRoleKeys, val: k}, src: simpSrc("role " + lit(k))}})
		}
		roles = union(roles)
		// a simplified policy without a condition grants by its operation and
		// roles: the specification evaluates no condition for it, so the
		// profile's absent expression does not apply
		c := g.constCond(true)
		c.owner.roles = p
		if p.Condition != nil {
			var err error
			if c, err = g.cond(p.Condition, spectables.PlaceSimplified, ""); err != nil {
				return nil, err
			}
		}
		reads := readKey{typ: folded(sg.ResourceType)}
		if op != "ALL" {
			reads.op = folded(op)
		}
		n.simp = append(n.simp, simpKid{match: m, roles: roles, c: c, keys: reads, pred: predicateID{sg.ID, p.ID, ""}})
	}
	if len(n.simp) == 0 && g.fixedOp != nil {
		return nil, nil
	}
	return n, nil
}

// roleKeys returns the keys of which [Input.RoleKeys] holds one exactly where
// subject.roles CONTAINS ANY roles holds, the rule target of a simplified
// policy of roles. They are the keys that a rule of any other set compares.
func (g *gen) roleKeys(roles []string) ([]string, error) {
	if len(roles) == 0 {
		return nil, nil
	}
	target := policyir.List{}
	for _, r := range roles {
		target.Items = append(target.Items, policyir.String{Value: r})
	}
	if len(roles) > 1 {
		target.Raw = "'" + strings.Join(roles, "','") + "'"
	}
	l, err := literalSplit(target, g.splitList)
	if err != nil {
		return nil, err
	}
	return l.own, nil
}

// alg returns the algorithm of a node, the profile's absent algorithm when
// the node names none.
func (g *gen) alg(a policyir.Algorithm) policyir.Algorithm {
	if a == policyir.AlgorithmAbsent {
		return policyir.Algorithm(g.nodes.AbsentAlgorithm)
	}
	return a
}

// The unknown decisions a node can have by itself, whatever its children
// give. Any other node has none: its children decide it.
var (
	// unknownAlways is the decision of a set or a policy the agent never
	// executes (a set legacy never evaluates or a damaged export leaves
	// unusable, or a set or a policy with a MATCH pattern or an operand the
	// agent refuses): unknown wherever the node's target lets it apply. It is
	// an unknown value of item 5 or 7 of ADR-0098, and never a failed value,
	// so R2 alone decides a resource that depends on it.
	unknownAlways = &ownFailure{at: dnfTrue, not: dnfFalse}
	// failsWithTheScope is the decision of an iterate the agent executes: it
	// reads its permission scope, a source, so it has a failed value where
	// that scope failed.
	failsWithTheScope = &ownFailure{at: dnf{{{cls: clsCheck, text: scopeFailed}}},
		not: dnf{{{cls: clsCheck, text: "not " + scopeFailed}}}, failed: true}
)

// effect returns what a rule's effect counts as: ALLOW, DENY, or NA, by the
// profile's effects for any effect other than ALLOW and DENY.
func (g *gen) effect(e policyir.Effect) (string, error) {
	name := string(e)
	if e == policyir.EffectAbsent {
		name = g.nodes.AbsentEffect
	}
	switch name {
	case "ALLOW", "DENY":
		return name, nil
	}
	o, ok := g.nodes.Effects[name]
	if !ok {
		o = g.nodes.Effects["other"]
	}
	switch o {
	case spectables.NodePermit:
		return "ALLOW", nil
	case spectables.NodeDeny:
		return "DENY", nil
	case spectables.NodeNotApplicable:
		return "NA", nil
	}
	return "", fmt.Errorf("effect %q has node outcome %q", e, o)
}

// set translates a policy set whose node has label, under the node parent,
// empty for a top-level set.
func (g *gen) set(s *policyir.PolicySet, label, parent string) (*node, error) {
	saved := g.where
	defer func() { g.where = saved }()
	g.where = inSet(s.ID, label)
	id := g.nodeID(label)
	g.source(label, parent, nodeHead("set", s.ID, s.Name, string(s.Algorithm)),
		"target: "+condText(s.Target))
	reason := s.AlwaysFails
	if s.Isolated != "" {
		reason = "isolated: " + s.Isolated
	}
	tgt, err := g.target(s.Target, spectables.PlaceSetTarget, reason != "")
	if err != nil {
		return nil, err
	}
	savedUnder, savedExcluded := g.underFailed, g.excluded
	g.underFailed = savedUnder || tgt.fails
	g.excludeWhere(tgt.neverHolds())
	defer func() { g.underFailed, g.excluded = savedUnder, savedExcluded }()
	if reason != "" {
		f := Failure{Set: policyir.Clip(s.ID), Reason: policyir.Excerpt(reason)}
		// the part belongs to this node, not to the condition whose subject
		// allowed translates it
		g.record(f)
		return &node{kind: kindUnknown, id: id, tgt: tgt, own: unknownAlways, underFailed: g.underFailed,
			failing: f.Part()}, nil
	}
	n := &node{kind: kindSet, id: id, alg: g.alg(s.Algorithm), tgt: tgt, underFailed: g.underFailed}
	if s.Iterate != nil {
		// The set is evaluated once per pass under the set's algorithm, and
		// the passes combine by the iterate's: the set's node is the one kid
		// of the iterate's node, and its subtree reads the pass.
		g.stats.Iterates++
		g.readScope(s.ID)
		saved := g.pass
		g.pass = true
		defer func() { g.pass = saved }()
		n.tgt = g.constCond(true)
		n.id = g.nodeID(label + "_each")
		it := &node{kind: kindIterate, id: id, alg: g.alg(s.Iterate.Algorithm), tgt: tgt, kids: []*node{n},
			own: failsWithTheScope, underFailed: g.underFailed}
		if err := g.setKids(n, s, label); err != nil {
			return nil, err
		}
		return it, nil
	}
	if err := g.setKids(n, s, label); err != nil {
		return nil, err
	}
	return n, nil
}

// target translates the target c at place of a set or a policy. Where the
// node's own decision is an unknown value under every target (unknown), a
// target with a form the agent does not translate is the condition true
// (ADR-0100 R15) and rejects no tenant.
func (g *gen) target(c *policyir.Condition, place spectables.Place, unknown bool) (*cond, error) {
	if unknown && g.refuses(c, place) {
		return g.constCond(true), nil
	}
	return g.cond(c, place, "")
}

// refuses reports whether the translation of c at place rejects the tenant
// for a form of c. It translates c in g.probe, so the references, failures,
// reports, and statistics of the translation stay out of g. The probe builds
// no copy of the tree for subject allowed or denied ([gen.access]): a
// rejection raised in a copy comes from another node, which g translates and
// rejects on its own.
func (g *gen) refuses(c *policyir.Condition, place spectables.Place) bool {
	if g.probe == nil {
		// newGen has accepted this tree, table, and options for g
		p, _ := newGen(g.tree, g.tab, g.opt)
		p.filter, p.probing = g.filter, true
		g.probe = p
	}
	p := g.probe
	p.where, p.pass, p.underFailed = g.where, g.pass, g.underFailed
	p.fixedOp, p.fixedDepth, p.copyPrefix = g.fixedOp, g.fixedDepth, g.copyPrefix
	_, err := p.cond(c, place, "")
	rej := (*RejectedError)(nil)
	return errors.As(err, &rej)
}

// setKids translates the policies and the nested sets of s, whose node has
// label, into the children of n.
func (g *gen) setKids(n *node, s *policyir.PolicySet, label string) error {
	for i, p := range s.Policies {
		k, err := g.policy(p, fmt.Sprintf("%s_p%d", label, i+1), label)
		if err != nil {
			return err
		}
		n.kids = append(n.kids, k)
	}
	for i, c := range s.Sets {
		k, err := g.set(c, fmt.Sprintf("%s_s%d", label, i+1), label)
		if err != nil {
			return err
		}
		n.kids = append(n.kids, k)
	}
	return nil
}

// policy translates a policy whose node has label, under the set parent.
func (g *gen) policy(p *policyir.Policy, label, parent string) (*node, error) {
	set := g.where.set
	g.where = g.where.inPolicy(p.ID, label)
	g.source(label, parent, nodeHead("policy", p.ID, p.Name, string(p.Algorithm)),
		"target: "+condText(p.Target))
	reason := ""
	if p.Isolated != "" {
		reason = "isolated: " + p.Isolated
	}
	tgt, err := g.target(p.Target, spectables.PlacePolicyTarget, reason != "")
	if err != nil {
		return nil, err
	}
	savedUnder, savedExcluded := g.underFailed, g.excluded
	g.underFailed = savedUnder || tgt.fails
	g.excludeWhere(tgt.neverHolds())
	defer func() { g.underFailed, g.excluded = savedUnder, savedExcluded }()
	if reason != "" {
		f := Failure{Set: policyir.Clip(set), Policy: policyir.Clip(p.ID), Reason: policyir.Excerpt(reason)}
		// the part belongs to this node, not to the condition whose subject
		// allowed translates it
		g.record(f)
		return &node{kind: kindUnknown, id: g.nodeID(label), tgt: tgt, own: unknownAlways, underFailed: g.underFailed,
			failing: f.Part()}, nil
	}
	n := &node{kind: kindPolicy, id: g.nodeID(label), alg: g.alg(p.Algorithm), tgt: tgt, underFailed: g.underFailed}
	for j, r := range p.Rules {
		rl := fmt.Sprintf("%s_r%d", label, j+1)
		g.where = g.where.inRule(r.ID, rl)
		g.source(rl, label, nodeHead("rule", r.ID, r.Name, string(r.Effect)),
			"target: "+condText(r.Target), "condition: "+condText(r.Condition))
		rt, err := g.cond(r.Target, spectables.PlaceRuleTarget, "")
		if err != nil {
			return nil, err
		}
		eff, err := g.effect(r.Effect)
		if err != nil {
			return nil, err
		}
		savedExcluded := g.excluded
		g.excludeWhere(rt.neverHolds())
		rc, err := g.cond(r.Condition, spectables.PlaceRuleCondition, r.Effect)
		g.excluded = savedExcluded
		if err != nil {
			return nil, err
		}
		n.kids = append(n.kids, &node{kind: kindRule, id: g.nodeID(rl), tgt: rt, cond: rc, effect: eff,
			underFailed: g.underFailed || rt.fails, pred: predicateID{set, p.ID, r.ID}})
	}
	return n, nil
}

// -- conditions ---------------------------------------------------------------

// cond is a condition with its rails. groups holds the leaves of each
// disjunct.
type cond struct {
	owner  groupOwner
	g      *gen
	isTrue *bool
	groups [][]leafRails
	three  bool
	// failed is the union of the leaves' [leafRails.failed]; fails is set
	// where it is not false.
	failed dnf
	fails  bool
	t, f   dnf
	done   bool
	// split is set where each leaf is unknown only on its failed rail
	// ([leafRails.failed]) or its unknown rail ([leafRails.unknown]), so its
	// true, false, failed, and unknown rails cover every request whose
	// records lie at points of the leaf's operands, and no leaf reads a
	// value an iterate's pass binds.
	split bool
	// nf holds, for each [failedReading], the rail where the condition is
	// not false, once notFDone is set for it ([cond.notFalse]).
	nf       [failedReadings]dnf
	notFDone [failedReadings]bool
	// text is the condition as its rails' comments name it.
	text string
	// item is set where a leaf reads an operand that differs between the
	// items of a bulk request ([gen.atomReadsItem]).
	item bool
	// undefined is set where a leaf may be neither true nor false
	// ([leafRails.undefined]): three, and a comparison of lists that may have
	// no value. The condition is then not false.
	undefined bool
}

func (g *gen) constCond(v bool) *cond { return &cond{g: g, isTrue: &v} }

func (g *gen) cond(c *policyir.Condition, place spectables.Place, effect policyir.Effect) (*cond, error) {
	if c == nil {
		return g.constCond(g.nodes.AbsentExpression == spectables.OutcomeT), nil
	}
	fixed := ""
	if g.fixedOp != nil {
		fixed = fmt.Sprintf("%s/%d", *g.fixedOp, g.fixedDepth)
	}
	k := fmt.Sprintf("%p|%s|%s|%s|%t|%t", c, place, effect, fixed, g.pass, g.excluded)
	if cc, ok := g.condMemo[k]; ok {
		return cc, nil
	}
	// The leaf's context carries the effect as the rule writes it, which is
	// what a leaf reads, not what the effect counts as at the node: only a
	// written DENY is DENY, an absent effect reads as ALLOW.
	ctx := spectables.Context{Place: place, Effect: spectables.EffectAllow, Disjunction: c.HasOr(), InIterate: g.pass}
	if effect == policyir.EffectDeny {
		ctx.Effect = spectables.EffectDeny
	}
	cc := &cond{owner: groupOwner{condition: c}, g: g, text: condText(c), split: true}
	g.where.place = place
	// subject allowed translates a copy of the tree inside a leaf, and each
	// condition of the copy takes its own parts off the end of g.failing
	mark := len(g.failing)
	excluded := g.excluded
	defer func() { g.excluded = excluded }()
	for _, d := range c.Disjuncts {
		leaves := make([]leafRails, len(d))
		for _, i := range accessLast(d) {
			a := d[i]
			if access, ok := a.(policyir.Access); ok && g.fixedOp != nil && !g.excluded {
				g.ask(c, *g.fixedOp, access.Operation)
			}
			l, err := g.leaf(a, ctx)
			// the comparisons of d come first, so that a nested decision
			// beside one that is false for the copy is not translated
			g.excludeWhere(l.f.isTrue())
			if err != nil {
				if rej := (*RejectedError)(nil); errors.As(err, &rej) {
					return nil, err
				}
				if gp := (*gapError)(nil); errors.As(err, &gp) {
					return nil, &RejectedError{Rejections: []Rejection{{Where: g.whereText(), Form: gp.form,
						Text: policyir.Textf("%s: %s", policyir.Excerpt(policyir.FormatCondition(c)), err)}}}
				}
				return nil, fmt.Errorf("%s: %w", policyir.FormatCondition(c), err)
			}
			l.f = provable(l.f)
			atom := atomText(a)
			l.t = stamp(l.t, &exprSrc{node: g.where.label, atom: atom, outcome: spectables.OutcomeT})
			l.f = stamp(l.f, &exprSrc{node: g.where.label, atom: atom, outcome: spectables.OutcomeF})
			l.failed = stamp(l.failed, &exprSrc{node: g.where.label, atom: atom, outcome: spectables.OutcomeU})
			g.stats.Leaves++
			cc.three = cc.three || l.threeValued
			cc.undefined = cc.undefined || l.undefined()
			// a decided leaf, such as one over an undeclared PIP, reads no
			// operand
			if !l.decided() {
				cc.item = cc.item || g.atomReadsItem(a)
				g.operands[c] = append(g.operands[c], l.operands...)
			}
			// a pass's value has a record for each pass
			cc.split = cc.split && !slices.ContainsFunc(l.refs(), func(r *Ref) bool { return r.Pass })
			cc.failed = union(cc.failed, l.failed)
			cc.fails = !cc.failed.isFalse()
			leaves[i] = l
		}
		g.excluded = excluded
		cc.groups = append(cc.groups, leaves)
	}
	if len(g.failing) > mark {
		if g.condFailing == nil {
			g.condFailing = map[*policyir.Condition][]string{}
		}
		g.condFailing[c] = append(g.condFailing[c], g.failing[mark:]...)
		g.failing = g.failing[:mark]
	}
	if cc.three {
		g.stats.ThreeValuedConds++
	}
	for _, s := range g.operands[c] {
		if s.ref.refusedDefault && s.read.has(fieldSubsetLeft) {
			decl, _ := g.tree.PIP(pipName(s.ref.Key))
			g.failDefault(g.conditionSite(), decl.Name, g.locals[decl])
		}
	}
	if targetPlaces[place] && g.fixedOp == nil {
		g.targets[c] = cc.groups
	}
	for _, l := range slices.Concat(cc.groups...) {
		g.excludes(l.f)
		if g.filter {
			// check/filter answers the rails of each leaf over the rows
			cc.takes(l.t)
			cc.takes(l.f)
			cc.takes(l.failed)
		}
	}
	g.condMemo[k] = cc
	return cc, nil
}

// excludeWhere sets [gen.excluded] where false holds in a copy of the tree. The
// tree itself keeps every nested decision, because the index of applicability
// reads its targets as they are written.
func (g *gen) excludeWhere(isFalse bool) {
	g.excluded = g.excluded || isFalse && g.fixedOp != nil
}

// ask records in g.asks that the decision for the operation by reads in c the
// decision for the operation asked.
func (g *gen) ask(c *policyir.Condition, by, asked string) {
	if g.asks[c] == nil {
		g.asks[c] = map[string]map[string]bool{}
	}
	if g.asks[c][by] == nil {
		g.asks[c][by] = map[string]bool{}
	}
	g.asks[c][by][asked] = true
}

// accessLast returns the indices of d in order, those of subject allowed and
// denied after the others.
func accessLast(d []policyir.Atom) []int {
	var out, access []int
	for i, a := range d {
		if _, ok := a.(policyir.Access); ok {
			access = append(access, i)
		} else {
			out = append(out, i)
		}
	}
	return append(out, access...)
}

// neverHolds reports whether c is false for every request.
func (c *cond) neverHolds() bool {
	if c.isTrue != nil {
		return !*c.isTrue
	}
	return !slices.ContainsFunc(c.groups, func(leaves []leafRails) bool {
		return !slices.ContainsFunc(leaves, func(l leafRails) bool { return l.f.isTrue() })
	})
}

// outside returns where the record of r lies at no point of its domain, where
// no rail of a leaf over r holds. It reads the negation of one rule that holds
// at each point, so a request evaluates it once. It is false for an operand
// of the request body, whose record outside its domain fails the request
// ([record]).
func (g *gen) outside(c *cond, r *Ref) dnf {
	if resourceOperand(r) {
		return dnfFalse
	}
	k := outsideKey{r.ID, g.pass}
	o, ok := g.outsides[k]
	if !ok {
		o.side = &side{kind: r.Kind, ref: r}
		var at dnf
		for _, p := range o.side.points() {
			at = union(at, dnf{o.side.at(p)})
		}
		o.at = g.refRule(at, prefixAnd, true)
		g.outsides[k] = o
	}
	g.operands[c.owner.condition] = append(g.operands[c.owner.condition], o.side)
	return o.at
}

// outsideRead is what [gen.outside] returns for a reference, and the side
// whose fields its rule reads.
type outsideRead struct {
	at   dnf
	side *side
}

// outsideKey is the key of [gen.outside]: a reference, and whether the rule
// is read in a pass.
type outsideKey struct {
	ref  string
	pass bool
}

// targetPlaces are the places of a target.
var targetPlaces = map[spectables.Place]bool{spectables.PlaceRuleTarget: true, spectables.PlacePolicyTarget: true,
	spectables.PlaceSetTarget: true}

func (g *gen) leaf(a policyir.Atom, ctx spectables.Context) (leafRails, error) {
	switch a := a.(type) {
	case policyir.Const:
		if a.Value {
			return leafRails{t: dnfTrue, f: dnfFalse}, nil
		}
		return leafRails{t: dnfFalse, f: dnfTrue}, nil
	case policyir.IsM2M:
		t := &test{kind: "m2m", val: "true"}
		f := &test{kind: "m2m", val: "false"}
		return leafRails{t: dnf{{{cls: clsIndexEq, text: "input." + memberM2M + " == true", test: t}}},
			f: dnf{{{cls: clsIndexEq, text: "input." + memberM2M + " == false", test: f}}}, subjectOnly: true}, nil
	case policyir.Access:
		if g.pass {
			// legacy reads the decision for the operation in the current
			// pass, which needs a copy of the tree per pass
			return leafRails{}, gap(FormGenerator, fmt.Errorf("subject allowed or denied inside iterate"))
		}
		return g.access(a)
	case policyir.Compare:
		return g.compare(a, ctx)
	case policyir.Unsupported:
		return leafRails{}, fmt.Errorf("unsupported %s: %s", a.Form, a.Text)
	}
	return leafRails{}, fmt.Errorf("atom %T", a)
}

// access translates subject allowed/denied 'OP' on resource: the interval of
// the decision for operation OP one level deeper, from a copy of the tree
// where the operation is the constant OP. Deeper than [Options.AccessDepth] it
// is an unknown value that reads nothing, under both operators.
func (g *gen) access(a policyir.Access) (leafRails, error) {
	if g.excluded {
		return leafRails{t: dnfFalse, f: dnfTrue}, nil
	}
	depth := g.fixedDepth + 1
	if depth > g.opt.AccessDepth {
		g.unevaluated[operationPart(a.Operation)] = true
		return leafRails{t: dnfFalse, f: dnfFalse, threeValued: true, undecided: true, unknown: dnfTrue}, nil
	}
	if g.probing {
		// nothing reads the rails a probe gives, and the copy can reject only
		// for another node
		return leafRails{}, nil
	}
	// MATCH compares the operation with case, so two spellings of an
	// operation may get two decisions and each has a copy of its own.
	key := fmt.Sprintf("%s/%d", a.Operation, depth)
	name, ok := g.decNames[key]
	if !ok {
		name = fmt.Sprintf("dec_%s_%d", escapeID(a.Operation), depth)
		g.decNames[key] = name
		g.decOrder = append(g.decOrder, name)
		savedOp, savedDepth, savedCopy, savedUnder := g.fixedOp, g.fixedDepth, g.copyPrefix, g.underFailed
		op := a.Operation
		g.names.node(name, nodePlace{op: &op})
		g.fixedOp, g.fixedDepth, g.copyPrefix, g.underFailed = &op, depth, name+"_", false
		tops, err := g.tops()
		g.fixedOp, g.fixedDepth, g.copyPrefix, g.underFailed = savedOp, savedDepth, savedCopy, savedUnder
		if err != nil {
			return leafRails{}, err
		}
		g.decRoots[name] = &node{kind: kindSet, id: name, alg: policyir.AlgorithmPermitOverrides,
			tgt: g.constCond(true), kids: tops}
		g.stats.AccessCopies++
	}
	// The leaf is true where the decision is permit for every value of the
	// unknown values, false where it is permit for none, and unknown elsewhere
	// (ADR-0098 R2). A denial and a decision that is not applicable both give
	// subject allowed false and subject denied true. Where the decision is on
	// the failed rail, the leaf is an unknown value of item 4 of ADR-0098, and
	// not a failed one: R2 alone decides a resource that depends on it.
	sure, may, failed := g.decFlag(name, surePermit), g.decFlag(name, mayPermitAnyValue), g.decFlag(name, onFailedRail)
	three := may != sure
	l := leafRails{t: ruleRef(sure, false), f: ruleRef(may, true), threeValued: three, undecided: three}
	if may != sure {
		l.unknown = g.product(ruleRef(sure, true), ruleRef(may, false))
	}
	if failed != "" {
		l.t, l.f = g.product(l.t, ruleRef(failed, true)), g.product(l.f, ruleRef(failed, true))
		l.unknown = union(ruleRef(failed, false), l.unknown)
	}
	if a.Denied {
		// denied: deny is true, permit false, and not applicable is
		// denied_without_decision, true
		l.t, l.f = l.f, l.t
	}
	return l, nil
}

// anyNode reports whether has holds for n or a node below it, apart from the
// nodes at and below a target that is false for every request: such a node is
// not applicable, whatever the values it reads. memo holds the results of anyNode for has.
func anyNode(n *node, memo map[*node]bool, has func(*node) bool) bool {
	if found, ok := memo[n]; ok {
		return found
	}
	found := (n.tgt == nil || !n.tgt.neverHolds()) &&
		(has(n) || slices.ContainsFunc(n.kids, func(k *node) bool { return anyNode(k, memo, has) }))
	memo[n] = found
	return found
}

// anyCondition reports whether has holds for a condition that n itself reads:
// that of a rule, or one of a simplified group.
func (n *node) anyCondition(has func(*cond) bool) bool {
	return n.kind == kindRule && has(n.cond) || slices.ContainsFunc(n.simp, func(k simpKid) bool { return has(k.c) })
}

// fails reports whether n or a node below it may have a failed value by itself
// ([node.failedAt]) or has a rule condition that reads a value that may fail
// ([cond.fails]), leaving out the nodes that [anyNode] skips.
func (g *gen) fails(n *node) bool {
	return anyNode(n, g.failsMemo, func(n *node) bool {
		return n.own != nil && n.own.failed || n.anyCondition(func(c *cond) bool { return c.fails })
	})
}

// unknownBelow reports whether n or a node below it, leaving out the nodes that
// [anyNode] skips, has a decision unknown by itself and not failed, or, under a
// target that may read a failed source ([node.underFailed]), a target or a rule
// condition that [readsUndecided], so that dependsOnUnknown of n can hold. Where no such target is at or above a
// node, its mayPermit already reads that target or condition as not false.
func (g *gen) unknownBelow(n *node) bool {
	return anyNode(n, g.unknownMemo, func(n *node) bool {
		return n.own != nil && !n.own.failed || n.underFailed && n.undecided()
	})
}

// manyFailedTargets returns where two or more nodes at or below n have a
// target unknown through a failed source that may change a decision
// ([gen.targetRegion]), and one of them may deny on the request
// ([gen.denyRegion]). Below an iterate, a node whose target's own value reads the pass counts once for
// each pass where this holds, so that one such node in two passes counts as
// two. The bounds read each such target in two cases, as ADR-0099 R10 reads
// it and as false, and all of them in the same case; where several are
// unknown, the decision of a case where some hold and others do not is not
// read, so the decision is unknown there. A node that does not deny on the
// request is not applicable in both cases, so where no such target of a node
// that may deny is unknown, the two cases are one. A caller reads it only where
// [gen.failedDenialBelow] holds.
//
// The region searches the candidates: the targets that the indexed expressions
// of their clauses leave, a set that asks no source and that a target of
// another resource type is not in. Each target is a clause of a function of
// its number, so the search reads it by the rule index and stops at the second
// target that is unknown. Targets unknown on the same requests share a number.
func (g *gen) manyFailedTargets(n *node) dnf {
	targets, twice := g.failedTargets(n, dnfTrue, false)
	var denials []dnf
	var body, candidates dnf
	var elements, of []string
	groups := map[string]int{}
	for _, u := range targets {
		if !u.deny.isFalse() {
			denials = append(denials, g.product(u.at, u.deny))
		}
		if u.at.isFalse() {
			continue
		}
		k := u.at.key()
		groups[k]++
		if groups[k] == 2 {
			twice = append(twice, u.at)
		}
		if groups[k] > 1 {
			continue
		}
		id := strconv.Itoa(len(groups))
		var guards dnf
		for _, c := range u.at {
			body, elements = append(body, c), append(elements, id)
			guards = append(guards, slices.DeleteFunc(slices.Clone(c), func(e expr) bool { return !e.indexed() }))
		}
		for _, c := range union(guards) {
			candidates, of = append(candidates, c), append(of, id)
		}
	}
	if len(denials) == 0 || len(groups) < 2 && len(twice) == 0 {
		return dnfFalse
	}
	deny := g.refRule(union(denials...), prefixAnd, false)
	two := g.product(union(twice...), deny)
	if len(groups) < 2 {
		return two
	}
	among, target := n.id+"_failed_candidates", n.id+"_failed_target"
	for _, s := range []struct {
		name, head string
		body       dnf
		elements   []string
	}{{among, " contains %s", candidates, of}, {target, "(%s)", body, elements}} {
		if !g.define(s.name, s.body) {
			continue
		}
		for _, e := range s.elements {
			g.elements[s.name] = append(g.elements[s.name], fmt.Sprintf(s.head, e))
		}
	}
	search := g.refRule(dnf{{
		{cls: clsWalk, text: "some i in " + among, rule: among},
		{cls: clsWalk, text: target + "(i)", rule: target},
		{cls: clsWalk, text: "some j in " + among, rule: among},
		{cls: clsWalk, text: "i < j"},
		{cls: clsWalk, text: target + "(j)", rule: target}}}, n.id+"_failed_two", false)
	some := dnf{{{cls: clsCheck, text: "count(" + among + ") >= 2", rule: among}}}
	return union(two, g.productAll([]dnf{some, deny, search}))
}

// failedTarget is a target of a node that reads a failed source. at is where
// the target is unknown through the failed source and may change a decision
// ([gen.targetRegion]). own is where the target is unknown through the failed
// source, whatever the targets above it are. deny is where the node may deny
// on the request ([gen.denyRegion]); below an iterate, at and deny read the
// passes, and the product of at and deny holds where some pass has both.
// item is set where at reads an operand that differs between the items of a
// bulk request, and denyItem where deny does.
type failedTarget struct {
	at, own, deny  dnf
	item, denyItem bool
}

// failedTargets returns a [failedTarget] for each node at or below n whose
// target reads a failed source; reach is where the targets above n are not
// false, and item is set where they read an operand that differs between the
// items of a bulk request or call a source. Below an iterate, at is where the
// target is unknown in some pass of the iterate, with what that requires of the
// request beside the search of the passes, and twice holds, for each
// such target whose own value reads the pass, where it is unknown in two or
// more passes. A target whose own value reads no pass has one value in every
// pass that reaches it. A bulk request decides a search of the passes once
// for its items where the search reads nothing that differs between them
// ([gen.passRule]).
func (g *gen) failedTargets(n *node, reach dnf, item bool) (out []failedTarget, twice []dnf) {
	if n.tgt != nil {
		item = item || n.tgt.item
		if n.tgt.fails {
			atItem := item || g.childrenReadItem(n)
			out = append(out, failedTarget{at: g.product(g.targetRegion(n, reach), n.tgt.failedU()), own: n.tgt.failedU(),
				deny: g.denyRegion(n), item: atItem, denyItem: atItem || g.regionItem(n)})
		}
		reach = g.product(reach, n.tgt.notF())
		if len(reach) > 1 {
			reach = g.refRule(reach, prefixAnd, false)
		}
	}
	if n.kind == kindIterate && !g.pass {
		g.pass = true
		inner, _ := g.failedTargets(n.kids[0], dnfTrue, false)
		fns, denyFns := make([]string, len(inner)), make([]string, len(inner))
		applies := make([]dnf, len(inner))
		for i, u := range inner {
			applies[i] = g.product(reach, g.requestPart(u.at))
			fns[i] = g.rule(fmt.Sprintf("%s_failed_%d_pass", n.id, i), u.at)
			if !u.deny.isFalse() {
				denyFns[i] = g.rule(fmt.Sprintf("%s_failed_%d_deny_pass", n.id, i), g.product(u.at, u.deny))
			}
		}
		g.pass = false
		for i, fn := range fns {
			u := inner[i]
			some := g.passRule(fmt.Sprintf("%s_failed_%d", n.id, i), clause{
				{cls: clsWalk, text: "some p in input." + memberScopePasses},
				{cls: clsWalk, text: g.call(fn), rule: fn}}, !u.item)
			deny := dnfFalse
			if denyFns[i] != "" {
				deny = g.passRule(fmt.Sprintf("%s_failed_%d_deny", n.id, i), clause{
					{cls: clsWalk, text: "some p in input." + memberScopePasses},
					{cls: clsWalk, text: g.call(denyFns[i]), rule: denyFns[i]}}, !u.denyItem)
			}
			out = append(out, failedTarget{at: g.product(applies[i], some), own: some, deny: deny,
				item: item || u.item, denyItem: item || u.denyItem})
			if !g.valueReadsPass(u.own) {
				// the target has one value in every pass that reaches it, so
				// it holds in all of them or in none
				continue
			}
			// a rule stops at its first solution: at the second pass where
			// the target is unknown, without reading the rest
			twice = append(twice, g.product(applies[i], g.passRule(fmt.Sprintf("%s_failed_%d_twice", n.id, i), clause{
				{cls: clsWalk, text: "some i, p in input." + memberScopePasses},
				{cls: clsWalk, text: g.call(fn), rule: fn},
				{cls: clsWalk, text: "some j, q in input." + memberScopePasses},
				{cls: clsWalk, text: "i < j"},
				{cls: clsWalk, text: fn + "(q)", rule: fn}}, !u.item)))
		}
		return out, twice
	}
	for _, k := range n.kids {
		o, tw := g.failedTargets(k, reach, item)
		out, twice = append(out, o...), append(twice, tw...)
	}
	return out, twice
}

// passRule returns a reference to rule name, which searches the passes of an
// iterate by the clause body. share is set where the search reads nothing
// that differs between the items of a bulk request; there, outside the
// filter, a bulk request decides the rule one time ([Bulk.SharePasses]) and
// its items read the answer through nc.bulk.pass, as [gen.anyPass] does.
func (g *gen) passRule(name string, body clause, share bool) dnf {
	d := dnf{body}
	if share && !g.filter {
		d = dnf{append(clause{{cls: clsCheck, text: "not input." + memberSharedPasses}}, body...),
			{{cls: clsCheck, text: "input." + memberSharedPasses},
				{cls: clsCheck, text: BulkPassDecl.Name + "(" + lit(name) + ")"}}}
		if _, ok := g.rules[name]; !ok {
			g.sharedPasses = append(g.sharedPasses, name)
		}
	}
	g.rule(name, d)
	return dnf{{{cls: clsCheck, text: name, rule: name}}}
}

// denyRegion returns where n may deny on the request with its own target
// taken as true (ADR-0099 R10); the region does not read that target.
//
// A DENY rule may deny where its condition is not false. An ALLOW rule and a
// simplified policy never deny. The region of a set, a policy, or an
// iterate, including a set or a policy the agent never executes, is the part
// of its mayDeny under its own target ([gen.flagIn]). The lo bound
// reads a child's permit only where it is certain and a child's denial
// wherever it is possible, and combines them by the node's algorithm. A
// failed or unknown value is not false, so a node over one may deny there.
//
// Under an iterate the region is a function of the pass, and it is built
// only while the pass is bound.
func (g *gen) denyRegion(n *node) dnf {
	k := denyKey{n, g.pass}
	if d, ok := g.denyMemo[k]; ok {
		return d
	}
	var d dnf
	switch n.kind {
	case kindRule:
		d = dnfFalse
		if n.effect == "DENY" {
			d = dnfTrue
			if n.cond != nil {
				d = n.cond.notF()
			}
		}
	case kindSimplified:
		d = dnfFalse
	default:
		var err error
		if d, err = g.flagIn(n, mayDeny); err != nil {
			// an algorithm the export does not name; the bounds of n read
			// the same algorithm and report the error
			d = dnfTrue
		}
	}
	if g.denyMemo == nil {
		g.denyMemo = map[denyKey]dnf{}
	}
	g.denyMemo[k] = d
	return d
}

// regionItem reports whether [gen.denyRegion] of n reads an operand that
// differs between the items of a bulk request.
func (g *gen) regionItem(n *node) bool {
	switch n.kind {
	case kindRule:
		return n.effect == "DENY" && n.cond != nil && n.cond.item
	case kindSimplified:
		return false
	}
	return g.innerItem(n, outDeny)
}

// flagItem reports whether the lo bound of n for outcome o, surePermit or
// mayDeny, reads an operand that differs between the items of a bulk
// request. A simplified policy counts as one that does
// where it may permit: its match reads the operation.
func (g *gen) flagItem(n *node, o outcome) bool {
	k := flagItemKey{n, o}
	if v, ok := g.flagItemMemo[k]; ok {
		return v
	}
	var v bool
	switch n.kind {
	case kindRule:
		if n.effect == "ALLOW" && o == outPermit || n.effect == "DENY" && o == outDeny {
			v = n.tgt != nil && n.tgt.item || n.cond != nil && n.cond.item
		}
	case kindSimplified:
		v = o == outPermit
	default:
		v = n.tgt != nil && n.tgt.item || g.innerItem(n, o)
	}
	if g.flagItemMemo == nil {
		g.flagItemMemo = map[flagItemKey]bool{}
	}
	g.flagItemMemo[k] = v
	return v
}

// innerItem reports whether [gen.inner] of the lo bound of n for o reads an
// operand that differs between the items of a bulk request, through the
// flags of its children it reads; for an iterate, the child is its pass. Its
// own unknown decision reads none.
func (g *gen) innerItem(n *node, o outcome) bool {
	lits, err := g.innerLits(n, o)
	if err != nil {
		return true
	}
	for _, d := range lits {
		for _, l := range d {
			if slices.ContainsFunc(n.kids, func(k *node) bool { return g.flagItem(k, l.v) }) {
				return true
			}
		}
	}
	return false
}

// flagItemKey is the key of [gen.flagItem]: a node and an outcome.
type flagItemKey struct {
	n *node
	o outcome
}

// denyKey is the key of [gen.denyRegion]: a node, and whether the pass of an
// iterate is bound.
type denyKey struct {
	n    *node
	pass bool
}

// failedDenialBelow reports whether n or a node below it, leaving out the nodes
// that [anyNode] skips, is a set, a policy, an iterate, or a DENY rule whose
// target reads a failed source. Elsewhere
// each SkipFailed flag of n is its plain flag.
func (g *gen) failedDenialBelow(n *node) bool {
	return anyNode(n, g.failedDenialMemo, (*node).failedDenial)
}

// failedDenial reports whether n may deny under a target over a failed source.
func (n *node) failedDenial() bool {
	return n.tgt != nil && n.tgt.fails && n.kind != kindSimplified && (n.kind != kindRule || n.effect == "DENY")
}

// uncertain reports whether the lo and hi bounds of n can differ where a target
// over a failed source is read by ADR-0099 R10 or as false: n or a node below
// it, leaving out the nodes that [anyNode] skips, may be unknown by itself
// ([node.own]), or has a rule condition that is three-valued, a target that may
// be unknown without a failure ([readsUndecided]), or, in check/filter, a target
// that reads the resource ([gen.targetRail]).
func (g *gen) uncertain(n *node) bool {
	return anyNode(n, g.uncertainMemo, func(n *node) bool {
		return n.own != nil || g.rowTarget(n.tgt) || readsUndecided(n.tgt) ||
			n.anyCondition(func(c *cond) bool { return c.three })
	})
}

// mayDiffer reports whether the hi bound of n with the reading r of the
// targets can differ from its lo bound: where n is [gen.uncertain] and, for
// failedAsAny, where the target of n or of a node below it may be unknown,
// leaving out the nodes that [anyNode] skips.
func (g *gen) mayDiffer(n *node, r targetReading) bool {
	return g.uncertain(n) || r == failedAsAny &&
		anyNode(n, g.openTargetMemo, func(n *node) bool { return n.tgt != nil && n.tgt.undefined })
}

// readsUndecided reports whether condition or target c may be an unknown value
// with no source that failed: c reads subject allowed or denied over a
// decision that may be unknown (item 4 of ADR-0098), or a PIP that
// check/filter does not call (item 11).
func readsUndecided(c *cond) bool {
	return c != nil && c.isTrue == nil && anyLeaf(c, func(l leafRails) bool { return l.undecided })
}

// rowTarget reports whether target t reads the resource in check/filter,
// where its value differs from row to row.
func (g *gen) rowTarget(t *cond) bool {
	return g.filter && t != nil && anyLeaf(t, func(l leafRails) bool { return l.row })
}

// targetRail returns where target t lets its node have flag f.
//
// A flag that reads each unknown target as either value (failedAsAny) has one
// rule: the node may permit where the target is not false, and denies for sure
// only where the target is true. The rest describes the other flags.
//
// A target that is not false lets the node deny and one that is true lets it
// permit, so a target undefined over a failed source takes the permit away from
// every permit flag, except from mayPermit of a node whose value may depend
// on an unknown value that did not fail, where [gen.flagBody] adds the
// permit through it (dependsOnUnknown). Such a target lets the node deny
// (mayDeny, ADR-0099 R10), and not mayDenySkipFailed: the node is not
// applicable where the target is false, so its denial depends on the failed
// value ([regions.deny]). In check/filter a target that reads the
// resource holds on some rows and not on others. There mayPermit and
// mayPermitSkipFailed hold where the target is not false, also where a
// disjunct over the failed source is the only one that may hold. Before the
// row the filter does not know whether a disjunct over the resource holds,
// so reading the failed disjunct as false would drop that row's permit
// (ADR-0099 R1). sureDeny and sureDenySkipFailed hold there only where the
// target is true.
//
// A target that [readsUndecided] is itself an unknown value there, not a
// failed one, so the hi bound reads it as true for a permit and as false for
// a denial: mayPermit and mayPermitSkipFailed hold where the target is not
// false and not unknown through a failed source ([failedFalse]), or where
// a disjunct is not false and none of its leaves failed on the request
// ([failedFalseInDisjunct]); sureDeny holds only where the target is true or
// unknown through a failed source (ADR-0099 R10), and sureDenySkipFailed
// only where it is true.
func (g *gen) targetRail(t *cond, f nodeFlag) dnf {
	if f.hi && (f.targets == failedAsAny || g.rowTarget(t)) {
		if f.out == outPermit {
			return t.notF()
		}
		return t.T()
	}
	if f.hi && readsUndecided(t) {
		switch f {
		case mayPermit, mayPermitSkipFailed:
			return union(t.notFalse(failedFalse), t.notFalse(failedFalseInDisjunct))
		case sureDeny:
			return union(t.T(), t.failedU())
		}
		return t.T()
	}
	if f.out == outPermit {
		return t.T()
	}
	if f.out == outDeny && f.targets == failedAsFalse && t.fails {
		return t.notFalse(failedFalse)
	}
	return t.notF()
}

// T is the true rail: a clause per disjunct, the product of its leaves' true
// rails.
func (c *cond) T() dnf {
	if c.isTrue != nil {
		if *c.isTrue {
			return dnfTrue
		}
		return dnfFalse
	}
	c.markRead()
	if !c.done {
		c.build()
	}
	c.takes(c.t)
	return c.t
}

// F is the false rail: the product over disjuncts of the union of their
// leaves' false rails.
func (c *cond) F() dnf {
	if c.isTrue != nil {
		if *c.isTrue {
			return dnfFalse
		}
		return dnfTrue
	}
	c.markRead()
	if !c.done {
		c.build()
	}
	c.takes(c.f)
	return c.f
}

// markRead records whether any use of c is independent of failed targets.
func (c *cond) markRead() {
	g, o := c.g, c.owner.condition
	g.read[o] = g.read[o] || !g.forFailedDenial
}

func (c *cond) build() {
	c.done = true
	g := c.g
	ts := make([]dnf, len(c.groups))
	alts := make([]dnf, len(c.groups))
	for i, grp := range c.groups {
		if g.opt.Groups {
			ts[i] = c.groupedT(grp, nil)
			continue
		}
		lt := make([]dnf, len(grp))
		for j, l := range grp {
			lt[j] = l.t
		}
		ts[i] = g.productAll(lt)
	}
	c.t = union(ts...)
	for i, grp := range c.groups {
		alts[i] = c.disjunctF(grp)
	}
	c.f = g.productAll(alts)
}

// failedReading is how [cond.notFalse] reads a leaf on its failed rail
// ([leafRails.failed]).
type failedReading int

const (
	// failedNotFalse reads a leaf on its failed rail as not false.
	failedNotFalse failedReading = iota
	// failedFalse reads the condition as false wherever its value depends on
	// a value that failed ([cond.failedU]).
	failedFalse
	// failedFalseInDisjunct reads a disjunct with a leaf on its failed rail as
	// false, so that the condition may be true whatever the failed values
	// are.
	failedFalseInDisjunct
	failedReadings
)

// notF returns where the condition is not false, a leaf on its failed rail
// included: [cond.notFalse] under failedNotFalse.
func (c *cond) notF() dnf { return c.notFalse(failedNotFalse) }

// notFalse returns where the condition is not false, with a leaf on its
// failed rail read as r says. A three-valued condition whose leaves split
// every request between their rails and read no pass's value ([cond.split])
// reads it from those rails ([cond.notFRails]), and any other reads the
// negation of a rule. The negation of a rule gives the rule index nothing,
// so a request would evaluate that rule for every condition its targets
// admit. The rails of the leaves keep the expressions the index uses, and
// [gen.product] moves a product past Options.ProductLimit into a helper rule.
func (c *cond) notFalse(r failedReading) dnf {
	if !c.undefined {
		return c.T()
	}
	if !c.fails {
		// no leaf has a failed rail, so the readings agree
		r = failedNotFalse
	}
	c.markRead()
	if c.notFDone[r] {
		return c.nf[r]
	}
	c.notFDone[r] = true
	g := c.g
	var d dnf
	switch split := c.split && !g.opt.negateNotF; {
	case r == failedNotFalse && split:
		d = c.notFRails(true)
	case r == failedNotFalse:
		d = c.railRule(c.F(), spectables.OutcomeF)
	case r == failedFalseInDisjunct && split, r == failedFalse && split && len(c.groups) == 1:
		d = c.notFRails(false)
	case r == failedFalse && split:
		d = union(c.T(), g.product(c.notFRails(false), c.decidedWithoutFailure()))
	case r == failedFalse:
		d = g.refRule(union(c.F(), c.failedU()), prefixRailF, true)
	default:
		parts := make([]dnf, len(c.groups))
		for i, grp := range c.groups {
			out := []dnf{c.disjunctF(grp)}
			for _, l := range grp {
				out = append(out, l.failed)
			}
			parts[i] = g.refRule(union(out...), prefixRailF, true)
		}
		d = union(parts...)
	}
	c.nf[r] = d
	c.takes(d)
	return d
}

// disjunctF is the false rail of the disjunct of the leaves grp: the union
// of their false rails, with [Options.Groups] read through one subject group
// for the subject-only leaves ([cond.groupedF]).
func (c *cond) disjunctF(grp []leafRails) dnf {
	if c.g.opt.Groups {
		return c.groupedF(grp)
	}
	lf := make([]dnf, len(grp))
	for j, l := range grp {
		lf[j] = l.f
	}
	return union(lf...)
}

// decidedWithoutFailure holds where each disjunct of a split condition that
// has a leaf on its failed rail also has a false leaf, so that no failed
// value decides whether the condition is unknown. A leaf is off its failed
// rail where it is true, false, unknown without a failure, or reads a record
// outside its domain.
func (c *cond) decidedWithoutFailure() dnf {
	g := c.g
	var fs []dnf
	for _, grp := range c.groups {
		var off []dnf
		for _, l := range grp {
			if l.failed.isFalse() {
				continue
			}
			u := union(l.t, l.f, l.undecidedAt(g, false))
			for _, r := range l.refs() {
				u = union(u, g.outside(c, r))
			}
			off = append(off, g.refRule(u, prefixAnd, false))
		}
		if off == nil {
			continue
		}
		fs = append(fs, g.refRule(union(g.productAll(off), c.disjunctF(grp)), prefixAnd, false))
	}
	return g.productAll(fs)
}

// notFRails returns where the condition is not false, from the rails of its
// leaves. A leaf is not false where it is true, where it is unknown without
// a failure ([leafRails.unknown]), which is not false in every reading, and
// where the record of an operand lies at no point of its domain
// ([gen.outside]), which no rail holds. Where failed is set, it is also not
// false on its failed rail: whether a failed leaf is not false depends on
// the reading ([failedReading]). A disjunct is not false when none of
// its leaves is false. One such disjunct suffices for the condition. A
// leaf whose comparison of lists may have no value reads the negation of its
// false rail, since no rail holds there. With
// Options.Groups, a subject-only leaf reads the group of its true rail; the
// leaves that neither fail nor read a record that may lie outside its domain
// share one group of their true rails, as [cond.groupedT] does.
func (c *cond) notFRails(failed bool) dnf {
	g := c.g
	ds := make([]dnf, len(c.groups))
	for i, grp := range c.groups {
		var sub, fs []dnf
		for _, l := range grp {
			u := l.undecidedAt(g, failed)
			if failed {
				u = union(u, l.failed)
			}
			for _, r := range l.refs() {
				u = union(u, g.outside(c, r))
			}
			if len(u) > 1 {
				// a rule, so that the leaf adds one clause to the product of
				// its disjunct rather than one per clause of u; a request
				// evaluates it once, and the leaves of other rules whose u is
				// the same share it
				u = g.refRule(u, prefixAnd, false)
			}
			switch grouped := g.opt.Groups && l.grouped(); {
			case grouped && u.isFalse():
				sub = append(sub, l.t)
			case grouped:
				fs = append(fs, union(c.group(l.t), u))
			case !grouped && l.noValue:
				notF := g.refRule(l.f, prefixRailF, true)
				if !failed {
					notF = g.product(notF, g.refRule(l.failed, prefixRailF, true))
				}
				fs = append(fs, notF)
			default:
				fs = append(fs, union(l.t, u))
			}
		}
		if sub != nil {
			fs = append(fs, c.group(sub...))
		}
		ds[i] = g.productAll(fs)
	}
	return union(ds...)
}

// undecidedAt is where the leaf is unknown without a failure. A leaf over the
// resource of check/filter is unknown wherever it is not false on every row
// and, where failed is not set, has not failed.
func (l leafRails) undecidedAt(g *gen, failed bool) dnf {
	switch {
	case !l.row:
		return l.unknown
	case failed:
		return g.refRule(l.f, prefixRailF, true)
	}
	return g.refRule(union(l.f, l.failed), prefixRailF, true)
}

// railRule returns the negation of a rule that holds the rail d of the
// condition, where the condition's outcome is o, and names the condition
// and o in the rule's comment.
func (c *cond) railRule(d dnf, o spectables.Outcome) dnf {
	prefix := prefixRailF
	if o == spectables.OutcomeT {
		prefix = prefixRailT
	}
	r := c.g.refRule(d, prefix, true)
	if len(r) == 1 && len(r[0]) == 1 && r[0][0].rule != "" {
		name := r[0][0].rule
		word := map[spectables.Outcome]string{spectables.OutcomeT: "true", spectables.OutcomeF: "false"}[o]
		head := name + ": holds where " + c.text + " is " + word
		if !slices.Contains(c.g.ruleHeads[name], head) {
			c.g.ruleHeads[name] = append(c.g.ruleHeads[name], head)
			slices.Sort(c.g.ruleHeads[name])
		}
	}
	return r
}

// failedU holds where the condition is unknown and its value depends on a
// value that failed ([leafRails.failed]): some disjunct is unknown at a
// failed value and has no false leaf, and no disjunct is true. The agent
// denies the resource there. A condition whose failed operand a known
// operand settles keeps its bounds.
func (c *cond) failedU() dnf {
	if !c.fails {
		return dnfFalse
	}
	g := c.g
	c.markRead()
	// a factor of more than one clause is read through a rule, so the product
	// grows with the number of factors, not with their clauses
	one := func(d dnf) dnf {
		if len(d) > 1 {
			return g.refRule(d, prefixAnd, false)
		}
		return d
	}
	var parts []dnf
	for _, grp := range c.groups {
		var failed []dnf
		for _, l := range grp {
			if !l.failed.isFalse() {
				failed = append(failed, l.failed)
			}
		}
		if len(failed) == 0 {
			continue
		}
		// a disjunct is unknown at a failed leaf where no other leaf is
		// false: a two-valued leaf is then true, which its true rail says
		// without a negation. A failed leaf is not false where it failed, so
		// with several failed leaves the disjunct reads their union once and
		// every leaf's rail, and grows with the number of leaves, not with
		// its square.
		fs := []dnf{one(union(failed...))}
		for _, k := range grp {
			switch {
			case len(failed) == 1 && !k.failed.isFalse():
			case k.threeValued:
				fs = append(fs, g.refRule(k.f, prefixAnd, true))
			default:
				fs = append(fs, one(k.t))
			}
		}
		parts = append(parts, g.productAll(fs))
	}
	d := one(union(parts...))
	if len(c.groups) > 1 {
		d = g.product(d, c.railRule(c.T(), spectables.OutcomeT))
	}
	c.takes(d)
	return d
}

// -- rules --------------------------------------------------------------------

// rule adds the rule name with the clauses body, once, and returns name.
func (g *gen) rule(name string, body dnf) string {
	if g.define(name, union(body)) {
		if g.pass {
			g.params[name] = true
		}
	} else if g.params[name] != g.pass {
		g.names.report(name, policyir.Clip("a rule and a function of the pass"))
	}
	return name
}

// define gives the rule name the clauses body and reports whether the rule is
// new. A rule that has other clauses keeps them, and the generation fails
// ([names.report]).
func (g *gen) define(name string, body dnf) bool {
	if has, ok := g.rules[name]; ok {
		if !sameBody(has, body) {
			g.names.report(name, policyir.Clip("two rules with different clauses"))
		}
		return false
	}
	g.rules[name] = body
	g.order = append(g.order, name)
	return true
}

// call is the text that reads rule name: name, or name(p) for a function of
// the pass.
func (g *gen) call(name string) string {
	if g.params[name] {
		return name + "(p)"
	}
	return name
}

// ruleFailed holds where a rule applies and its condition is unknown because a
// value it reads failed ([cond.failedU]), or where a node applies that has a
// failed value by itself ([node.failedAt]); the resource is denied there. allow
// reads it once, beside rulePermit, which holds the clauses where the policies
// permit: a reference in each of those clauses would cost the compiler of OPA a
// walk of the rules of failed per clause.
const (
	ruleFailed = "failed"
	rulePermit = "permit"
)

var failedRef = dnf{{{cls: clsCheck, text: ruleFailed, rule: ruleFailed}}}

// The prefixes of the rules that any node may read, named by a hash of their
// clauses: a factor moved out of a product, and the true and the false rail
// of a condition.
const (
	prefixAnd   = "and"
	prefixRailT = "rail_t"
	prefixRailF = "rail_f"
)

// hashedPrefix reports whether the rules of prefix are named by a hash.
func hashedPrefix(prefix string) bool {
	return prefix == prefixAnd || prefix == prefixRailT || prefix == prefixRailF
}

// refRule returns a one-clause disjunction that reads a rule with these
// clauses, or its negation. The rule of a node is named by prefix and a
// counter; a factor of a product or a condition rail, which any node may
// read, by prefix and a hash of its clauses (hashedPrefix).
func (g *gen) refRule(d dnf, prefix string, negate bool) dnf {
	switch {
	case d.isTrue() && negate, d.isFalse() && !negate:
		return dnfFalse
	case d.isTrue(), d.isFalse():
		return dnfTrue
	}
	k := fmt.Sprintf("%s|%t|%s", prefix, g.pass, d.key())
	name, ok := g.memo[k]
	if !ok {
		if hashedPrefix(prefix) {
			name = g.rule(g.names.hashed(prefix, k), d)
		} else {
			name = g.rule(g.fresh(prefix), d)
		}
		g.memo[k] = name
		if prefix == prefixRailT || prefix == prefixRailF {
			g.light[name] = true
		}
	}
	if hashedPrefix(prefix) {
		g.shared[name] = true
	}
	text := g.call(name)
	if negate {
		text = "not " + text
	}
	return dnf{{{cls: clsCheck, text: text, rule: name, src: &exprSrc{nodes: dnfNodes(d)}}}}
}

// product is a × b. Over the budget one factor becomes a helper rule; the
// factor that stays inline is the one whose every clause has an indexed
// expression, so the clause keeps a guard. A factor that references a node's
// rule is not copied into more than RefFanout clauses: the compiler of OPA
// walks the dependency graph from every clause anew, so a reference repeated
// in N clauses costs N walks of the node's subtree.
func (g *gen) product(a, b dnf) dnf {
	if a.isTrue() {
		return union(b)
	}
	if b.isTrue() {
		return union(a)
	}
	for _, p := range [][2]dnf{{b, a}, {a, b}} {
		x, y := p[0], p[1]
		if len(y) > g.opt.SharedClauses && (guarded(x) || !guarded(y)) {
			return prod(x, g.factor(y))
		}
	}
	for _, p := range [][2]dnf{{a, b}, {b, a}} {
		x, y := p[0], p[1]
		if len(y) > g.opt.RefFanout && g.refsNodeRule(x) {
			g.stats.Materialized++
			return prod(x, g.refRule(y, prefixAnd, false))
		}
	}
	if len(a) > 1 && len(b) > 1 && len(a)*len(b) > g.opt.ProductLimit {
		g.stats.Materialized++
		ga, gb := guarded(a), guarded(b)
		if ga && !gb || ga == gb && len(b) > len(a) {
			b = g.refRule(b, prefixAnd, false)
		} else {
			a = g.refRule(a, prefixAnd, false)
		}
	}
	return prod(a, b)
}

// factor returns d as a reference to a rule that every product over the same
// clauses reads; [gen.once] writes the clauses in place of the reference where
// few read it.
func (g *gen) factor(d dnf) dnf {
	g.stats.Materialized++
	ref := g.refRule(d, prefixAnd, false)
	g.factors[ref[0][0].rule] = true
	return ref
}

// ruleRail is the product of the rails target and condition of a policy rule.
// A condition of more than SharedClauses clauses is a factor where the rule has
// no target: the rules of many policies may hold the same one.
func (g *gen) ruleRail(target, condition dnf) dnf {
	condition = g.operandFactor(condition)
	if target.isTrue() && len(condition) > g.opt.SharedClauses {
		return g.factor(condition)
	}
	return g.product(target, condition)
}

// operandFactor returns condition, as a rule of its own where it has several
// clauses and compares two operands. [gen.once] keeps such a rule, so the
// policies that hold one comparison share its clauses.
func (g *gen) operandFactor(condition dnf) dnf {
	if len(condition) > 1 && g.comparesOperands(condition) {
		return g.factor(condition)
	}
	return condition
}

// comparesOperands reports whether d holds a comparison of two operands, such
// as two attributes, rather than of an operand with a literal: an expression
// that reads two records.
func (g *gen) comparesOperands(d dnf) bool {
	for _, c := range d {
		for _, e := range c {
			if e.reads.ref != "" || e.rule != "" {
				continue
			}
			first := ""
			reads := g.readsOf(e.text)
			for _, r := range slices.Concat(reads.fields, reads.sources) {
				if first != "" && r.ref != first {
					return true
				}
				first = r.ref
			}
		}
	}
	return false
}

// productAll is the product of the factors. A list longer than
// sequentialFactors is halved, and the product of the two halves' products
// taken, so the product of n one-clause factors copies O(n log n)
// expressions where multiplying in one factor at a time copies the growing
// clause n times, O(n²) expressions. A shorter list is multiplied in order,
// which keeps the module text of the conditions policies hold: halving can
// make [gen.product] turn another partial product into a helper rule, which
// holds the same clauses and decides the same but changes the text.
func (g *gen) productAll(factors []dnf) dnf {
	if len(factors) <= sequentialFactors {
		d := dnfTrue
		for _, f := range factors {
			d = g.product(d, f)
		}
		return d
	}
	h := len(factors) / 2
	return g.product(g.productAll(factors[:h]), g.productAll(factors[h:]))
}

// sequentialFactors is the longest list of factors productAll multiplies in
// order. It is a variable so that a test can generate the module text of an
// all-in-order product.
var sequentialFactors = 16

// -- flags --------------------------------------------------------------------

// flag returns the clauses that hold exactly where node n has flag f
// ([nodeFlag]).
//
// onFailedRail holds where n, or a node below it, applies and has a failed
// value by itself, or where a rule at or below n applies with a condition
// that is unknown because a value it reads failed. A rule applies under a
// target that is not false: an undefined target makes it a node that can
// deny.
//
// dependsOnUnknown holds where the value of n may depend on an unknown value
// that did not fail, under targets down to it that are not false. Such a
// value is the decision of a set or a policy unknown by itself, or a target or
// a rule condition that [readsUndecided] under a target over a failed source.
// The value depends on it in either direction: a denial that may not hold makes
// it as uncertain as a permit that may not hold, so a child that may only deny
// passes the flag to a parent that permits beside it. mayPermit of an ALLOW
// rule includes dependsOnUnknown; that of a set, a policy, or an iterate
// includes it where the node may permit under its own target
// ([gen.flagIn]). dependsOnUnknown is the only flag that restores a permit
// that mayPermit dropped under a target over a failed source, so it records a
// denial that may not hold as well: under DENY_OVERRIDES or
// PERMIT_UNLESS_DENY that denial decides whether the parent permits.
//
// The AnyValue flags bound the value of n over every value of each unknown
// value at and below it: [gen.targetRail] reads an unknown target as either
// true or false, so they need no dependsOnUnknown.
//
// The SkipFailed flags read each target over a failed source as false where
// it is unknown through the failure: a node combines its children's
// SkipFailed flags as the plain flags combine. Where n may deny and
// mayDenySkipFailed does not hold, whether n denies depends on that target
// ([regions.deny]). Where a node at or below n that may deny has such a
// target ([gen.failedDenialBelow]), mayPermitSkipFailed of n adds no
// dependsOnUnknown of its own: it reads its children's mayPermitSkipFailed.
// Elsewhere it is mayPermit, dependsOnUnknown included, also where the only
// such target is an ALLOW rule's.
//
// The hi bound of a node no unknown value reaches ([gen.mayDiffer]) is its lo
// bound, and reads the same clauses.
func (g *gen) flag(n *node, f nodeFlag) (dnf, error) {
	if f == onFailedRail && !g.fails(n) || f == dependsOnUnknown && !g.unknownBelow(n) {
		return dnfFalse, nil
	}
	if f.targets == failedAsFalse && !g.failedDenialBelow(n) {
		return g.flag(n, f.plain())
	}
	if f.hi && f != dependsOnUnknown && !g.mayDiffer(n, f.targets) {
		return g.flag(n, f.lo())
	}
	if !g.opt.Flat && n.kind != kindRule {
		body, err := g.flagBody(n, f)
		if err != nil {
			return nil, err
		}
		return g.refRule(body, n.id+"_"+f.String()+"_", false), nil
	}
	return g.flagBody(n, f)
}

func (g *gen) flagBody(n *node, f nodeFlag) (dnf, error) {
	switch n.kind {
	case kindRule:
		t, c := n.tgt, n.cond
		if f == onFailedRail {
			// a target that is undefined makes the rule one that can deny,
			// as its condition denies the resource once the target holds
			return g.product(t.notF(), c.failedU()), nil
		}
		if f == dependsOnUnknown {
			return g.ruleDependsOnUnknown(t, c), nil
		}
		switch n.effect {
		case "ALLOW":
			switch f {
			case surePermit:
				return g.ruleRail(t.T(), c.T()), nil
			case mayPermitAnyValue:
				return g.ruleRail(g.targetRail(t, f), c.notF()), nil
			case mayPermit:
				// as for a set, mayPermit includes the permit
				// through an unknown decision under a target over a failed
				// source (dependsOnUnknown)
				q, err := g.flag(n, dependsOnUnknown)
				if err != nil {
					return nil, err
				}
				return union(g.ruleRail(g.targetRail(t, f), c.notF()), q), nil
			}
			return dnfFalse, nil
		case "DENY":
			switch {
			case f.out == outDeny && !f.hi:
				return g.ruleRail(g.targetRail(t, f), c.notF()), nil
			case f.out == outDeny:
				return g.ruleRail(g.targetRail(t, f), c.T()), nil
			}
		}
		return dnfFalse, nil
	case kindSimplified:
		if f.out == outDeny {
			return dnfFalse, nil
		}
		parts := make([]dnf, 0, len(n.simp))
		for _, k := range n.simp {
			var body dnf
			if f == onFailedRail && g.opt.Groups {
				parts = append(parts, g.product(dnf{k.match}, g.product(k.c.group(k.roles), k.c.failedU())))
				continue
			}
			if g.opt.Groups {
				if !f.hi || !k.c.three {
					body = k.c.tWithSubject(k.roles)
				} else {
					body = g.product(k.c.group(k.roles), g.operandFactor(k.c.notF()))
				}
				parts = append(parts, g.product(dnf{k.match}, body))
				continue
			}
			alts := dnf{}
			for _, r := range k.roles {
				alts = append(alts, conj(k.match, r))
			}
			switch {
			case f == onFailedRail:
				body = k.c.failedU()
			case !f.hi:
				body = k.c.T()
			default:
				body = k.c.notF()
			}
			parts = append(parts, g.product(alts, g.operandFactor(body)))
		}
		return union(parts...), nil
	}
	// where n is unknown by itself it is [deny, permit] under a target that
	// is not false; where that unknown value is a failed one it is [deny, not
	// applicable] under an undefined target instead, and on the failed rail;
	// elsewhere its children decide it ([gen.flagIn])
	if f == onFailedRail {
		own := n.failedAt()
		kids := dnfFalse
		if len(n.kids) > 0 {
			var err error
			if kids, err = g.anyKid(n, onFailedRail, false); err != nil {
				return nil, err
			}
		}
		return g.product(n.tgt.notF(), union(own, kids)), nil
	}
	if f == dependsOnUnknown {
		// the node's own unknown decision, and a child's permit or denial
		// through one that the algorithm lets through, under a target that
		// is not false
		q := dnfFalse
		if n.own != nil && !n.own.failed {
			q = n.own.at
		}
		if runs := n.runs(); !runs.isFalse() && len(n.kids) > 0 {
			// the children may permit or may deny by the algorithm, they
			// neither permit nor deny for sure, and one of them has such a
			// value: a denial that may not hold makes the value as uncertain
			// as a permit that may not hold
			canPermit, err := g.inner(n, mayPermit)
			if err != nil {
				return nil, err
			}
			canDeny, err := g.inner(n, mayDeny)
			if err != nil {
				return nil, err
			}
			permitsForSure, err := g.inner(n, surePermit)
			if err != nil {
				return nil, err
			}
			deniesForSure, err := g.inner(n, sureDeny)
			if err != nil {
				return nil, err
			}
			kid, err := g.anyKid(n, dependsOnUnknown, false)
			if err != nil {
				return nil, err
			}
			q = union(q, prod(runs, g.productAll([]dnf{union(canPermit, canDeny),
				g.refRule(permitsForSure, prefixAnd, true), g.refRule(deniesForSure, prefixAnd, true), kid})))
		}
		q = g.product(n.tgt.notF(), q)
		if n.underFailed && readsUndecided(n.tgt) {
			// the node's permit or denial under a target that is unknown
			// without a failure
			canPermit, err := g.flagIn(n, mayPermit)
			if err != nil {
				return nil, err
			}
			canDeny, err := g.flagIn(n, mayDeny)
			if err != nil {
				return nil, err
			}
			q = union(q, g.productAll([]dnf{n.tgt.notFalse(failedFalseInDisjunct), g.refRule(n.tgt.T(), prefixAnd, true),
				union(canPermit, canDeny)}))
		}
		return q, nil
	}
	in, err := g.flagIn(n, f)
	if err != nil {
		return nil, err
	}
	out := g.product(g.targetRail(n.tgt, f), in)
	if f == mayPermit {
		// a decision unknown by itself at or below n may be permit wherever
		// the targets down to it are not false, so a denial under a target
		// unknown through a failed source depends on an unknown value
		// (ADR-0098 R4, item 4); where n may only deny, that value makes its
		// denial uncertain and adds no permit of its own
		q, err := g.flag(n, dependsOnUnknown)
		if err != nil {
			return nil, err
		}
		out = union(out, g.product(q, in))
	}
	return out, nil
}

// flagIn returns the part of flag f of a set, a policy, or an iterate n
// under its own target: where its children combine to f by its algorithm,
// and, for the flags of a denial or a permit that may be, where n is unknown
// by itself.
func (g *gen) flagIn(n *node, f nodeFlag) (dnf, error) {
	in := dnfFalse
	if runs := n.runs(); !runs.isFalse() {
		inner, err := g.inner(n, f)
		if err != nil {
			return nil, err
		}
		if !g.opt.Flat {
			inner = g.refRule(inner, n.id+"_in_"+f.String()+"_", false)
		}
		in = prod(runs, inner)
	}
	// a permit of the hi bound or a denial of the lo bound is one that may be
	if f.hi == (f.out == outPermit) {
		in = union(in, n.failsAt())
	}
	return in, nil
}

// undecided reports whether the target of n, or the condition of a rule n, may
// be unknown without a failure ([readsUndecided]).
func (n *node) undecided() bool {
	return readsUndecided(n.tgt) || n.kind == kindRule && readsUndecided(n.cond)
}

// ruleDependsOnUnknown returns dependsOnUnknown of a rule of target t and
// condition c: where its value may depend on an unknown value that did not fail
// ([readsUndecided]). It holds in two places. The first is where the
// target is not false, the condition is not true, and a disjunct of the
// condition with no failed leaf is not false. The second is where the target
// is not true, a disjunct of the target with no failed leaf is not false, and
// the condition is not false. The flag is read for both effects: a parent
// whose permit needs no child to deny (DENY_OVERRIDES, PERMIT_UNLESS_DENY) may
// permit where a DENY rule's condition is unknown. Under a target of the rule
// that is unknown through a failed source, the flag holds too, where ADR-0099
// R10 alone would read the rule as not applicable; the answer there is
// unknown, not permit.
func (g *gen) ruleDependsOnUnknown(t, c *cond) dnf {
	var q []dnf
	if readsUndecided(c) {
		q = append(q, g.productAll([]dnf{t.notF(), c.notFalse(failedFalseInDisjunct), g.refRule(c.T(), prefixAnd, true)}))
	}
	if readsUndecided(t) {
		q = append(q, g.productAll([]dnf{t.notFalse(failedFalseInDisjunct), g.refRule(t.T(), prefixAnd, true), c.notF()}))
	}
	return union(q...)
}

// An anyBody holds the clauses of [gen.anyKid] or [gen.anyPass] and
// the value of [gen.forFailedDenial] when built. The first ordinary
// use must also record the reads of the children.
type anyBody struct {
	dnf
	forFailedDenial bool
}

// anyKey is what an [anyBody] is of: a node, and the flag of its children.
type anyKey struct {
	n *node
	f nodeFlag
}

// anyKid returns the clauses of "some child of n has flag f",
// inlined when positive in the flat form, or a reference to its rule; for an
// iterate node, whose children are its passes, always a reference (anyPass).
func (g *gen) anyKid(n *node, f nodeFlag, negate bool) (dnf, error) {
	if n.kind == kindIterate {
		return g.anyPass(n, f, negate)
	}
	name, key := n.id+"_any_"+f.String(), anyKey{n, f}
	if b, ok := g.anyBodies[key]; !ok || b.forFailedDenial && !g.forFailedDenial {
		ds := make([]dnf, len(n.kids))
		for i, k := range n.kids {
			d, err := g.flag(k, f)
			if err != nil {
				return nil, err
			}
			ds[i] = d
		}
		body := union(ds...)
		g.rule(name, body)
		g.anyBodies[key] = anyBody{body, g.forFailedDenial}
	}
	body := g.anyBodies[key].dnf
	ref := dnf{{{cls: clsCheck, text: g.call(name), rule: name}}}
	if negate {
		if body.isFalse() {
			return dnfTrue, nil
		}
		return dnf{{{cls: clsCheck, text: "not " + g.call(name), rule: name}}}, nil
	}
	if g.opt.Flat {
		return body, nil
	}
	if body.isFalse() {
		return dnfFalse, nil
	}
	return ref, nil
}

// inner returns where the children of n combine, by its algorithm, to the
// outcome of f in the bound of f, from the flags of the children in the same
// bound with the same reading of failed targets.
func (g *gen) inner(n *node, f nodeFlag) (dnf, error) {
	lits, err := g.innerLits(n, f.out)
	if err != nil {
		return nil, err
	}
	out := dnfFalse
	for _, d := range lits {
		c := dnfTrue
		for _, l := range d {
			k, err := g.anyKid(n, f.of(l.v), !l.pos)
			if err != nil {
				return nil, err
			}
			c = g.product(c, k)
		}
		out = union(out, c)
	}
	return out, nil
}

// innerLits returns the disjuncts [gen.inner] reads for outcome o. Each
// literal of a disjunct names an outcome of the children, permit or deny,
// and says whether some child has it or no child has it.
func (g *gen) innerLits(n *node, o outcome) ([][]literalVar, error) {
	row, ok := g.nodes.Algorithms[string(n.alg)]
	if !ok {
		return nil, fmt.Errorf("algorithm %q is not in the export's node rules", n.alg)
	}
	of := map[spectables.NodeOutcome]outcome{spectables.NodePermit: outPermit, spectables.NodeDeny: outDeny,
		spectables.NodeNotApplicable: outNotApplicable}
	table := map[combo]outcome{{true, false}: of[row.Permit], {false, true}: of[row.Deny],
		{true, true}: of[row.Both], {false, false}: of[row.None]}
	want := map[combo]bool{}
	for c, to := range table {
		if to == o {
			want[c] = true
		}
	}
	return minimize(want), nil
}

// literalVar says whether some child has outcome v (pos) or no child has it.
type literalVar struct {
	v   outcome
	pos bool
}

// combo is whether some child permits and whether some child denies.
type combo struct{ p, d bool }

// minimize writes the combinations in want as disjuncts of literals.
func minimize(want map[combo]bool) [][]literalVar {
	w := maps.Clone(want)
	if len(w) == 4 {
		return [][]literalVar{{}}
	}
	if len(w) == 0 {
		return nil
	}
	all := []combo{{true, false}, {false, true}, {true, true}, {false, false}}
	var out [][]literalVar
	for _, v := range []outcome{outPermit, outDeny} {
		for _, pos := range []bool{true, false} {
			var cover []combo
			for _, c := range all {
				if v == outPermit && c.p == pos || v == outDeny && c.d == pos {
					cover = append(cover, c)
				}
			}
			if !slices.ContainsFunc(cover, func(c combo) bool { return !w[c] }) {
				out = append(out, []literalVar{{v, pos}})
				for _, c := range cover {
					delete(w, c)
				}
			}
		}
	}
	for _, c := range all {
		if w[c] {
			out = append(out, []literalVar{{outPermit, c.p}, {outDeny, c.d}})
		}
	}
	return out
}

// -- text ---------------------------------------------------------------------

// once returns d with each factor that at most two clauses of the module
// read, one for the decision and one for its unknown rail, written in place
// of its reference, where the clauses stay within ProductLimit. A rule saves
// memory only where many products read it, and costs a request an evaluation
// that the rule index would skip.
//
// A factor that compares two operands ([gen.comparesOperands]) stays a rule
// whatever d holds: the index of a rule with the clauses of many such factors
// costs a request the square of their number. Were it to depend on the other
// clauses of d, they would decide which sources a request calls.
func (g *gen) once(d dnf, used map[string]int) dnf {
	out := make(dnf, 0, len(d))
	for _, c := range d {
		rest, body := c, dnfTrue
		for _, e := range c {
			f := g.rules[e.rule]
			if !g.factors[e.rule] || used[e.rule] > 2 || e.text != g.call(e.rule) ||
				len(body)*len(f) > g.opt.ProductLimit || g.comparesOperands(f) {
				continue
			}
			without := slices.DeleteFunc(slices.Clone(rest), func(x expr) bool { return x.rule == e.rule })
			if len(f) > g.opt.RefFanout && g.refsNodeRule(dnf{without}) {
				continue
			}
			rest, body = without, prod(body, f)
		}
		out = append(out, prod(dnf{rest}, body)...)
	}
	return out
}

// finish replaces the rules that the clauses d of the module reach, and the
// clauses of heads, with the ones the module writes: each shared factor of few
// readers in place ([gen.once]), and each clause with what its sources require
// of the request ([gen.requestFirst]). The function it returns restores the
// rules, which another module of the same policies reads.
func (g *gen) finish(d dnf, heads ...*dnf) func() {
	used, all := g.used(d), g.rules
	written := maps.Clone(all)
	for n := range used {
		if g.elements[n] == nil {
			written[n] = g.once(all[n], used)
		}
	}
	for _, h := range heads {
		*h = g.once(*h, used)
	}
	g.rules, g.classes, g.bounds, g.passFrees = written, map[string]int{}, map[boundKey]ruleBound{}, map[boundKey]dnf{}
	first := func(d dnf) dnf {
		out := make(dnf, len(d))
		for i, c := range d {
			out[i] = g.requestFirst(c)
		}
		return out
	}
	bounded := make(map[string]dnf, len(used))
	for _, n := range slices.Sorted(maps.Keys(used)) {
		bounded[n] = first(written[n])
	}
	for _, h := range heads {
		*h = first(*h)
	}
	maps.Copy(written, bounded)
	return func() {
		for n, d := range written {
			if _, ok := all[n]; !ok {
				all[n] = d // a bound, which refRule returns to the next module as well
			}
		}
		g.rules, g.classes = all, map[string]int{}
	}
}

// used returns the rules the clauses of allow reach, each with the number of
// clauses that read it; a negated read counts as two.
func (g *gen) used(allow dnf) map[string]int {
	seen := map[string]int{}
	var todo []string
	add := func(d dnf) {
		for _, c := range d {
			for _, e := range c {
				if e.rule != "" {
					todo = append(todo, e.rule)
					if e.text != g.call(e.rule) {
						seen[e.rule]++
					}
				}
			}
		}
	}
	done := map[string]bool{}
	add(allow)
	for len(todo) > 0 {
		n := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		seen[n]++
		if done[n] {
			continue
		}
		done[n] = true
		add(g.rules[n])
	}
	for n := range seen {
		if _, ok := g.rules[n]; !ok {
			delete(seen, n)
		}
	}
	return seen
}

// decisionText is the rule decision, as [Options.Decision] describes it.
const decisionText = `
decision := "permit" if {
	allow
} else := "unknown" if {
	maybe
} else := "deny"
`

// readsPass reports whether a clause of d reads the variable p, the pass of
// an iterate, as a parse of each expression finds it: a string literal that
// holds "p." reads no pass.
func (g *gen) readsPass(d dnf) bool {
	for _, c := range d {
		for _, e := range c {
			if g.exprReadsPass(e.text) {
				return true
			}
		}
	}
	return false
}

// valueReadsPass reports whether the value of d may differ between passes:
// whether an expression of d reads p other than as the argument of a call
// name(p) to a function of the pass, or the body of such a function reads
// it, through the functions it calls.
func (g *gen) valueReadsPass(d dnf) bool {
	for _, c := range d {
		for _, e := range c {
			if e.rule != "" && g.params[e.rule] && strings.TrimPrefix(e.text, "not ") == g.call(e.rule) {
				if g.ruleReadsPass(e.rule) {
					return true
				}
				continue
			}
			if g.exprReadsPass(e.text) {
				return true
			}
		}
	}
	return false
}

// ruleReadsPass reports whether the body of rule name reads the pass, as
// [gen.valueReadsPass] reads it.
func (g *gen) ruleReadsPass(name string) bool {
	if r, ok := g.passRules[name]; ok {
		return r
	}
	if g.passRules == nil {
		g.passRules = map[string]bool{}
	}
	// a rule does not reach itself; the entry only ends a cycle
	g.passRules[name] = true
	r := g.valueReadsPass(g.rules[name])
	g.passRules[name] = r
	return r
}

// exprReadsPass reports whether the expression text reads the variable p.
func (g *gen) exprReadsPass(text string) bool { return g.readsOf(text).pass }

// passVar is the variable that holds the pass of an iterate in a rule that
// reads it.
const passVar = ast.Var("p")

func (g *gen) clauseText(name string, c clause) string {
	if len(c) == 0 && strings.Contains(name, " contains ") {
		return name + " if true\n"
	}
	if len(c) == 0 {
		return name + " := true\n"
	}
	var b strings.Builder
	b.WriteString(name + " if {\n")
	for _, e := range g.ordered(c) {
		g.write(&b, e)
		if e.cell != "" {
			b.WriteString(" # " + commentLine(e.cell))
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// write writes the expression e of a clause of a module to b. A generator
// writes every expression of its module with write, since the input of the
// module holds only the fields that these expressions read ([gen.selectReads]).
func (g *gen) write(b *strings.Builder, e expr) {
	b.WriteString("\t" + e.text)
	if g.written == nil {
		g.written = map[string]bool{}
	}
	g.written[e.text] = true
}

// module writes the text of a module in package pkg and returns it with its
// number of clauses: allow and the rules it reads, and with decision also the
// rules maybe and decision and what maybe reads.
func (g *gen) module(pkg string, allow, maybe dnf, decision bool) (string, int) {
	var b strings.Builder
	b.WriteString("package " + pkg + "\n\n" + legend + "\ndefault allow := false\n\n" +
		"allow if {\n\t" + rulePermit + "\n\tnot " + ruleFailed + "\n}\n\ndefault " + rulePermit + " := false\n\n" +
		"default " + ruleFailed + " := false\n\n")
	cm := &commenter{g: g, b: &b, printed: map[string]bool{}}
	defer g.finish(union(allow, maybe, failedRef), &allow, &maybe)()
	used := g.used(union(allow, maybe, failedRef))
	for _, c := range allow {
		cm.clause(c)
		b.WriteString(g.clauseText(rulePermit, c))
	}
	clauses := len(allow)
	if decision {
		b.WriteString(decisionText)
		b.WriteString("\ndefault maybe := false\n\n")
		cm.last = ""
		for _, c := range maybe {
			cm.clause(c)
			b.WriteString(g.clauseText("maybe", c))
		}
		clauses += len(maybe)
	}
	if !decision {
		g.stats.Rules = len(used)
	}
	clauses += g.writeRules(&b, cm, used)
	return b.String(), clauses
}

// writeRules writes to b the rules in used and the functions of the PIPs and
// of subject.entitledResources the module calls, and returns the number of
// clauses of the rules.
func (g *gen) writeRules(b *strings.Builder, cm *commenter, used map[string]int) int {
	clauses := 0
	// the rules stand in the order of their names, which depend on a node's
	// label or on a body's content, not on the order the generator met
	// them in
	names := slices.Clone(g.order)
	slices.SortFunc(names, naturalCompare)
	for _, name := range names {
		if used[name] == 0 {
			continue
		}
		body := g.rules[name]
		// a function of the pass has the head name(p); its default and a
		// body that holds always do not read p
		head, any, of := name, name, func(n string) string { return n }
		if g.params[name] {
			head, any, of = name+"(p)", name+"(_)", func(n string) string { return n + "(p)" }
			if !g.readsPass(body) && len(body) <= g.opt.AliasClauses {
				// a strict compiler refuses an argument the body never reads;
				// an alias passes p on, so it keeps it
				head = any
			}
		}
		b.WriteString("\n")
		cm.last = ""
		heads := g.ruleHeads[name]
		if g.shared[name] {
			if heads == nil {
				heads = []string{name}
				if nodes := dnfNodes(body); len(nodes) > 0 {
					heads[0] += ": clauses of " + strings.Join(nodes, ", ")
				}
			}
			for _, h := range heads {
				b.WriteString("# " + commentLine(h) + "\n")
			}
		}
		if len(body) == 0 {
			b.WriteString("default " + any + " := false\n")
			continue
		}
		// target heads the clauses of the body; base is its name without
		// the parameter
		target, base := head, name
		elements := g.elements[name]
		if elements == nil && len(body) > g.opt.AliasClauses && used[name] > 2 {
			// A reference to a rule adds an edge per clause to the compiler's
			// dependency graph, so a rule of many clauses referenced from many
			// clauses costs their product: the references go to an alias.
			b.WriteString(g.clauseText(head, clause{{text: of(name + "__body")}}))
			target, base = of(name+"__body"), name+"__body"
			clauses++
		}
		for i, c := range body {
			if elements != nil {
				target = name + elements[i]
			}
			switch {
			case !g.shared[name]:
				cm.clause(c)
			case g.ruleHeads[name] == nil:
				// a product: each clause names where it came from, and its
				// rule's comment does not
				if line := clauseComment(c); line != "" {
					b.WriteString("# " + commentLine(line) + "\n")
				}
			}
			if len(c) == 0 && g.params[name] {
				b.WriteString(g.clauseText(base+"(_)", c))
				continue
			}
			b.WriteString(g.clauseText(target, c))
		}
		clauses += len(body)
	}
	for _, r := range g.refList {
		if r.Path != "" {
			b.WriteString(pathText(r))
		}
	}
	pips := false
	for _, r := range g.refList {
		if r.pip == nil && r.ent == nil {
			continue
		}
		if !pips {
			b.WriteString("\n")
		}
		if r.pip != nil {
			b.WriteString(pipText(r))
		} else {
			b.WriteString(entText(r))
		}
		pips = true
	}
	if pips {
		b.WriteString(pipSendText)
	}
	return clauses
}
