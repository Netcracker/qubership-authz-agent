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

// Package snapshot holds the compiled policies of every tenant and answers
// check requests with them. A [Registry] turns the policy source's v3 export
// into one generated Rego module per tenant ([regogen.Generate]), compiles
// it, and publishes it for that tenant alone; [Registry.Decide] projects a
// request onto the tenant's module and evaluates it.
//
// The tenants of one export never share policies or PIP declarations: each
// tenant's tree comes from the elements that carry its tenantId. A tenant
// whose candidate cannot be generated or compiled keeps its previous
// snapshot, and the others are published regardless.
package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/components/authz-agent/internal/panics"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
	"authz-agent/internal/regogen/spectables"
)

// Logger receives the diagnostics of a load.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// Config tunes a Registry.
type Config struct {
	// HTTP is how nc.http.send reaches the PIPs; nil fails every call, so
	// that a PIP the module calls reads as a failed source.
	HTTP *regobuiltins.HTTP
	// Workers bounds the tenants generated and compiled at once during a
	// load; zero or less takes a quarter of runtime.GOMAXPROCS, at least
	// one, so that a load leaves the rest to the decisions served
	// meanwhile. GOMAXPROCS follows the container's CPU limit, where the
	// number of CPUs of the node does not.
	Workers int
	// BulkWorkers bounds the items of one bulk request evaluated at once;
	// zero or less means [defaultBulkWorkers].
	BulkWorkers int
	// Entitlements is the base URL of the entitlements service, which
	// subject.entitledResources calls; empty fails every such operand.
	Entitlements string
	// FilterFirstApproximation is [regogen.Options.FirstApproximation].
	FilterFirstApproximation bool
}

// Snapshot is the compiled module of one tenant. Module and Filter retain
// their runtime data after [regogen.Module.ReleaseSource] drops the Rego text.
type Snapshot struct {
	Tenant string
	// Hash identifies the module text, the decision text, and the filter
	// text; tenants with equal texts share the compiled queries.
	Hash   string
	Module *regogen.Module
	// Filter is the module that answers check/filter.
	Filter      *regogen.Module
	PublishedAt time.Time
	// treeKey identifies the tenant's tree, so that a load whose tree is
	// unchanged keeps the snapshot without generating it again.
	treeKey policyir.Key
	q       *queries
	// failing names the parts of Module that the agent cannot evaluate and
	// a check request reads, sorted, and failingReason is the reason of a
	// denial that rests on them alone; failingOnce builds both at the first
	// denial that needs them.
	failing       []string
	failingReason string
	failingOnce   sync.Once
}

// failingParts returns the names [unknownReason] gives the parts of
// s.Module that the agent cannot evaluate, as /health lists them under
// failures: a PIP by its name, a policy as "policy <id>", and a set as
// "set <id>", sorted and without duplicates. A part only check/filter
// reads is not among them, and neither is one that fails only a request that
// needs a defaultValue ([regogen.Failure.Default]). The slice is shared and must not be changed.
func (s *Snapshot) failingParts() []string {
	s.failingOnce.Do(func() {
		for _, f := range s.Module.Failures {
			switch {
			case f.Filter, f.Default:
				// only check/filter reads it, or the request that reads it
				// records it
			case f.PIP != (policyir.Text{}):
				s.failing = append(s.failing, f.PIP.String())
			case f.Policy != (policyir.Text{}):
				s.failing = append(s.failing, "policy "+f.Policy.String())
			case f.Set != (policyir.Text{}):
				s.failing = append(s.failing, "set "+f.Set.String())
			}
		}
		slices.Sort(s.failing)
		s.failing = slices.Compact(s.failing)
		s.failingReason = ReasonUnknown
		if len(s.failing) > 0 {
			s.failingReason += ": " + strings.Join(s.failing, ", ")
		}
	})
	return s.failing
}

// onlyFailingReason returns the reason [unknownReason] gives a denial whose
// request adds no source of its own to [Snapshot.failingParts].
func (s *Snapshot) onlyFailingReason() string {
	s.failingParts()
	return s.failingReason
}

// queries are the prepared queries of one module text.
type queries struct {
	allow, maybe, filter rego.PreparedEvalQuery
	// shared is the query of the rules over iterate passes that the items of
	// a bulk request share ([regogen.Module.SharedPassesQuery]); nil where the
	// module has none.
	shared  *rego.PreparedEvalQuery
	compile time.Duration
}

// state is what one load publishes: the snapshots and the health of every
// tenant the export names.
type state struct {
	snapshots map[string]*Snapshot
	tenants   map[string]TenantHealth
	orphans   []policyir.Element
	// dropped maps a tenant to the elements its tree leaves out, which
	// [TenantHealth.Dropped] lists as text.
	dropped map[string][]policyir.Element
	// warnings maps a tenant to the warnings of its tree, which
	// [TenantHealth.Warnings] lists as text.
	warnings map[string][]policyir.Warning
	// rejected holds each tenant's rejected candidate, so that an unchanged
	// candidate is not rejected and reported again.
	rejected  map[string]rejectedCandidate
	loadedAt  time.Time
	sourceKey string
}

// Registry holds the published snapshot of each tenant. Decide, Filter,
// Health, Snapshot, Loaded and the registry's [Collector] can run
// concurrently with each other and with Load. Loads are serialized.
type Registry struct {
	cfg Config
	tab *spectables.Table
	opt regogen.Options
	log Logger
	// generate, generateFilter, and prepareQuery are [regogen.Generate],
	// [regogen.GenerateFilter], and [prepareQuery]: they generate the module
	// and the filter, and prepare each query of the compile stage. A test
	// replaces one to reject a candidate there.
	generate, generateFilter func(*policyir.Tree, *spectables.Table, regogen.Options) (*regogen.Module, error)
	prepareQuery             func(ctx context.Context, query, file, text string) (rego.PreparedEvalQuery, error)

	load sync.Mutex
	cur  atomic.Pointer[state]

	refusedFilters refusedFilters
}

// defaultBulkWorkers is how many items of one bulk request a registry
// decides at a time when [Config.BulkWorkers] is not positive.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const defaultBulkWorkers = 4

// New returns a registry with no tenant; tab is the specification table the
// generator reads.
func New(cfg Config, tab *spectables.Table, log Logger) *Registry {
	if cfg.Workers <= 0 {
		cfg.Workers = max(1, runtime.GOMAXPROCS(0)/4)
	}
	if cfg.BulkWorkers <= 0 {
		cfg.BulkWorkers = defaultBulkWorkers
	}
	opt := regogen.DefaultOptions()
	opt.Groups, opt.Decision = true, true
	opt.FirstApproximation = cfg.FilterFirstApproximation
	r := &Registry{cfg: cfg, tab: tab, opt: opt, log: log,
		generate: regogen.Generate, generateFilter: regogen.GenerateFilter, prepareQuery: prepareQuery}
	r.cur.Store(&state{snapshots: map[string]*Snapshot{}, tenants: map[string]TenantHealth{}})
	return r
}

// Snapshot returns the published snapshot of tenant, and false when the
// tenant has none. Readers share the snapshot and must not modify it.
func (r *Registry) Snapshot(tenant string) (*Snapshot, bool) {
	s, ok := r.cur.Load().snapshots[tenant]
	return s, ok
}

// Loaded reports whether a load has completed.
func (r *Registry) Loaded() bool { return !r.cur.Load().loadedAt.IsZero() }

// LoadSummary counts what one load did.
type LoadSummary struct {
	Tenants   int
	Generated int
	Compiled  int
	Kept      int
	Rejected  int
	Removed   int
	Duration  time.Duration
	// RejectedTenants lists, by tenant ID order, every tenant whose latest
	// candidate is rejected, including one rejected by an earlier load whose
	// tree has not changed since.
	RejectedTenants []TenantRejection
}

// TenantRejection is a tenant whose latest candidate is rejected.
type TenantRejection struct {
	Tenant string
	// Served is set when the tenant keeps a previous snapshot, and clear
	// when the tenant has none and denies every request.
	Served bool
	Stage  string
	Reason string
}

// RejectedTenantsError is the error of [Registry.LoadSnapshots] after a load that
// published every tenant except the ones it names.
type RejectedTenantsError struct {
	// Tenants is [LoadSummary.RejectedTenants], never empty.
	Tenants []TenantRejection
}

// Error counts the rejected tenants and names those that are not served. The
// reason of each rejection is in [Registry.Health] and in the warning the load
// writes when the rejection is new.
func (e *RejectedTenantsError) Error() string {
	msg := fmt.Sprintf("tenants with a rejected candidate snapshot: %d", len(e.Tenants))
	if u := e.Unserved(); len(u) > 0 {
		msg += "; not served: " + strings.Join(u, ", ")
	}
	return msg
}

// Rejected returns the rejected tenants, in the order of e.Tenants.
func (e *RejectedTenantsError) Rejected() []string {
	out := make([]string, len(e.Tenants))
	for i, t := range e.Tenants {
		out[i] = t.Tenant
	}
	return out
}

// Unserved returns the rejected tenants that have no previous snapshot and
// deny every request, in the order of e.Tenants.
func (e *RejectedTenantsError) Unserved() []string {
	var out []string
	for _, t := range e.Tenants {
		if !t.Served {
			out = append(out, t.Tenant)
		}
	}
	return out
}

// sourceKey identifies what [Registry.Load] reads of its two documents: the
// policySets array and the pips array, whatever else the documents carry,
// such as the time of the response that an export stamps in
// lastModificationTimestamp. It reads each array under its key spelled
// exactly so, the last one where the key repeats, as the strict reader of
// the export does. keyed is false where a document is not an object with its
// array; Load then reads it in full and reports why.
func sourceKey(policySets, pips []byte) (key string, keyed bool) {
	var sets, p map[string]json.RawMessage
	if json.Unmarshal(policySets, &sets) != nil || json.Unmarshal(pips, &p) != nil ||
		sets["policySets"] == nil || p["pips"] == nil {
		return "", false
	}
	h := sha256.New()
	h.Write(sets["policySets"])
	h.Write([]byte{0})
	h.Write(p["pips"])
	return hex.EncodeToString(h.Sum(nil)), true
}

// Load builds a candidate snapshot of every tenant in the documents of
// GET /access/v3/config/policySets and GET /access/v3/config/pips, and
// publishes each tenant whose candidate compiles. A tenant whose tree is
// unchanged since the last load keeps its snapshot. A tenant whose
// candidate is rejected or fails keeps its previous snapshot and reports
// why in [Registry.Health] and [LoadSummary.RejectedTenants]; on the first load it
// has none and is not served. A tenant the documents no longer name is
// removed.
//
// Load returns an error, and publishes nothing, only when a document is
// not a JSON object of the expected shape.
func (r *Registry) Load(ctx context.Context, policySets, pips []byte) (LoadSummary, error) {
	r.load.Lock()
	defer r.load.Unlock()
	start := time.Now()
	prev := r.cur.Load()
	key, keyed := sourceKey(policySets, pips)
	if keyed && key == prev.sourceKey {
		next := *prev
		next.loadedAt = time.Now()
		r.cur.Store(&next)
		return LoadSummary{Tenants: len(prev.tenants), Kept: len(prev.snapshots), Duration: time.Since(start),
			RejectedTenants: rejectionsOf(prev.tenants)}, nil
	}
	exp, err := policyir.FromRegular(policySets, pips)
	if err != nil {
		return LoadSummary{}, err
	}
	next := &state{
		snapshots: map[string]*Snapshot{},
		tenants:   map[string]TenantHealth{},
		rejected:  map[string]rejectedCandidate{},
		dropped:   exp.Dropped,
		warnings:  map[string][]policyir.Warning{},
		orphans:   exp.Orphans,
		loadedAt:  time.Now(),
		sourceKey: key,
	}
	names := slices.Sorted(maps.Keys(exp.Trees))
	for t := range exp.Failed {
		if _, ok := exp.Trees[t]; !ok {
			names = append(names, t)
		}
	}
	slices.Sort(names)

	var sum LoadSummary
	sum.Tenants = len(names)
	// a compiled module text is shared by every tenant whose candidate has
	// the same text, in this load and from the previous one
	shared := map[string]*compilation{}
	for _, s := range prev.snapshots {
		shared[s.Hash] = &compilation{q: s.q}
	}
	var sharedMu sync.Mutex
	results := make([]build, len(names))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range r.cfg.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = r.build(ctx, names[i], exp, prev, shared, &sharedMu)
			}
		}()
	}
	for i := range names {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	for i, t := range names {
		b := results[i]
		old, hadOld := prev.snapshots[t]
		th := b.health
		th.Tenant = t
		for _, d := range exp.Dropped[t] {
			th.Dropped = append(th.Dropped, d.String())
		}
		if tree, ok := exp.Trees[t]; ok {
			next.warnings[t] = tree.Warnings()
			for _, w := range next.warnings[t] {
				th.Warnings = append(th.Warnings, w.String())
			}
		}
		switch {
		case b.snap != nil:
			next.snapshots[t] = b.snap
			if b.kept {
				sum.Kept++
			} else {
				sum.Generated++
				if b.compiled {
					sum.Compiled++
				}
			}
		case hadOld:
			// the candidate is rejected, and the tenant keeps what it had
			next.snapshots[t] = old
			if !b.repeat {
				sum.Rejected++
			}
		case !b.repeat:
			sum.Rejected++
		}
		if s, ok := next.snapshots[t]; ok {
			th.Ready = true
			th.Snapshot = s.Hash[:16]
			th.PublishedAt = s.PublishedAt.UTC().Format(time.RFC3339)
			th.Failures = failuresOf(s.Module)
		}
		if b.rejected != nil {
			next.rejected[t] = *b.rejected
		}
		next.tenants[t] = th
	}
	for t := range prev.snapshots {
		if _, ok := next.tenants[t]; !ok {
			sum.Removed++
		}
	}
	r.warnNew(prev, next)
	r.cur.Store(next)
	sum.Duration = time.Since(start)
	sum.RejectedTenants = rejectionsOf(next.tenants)
	return sum, nil
}

// rejectionsOf returns the tenants of tenants whose latest candidate is
// rejected, by tenant ID order.
func rejectionsOf(tenants map[string]TenantHealth) []TenantRejection {
	var out []TenantRejection
	for _, t := range slices.Sorted(maps.Keys(tenants)) {
		if th := tenants[t]; th.Rejected != nil {
			out = append(out, TenantRejection{Tenant: t, Served: th.Ready, Stage: th.Rejected.Stage, Reason: th.Rejected.Reason})
		}
	}
	return out
}

func keepsWhat(hadOld bool) string {
	if hadOld {
		return "the previous snapshot stays"
	}
	return "the tenant is not served"
}

// build is the outcome of one tenant's candidate.
type build struct {
	snap     *Snapshot
	kept     bool
	compiled bool
	health   TenantHealth
	// rejected is the rejected candidate, nil for one that is not rejected,
	// and repeat is set when the previous load rejected the same candidate.
	rejected *rejectedCandidate
	repeat   bool
}

// rejectedCandidate is a rejected candidate: the key of its tree, or the reason the
// export has no tree for the tenant, without the position of the element
// that fails it.
type rejectedCandidate struct {
	tree   policyir.Key
	export string
}

// exportFailure returns the text of err, naming the element that fails the
// export by its [policyir.Element.Identity], so that moving the element in
// the export does not make the rejection new.
func exportFailure(err error) string {
	var ee *policyir.ElementError
	if errors.As(err, &ee) {
		return ee.Element.Identity().String()
	}
	return err.Error()
}

// A compilation belongs to one module hash during a load. One worker
// compiles it and closes done to publish the queries or the rejection.
// Queries from the previous load have no work pending and done is nil.
type compilation struct {
	done     chan struct{}
	q        *queries
	rejected *Rejection
}

// build generates and compiles the candidate of tenant t, or keeps its
// snapshot from prev where the tree is unchanged. A panic of the generator
// or the compiler rejects the candidate at the stage it reached, with the
// panic value as the reason, and is logged with its stack once. A failed
// compilation rejects every candidate for the same module. A later load
// of the same tree repeats the rejection without generating it again.
func (r *Registry) build(ctx context.Context, t string, exp *policyir.Export, prev *state,
	shared map[string]*compilation, mu *sync.Mutex) (b build) {
	var pending *compilation
	defer func() {
		if pending != nil {
			pending.rejected = b.health.Rejected
			close(pending.done)
		}
	}()
	stage := "generate"
	defer func() {
		v := recover()
		if v == nil {
			return
		}
		p := panics.Catch(v)
		r.log.Warnf("policies: tenant %s: a defect in the agent panicked at stage %s: %v at %s\n%s",
			t, stage, p.Value, p.Site, p.Stack)
		b = build{rejected: b.rejected}
		b.health.Rejected = &Rejection{At: now(), Stage: stage, Reason: fmt.Sprintf("a defect in the agent: %v", p.Value)}
	}()
	tree, ok := exp.Trees[t]
	if !ok {
		reason := exp.Failed[t].Error()
		b.rejected = &rejectedCandidate{export: exportFailure(exp.Failed[t])}
		if p, ok := prev.rejected[t]; ok && p == *b.rejected {
			// the reason names the element by its position in this export
			rej := *prev.tenants[t].Rejected
			rej.Reason = reason
			b.health.Rejected, b.repeat = &rej, true
			return b
		}
		b.health.Rejected = &Rejection{At: now(), Stage: "export", Reason: reason}
		return b
	}
	treeKey := tree.Key()
	if old, ok := prev.snapshots[t]; ok && old.treeKey == treeKey {
		b.snap, b.kept = old, true
		return b
	}
	b.rejected = &rejectedCandidate{tree: treeKey}
	if p, ok := prev.rejected[t]; ok && p == *b.rejected {
		// a rejection of the same tree stays visible until the tree changes
		b.health.Rejected, b.repeat = prev.tenants[t].Rejected, true
		return b
	}
	m, err := r.generate(tree, r.tab, r.opt)
	if err != nil {
		rej := &Rejection{At: now(), Stage: "generate", Reason: err.Error()}
		var re *regogen.RejectedError
		if errors.As(err, &re) {
			rej.Stage = "unsupported"
			for _, x := range re.Rejections {
				rej.Forms = append(rej.Forms, Form{Where: x.Where.String(), Form: string(x.Form), Text: x.Text.String()})
			}
		}
		b.health.Rejected = rej
		return b
	}
	fopt := r.opt
	fopt.Package += "_filter"
	f, err := r.generateFilter(tree, r.tab, fopt)
	if err != nil {
		b.health.Rejected = &Rejection{At: now(), Stage: "generate", Reason: "the filter: " + err.Error()}
		return b
	}
	hs := sha256.Sum256([]byte(m.Text + "\x00" + m.DecisionText + "\x00" + f.Text))
	hash := hex.EncodeToString(hs[:])
	mu.Lock()
	c, found := shared[hash]
	if !found {
		c = &compilation{done: make(chan struct{})}
		shared[hash] = c
		pending = c
	}
	mu.Unlock()
	if !found {
		stage = "compile"
		c.q, err = r.compile(ctx, m, f)
		if err != nil {
			b.health.Rejected = &Rejection{At: now(), Stage: "compile", Reason: err.Error()}
			return b
		}
		b.compiled = true
	} else if c.done != nil {
		<-c.done
		if c.rejected != nil {
			b.health.Rejected = c.rejected
			return b
		}
	}
	m.ReleaseSource()
	f.ReleaseSource()
	b.rejected = nil
	b.snap = &Snapshot{Tenant: t, Hash: hash, Module: m, Filter: f, PublishedAt: time.Now(), treeKey: treeKey, q: c.q}
	return b
}

// compile prepares the queries of the rules allow and maybe of m, of the
// rules over iterate passes that the items of a bulk request share in m, and
// of the statuses of the filter f.
func (r *Registry) compile(ctx context.Context, m, f *regogen.Module) (*queries, error) {
	start := time.Now()
	var q queries
	for _, c := range []struct {
		dst                     *rego.PreparedEvalQuery
		what, query, file, text string
	}{
		{&q.allow, "module", "data." + r.opt.Package + ".allow", "tenant.rego", m.Text},
		{&q.maybe, "decision module", "data." + r.opt.Package + "_decision.maybe", "decision.rego", m.DecisionText},
		{&q.filter, "filter module", regogen.FilterQuery(r.opt.Package + "_filter"), "filter.rego", f.Text},
	} {
		p, err := r.prepareQuery(ctx, c.query, c.file, c.text)
		if err != nil {
			return nil, fmt.Errorf("compile the %s: %w", c.what, err)
		}
		*c.dst = p
	}
	if query, text := m.SharedPassesQuery(); query != "" {
		p, err := r.prepareQuery(ctx, query, "shared.rego", text)
		if err != nil {
			return nil, fmt.Errorf("compile the shared passes: %w", err)
		}
		q.shared = &p
	}
	q.compile = time.Since(start)
	return &q, nil
}

// prepareQuery prepares query over one module, named file, whose source is
// text, with the built-in functions of a generated module.
func prepareQuery(ctx context.Context, query, file, text string) (rego.PreparedEvalQuery, error) {
	module, err := ast.ParseModule(file, text)
	if err != nil {
		return rego.PreparedEvalQuery{}, err
	}
	return rego.New(append([]func(*rego.Rego){rego.Query(query), rego.ParsedModule(module)},
		regogen.Builtins()...)...).PrepareForEval(ctx)
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// LoadSnapshots is [Registry.Load] for package pull: it reports a load that
// changed a tenant at info. After a load that published the other tenants,
// it returns a [*RejectedTenantsError] naming every tenant whose latest candidate is
// rejected, so a caller that asked for this load learns that its documents
// are not served in full.
func (r *Registry) LoadSnapshots(ctx context.Context, policySets, pips []byte) error {
	sum, err := r.Load(ctx, policySets, pips)
	if err != nil {
		return err
	}
	if sum.Generated+sum.Rejected+sum.Removed > 0 {
		r.log.Infof("policies: snapshots of %d tenants: %d generated (%d compiled), %d kept, %d rejected, %d removed in %s",
			sum.Tenants, sum.Generated, sum.Compiled, sum.Kept, sum.Rejected, sum.Removed, sum.Duration.Round(time.Millisecond))
	}
	if len(sum.RejectedTenants) > 0 {
		return &RejectedTenantsError{Tenants: sum.RejectedTenants}
	}
	return nil
}

// warnNew warns of what next has and prev did not: an element that names no
// tenant or that a tenant's tree leaves out, each compared by
// [policyir.Element.Identity]; a rejected candidate; a part of a published
// snapshot that the agent cannot evaluate; and a warning of a tenant's tree,
// compared by [policyir.Warning.Identity]. A rule that loses a key or a set
// that is dropped changes the answers while every tenant stays ready, so
// /health alone does not reach the operator.
func (r *Registry) warnNew(prev, next *state) {
	for _, o := range newElements(prev.orphans, next.orphans) {
		r.log.Warnf("policies: an element names no tenant and is listed under orphans in /health: %s", o)
	}
	for _, t := range slices.Sorted(maps.Keys(next.tenants)) {
		th, old := next.tenants[t], prev.tenants[t]
		for _, d := range newElements(prev.dropped[t], next.dropped[t]) {
			r.log.Warnf("policies: tenant %s: the tree leaves out an element, listed under dropped in /health: %s", t, d)
		}
		if rf, ok := next.rejected[t]; ok {
			if p, had := prev.rejected[t]; !had || p != rf {
				r.log.Warnf("policies: tenant %s: candidate snapshot rejected, %s: %s: %s",
					t, keepsWhat(th.Ready), th.Rejected.Stage, th.Rejected.Reason)
			}
		}
		for _, f := range th.Failures {
			switch {
			case slices.Contains(old.Failures, f):
			case f.Filter:
				r.log.Warnf("policies: tenant %s: the agent cannot evaluate a part that only check/filter reads, "+
					"listed under failures in /health; a filter that depends on it answers DENY where the rule of the "+
					"part applies: %s", t, f)
			default:
				r.log.Warnf("policies: tenant %s: the agent cannot evaluate a part, listed under failures in /health; "+
					"a check that depends on it denies, and its debug line gives a reason that starts with %q: %s",
					t, ReasonUnknown, f)
			}
		}
		for _, w := range newElements(prev.warnings[t], next.warnings[t]) {
			r.log.Warnf("policies: tenant %s: %s", t, w)
		}
	}
}

// newElements returns the elements of next whose identity next holds more
// times than prev does, in the order of next.
func newElements[E interface {
	comparable
	Identity() E
}](prev, next []E) []E {
	seen := map[E]int{}
	for _, e := range prev {
		seen[e.Identity()]++
	}
	var out []E
	for _, e := range next {
		if k := e.Identity(); seen[k] > 0 {
			seen[k]--
			continue
		}
		out = append(out, e)
	}
	return out
}
