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

package snapshot

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/components/authz-agent/internal/panics"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

// Request is one check request: the [Subject] and the entries it asks about.
// Each operation of an entry is an item with an answer of its own.
type Request struct {
	Subject
	Entries []regogen.Entry
	// Bulk is set for a request of a bulk route, whose refusals name the
	// entry they refuse. Any other request has one entry with one operation.
	Bulk bool
}

// Items returns the number of answers to req.
func (req Request) Items() int {
	n := 0
	for _, e := range req.Entries {
		n += len(e.Ops)
	}
	return n
}

// Result is the answer for one item. Reason says why an item is denied.
type Result struct {
	Allowed bool
	Reason  string
}

// Reasons of a denial.
const (
	// ReasonNoTenant denies every item of a tenant without a published
	// snapshot.
	ReasonNoTenant = "no policies are published for tenant %s"
	// ReasonRolesRefused denies every item of a request whose subject token
	// holds realm_access.roles in a form the agent refuses
	// ([regogen.Subject.RolesRefused]).
	ReasonRolesRefused = "realm_access.roles of the subject token is a string, a number, a boolean, an object, or a list with a null, a list, or an object element"
	// ReasonDenied denies an item that no policy allows.
	ReasonDenied = "no policy of the tenant allows the operation on the resource"
	// ReasonUnknown prefixes a denial that depends on a value the agent
	// could not read or that failed a comparison, such as IS EMPTY over a
	// null PIP body.
	ReasonUnknown = "PIP resolution failed"
)

// Decide answers each item of req with the snapshot of req.Tenant, in the order
// of the entries and of the operations of each. A subject whose roles the agent
// refuses, and then a tenant without a snapshot, deny every item. A GENERAL or
// FILTERED PIP the items read is called once per distinct request across all
// items. The error is not a denial. An error that wraps a badrequest.Error fails the
// whole request because a value the request carries, of the subject or of
// one item, is too big to compare. Any other error is a failure of the
// agent: a defect of the projection or the evaluation.
func (r *Registry) Decide(ctx context.Context, req Request) ([]Result, error) {
	n := req.Items()
	out := make([]Result, n)
	subj := subjectOf(req.Subject)
	if subj.RolesRefused {
		for i := range out {
			out[i].Reason = ReasonRolesRefused
		}
		return out, nil
	}
	s, ok := r.Snapshot(req.Tenant)
	if !ok {
		for i := range out {
			out[i].Reason = fmt.Sprintf(ReasonNoTenant, req.Tenant)
		}
		return out, nil
	}
	m := s.Module.ForEntries(req.Entries)
	base, unread, ctx := r.prepare(ctx, m, req.Subject, subj)
	if m.Iterates {
		base.LoadScope = func() *regogen.Scope {
			scope := m.ReadScope(ctx, &base)
			if scope.Failed {
				unread = append(unread, regogen.ScopePIP)
			}
			return scope
		}
	}
	var single *regogen.Input
	var items []*regogen.PreparedItem
	if !req.Bulk && n == 1 {
		one := base
		one.Body = req.Entries[0].Body(0)
		one.Values = maps.Clone(base.Values)
		m.Resolve(one.Body, one.Values)
		in, err := regogen.Project(m, one)
		if err != nil {
			return nil, fmt.Errorf("tenant %s: project the request: %w", req.Tenant, err)
		}
		single = in
	} else if n > 0 {
		bulk, prepared, err := regogen.PrepareBulk(m, base, req.Entries)
		if err != nil {
			return nil, fmt.Errorf("tenant %s: project the bulk request: %w", req.Tenant, err)
		}
		if err := bulk.SharePasses(s.q.shared); err != nil {
			return nil, fmt.Errorf("tenant %s: %w", req.Tenant, err)
		}
		items = prepared
	}
	errs := make([]error, n)
	unknown := make([]bool, n)
	failures := make([][]string, n)
	parts := make([][]string, n)
	evaluate := func(ctx context.Context, i int) {
		in := single
		applicable := m.ApplicableParts
		if items != nil {
			applicable = items[i].ApplicableParts
			in, errs[i] = items[i].Input()
			items[i] = nil
			if errs[i] != nil {
				return
			}
		}
		out[i], unknown[i], errs[i] = r.evalItem(ctx, s, in)
		if unknown[i] {
			failures[i] = in.FailedSources()
			var narrowed bool
			if parts[i], narrowed = applicable(); !narrowed {
				parts[i] = s.failingParts()
			}
		}
	}
	if n <= 1 || r.cfg.BulkWorkers <= 1 {
		for i := range n {
			evaluate(ctx, i)
		}
	} else {
		// A panic on a worker would end the process, so the worker keeps it,
		// with the worker's stack, and Decide raises the [panics.Recovered]
		// again on the caller's goroutine, which the server recovers and
		// reports by the worker's stack alone. The worker also cancels the items still being
		// evaluated: a call of a PIP it made is never answered, and the
		// workers waiting for it stop at the cancellation.
		wctx, cancel := context.WithCancel(ctx)
		defer cancel()
		next := make(chan int)
		var wg sync.WaitGroup
		var panicked atomic.Pointer[panics.Recovered]
		for range min(r.cfg.BulkWorkers, n) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if p := recover(); p != nil {
						panicked.CompareAndSwap(nil, panics.Catch(p))
						cancel()
						for range next {
							// drained, so that the feeding loop is not blocked
						}
					}
				}()
				for i := range next {
					evaluate(wctx, i)
				}
			}()
		}
		for i := range n {
			next <- i
		}
		close(next)
		wg.Wait()
		if p := panicked.Load(); p != nil {
			panic(p)
		}
	}
	for _, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("tenant %s: %w", req.Tenant, err)
		}
	}
	// The reasons are written once every item is done, so that each names
	// every PIP call of the request that failed, whichever order the
	// workers ran the items in. Items whose own sources and applicable parts
	// are alike share one reason, built once. Items of one type and
	// operation share the slice of their parts, which is joined once.
	type reasonKey struct{ sources, parts string }
	type partsSlice struct {
		first *string
		n     int
	}
	reasons, joined := map[reasonKey]string{}, map[partsSlice]string{}
	for i, u := range unknown {
		if !u {
			continue
		}
		var of partsSlice
		if len(parts[i]) > 0 {
			of = partsSlice{&parts[i][0], len(parts[i])}
		}
		names, ok := joined[of]
		if !ok {
			names = strings.Join(parts[i], "\x00")
			joined[of] = names
		}
		sources := slices.Concat(unread, failures[i])
		key := reasonKey{strings.Join(sources, "\x00"), names}
		reason, ok := reasons[key]
		if !ok {
			reason = unknownReason(ctx, sources, parts[i])
			reasons[key] = reason
		}
		out[i].Reason = reason
	}
	return out, nil
}

// evalItem evaluates the rule allow for one input and, for a denial, the rule
// maybe, which tells a denial that rests on an unread value from a plain one.
// maybe is a rule of the decision module. For such a denial it returns true
// and a result with no reason, which [Registry.Decide] writes once every item
// of the request is done.
func (r *Registry) evalItem(ctx context.Context, s *Snapshot, in *regogen.Input) (Result, bool, error) {
	ictx := in.Context(ctx)
	v := in.Value()
	rs, err := s.q.allow.Eval(ictx, rego.EvalParsedInput(v))
	if err != nil {
		return Result{}, false, fmt.Errorf("evaluate allow: %w", err)
	}
	if len(rs) == 1 && rs[0].Expressions[0].Value == true {
		return Result{Allowed: true}, false, nil
	}
	rs, err = s.q.maybe.Eval(ictx, rego.EvalParsedInput(v))
	if err != nil {
		return Result{}, false, fmt.Errorf("evaluate maybe: %w", err)
	}
	if len(rs) == 1 && rs[0].Expressions[0].Value == true {
		return Result{}, true, nil
	}
	return Result{Reason: ReasonDenied}, false, nil
}

// unknownReason names the sources a denial may rest on, in one sorted list
// without duplicates: the PIPs whose call failed anywhere in this decision
// request, parts, the sorted static failures of the policies that may apply to
// the item ([regogen.Module.ApplicableParts]), and the sources in unread,
// which failed before evaluation. unread holds the missing entitlements URL, a
// missing PERMISSION_SCOPE PIP, a failed read of the scope, and the sources
// [regogen.Input.FailedSources] names. Called after every item of a bulk
// request is done, it gives each item denied on an unknown operand the same
// PIPs that a call failed for, whether or not that item read them. After the
// names, separated by semicolons, come the causes of the calls that failed
// with an answer ([regobuiltins.FailureCauses]).
func unknownReason(ctx context.Context, unread, parts []string) string {
	names := slices.Concat(regobuiltins.FailedPIPs(ctx), unread)
	causes := regobuiltins.FailureCauses(ctx)
	slices.Sort(names)
	names = mergeSorted(slices.Compact(names), parts)
	if len(names) == 0 {
		return ReasonUnknown
	}
	var reason strings.Builder
	reason.WriteString(ReasonUnknown + ": ")
	reason.WriteString(strings.Join(names, ", "))
	for _, c := range causes {
		reason.WriteString("; " + c)
	}
	return reason.String()
}

// mergeSorted returns the sorted names of a and b, two sorted lists without
// duplicates, with a name in both listed once.
func mergeSorted(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		switch {
		case a[0] < b[0]:
			out, a = append(out, a[0]), a[1:]
		case b[0] < a[0]:
			out, b = append(out, b[0]), b[1:]
		default:
			out, a, b = append(out, a[0]), a[1:], b[1:]
		}
	}
	return append(append(out, a...), b...)
}
