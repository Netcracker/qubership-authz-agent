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
	"slices"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

// FilterRequest is one check/filter request: the [Subject], the resource
// type, and the operation, nil where the request names none.
type FilterRequest struct {
	Subject
	ResourceType string
	Operation    *string
}

// Filter answers req with the snapshot of req.Tenant: the rows of
// req.ResourceType the subject may read with the operation, READ where the
// request names none. A subject whose roles the agent refuses
// ([regogen.Subject.RolesRefused]), and then a tenant without a snapshot, give
// DENY with the reason that [Registry.Decide] gives. The operation ALL gives
// DENY. A filter over its size limit gives DENY too, and Filter counts it and
// logs a warning. A DENY that may rest on a value the agent does not know has
// the reason that [Registry.Decide] gives. The error is not a denial. An error that wraps a badrequest.Error fails the
// request because a value of the subject that the request carries is too big to
// compare. Any other error is a failure of the agent: a defect of the
// projection or the evaluation.
func (r *Registry) Filter(ctx context.Context, req FilterRequest) (regogen.FilterAnswer, error) {
	deny := regogen.FilterAnswer{Result: regogen.FilterDeny}
	op := "READ"
	if req.Operation != nil && *req.Operation != "" {
		op = *req.Operation
	}
	subj := subjectOf(req.Subject)
	if subj.RolesRefused {
		return regogen.FilterAnswer{Result: regogen.FilterDeny, Reason: ReasonRolesRefused}, nil
	}
	s, ok := r.Snapshot(req.Tenant)
	if !ok {
		return regogen.FilterAnswer{Result: regogen.FilterDeny, Reason: fmt.Sprintf(ReasonNoTenant, req.Tenant)}, nil
	}
	if op == "ALL" {
		return deny, nil
	}
	body := regogen.Body{Operation: op, ResourceType: req.ResourceType}
	m := s.Filter.ForBody(body)
	in, unread, ctx := r.prepare(ctx, m, req.Subject, subj)
	if m.Iterates {
		in.LoadScope = func() *regogen.Scope {
			// Filter reads the same passes again when it renders the predicates.
			in.Scope = m.ReadScope(ctx, &in)
			if in.Scope.Failed {
				unread = append(unread, regogen.ScopePIP)
			}
			return in.Scope
		}
	}
	in.Body = body
	p, err := regogen.Project(m, in)
	if err != nil {
		return deny, fmt.Errorf("tenant %s: project the filter request: %w", req.Tenant, err)
	}
	rs, err := s.q.filter.Eval(p.Context(ctx), rego.EvalParsedInput(p.Value()))
	if err != nil {
		return deny, fmt.Errorf("tenant %s: evaluate the filter: %w", req.Tenant, err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return deny, fmt.Errorf("tenant %s: the filter module answered %d results", req.Tenant, len(rs))
	}
	st, err := regogen.ReadStatuses(rs[0].Expressions[0].Value)
	if err != nil {
		return deny, fmt.Errorf("tenant %s: %w", req.Tenant, err)
	}
	if p.ScopeFailed {
		// A pass exceeded a comparison limit or the scope records did
		// not fit the request budget. Both fail the scope for the filter.
		in.Scope = &regogen.Scope{Failed: true}
	}
	a, err := m.Filter(ctx, st, &in)
	if err != nil {
		return deny, fmt.Errorf("tenant %s: %w", req.Tenant, err)
	}
	if a.Unknown != regogen.UnknownNone {
		sources := slices.Concat(unread, p.FailedSources(), p.UncalledPIPs())
		// the type and the operation of body are strings, so m is narrowed
		parts, _ := m.ApplicableParts()
		if a.Unknown == regogen.UnknownCertain || len(sources) > 0 || len(parts) > 0 || len(regobuiltins.FailedPIPs(ctx)) > 0 {
			a.Reason = unknownReason(ctx, sources, parts)
		}
	}
	if a.OverLimit() && r.refusedFilters.add(req.Tenant) {
		r.log.Warnf("policies: tenant %s: check/filter answers DENY in place of the rows the policies allow: %s; "+
			"the limit bounds the memory of the answer, so shorten the predicates of the tenant's policies, or "+
			"make the claims and PIPs they read hold fewer or shorter values; authz_agent_filters_refused_total "+
			"counts such answers", req.Tenant, a.Reason)
	}
	return a, nil
}
