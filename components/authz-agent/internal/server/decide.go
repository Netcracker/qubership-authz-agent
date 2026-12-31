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

package server

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v2"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/badrequest"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen"
	"authz-agent/internal/token/verify"
)

// tenantHeader names the tenant of a request where neither the tenant-id claim
// of a user in Incoming-Token nor the query parameter tenant_id names one.
const tenantHeader = "Tenant"

// tenantParameter is the query parameter that names the tenant of a request
// where the tenant-id claim of a user in Incoming-Token names none.
const tenantParameter = "tenant_id"

// incomingTokenHeader carries the token of the user a caller asks for.
const incomingTokenHeader = "Incoming-Token"

// decide answers a check/resource request of caller, single or bulk, that
// passed the [admission] with the generated policies of the request's tenant,
// and writes the response in the shape of the route. An Incoming-Token that names no
// usable subject or tenant denies every item with the reason. Without a
// registry, every item is denied as in a tenant without policies. malformed is
// the fault of the request that [admission.admit] answers, or nil; req is not
// read where it is set.
func (s *Server) decide(c *fiber.Ctx, caller *verify.Token, req snapshot.Request, malformed *badrequest.Error, shape func(result any) []byte) error {
	answer := func(tenant string, results []snapshot.Result) error {
		s.log(c, tenant, decided(results))
		return sendJSON(c, http.StatusOK, shape(legacyResult(req.Entries, results)))
	}
	deny := func(tenant, reason string) error {
		return answer(tenant, slices.Repeat([]snapshot.Result{{Reason: reason}}, req.Items()))
	}
	return s.admission.admit(c, caller, malformed, func(a admitted) error {
		if s.opts.Snapshots == nil {
			return deny(a.tenant, fmt.Sprintf(snapshot.ReasonNoTenant, a.tenant))
		}
		var err error
		if req.Subject, err = a.subject(c); err != nil {
			return s.failed(c, "decision", a.tenant, err)
		}
		results, err := s.opts.Snapshots.Decide(c.UserContext(), req)
		if err != nil {
			return s.failed(c, "decision", a.tenant, err)
		}
		return answer(a.tenant, results)
	}, deny)
}

// filter answers a check/filter request of caller that passed the [admission]
// with the generated filter of the request's tenant. An Incoming-Token that names no
// usable subject or tenant, and a service without a registry, give DENY.
// malformed is as in [Server.decide].
func (s *Server) filter(c *fiber.Ctx, caller *verify.Token, q legacy.FilterQuery, malformed *badrequest.Error) error {
	answer := func(tenant string, a regogen.FilterAnswer) error {
		// json.Marshal would escape <, >, and & in what MarshalJSON writes, and
		// the answer writes them as they are
		body, err := a.MarshalJSON()
		if err != nil {
			return opaError(c, http.StatusInternalServerError, "internal_error", err.Error())
		}
		s.log(c, tenant, filtered(a))
		return sendJSON(c, http.StatusOK, body)
	}
	deny := func(tenant, reason string) error {
		return answer(tenant, regogen.FilterAnswer{Result: regogen.FilterDeny, Reason: reason})
	}
	return s.admission.admit(c, caller, malformed, func(a admitted) error {
		if s.opts.Snapshots == nil {
			return deny(a.tenant, fmt.Sprintf(snapshot.ReasonNoTenant, a.tenant))
		}
		sub, err := a.subject(c)
		if err != nil {
			return s.failed(c, "filter", a.tenant, err)
		}
		filter, err := s.opts.Snapshots.Filter(c.UserContext(), snapshot.NewFilterRequest(sub, q))
		if err != nil {
			return s.failed(c, "filter", a.tenant, err)
		}
		return answer(a.tenant, filter)
	}, deny)
}

// failed answers a request of tenant whose decision or filter, named by
// what, failed with err. An err that wraps a [badrequest.Error] is the
// caller's, and the request is refused as a malformed one is
// ([Server.refuse]); any other err is a failure of the agent: 500
// internal_error, logged as an error.
func (s *Server) failed(c *fiber.Ctx, what, tenant string, err error) error {
	if _, ok := errors.AsType[*badrequest.Error](err); ok {
		return s.refuse(c, err)
	}
	s.opts.Log.ErrorC(c.UserContext(), "%s failed tenant=%s: %v", what, tenant, err)
	return opaError(c, http.StatusInternalServerError, "internal_error", err.Error())
}

// refusal is a reason code of ADR-0095 R16 that refuses a request before
// policy evaluation, with the status it answers.
type refusal struct {
	code   string
	status int
}

var (
	// callerTenantMismatch refuses a caller that is not M2M and names a
	// tenant other than its own.
	callerTenantMismatch = refusal{"CALLER_TENANT_MISMATCH", http.StatusForbidden}
	// defaultTenantNotTranslated refuses a request that needs the ID of
	// the default tenant before tenant-manager resolved its name.
	defaultTenantNotTranslated = refusal{"DEFAULT_TENANT_NOT_TRANSLATED", http.StatusServiceUnavailable}
)

// retryAfterSeconds is the Retry-After of every 503 refusal (ADR-0095 R7).
const retryAfterSeconds = "60"

// answerRefusal answers c with r: its status, an empty body, and Retry-After
// on a 503. The debug line names the status and the reason code.
func answerRefusal(c *fiber.Ctx, log Logger, r refusal, tenant string) error {
	log.DebugC(c.UserContext(), "request refused path=%s tenant=%s status=%d reason=%s", c.Path(), tenant, r.status, r.code)
	if r.status == http.StatusServiceUnavailable {
		c.Set(fiber.HeaderRetryAfter, retryAfterSeconds)
	}
	c.Status(r.status)
	return nil
}

// log reports a decision at debug: the tenant and the outcome, which the
// logger formats only where it writes the line. The line carries nothing of the
// tokens. It is the only place that gives the reason of a denial.
func (s *Server) log(c *fiber.Ctx, tenant string, outcome fmt.Stringer) {
	s.opts.Log.DebugC(c.UserContext(), "decision path=authorize tenant=%s %s", tenant, outcome)
}

// filtered is the outcome of a check/filter request: its result, and the
// reason of a denial that has one.
type filtered regogen.FilterAnswer

func (f filtered) String() string {
	if f.Reason == "" {
		return "result=" + f.Result
	}
	return "result=" + f.Result + " reason=" + quotedReason(f.Reason)
}

// decided is the outcome of a check/resource request of any form: the number of
// decisions, how many of them deny, and the distinct reasons of those.
type decided []snapshot.Result

// maxLoggedReasons is how many distinct reasons the debug line of one
// request quotes; it counts the others.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxLoggedReasons = 4

func (d decided) String() string {
	denied, reasons, seen := 0, []string(nil), map[string]bool{}
	for _, r := range d {
		if r.Allowed {
			continue
		}
		denied++
		if seen[r.Reason] {
			continue
		}
		seen[r.Reason] = true
		if len(reasons) < maxLoggedReasons {
			reasons = append(reasons, quotedReason(r.Reason))
		}
	}
	line := fmt.Sprintf("decisions=%d denied=%d", len(d), denied)
	if denied == 0 {
		return line
	}
	line += " reason=" + strings.Join(reasons, ", ")
	if more := len(seen) - len(reasons); more > 0 {
		line += fmt.Sprintf(", and %d more", more)
	}
	return line
}

// quotedReason is reason as a debug line quotes it: cut as
// [policyir.Excerpt] cuts it, with a line break escaped.
func quotedReason(reason string) string {
	return strconv.Quote(policyir.Excerpt(reason).String())
}

// legacyResult is the decision in the shape the response builders of
// package legacy read: results with resourceType, operation, and isAllowed.
// The response has no field for the reason of a denial ([Server.log]).
func legacyResult(entries []regogen.Entry, results []snapshot.Result) map[string]any {
	list := make([]any, 0, len(results))
	for _, e := range entries {
		for _, op := range e.Ops {
			list = append(list, map[string]any{
				"resourceType": e.Type.Value(),
				"operation":    op.Value(),
				"isAllowed":    results[len(list)].Allowed,
			})
		}
	}
	return map[string]any{"rlsIgnored": false, "results": list}
}
