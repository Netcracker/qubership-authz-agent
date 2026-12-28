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
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v2"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/badrequest"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen"
)

// tenantHeader names the tenant of a request that has no query parameter
// tenant_id.
const tenantHeader = "Tenant"

// decide answers a check/resource request, single or bulk, with the
// generated policies of the request's tenant and writes the response in the
// shape of the route. The embedded policies check the caller and the
// subject's token first: a refused admission token is answered with its
// authError, and a refused subject token denies every item with its reason.
// Without a registry, every item is denied as in a tenant without policies.
func (s *Server) decide(c *fiber.Ctx, req snapshot.Request, shape func(result any) []byte) error {
	input, admission, answered := s.admit(c, nil)
	if answered != nil {
		return answered()
	}
	ctx := c.UserContext()
	tenant := input["tenant"].(string)
	var results []snapshot.Result
	switch reason, refused := admission["subjectError"]; {
	case refused:
		results = make([]snapshot.Result, req.Items())
		for i := range results {
			results[i].Reason = fmt.Sprint(reason)
		}
	case s.opts.Snapshots == nil:
		results = make([]snapshot.Result, req.Items())
		for i := range results {
			results[i].Reason = fmt.Sprintf(snapshot.ReasonNoTenant, tenant)
		}
	default:
		sub, err := subject(c, tenant, admission)
		if err != nil {
			s.opts.Log.DebugC(ctx, "legacy request rejected path=%s: %v", c.Path(), err)
			return c.Status(http.StatusBadRequest).JSON(fiber.Map{"message": "bad request"})
		}
		req.Subject = sub
		if results, err = s.opts.Snapshots.Decide(ctx, req); err != nil {
			return s.failed(c, "decision", tenant, err)
		}
	}
	result := legacyResult(req.Entries, results)
	s.log(c, tenant, decided(results))
	return sendJSON(c, http.StatusOK, shape(result))
}

// filter answers a check/filter request with the generated filter of the
// request's tenant, after the same checks of the caller and the subject's
// token as decide: a refused subject token and a service without a registry
// get DENY. A non-nil malformed refuses the request, as [Server.admit] says.
func (s *Server) filter(c *fiber.Ctx, q legacy.FilterQuery, malformed error) error {
	input, admission, answered := s.admit(c, malformed)
	if answered != nil {
		return answered()
	}
	ctx := c.UserContext()
	tenant := input["tenant"].(string)
	answer := regogen.FilterAnswer{Result: regogen.FilterDeny}
	switch reason, refused := admission["subjectError"]; {
	case refused:
		answer.Reason = fmt.Sprint(reason)
	case s.opts.Snapshots == nil:
		answer.Reason = fmt.Sprintf(snapshot.ReasonNoTenant, tenant)
	default:
		sub, err := subject(c, tenant, admission)
		if err != nil {
			s.opts.Log.DebugC(ctx, "legacy request rejected path=%s: %v", c.Path(), err)
			return c.Status(http.StatusBadRequest).JSON(fiber.Map{"message": "bad request"})
		}
		if answer, err = s.opts.Snapshots.Filter(ctx, snapshot.NewFilterRequest(sub, q)); err != nil {
			return s.failed(c, "filter", tenant, err)
		}
	}
	// json.Marshal would escape <, >, and & in what MarshalJSON writes, and
	// the answer writes them as they are
	body, err := answer.MarshalJSON()
	if err != nil {
		return opaError(c, http.StatusInternalServerError, "internal_error", err.Error())
	}
	s.log(c, tenant, filtered(answer))
	return sendJSON(c, http.StatusOK, body)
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

// admit builds the input of the embedded policies, with the tenant of the
// request, and evaluates their checks of the caller and the subject's token.
// answered is non-nil when the request is answered already: a refused
// admission token, with its authError; a failed evaluation, with 500; a
// [refusal]; or, once the caller passed these checks, a request that names a
// user ([namesUser]), with 400.
//
// A non-nil malformed is the fault of the request's parameters. It is refused
// ([Server.refuse]) right after the admission token was accepted, before the
// tenant is compared and whatever the subject's token holds (ADR-0095 R22).
//
// While tenant-manager has not resolved the name of the default tenant, a
// request that names no tenant, and a caller that is not M2M and has no
// non-empty tenant-id claim ([hasTenantClaim]), need the ID of the default
// tenant, so
// they get [defaultTenantNotTranslated] before [callerMayReach] is asked.
// Such a caller gets it even when the request names another tenant, which
// [callerMayReach] would compare with the ID.
func (s *Server) admit(c *fiber.Ctx, malformed error) (input, admission map[string]any, answered func() error) {
	ctx := c.UserContext()
	input = legacy.Input(c.GetReqHeaders())
	admission, err := s.admission(ctx, input)
	if err != nil {
		s.opts.Log.ErrorC(ctx, "admission failed: %v", err)
		return nil, nil, func() error { return opaError(c, http.StatusInternalServerError, "internal_error", err.Error()) }
	}
	// The flag is read before the tenant: a name resolved in between then
	// refuses the request rather than deciding it under the display name.
	unresolved := s.opts.DefaultTenantResolved != nil && !s.opts.DefaultTenantResolved()
	tenant, named := s.tenant(c)
	input["tenant"] = tenant
	if raw, refused := admission["authError"]; refused {
		status, body, _ := legacy.AuthError(map[string]any{"authError": raw})
		s.log(c, tenant, refusedCaller(status))
		return nil, nil, func() error { return sendJSON(c, status, body) }
	}
	if malformed != nil {
		return nil, nil, func() error { return s.refuse(c, malformed) }
	}
	claims, hasCaller := admission["callerClaims"].(map[string]any)
	if unresolved && (!named || hasCaller && !m2mToken(claims) && !hasTenantClaim(claims)) {
		return nil, nil, func() error { return s.reject(c, defaultTenantNotTranslated, tenant) }
	}
	if hasCaller && !callerMayReach(claims, tenant, s.defaultTenant()) {
		return nil, nil, func() error { return s.reject(c, callerTenantMismatch, tenant) }
	}
	if namesUser(c) {
		return nil, nil, func() error { return s.refuse(c, errUserID) }
	}
	return input, admission, nil
}

// refusal is a reason code of ADR-0095 R16 that refuses a request before
// policy evaluation, with the status it answers.
type refusal struct {
	code   string
	status int
}

var (
	// callerTenantMismatch refuses a caller outside its tenant
	// ([callerMayReach]).
	callerTenantMismatch = refusal{"CALLER_TENANT_MISMATCH", http.StatusForbidden}
	// defaultTenantNotTranslated refuses a request that needs the ID of
	// the default tenant before tenant-manager resolved its name.
	defaultTenantNotTranslated = refusal{"DEFAULT_TENANT_NOT_TRANSLATED", http.StatusServiceUnavailable}
)

// retryAfterSeconds is the Retry-After of every 503 refusal (ADR-0095 R7).
const retryAfterSeconds = "60"

// reject answers c with r: its status, an empty body, and Retry-After on a
// 503. The debug line names the status and the reason code.
func (s *Server) reject(c *fiber.Ctx, r refusal, tenant string) error {
	s.opts.Log.DebugC(c.UserContext(), "request refused path=%s tenant=%s status=%d reason=%s", c.Path(), tenant, r.status, r.code)
	if r.status == http.StatusServiceUnavailable {
		c.Set(fiber.HeaderRetryAfter, retryAfterSeconds)
	}
	c.Status(r.status)
	return nil
}

// hasTenantClaim reports whether claims carry a tenant-id claim other than
// null or the empty string. [callerMayReach] compares such a claim with the
// tenant and never reads the default tenant for it.
func hasTenantClaim(claims map[string]any) bool {
	claim, present := claims["tenant-id"]
	return present && claim != nil && claim != ""
}

// callerMayReach reports whether the caller whose verified token carries
// claims may ask about tenant. An M2M token ([m2mToken]) may name any tenant.
// Any other token may name only the tenant of its tenant-id claim, compared
// byte for byte, or the default tenant when the claim is absent, null, or
// empty; a claim that is not a string matches no tenant.
func callerMayReach(claims map[string]any, tenant, defaultTenant string) bool {
	if m2mToken(claims) {
		return true
	}
	switch claim := claims["tenant-id"].(type) {
	case nil:
		return tenant == defaultTenant
	case string:
		if claim == "" {
			return tenant == defaultTenant
		}
		return claim == tenant
	default:
		return false
	}
}

// m2mToken reports whether a token with claims is an M2M token: its
// realm_access.roles holds ROLE_M2M, compared byte for byte, or its level is
// m2m or key-manager, compared without regard to case.
func m2mToken(claims map[string]any) bool {
	if level, ok := claims["level"].(string); ok && (strings.EqualFold(level, "m2m") || strings.EqualFold(level, "key-manager")) {
		return true
	}
	access, _ := claims["realm_access"].(map[string]any)
	roles, _ := access["roles"].([]any)
	for _, r := range roles {
		if r == "ROLE_M2M" {
			return true
		}
	}
	return false
}

// defaultTenant is the default tenant, or "" without one.
func (s *Server) defaultTenant() string {
	if s.opts.DefaultTenant != nil {
		return s.opts.DefaultTenant()
	}
	return ""
}

// log reports a decision at debug: the tenant and the outcome, which the
// logger formats only where it writes the line. Of the input, which holds the
// caller's token and claims, the line carries the tenant alone. It is the only
// place that gives the reason of a denial.
func (s *Server) log(c *fiber.Ctx, tenant string, outcome fmt.Stringer) {
	s.opts.Log.DebugC(c.UserContext(), "decision path=authorize tenant=%s %s", tenant, outcome)
}

// refusedCaller is the outcome of a request that a check of its caller refused
// with this status.
type refusedCaller int

func (r refusedCaller) String() string { return fmt.Sprintf("status=%d", int(r)) }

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

// admission evaluates the caller and subject checks of the embedded
// policies on input.
func (s *Server) admission(ctx context.Context, input map[string]any) (map[string]any, error) {
	v, defined, err := s.engine.Eval(ctx, []string{"authorize_internals", "admission"}, input)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !defined || !ok {
		return nil, fmt.Errorf("the embedded policies gave no admission outcome")
	}
	return m, nil
}

// tenant is the tenant a request is decided in: the query parameter
// tenant_id, else the header Tenant, else the default tenant. A repeated
// parameter or header has its last value, as the header has in a HEADER PIP.
// An empty source is skipped; any other value is the tenant as received, so a query
// parameter with a space around the name is another tenant than the name.
// HTTP strips the spaces around a header value before it gets here. named
// reports that the request named the tenant rather than leaving it to the
// default.
func (s *Server) tenant(c *fiber.Ctx) (tenant string, named bool) {
	if t, _ := lastQuery(c, "tenant_id"); t != "" {
		return t, true
	}
	if t := legacy.Header(c.GetReqHeaders(), tenantHeader); t != "" {
		return t, true
	}
	return s.defaultTenant(), false
}

// subject is the [snapshot.Subject] of the admitted request c in tenant,
// with the token payload of its admission.
func subject(c *fiber.Ctx, tenant string, admission map[string]any) (snapshot.Subject, error) {
	return snapshot.NewSubject(tenant, c.GetReqHeaders(), admission["tokenPayload"])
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
