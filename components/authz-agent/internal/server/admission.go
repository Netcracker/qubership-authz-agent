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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/badrequest"
	"authz-agent/internal/token/verify"
)

// The reason codes of a header that holds no token to verify (ADR-0092 R1).
const (
	codeTokenMissing       verify.Code = "TOKEN_MISSING"
	codeTokenSchemeInvalid verify.Code = "TOKEN_SCHEME_INVALID"
)

// reasonTenantClaimNotText denies a request whose Incoming-Token selects the
// tenant with a tenant-id claim that is not a string.
const reasonTenantClaimNotText = "the tenant-id claim of Incoming-Token is not a string"

// tokenVerifier verifies a token in compact form. A token it refuses gives a
// *[verify.Error]. [*verify.Verifier] implements it.
type tokenVerifier interface {
	Verify(ctx context.Context, raw string) (*verify.Token, error)
}

// admission runs the checks that a check request passes before a policy is
// evaluated, in the order of ADR-0095 R1.
type admission struct {
	verifier tokenVerifier
	// defaultTenant returns the key of the policy data of the default
	// tenant, and "" until tenant-manager translated its name.
	defaultTenant func() string
	log           Logger
}

// checkHandler handles a check request whose token in Authorization is
// verified: caller is that token, never nil. Only [admission.route] makes a
// [fiber.Handler] of one, so no part of it runs before the verification.
type checkHandler func(c *fiber.Ctx, caller *verify.Token) error

// route is the handler of a check route. It verifies the token in
// Authorization, the first check of ADR-0095 R1, and calls handle with it.
// It answers a refused token itself, with an empty body: 503 where the keys
// of the token are not available, else 401. The body of the request is not
// read before that (ADR-0095 R22).
func (a *admission) route(handle checkHandler) fiber.Handler {
	return func(c *fiber.Ctx) error {
		caller, refused := a.verify(c, legacy.Header(c.GetReqHeaders(), fiber.HeaderAuthorization))
		if refused != nil {
			return a.refuseToken(c, fiber.HeaderAuthorization, refused)
		}
		return handle(c, caller)
	}
}

// admitted is a request that passed every check.
type admitted struct {
	tenant string
	// claims is the payload, as signed, of the token of the subject:
	// Incoming-Token, or Authorization for a request without it.
	claims json.RawMessage
	// kind is the kind of that token.
	kind verify.Kind
	// m2m reports whether that token is M2M. It is the value of
	// subject.isM2M, for an anonymous subject too.
	m2m bool
	// anonymous reports whether the subject is anonymous: the token is M2M,
	// and the header Authorization-Type is anonymous, in lower case. A user
	// stays a user whatever the header is.
	anonymous bool
}

// subject returns the [snapshot.Subject] of the admitted request c.
func (a admitted) subject(c *fiber.Ctx) (snapshot.Subject, error) {
	return snapshot.NewSubject(a.tenant, c.GetReqHeaders(), snapshot.SubjectToken{Payload: a.claims, M2M: a.m2m,
		Kubernetes: a.kind == verify.KindKubernetes, Anonymous: a.anonymous})
}

// admit runs the checks that follow [admission.route] and answers the request
// c of caller in one of three ways. It calls evaluate with a request that
// passed every check. It calls deny, which has to answer 200
// with the denial of every resource, for an Incoming-Token that names no
// usable subject or tenant (ADR-0095 R18); reason is for the log. Any other
// refusal it answers itself, with an empty body: 503 for an Incoming-Token
// whose keys are not available, 403 for a caller outside its tenant, and 503
// where the request needs the default tenant before its name is translated.
// Neither function is called then.
//
// malformed is why the parameters or the body of c are refused, and nil where
// the handler found no fault in them. Such a request, and one that names a user
// ([namesUser]), gets the 400 of [answerMalformed] before any other check
// (ADR-0095 R22). A handler passes the fault here rather than answer it, so
// that every route answers it at the same step.
//
// An empty Incoming-Token counts as no header. A repeated header has its last
// value.
func (a *admission) admit(c *fiber.Ctx, caller *verify.Token, malformed *badrequest.Error, evaluate func(admitted) error, deny func(tenant, reason string) error) error {
	if malformed == nil && namesUser(c) {
		malformed = errUserID
	}
	if malformed != nil {
		return answerMalformed(c, a.log, malformed)
	}

	headers := c.GetReqHeaders()
	var (
		user    *verify.Token
		refused *verify.Error
	)
	if incoming := legacy.IncomingToken(headers); incoming != "" {
		if user, refused = a.verify(c, incoming); refused != nil {
			if refused.Code == verify.CodeKeysUnavailable {
				return a.refuseToken(c, incomingTokenHeader, refused)
			}
			a.log.DebugC(c.UserContext(), "token refused path=%s header=%s reason=%s", c.Path(), incomingTokenHeader, tokenReason(refused))
		}
	}

	// One value serves the whole request: the name may be translated between
	// two reads.
	defaultTenant := tenantKey{name: a.defaultTenant(), text: true}
	tenant, needsDefault := a.tenant(c, user), false
	if !tenant.given() {
		tenant, needsDefault = defaultTenant, true
	}
	callerTenant := tenantClaim(caller)
	if !caller.IsM2M() && !callerTenant.given() {
		callerTenant, needsDefault = defaultTenant, true
	}
	if needsDefault && !defaultTenant.given() {
		return answerRefusal(c, a.log, defaultTenantNotTranslated, tenant.name)
	}
	if !caller.IsM2M() && !callerTenant.same(tenant) {
		return answerRefusal(c, a.log, callerTenantMismatch, tenant.name)
	}

	if refused != nil {
		return deny(tenant.name, string(refused.Code))
	}
	if !tenant.text {
		return deny(tenant.name, reasonTenantClaimNotText)
	}
	subject := caller
	if user != nil {
		subject = user
	}
	return evaluate(admitted{tenant: tenant.name, claims: subject.Payload(), kind: subject.Kind(), m2m: subject.IsM2M(),
		anonymous: subject.IsM2M() && legacy.Header(headers, "Authorization-Type") == "anonymous"})
}

// verify returns the token of a header whose value is header, or why it is
// refused.
func (a *admission) verify(c *fiber.Ctx, header string) (*verify.Token, *verify.Error) {
	if header == "" {
		return nil, &verify.Error{Code: codeTokenMissing}
	}
	scheme, raw, _ := strings.Cut(header, " ")
	if raw = strings.TrimLeft(raw, " "); !strings.EqualFold(scheme, "Bearer") || raw == "" {
		return nil, &verify.Error{Code: codeTokenSchemeInvalid}
	}
	token, err := a.verifier.Verify(c.UserContext(), raw)
	if err == nil {
		return token, nil
	}
	refused, ok := errors.AsType[*verify.Error](err)
	if !ok {
		panic(fmt.Sprintf("the token verifier returned a %T, want a *verify.Error", err))
	}
	return nil, refused
}

// tokenReason is the reason code of refused and, once the signature of the
// token verified, its detail. The detail of any other token holds text that
// anyone can write, which the log does not take (ADR-0091 R75).
func tokenReason(refused *verify.Error) string {
	if refused.ProviderID == "" {
		return string(refused.Code)
	}
	return string(refused.Code) + " detail=" + quotedReason(refused.Detail)
}

// tenant returns the tenant the request names: the tenant-id claim of user,
// unless user is nil or an M2M token, else the query parameter tenant_id,
// else the header Tenant. The first that is not empty wins, and none gives
// the zero tenantKey. A warning names each of the two others that
// contradicts the claim (ADR-0093 R8).
func (a *admission) tenant(c *fiber.Ctx, user *verify.Token) tenantKey {
	inQuery, _ := lastQuery(c, tenantParameter)
	query := tenantKey{name: inQuery, text: true}
	header := tenantKey{name: legacy.Header(c.GetReqHeaders(), tenantHeader), text: true}
	if user != nil && !user.IsM2M() {
		if claim := tenantClaim(user); claim.given() {
			a.warnMismatch(c, claim, "query parameter "+tenantParameter, query)
			a.warnMismatch(c, claim, "header "+tenantHeader, header)
			return claim
		}
	}
	if query.given() {
		return query
	}
	return header
}

func (a *admission) warnMismatch(c *fiber.Ctx, claim tenantKey, source string, named tenantKey) {
	if named.given() && !claim.same(named) {
		a.log.WarnC(c.UserContext(), "the %s names tenant %s, and the tenant-id claim of Incoming-Token names %s: "+
			"the request is decided in the tenant of the claim path=%s", source, quotedReason(named.name), quotedReason(claim.name), c.Path())
	}
}

// refuseToken answers c, whose token in header is refused: 503 when its keys
// are not available, else 401.
func (a *admission) refuseToken(c *fiber.Ctx, header string, refused *verify.Error) error {
	status := http.StatusUnauthorized
	switch refused.Code {
	case verify.CodeKeysUnavailable:
		status = http.StatusServiceUnavailable
		c.Set(fiber.HeaderRetryAfter, retryAfterSeconds)
	case codeTokenMissing, codeTokenSchemeInvalid:
		c.Set(fiber.HeaderWWWAuthenticate, "Bearer")
	default:
		c.Set(fiber.HeaderWWWAuthenticate, `Bearer error="invalid_token"`)
	}
	a.log.DebugC(c.UserContext(), "request refused path=%s status=%d header=%s reason=%s", c.Path(), status, header, tokenReason(refused))
	c.Status(status)
	return nil
}

// tenantKey names a tenant by the key of its policy data. The zero value
// names none.
type tenantKey struct {
	// name is the key, or the JSON text of a claim that is not a string.
	name string
	// text is false for such a claim, which is the key of no tenant.
	text bool
}

// given reports whether k names something, a claim that is not a string
// included.
func (k tenantKey) given() bool { return k.name != "" }

// same reports whether k and other are the key of one tenant, compared byte
// for byte.
func (k tenantKey) same(other tenantKey) bool { return k.text && other.text && k.name == other.name }

// tenantClaim returns the tenant-id claim of t, decoded from JSON. A missing
// claim, a null, and an empty string name no tenant.
func tenantClaim(t *verify.Token) tenantKey {
	raw, ok := t.Claim("tenant-id")
	if !ok {
		return tenantKey{}
	}
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return tenantKey{name: string(raw)}
	}
	return tenantKey{name: name, text: true}
}
