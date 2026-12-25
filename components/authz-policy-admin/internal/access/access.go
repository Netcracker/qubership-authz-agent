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

// Package access enforces token verification, tenant resolution, role-based
// access control, and ADR-0095 refusal handling on authz-policy-admin routes
// (ADR-0111).
//
// A [Guard] operates in two Fiber layers: [Guard.Authenticate] runs on the
// /access prefix before routing so unauthenticated requests fail before 404 or
// 405 handlers, and [Guard.Authorize] wraps each matched route with its
// [RouteClass] to run tenant checks, caller classification, default-tenant
// readiness checks, and route-class authorization in ADR-0111 order.
package access

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/internal/token/jsonstr"
	"authz-agent/internal/token/verify"
)

// DefaultTenantAdminRole is the realm role that makes a user token with a valid
// tenant-id claim a tenant administrator when AUTHZ_TENANT_ADMIN_ROLE is empty
// or holds only whitespace (ADR-0111 R6).
const DefaultTenantAdminRole = "ROLE_TENANT-ADMIN"

// Operational limits enforced by this package.
const (
	// maxTenantBytes is the longest tenant identifier, in bytes, accepted in a
	// query parameter, header, or user token tenant-id claim (ADR-0108 R10).
	maxTenantBytes = 128
	// retryAfterSeconds is the Retry-After header value sent on 503 refusals
	// (ADR-0095 R7).
	retryAfterSeconds = 60
	// maxRefusalLimiterEntries bounds the number of (clientIP, reasonCode) keys
	// retained in the refusal rate limiter.
	maxRefusalLimiterEntries = 4096
	// refusalAuditRatePerSec is the sustained refusal audit/CEF and
	// TOKEN_ISSUER_UNKNOWN iss log rate per (clientIP, reasonCode) key.
	refusalAuditRatePerSec = 5
	// refusalAuditBurst is the burst size of the per-(clientIP, reasonCode)
	// refusal rate limiter.
	refusalAuditBurst = 10
	// maxLogPathBytes bounds the request path length written into refusal logs,
	// audit records, and CEF events.
	maxLogPathBytes = 256
)

// Refusal reason codes beyond those exported by package verify (ADR-0095 R16,
// ADR-0111 R3/R5/R8).
const (
	ReasonTokenMissing             = "TOKEN_MISSING"
	ReasonTokenSchemeInvalid       = "TOKEN_SCHEME_INVALID"
	ReasonTokenFormatInvalid       = string(verify.CodeFormatInvalid)
	ReasonTokenIssuerUnknown       = string(verify.CodeIssuerUnknown)
	ReasonTokenKeysUnavailable     = string(verify.CodeKeysUnavailable)
	ReasonCallerTenantMismatch     = "CALLER_TENANT_MISMATCH"
	ReasonCallerNotAllowed         = "CALLER_NOT_ALLOWED"
	ReasonDefaultTenantNotResolved = "DEFAULT_TENANT_NOT_TRANSLATED"
)

const (
	tenantParam  = "tenant_id"
	tenantHeader = "Tenant"
	rolePrefix   = "ROLE_"
)

// RouteClass groups authz-policy-admin routes by their ADR-0111 R8 caller
// matrix and R3/R5 tenant rules.
type RouteClass int

const (
	// ClassDistribution covers the seven installation-wide distribution routes
	// of ADR-0108 R3.
	ClassDistribution RouteClass = iota
	// ClassSimplifiedRead covers GET /access/v1/simplifiedPolicies/domainPolicies/:domainName
	// and GET /access/v1/simplifiedPolicies/allDomains.
	ClassSimplifiedRead
	// ClassDefaultTenant covers GET /access/v1/technical/defaultTenant.
	ClassDefaultTenant
	// ClassAdmin covers every other route of ADR-0108 R2.
	ClassAdmin
)

// TokenVerifier verifies a raw compact JWT; [*verify.Verifier] implements it.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (*verify.Token, error)
}

// DefaultTenantProvider returns the resolved default tenant key, or "" before
// translation finishes; [*authz-agent/internal/tenant.Default] implements it.
type DefaultTenantProvider interface {
	ID() string
}

// Logger receives single-line diagnostic or audit output.
type Logger interface {
	Warnf(format string, args ...any)
}

// AuditSink writes rate-limited audit and CEF records for a refusal
// (ADR-0095 R11, R12, R17).
type AuditSink interface {
	RecordRefusal(ev RefusalEvent)
}

// Config configures a [Guard].
type Config struct {
	// Verifier verifies incoming Bearer tokens. Required.
	Verifier TokenVerifier
	// DefaultTenant supplies the resolved default tenant key. Required.
	DefaultTenant DefaultTenantProvider
	// TenantAdminRole is the realm role required for tenant administrators; an
	// empty or whitespace-only value uses [DefaultTenantAdminRole].
	TenantAdminRole string
	// PolicyManagerRoles lists roles that make an M2M caller a policy manager.
	PolicyManagerRoles []string
	// RefusalLog receives the mandatory non-error application log line for
	// every refusal (ADR-0095 R14). Nil defaults to [NewDirectPlatformLogger]
	// under [RefusalLoggerName].
	RefusalLog Logger
	// AuditLog and CEFLog receive rate-limited refusal audit records and CEF
	// events when AuditSink is nil. Nil defaults to [NewDirectPlatformLogger]
	// under [AuditLoggerName] and [CEFLoggerName].
	AuditLog Logger
	CEFLog   Logger
	// AuditSink overrides the default AuditLog/CEFLog sink when non-nil.
	AuditSink AuditSink
	// Registerer receives the authz_policy_admin_refusals_total counter; nil
	// defaults to [prometheus.DefaultRegisterer].
	Registerer prometheus.Registerer
	// Now supplies the clock for request receipt timestamps and rate limiting;
	// nil uses [time.Now].
	Now func() time.Time
	// NewRequestID generates an X-Request-Id when the request carries none;
	// nil uses [uuid.NewString].
	NewRequestID func() string
}

// Guard enforces ADR-0111 authentication, tenant selection, authorization, and
// ADR-0095 refusals. It is safe for concurrent use.
type Guard struct {
	verifier             TokenVerifier
	defaultTenant        DefaultTenantProvider
	tenantAdminRole      string
	policyManagerRoles   map[string]struct{}
	policyManagerSANames map[string]struct{}
	refusalLog           Logger
	auditSink            AuditSink
	refusalsTotal        *prometheus.CounterVec
	limiter              *refusalLimiter
	now                  func() time.Time
	newRequestID         func() string
}

type localKey int

const (
	tokenLocalKey localKey = iota + 1
	tenantLocalKey
	receivedAtLocalKey
)

// NormalizeTenantAdminRole returns [DefaultTenantAdminRole] when raw is empty
// or holds only whitespace, and raw verbatim otherwise (ADR-0111 R6).
func NormalizeTenantAdminRole(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return DefaultTenantAdminRole
	}
	return raw
}

// ParsePolicyManagerRoles splits a comma-separated AUTHZ_POLICY_MANAGER_ROLES
// value, trimming whitespace around each entry, skipping empty entries, and
// deduplicating while preserving order (ADR-0111 R7).
func ParsePolicyManagerRoles(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for part := range strings.SplitSeq(raw, ",") {
		role := strings.TrimSpace(part)
		if role == "" {
			continue
		}
		if _, dup := seen[role]; dup {
			continue
		}
		seen[role] = struct{}{}
		out = append(out, role)
	}
	return out
}

// New constructs a [Guard] from cfg. It returns an error when Verifier or
// DefaultTenant is nil or when metric registration fails.
func New(cfg Config) (*Guard, error) {
	if cfg.Verifier == nil {
		return nil, errors.New("access guard requires a token verifier")
	}
	if cfg.DefaultTenant == nil {
		return nil, errors.New("access guard requires a default tenant provider")
	}
	refusalLog := cfg.RefusalLog
	if refusalLog == nil {
		refusalLog = NewDirectPlatformLogger(RefusalLoggerName)
	}
	auditSink := cfg.AuditSink
	if auditSink == nil {
		auditLog, cefLog := cfg.AuditLog, cfg.CEFLog
		if auditLog == nil {
			auditLog = NewDirectPlatformLogger(AuditLoggerName)
		}
		if cefLog == nil {
			cefLog = NewDirectPlatformLogger(CEFLoggerName)
		}
		auditSink = &loggerAuditSink{audit: auditLog, cef: cefLog}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	newID := cfg.NewRequestID
	if newID == nil {
		newID = uuid.NewString
	}

	// Counts every authentication, tenant, readiness, or authorization refusal
	// labeled only by low-cardinality reason_code so operators can alert on
	// refusal spikes without leaking unverified token values (ADR-0095 R13).
	counter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "authz_policy_admin_refusals_total",
		Help: "Total number of requests refused by authz-policy-admin before handling, labeled by reason code.",
	}, []string{"reason_code"})
	reg := cfg.Registerer
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	if err := reg.Register(counter); err != nil {
		return nil, err
	}

	pmRoles := make(map[string]struct{}, len(cfg.PolicyManagerRoles))
	pmSANames := make(map[string]struct{})
	for _, r := range cfg.PolicyManagerRoles {
		if r == "" {
			continue
		}
		pmRoles[r] = struct{}{}
		if name, ok := strings.CutPrefix(r, rolePrefix); ok && name != "" {
			pmSANames[name] = struct{}{}
		}
	}

	limiter, err := newRefusalLimiter(maxRefusalLimiterEntries, refusalAuditRatePerSec, refusalAuditBurst)
	if err != nil {
		return nil, err
	}

	return &Guard{
		verifier:             cfg.Verifier,
		defaultTenant:        cfg.DefaultTenant,
		tenantAdminRole:      NormalizeTenantAdminRole(cfg.TenantAdminRole),
		policyManagerRoles:   pmRoles,
		policyManagerSANames: pmSANames,
		refusalLog:           refusalLog,
		auditSink:            auditSink,
		refusalsTotal:        counter,
		limiter:              limiter,
		now:                  nowFn,
		newRequestID:         newID,
	}, nil
}

// TokenFromContext returns the verified token stored by [Guard.Authenticate].
func TokenFromContext(c fiber.Ctx) (*verify.Token, bool) {
	tok, ok := c.Locals(tokenLocalKey).(*verify.Token)
	return tok, ok && tok != nil
}

// TenantFromContext returns the resolved tenant stored by [Guard.Authorize]
// for routes of [ClassSimplifiedRead] and [ClassAdmin].
func TenantFromContext(c fiber.Ctx) (string, bool) {
	tenant, ok := c.Locals(tenantLocalKey).(string)
	return tenant, ok && tenant != ""
}

// ReceivedAtFromContext returns the request receipt timestamp captured by
// [Guard.Authenticate] before token verification.
func ReceivedAtFromContext(c fiber.Ctx) (time.Time, bool) {
	t, ok := c.Locals(receivedAtLocalKey).(time.Time)
	return t, ok && !t.IsZero()
}

// Authenticate is Layer 1 Fiber middleware for the /access prefix. It records
// the receipt timestamp before token verification, checks Authorization
// (ADR-0092 R1), verifies the JWT (ADR-0111 R1), and stores the verified token
// in request locals.
func (g *Guard) Authenticate(c fiber.Ctx) error {
	// Fiber v3 replays matching Use middleware during serverErrorHandler after
	// seeding the mapped 4xx/5xx status (for example 413 on BodyLimit). Skip
	// authentication so protocol rejections never emit ADR-0095 refusals.
	if c.Response().StatusCode() >= http.StatusBadRequest {
		return c.Next()
	}

	c.Locals(receivedAtLocalKey, g.now())

	rawToken, reason := parseBearerHeader(c.Request().Header.PeekAll(fiber.HeaderAuthorization))
	if reason != "" {
		return g.refuse(c, http.StatusUnauthorized, reason, "", "", "")
	}

	tok, err := g.verifier.Verify(c.Context(), rawToken)
	if err != nil {
		var ve *verify.Error
		if errors.As(err, &ve) {
			status := http.StatusUnauthorized
			if ve.Code == verify.CodeKeysUnavailable {
				status = http.StatusServiceUnavailable
			}
			return g.refuse(c, status, string(ve.Code), ve.ProviderID, ve.Realm, ve.Detail)
		}
		// Unexpected non-verify error: fail closed without leaking internals.
		c.Status(http.StatusInternalServerError)
		c.Response().Header.SetNoDefaultContentType(true)
		return nil
	}

	c.Locals(tokenLocalKey, tok)
	return c.Next()
}

// Authorize wraps next as a Layer 2 per-route handler enforcing ADR-0111 R3,
// R5, R6, R7, R8, and R9 for routes in class.
func (g *Guard) Authorize(class RouteClass, next fiber.Handler) fiber.Handler {
	return func(c fiber.Ctx) error {
		tok, ok := TokenFromContext(c)
		if !ok {
			c.Status(http.StatusInternalServerError)
			c.Response().Header.SetNoDefaultContentType(true)
			return nil
		}

		isM2M := tok.IsM2M()

		// Step 2a (ADR-0111 R3): validate present tenant-id claim on user tokens.
		var userTenant string
		var hasUserTenant bool
		if !isM2M {
			if raw, present := tok.Claim("tenant-id"); present {
				val, ok := jsonstr.DecodeStrict(raw)
				if !ok || strings.TrimSpace(val) == "" || tenantSyntaxProblem(val) != "" {
					return g.refuse(c, http.StatusUnauthorized, ReasonTokenFormatInvalid, tok.ProviderID(), tok.Realm(), "")
				}
				userTenant = val
				hasUserTenant = true
			}
		}

		rawQueryTenants := c.Request().URI().QueryArgs().PeekMulti(tenantParam)
		rawHeaderTenants := c.Request().Header.PeekAll(tenantHeader)

		// Step 2b (ADR-0111 R3, R9): ADR-0108 R2 selector conflict and OpenAPI syntax checks.
		var tenantIDParam, tenantHeaderVal string
		if class != ClassDistribution {
			var errs []model.Error
			var paramErrs, headerErrs []model.Error
			tenantIDParam, paramErrs = parseSelectorValues(rawQueryTenants, "the query parameter "+tenantParam)
			errs = append(errs, paramErrs...)
			tenantHeaderVal, headerErrs = parseSelectorValues(rawHeaderTenants, "the header "+tenantHeader)
			errs = append(errs, headerErrs...)
			if len(errs) > 0 {
				return sendBadRequestJSON(c, "the tenant selector is refused", errs)
			}
		}

		// Step 2c (ADR-0111 R3): user token selector mismatch check across ADR-0108 R2 and ADR-0108 R3.
		if !isM2M && hasUserTenant {
			if hasMismatchingSelector(rawQueryTenants, userTenant) || hasMismatchingSelector(rawHeaderTenants, userTenant) {
				return g.refuse(c, http.StatusForbidden, ReasonCallerTenantMismatch, tok.ProviderID(), tok.Realm(), "")
			}
		}

		// Step 3 (ADR-0111 R6, R7, R8): caller classification and class gate before R5.
		isTenantAdmin := !isM2M && hasUserTenant && hasRealmRole(tok, g.tenantAdminRole)
		isPolicyManager := isM2M && g.isPolicyManager(tok)

		switch class {
		case ClassDistribution, ClassSimplifiedRead, ClassDefaultTenant:
			if !isM2M && !isTenantAdmin {
				return g.refuse(c, http.StatusForbidden, ReasonCallerNotAllowed, tok.ProviderID(), tok.Realm(), "")
			}
		case ClassAdmin:
			if !isTenantAdmin && !isPolicyManager {
				return g.refuse(c, http.StatusForbidden, ReasonCallerNotAllowed, tok.ProviderID(), tok.Realm(), "")
			}
		default:
			return g.refuse(c, http.StatusForbidden, ReasonCallerNotAllowed, tok.ProviderID(), tok.Realm(), "")
		}

		// Step 4 (ADR-0111 R5): conditional default-tenant readiness check.
		var needsDefault bool
		switch class {
		case ClassDefaultTenant:
			needsDefault = true
		case ClassDistribution:
			needsDefault = isTenantAdmin
		case ClassSimplifiedRead, ClassAdmin:
			needsDefault = isM2M && tenantIDParam == "" && tenantHeaderVal == ""
		}

		var defID string
		if needsDefault {
			defID = g.defaultTenant.ID()
			if defID == "" {
				return g.refuse(c, http.StatusServiceUnavailable, ReasonDefaultTenantNotResolved, tok.ProviderID(), tok.Realm(), "")
			}
		}

		// Step 5 (ADR-0111 R3, R8): finalize distribution default-tenant admin check
		// and store the resolved request tenant for ADR-0108 R2 data routes.
		if class == ClassDistribution && isTenantAdmin && userTenant != defID {
			return g.refuse(c, http.StatusForbidden, ReasonCallerNotAllowed, tok.ProviderID(), tok.Realm(), "")
		}

		if class == ClassSimplifiedRead || class == ClassAdmin {
			reqTenant := userTenant
			if isM2M {
				reqTenant = firstNonEmpty(tenantIDParam, tenantHeaderVal, defID)
			}
			c.Locals(tenantLocalKey, reqTenant)
		}

		return next(c)
	}
}

func (g *Guard) isPolicyManager(tok *verify.Token) bool {
	if len(g.policyManagerRoles) == 0 {
		return false
	}
	if tok.Kind() == verify.KindIdentityProvider {
		return hasAnyRealmRole(tok, g.policyManagerRoles)
	}
	if tok.Kind() == verify.KindKubernetes {
		name, ok := extractKubernetesServiceAccountName(tok)
		if !ok {
			return false
		}
		_, matched := g.policyManagerSANames[name]
		return matched
	}
	return false
}

func hasRealmRole(tok *verify.Token, want string) bool {
	raw := tok.Standard().Roles
	if len(raw) == 0 {
		return false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		return false
	}
	for _, elem := range elems {
		role, ok := jsonstr.DecodeStrict(elem)
		if ok && role == want {
			return true
		}
	}
	return false
}

func hasAnyRealmRole(tok *verify.Token, want map[string]struct{}) bool {
	raw := tok.Standard().Roles
	if len(raw) == 0 {
		return false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		return false
	}
	for _, elem := range elems {
		role, ok := jsonstr.DecodeStrict(elem)
		if !ok {
			continue
		}
		if _, matched := want[role]; matched {
			return true
		}
	}
	return false
}

func extractKubernetesServiceAccountName(tok *verify.Token) (string, bool) {
	raw, ok := tok.Claim("kubernetes.io")
	if !ok {
		return "", false
	}
	var k8s map[string]json.RawMessage
	if err := json.Unmarshal(raw, &k8s); err != nil {
		return "", false
	}
	saRaw, ok := k8s["serviceaccount"]
	if !ok {
		return "", false
	}
	var sa map[string]json.RawMessage
	if err := json.Unmarshal(saRaw, &sa); err != nil {
		return "", false
	}
	nameRaw, ok := sa["name"]
	if !ok {
		return "", false
	}
	name, ok := jsonstr.DecodeStrict(nameRaw)
	if !ok || name == "" {
		return "", false
	}
	return name, true
}

func hasMismatchingSelector(values [][]byte, want string) bool {
	for _, v := range values {
		if len(v) == 0 {
			continue
		}
		if string(v) != want {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

type badRequestBody struct {
	Message string            `json:"message"`
	Errors  []badRequestEntry `json:"errors"`
}

type badRequestEntry struct {
	Code    string `json:"code"`
	Text    string `json:"text"`
	Element string `json:"element,omitempty"`
}

func sendBadRequestJSON(c fiber.Ctx, message string, errs []model.Error) error {
	entries := make([]badRequestEntry, len(errs))
	for i, e := range errs {
		entries[i] = badRequestEntry{Code: string(e.Code), Text: e.Text, Element: e.Element}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(badRequestBody{Message: message, Errors: entries}); err != nil {
		return err
	}
	c.Status(http.StatusBadRequest)
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSONCharsetUTF8)
	return c.Send(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}
