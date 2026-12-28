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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/roleform"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

// maxBodyBytes is the largest body, in bytes, that the public port accepts.
const maxBodyBytes = 10 << 20

// maxStoredNumber is the longest number, in characters of the form the
// database stores, that a body may hold (ADR-0112 R18).
const maxStoredNumber = 64

// maxAllDomainsRestoreWorkBytes is the largest candidate-rule inspection work
// budget, in bytes, allowed for one GET /access/v1/simplifiedPolicies/allDomains
// request before failing with 500.
const maxAllDomainsRestoreWorkBytes = 24 << 20

// maxAllDomainsExportBytes is the largest encoded JSON response size, in
// bytes, allowed for one GET /access/v1/simplifiedPolicies/allDomains request
// before failing with 500.
const maxAllDomainsExportBytes = 24 << 20

// maxPermissionsExportBytes is the largest encoded JSON response size, in
// bytes, allowed for one GET /access/v1/permissions/list or GET
// /access/v1/permissions/list/{role} request before failing with 500.
const maxPermissionsExportBytes = 24 << 20

// maxObligationsPolicyPoolBytes is the largest combined byte size of cached
// field policies and collapsed field-set slices retained per tenant in an
// obligations snapshot (24 MiB, 25165824 bytes). Entries past this cap stream
// directly from stored field sets without refusing requests.
const maxObligationsPolicyPoolBytes = 24 << 20

// apiVersionBody is the static JSON response body served by GET /api-version
// (ADR-0108 R4, ADR-0110 R5).
var apiVersionBody = []byte(`{"specs":[{"specRootUrl":"/access","major":4,"minor":0,"supportedMajors":[1,2,3,4]}]}`)

// Server serves the routes of the public port over one store.
//
// The paths are those of the existing service, prefix included, so that its
// callers reach this service at the URLs they use. Every route under /access
// is authenticated and authorized by [access.Guard] (ADR-0108 R5, ADR-0111),
// while GET /api-version remains unauthenticated.
type Server struct {
	st *store
	// guard authenticates and authorizes every /access request.
	guard *access.Guard
	// defaultTenant supplies the resolved default tenant key.
	defaultTenant access.DefaultTenantProvider

	allDomainsRestoreWorkBudget   int64
	allDomainsExportBudget        int64
	permissionsExportBudget       int64
	obligationsPolicyPoolCap      int64
	obligationsStreamWriteTimeout time.Duration
	obligationsStreamWrap         func(io.ReadCloser) io.ReadCloser

	policySetsCache  collectionCache[policySetsSnapshot]
	pipsCache        collectionCache[pipsSnapshot]
	obligationsCache collectionCache[obligationsSnapshot]

	stopCtx    context.Context
	stopCancel context.CancelFunc

	pollMaxHold              time.Duration
	pollInitialCheckTimeout  time.Duration
	pollFinalCheckTimeout    time.Duration
	pollDetachedQueryTimeout time.Duration
	pollMaxConcurrent        int64
	heldPolls                atomic.Int64

	pollWakeMu sync.Mutex
	pollWakeCh chan struct{}

	pollDBMu       sync.Mutex
	pollOpen       Open
	pollDB         *bun.DB
	pollOpenFlight *openFlight
	pollOpenActive int

	revBatcher           pollRevBatcher
	allCollectionsFlight pollAllCollectionsFlight

	// Test hooks for deterministic poll synchronization.
	pollNow               func() time.Time
	onPollHold            func()
	onPollHoldBody        func(bodyLen, bodyCap int)
	onPollReCheck         func(pollCheckReason)
	onPollWarmDone        func()
	onPollOpenResult      func()
	onPollAfterPolicySets func()
	onPollAfterHashes     func()
}

// New returns the server whose store runs its queries on the pool that open
// returns, whose /access routes are enforced by guard, and which serves
// defaultTenant on GET /access/v1/technical/defaultTenant. guard and
// defaultTenant must be non-nil; passing nil panics.
func New(open Open, log Logger, guard *access.Guard, defaultTenant access.DefaultTenantProvider) *Server {
	if guard == nil {
		panic("server.New: guard is nil")
	}
	if defaultTenant == nil {
		panic("server.New: defaultTenant is nil")
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	s := &Server{
		guard:                         guard,
		defaultTenant:                 defaultTenant,
		allDomainsRestoreWorkBudget:   maxAllDomainsRestoreWorkBytes,
		allDomainsExportBudget:        maxAllDomainsExportBytes,
		permissionsExportBudget:       maxPermissionsExportBytes,
		obligationsPolicyPoolCap:      maxObligationsPolicyPoolBytes,
		obligationsStreamWriteTimeout: defaultWriteTimeout,
		stopCtx:                       stopCtx,
		stopCancel:                    stopCancel,
		pollMaxHold:                   maxPollHold,
		pollInitialCheckTimeout:       maxPollInitialCheck,
		pollFinalCheckTimeout:         maxPollFinalCheck,
		pollMaxConcurrent:             maxConcurrentPolls,
		pollWakeCh:                    make(chan struct{}),
	}
	storeOpen := open
	if open != nil {
		storeOpen = func(ctx context.Context) (*bun.DB, error) {
			db, err := open(ctx)
			if err == nil && db != nil {
				s.recordStoreDB(db)
			}
			return db, err
		}
	}
	s.st = &store{
		open:     storeOpen,
		log:      log,
		limits:   validate.DefaultLimits,
		onCommit: s.notifyPollers,
	}
	return s
}

// Paths of the public routes.
const (
	domainPoliciesPath    = "/access/v1/simplifiedPolicies/domainPolicies/:domainName"
	domainPIPsPath        = "/access/v1/simplifiedPolicies/domainPIPs/:domainName"
	allDomainsPath        = "/access/v1/simplifiedPolicies/allDomains"
	policySetsPath        = "/access/v1/policySets"
	policySetPath         = "/access/v1/policySets/:id"
	policySetActivatePath = "/access/v1/policySets/:id/activate"
	policySetDeactPath    = "/access/v1/policySets/:id/deactivate"
	policySetDraftPath    = "/access/v1/policySets/:id/draft"
	policySetArchivePath  = "/access/v1/policySets/:id/archive"
	pipDeletePath         = "/access/v1/pip/delete/:name"
	domainObligationsPath = "/access/v2/obligations/domainObligations/:domainName"
	permissionsListPath   = "/access/v1/permissions/list"
	permissionsByRolePath = "/access/v1/permissions/list/:role"
	permissionsAssignPath = "/access/v1/permissions/assign"
)

// PublicPort returns the public port: its /access authentication middleware,
// its routes, a body of at most [maxBodyBytes], and its pre-shutdown hook that
// wakes held polls with 204.
func (s *Server) PublicPort() Port {
	return Port{
		Middleware: []PrefixMiddleware{{Prefix: "/access", Handler: s.guard.Authenticate}},
		Routes:     s.PublicRoutes(),
		BodyLimit:  maxBodyBytes,
		OnShutdown: s.Stop,
	}
}

// PublicRoutes returns the routes of the public port, with every /access route
// wrapped by [access.Guard.Authorize] for its ADR-0111 R8 route class.
func (s *Server) PublicRoutes() []Route {
	admin := func(h fiber.Handler) fiber.Handler { return s.guard.Authorize(access.ClassAdmin, h) }
	simplified := func(h fiber.Handler) fiber.Handler { return s.guard.Authorize(access.ClassSimplifiedRead, h) }
	dist := func(h fiber.Handler) fiber.Handler { return s.guard.Authorize(access.ClassDistribution, h) }
	defTenant := func(h fiber.Handler) fiber.Handler { return s.guard.Authorize(access.ClassDefaultTenant, h) }
	return []Route{
		{http.MethodGet, domainPoliciesPath, simplified(s.handleGetDomainPolicies)},
		{http.MethodPut, domainPoliciesPath, admin(s.handlePutDomainPolicies)},
		{http.MethodGet, domainPIPsPath, admin(s.handleGetDomainPIPs)},
		{http.MethodPut, domainPIPsPath, admin(s.handlePutDomainPIPs)},
		{http.MethodPost, domainPIPsPath, admin(s.handlePostDomainPIPs)},
		{http.MethodDelete, domainPIPsPath, admin(s.handleDeleteDomainPIPs)},
		{http.MethodGet, allDomainsPath, simplified(s.handleGetAllDomains)},
		{http.MethodPut, allDomainsPath, admin(s.handlePutAllDomains)},
		{http.MethodPost, "/access/v1/config/import", admin(s.handleImportPolicySets)},
		{http.MethodGet, "/access/v1/config/export", admin(s.handleExportPolicySets)},
		{http.MethodPost, "/access/v1/config/clear", admin(s.handleClearPolicySets)},
		{http.MethodPost, policySetsPath, admin(s.handleCreatePolicySet)},
		{http.MethodGet, policySetPath, admin(s.handleGetPolicySet)},
		{http.MethodPatch, policySetPath, admin(s.handlePatchPolicySet)},
		{http.MethodPost, policySetPath, admin(s.handleCreateChildPolicySet)},
		{http.MethodDelete, policySetPath, admin(s.handleDeletePolicySet)},
		{http.MethodPatch, policySetActivatePath, admin(s.handleLifecyclePolicySet("ACTIVE"))},
		{http.MethodPatch, policySetDeactPath, admin(s.handleLifecyclePolicySet("INACTIVE"))},
		{http.MethodPatch, policySetDraftPath, admin(s.handleLifecyclePolicySet("DRAFT"))},
		{http.MethodPatch, policySetArchivePath, admin(s.handleLifecyclePolicySet("ARCHIVED"))},
		{http.MethodPost, "/access/v1/pip/import", admin(s.handleImportPIPs)},
		{http.MethodGet, "/access/v1/pip/export", admin(s.handleExportPIPs)},
		{http.MethodPut, "/access/v1/pip/replaceAll", admin(s.handleReplaceAllPIPs)},
		{http.MethodDelete, pipDeletePath, admin(s.handleDeletePIP)},
		{http.MethodPut, domainObligationsPath, admin(s.handlePutDomainObligations)},
		{http.MethodGet, permissionsListPath, admin(s.handleListPermissions)},
		{http.MethodGet, permissionsByRolePath, admin(s.handleListPermissionsByRole)},
		{http.MethodPost, permissionsAssignPath, admin(s.handleAssignPermissions)},
		{http.MethodGet, "/access/v3/config/policySets", dist(s.handleV3PolicySets)},
		{http.MethodGet, "/access/v4/config/policySets", dist(s.handleV4PolicySets)},
		{http.MethodGet, "/access/v3/config/pips", dist(s.handleV3PIPs)},
		{http.MethodGet, "/access/v3/config/obligations", dist(s.handleV3Obligations)},
		{http.MethodGet, "/access/v3/config/polling", dist(s.handleV3Polling)},
		{http.MethodGet, "/access/v1/config/export/all/active", dist(s.handleV1ExportAllActivePolicySets)},
		{http.MethodGet, "/access/v1/pip/export/all", dist(s.handleV1ExportAllPIPs)},
		{http.MethodGet, "/api-version", s.handleApiVersion},
		{http.MethodGet, "/access/v1/technical/defaultTenant", defTenant(s.handleDefaultTenant)},
	}
}

// ── Simplified-policy API ─────────────────────────────────────────────────────

// domainAndTenant returns the domain of the path and the pre-resolved request
// tenant stored by [access.Guard.Authorize], or answers 400/500 and returns ok
// false.
func (s *Server) domainAndTenant(c fiber.Ctx) (domain, tenant string, ok bool, err error) {
	domain, valid := pathDomain(c)
	if !valid {
		return "", "", false, refuse(c, http.StatusBadRequest, invalidDomainMessage)
	}
	tenant, ok = access.TenantFromContext(c)
	if !ok {
		return "", "", false, s.internalError(c, errors.New("resolved request tenant missing from context"))
	}
	return domain, tenant, true, nil
}

// writableBody answers 415 and returns false unless the body of c is JSON in
// no Content-Encoding but identity.
func writableBody(c fiber.Ctx) (bool, error) {
	if !identityEncoded(c) {
		return false, refuse(c, http.StatusUnsupportedMediaType,
			"a Content-Encoding other than identity is not supported")
	}
	if !jsonBody(c) {
		return false, refuse(c, http.StatusUnsupportedMediaType, "the Content-Type of the body must be application/json")
	}
	return true, nil
}

// handleGetDomainPolicies answers the simplified policies of the domain that
// the tenant's policy sets give back, as [model.Restore] restores them, in
// the order of the policy sets by ID.
func (s *Server) handleGetDomainPolicies(c fiber.Ctx) error {
	domain, tenant, ok, err := s.domainAndTenant(c)
	if !ok {
		return err
	}
	sets, err := s.st.policySets(c.Context(), tenant)
	if err != nil {
		return s.internalError(c, err)
	}
	frontendOnly := strings.EqualFold(c.Query("applicableForFrontend"), "true")
	records, skipped := model.Restore(domain, sets, frontendOnly)
	if len(skipped) > 0 {
		s.st.log.Warnf("GET domainPolicies of tenant %q, domain %q: %d rules are not answered, as no record "+
			"PUT would store as the same rule; the first are %q", tenant, domain, len(skipped), skipped[:min(10, len(skipped))])
	}
	if records == nil {
		records = []model.Record{}
	}
	return answerJSON(c, http.StatusOK, records)
}

// handlePutDomainPolicies replaces the ACTIVE SIMPLIFIED policy sets of the
// domain with those the body builds, and answers 200 with no body once the
// transaction has committed.
func (s *Server) handlePutDomainPolicies(c fiber.Ctx) error {
	domain, tenant, ok, err := s.domainAndTenant(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	// BodyRaw, not Body: Body decodes a Content-Encoding and answers a decoded
	// body over the limit itself.
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.PolicyBody, maxStoredNumber)
	records, formatErrs := model.ReadPolicies(raw)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	sets, errs := model.Build(domain, records)
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	errs, err = s.st.putPolicies(c.Context(), tenant, domain, sets)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerEmpty(c, http.StatusOK)
}

// handleGetDomainPIPs answers the PIP declarations of the domain in the byte
// order of their names, or 404 with no body when the domain has none.
func (s *Server) handleGetDomainPIPs(c fiber.Ctx) error {
	domain, tenant, ok, err := s.domainAndTenant(c)
	if !ok {
		return err
	}
	pips, err := s.st.getPIPs(c.Context(), tenant, domain)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(pips) == 0 {
		return answerEmpty(c, http.StatusNotFound)
	}
	return answerJSON(c, http.StatusOK, pips)
}

// handlePutDomainPIPs replaces the PIP declarations of the domain with the
// body, and answers 201 with the declarations of the domain as GET
// domainPIPs reads them, once the transaction has committed.
func (s *Server) handlePutDomainPIPs(c fiber.Ctx) error {
	domain, tenant, ok, err := s.domainAndTenant(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber)
	pips, formatErrs := model.ReadPIPs(raw, domain)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	stored, errs, err := s.st.putPIPs(c.Context(), tenant, domain, pips)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusCreated, stored)
}

// handlePostDomainPIPs creates PIP declarations for a domain that currently has
// none, answering 409 with no body when the domain already holds PIPs, or 201
// with the domain's declarations as GET domainPIPs reads them.
func (s *Server) handlePostDomainPIPs(c fiber.Ctx) error {
	domain, tenant, ok, err := s.domainAndTenant(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber)
	pips, formatErrs := model.ReadPIPs(raw, domain)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	stored, conflict, errs, err := s.st.createDomainPIPs(c.Context(), tenant, domain, pips)
	if err != nil {
		return s.internalError(c, err)
	}
	if conflict {
		return answerEmpty(c, http.StatusConflict)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusCreated, stored)
}

// handleDeleteDomainPIPs deletes every PIP declaration of the domain, answering
// 404 with no body when the domain has none, or 200 with no body once the
// transaction has committed.
func (s *Server) handleDeleteDomainPIPs(c fiber.Ctx) error {
	domain, tenant, ok, err := s.domainAndTenant(c)
	if !ok {
		return err
	}
	found, errs, err := s.st.deleteDomainPIPs(c.Context(), tenant, domain)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	if !found {
		return answerEmpty(c, http.StatusNotFound)
	}
	return answerEmpty(c, http.StatusOK)
}

// Policy-set API.

// tenantOnly returns the pre-resolved request tenant stored by
// [access.Guard.Authorize], or answers 500 and returns ok false.
func (s *Server) tenantOnly(c fiber.Ctx) (string, bool, error) {
	tenant, ok := access.TenantFromContext(c)
	if !ok {
		return "", false, s.internalError(c, errors.New("resolved request tenant missing from context"))
	}
	return tenant, true, nil
}

// handleImportPolicySets upserts the top-level policy sets of the body into
// the tenant's configuration and answers 200 with the stored policy sets in
// request order once the transaction has committed.
func (s *Server) handleImportPolicySets(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.PolicySetBody, maxStoredNumber)
	sets, formatErrs := model.ReadPolicySets(raw)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	imported, errs, err := s.st.importPolicySets(c.Context(), tenant, sets)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusOK, imported)
}

// handleExportPolicySets answers every top-level policy set of the tenant, in
// any status and of any type, sorted by policySetId, without tenantId or role
// conversion.
func (s *Server) handleExportPolicySets(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	sets, err := s.st.policySets(c.Context(), tenant)
	if err != nil {
		return s.internalError(c, err)
	}
	if sets == nil {
		sets = []model.PolicySet{}
	}
	return answerJSON(c, http.StatusOK, sets)
}

// handleClearPolicySets deletes every policy set of the tenant while leaving
// its PIP declarations untouched, and answers 200 with no body.
func (s *Server) handleClearPolicySets(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	if !identityEncoded(c) {
		return refuse(c, http.StatusUnsupportedMediaType,
			"a Content-Encoding other than identity is not supported")
	}
	if err := s.st.clearPolicySets(c.Context(), tenant); err != nil {
		return s.internalError(c, err)
	}
	return answerEmpty(c, http.StatusOK)
}

// handleDeletePolicySet removes the policy set with the path ID from the
// tenant's configuration, deleting its row when top-level or excising its
// subtree when nested, and answers 200 with no body, or 404 when absent.
func (s *Server) handleDeletePolicySet(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	rawID, lookupID, ok := parsePolicySetID(c)
	if !ok {
		return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
	}
	found, err := s.st.deletePolicySet(c.Context(), tenant, lookupID)
	if err != nil {
		return s.internalError(c, err)
	}
	if !found {
		return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
	}
	return answerEmpty(c, http.StatusOK)
}

func parsePolicySetID(c fiber.Ctx) (rawID, lookupID string, ok bool) {
	rawID, err := url.PathUnescape(c.Params("id"))
	if err != nil {
		rawID = c.Params("id")
	}
	lookupID = strings.ToLower(rawID)
	return rawID, lookupID, model.IsUUID(lookupID)
}

// handleCreatePolicySet creates a top-level policy set in the tenant and
// answers 200 with the stored policy set once the transaction has committed.
func (s *Server) handleCreatePolicySet(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.SinglePolicySetBody, maxStoredNumber)
	ps, formatErrs := model.ReadPolicySetObject(raw)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	created, errs, err := s.st.createPolicySet(c.Context(), tenant, ps)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusOK, created)
}

// handleGetPolicySet fetches a policy set by ID (top-level or nested) in the
// tenant without mutating stored state, answering 404 when absent.
func (s *Server) handleGetPolicySet(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	rawID, lookupID, ok := parsePolicySetID(c)
	if !ok {
		return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
	}
	ps, found, err := s.st.getPolicySet(c.Context(), tenant, lookupID)
	if err != nil {
		return s.internalError(c, err)
	}
	if !found {
		return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
	}
	return answerJSON(c, http.StatusOK, ps)
}

// handlePatchPolicySet updates mutable fields and/or status on a policy set by
// ID (top-level or nested) in the tenant, answering 200 with the updated
// policy set or 404 when absent.
func (s *Server) handlePatchPolicySet(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	rawID, lookupID, ok := parsePolicySetID(c)
	if !ok {
		return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.ObjectBody, maxStoredNumber)
	if trimmed := bytes.TrimLeft(raw, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
		for i := range errs {
			if errs[i].Element == "" {
				errs[i].Element = lookupID
			}
		}
	}
	patch, formatErrs := model.ReadPolicySetPatch(raw, lookupID)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	updated, found, errs, err := s.st.patchPolicySet(c.Context(), tenant, lookupID, patch)
	if err != nil {
		return s.internalError(c, err)
	}
	if !found {
		return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusOK, updated)
}

// handleCreateChildPolicySet appends a new child policy set under parent {id}
// in the tenant and answers 200 with the created child policy set, 404 when
// {id} is not a UUID, or 400 when parent {id} does not exist.
func (s *Server) handleCreateChildPolicySet(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	rawID, lookupID, ok := parsePolicySetID(c)
	if !ok {
		return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.SinglePolicySetBody, maxStoredNumber)
	child, formatErrs := model.ReadPolicySetObject(raw)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	created, parentMissing, errs, err := s.st.createChildPolicySet(c.Context(), tenant, lookupID, child)
	if err != nil {
		return s.internalError(c, err)
	}
	if parentMissing {
		return refuse(c, http.StatusBadRequest, fmt.Sprintf("Parent policy set with id=%s doesn't exist", rawID))
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusOK, created)
}

// handleLifecyclePolicySet returns a handler that transitions policy set {id}
// to newStatus without requiring a Content-Type header.
func (s *Server) handleLifecyclePolicySet(newStatus string) fiber.Handler {
	return func(c fiber.Ctx) error {
		tenant, ok, err := s.tenantOnly(c)
		if !ok {
			return err
		}
		if !identityEncoded(c) {
			return refuse(c, http.StatusUnsupportedMediaType,
				"a Content-Encoding other than identity is not supported")
		}
		rawID, lookupID, ok := parsePolicySetID(c)
		if !ok {
			return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
		}
		updated, found, errs, err := s.st.patchPolicySet(c.Context(), tenant, lookupID, model.PolicySetPatch{Status: newStatus})
		if err != nil {
			return s.internalError(c, err)
		}
		if !found {
			return refuse(c, http.StatusNotFound, fmt.Sprintf("Policy set with id=%s doesn't exist", rawID))
		}
		if len(errs) > 0 {
			return refused(c, bodyRefused, errs)
		}
		return answerJSON(c, http.StatusOK, updated)
	}
}

var errExportBudgetExceeded = errors.New("allDomains export size budget exceeded")

// encodeAllDomainsBounded incrementally encodes policies and pips into an
// AllDomainsConfig JSON object, failing with errExportBudgetExceeded before
// appending any item that would push the encoded response past budget bytes.
func encodeAllDomainsBounded(policies []model.AllDomainsPolicy, pips []model.PIP, budget int64) ([]byte, error) {
	if len(policies) == 0 && len(pips) == 0 {
		if budget > 0 && 2 > budget {
			return nil, errExportBudgetExceeded
		}
		return []byte("{}"), nil
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	needComma := false

	if len(policies) > 0 {
		const header = `"domainPolicies":[`
		if budget > 0 && int64(buf.Len()+len(header)+2) > budget {
			return nil, errExportBudgetExceeded
		}
		buf.WriteString(header)
		for i := range policies {
			item, err := encode(policies[i])
			if err != nil {
				return nil, err
			}
			extra := len(item) + 2
			if i > 0 {
				extra++
			}
			if budget > 0 && int64(buf.Len()+extra) > budget {
				return nil, errExportBudgetExceeded
			}
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(item)
		}
		buf.WriteByte(']')
		needComma = true
	}

	if len(pips) > 0 {
		header := `"domainPIPs":[`
		if needComma {
			header = `,"domainPIPs":[`
		}
		if budget > 0 && int64(buf.Len()+len(header)+2) > budget {
			return nil, errExportBudgetExceeded
		}
		buf.WriteString(header)
		for i := range pips {
			item, err := encode(pips[i])
			if err != nil {
				return nil, err
			}
			extra := len(item) + 2
			if i > 0 {
				extra++
			}
			if budget > 0 && int64(buf.Len()+extra) > budget {
				return nil, errExportBudgetExceeded
			}
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(item)
		}
		buf.WriteByte(']')
	}

	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// handleGetAllDomains exports simplified policies and domain-scoped PIPs of
// the tenant across all domains or for one filtered domain.
func (s *Server) handleGetAllDomains(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	domainFilter := ""
	qa := c.Request().URI().QueryArgs()
	if qa.Has("domain") {
		domainFilter = string(qa.Peek("domain"))
		if strings.TrimSpace(domainFilter) == "" {
			return refuse(c, http.StatusBadRequest, "'domain' query parameter can't be blank")
		}
		if !validDomain(domainFilter) {
			return refuse(c, http.StatusBadRequest, invalidDomainMessage)
		}
	}
	sets, pips, err := s.st.getAllDomains(c.Context(), tenant, domainFilter)
	if err != nil {
		return s.internalError(c, err)
	}
	policies, skipped, exceeded := model.RestoreAllDomains(sets, domainFilter, s.allDomainsRestoreWorkBudget)
	if exceeded {
		return s.internalError(c, fmt.Errorf("GET allDomains of tenant %q exceeded restore work budget of %d bytes",
			tenant, s.allDomainsRestoreWorkBudget))
	}
	if len(skipped) > 0 {
		s.st.log.Warnf("GET allDomains of tenant %q (domain %q): %d rules are not answered, as no record "+
			"PUT would store as the same rule; the first are %q", tenant, domainFilter, len(skipped), skipped[:min(10, len(skipped))])
	}
	body, err := encodeAllDomainsBounded(policies, pips, s.allDomainsExportBudget)
	if err != nil {
		if errors.Is(err, errExportBudgetExceeded) {
			return s.internalError(c, fmt.Errorf("GET allDomains of tenant %q exceeded export size budget of %d bytes",
				tenant, s.allDomainsExportBudget))
		}
		return s.internalError(c, err)
	}
	return sendJSON(c, http.StatusOK, body)
}

// handlePutAllDomains atomically replaces ACTIVE SIMPLIFIED policy sets for
// domains listed in domainPolicies and PIP declarations for domains listed in
// domainPIPs, answering 200 with no body once the transaction has committed.
func (s *Server) handlePutAllDomains(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.AllDomainsBody, maxStoredNumber)
	for i := range errs {
		if errs[i].Code == model.LimitExceeded {
			return refused(c, bodyRefused, errs)
		}
	}
	upload, formatErrs := model.ReadAllDomains(raw)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	setsByDomain, policyDomains, buildDupErrs := model.BuildAllDomains(upload.DomainPolicies)
	var pipDomains []string
	seenPIPDomain := map[string]bool{}
	for i := range upload.DomainPIPs {
		d := *upload.DomainPIPs[i].Domain
		if !seenPIPDomain[d] {
			seenPIPDomain[d] = true
			pipDomains = append(pipDomains, d)
		}
	}
	conflictErrs, errs, err := s.st.putAllDomains(c.Context(), tenant, policyDomains, setsByDomain, buildDupErrs, pipDomains, upload.DomainPIPs)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(conflictErrs) > 0 {
		return refusedStatus(c, http.StatusConflict, "PIP declaration conflicts with another domain", conflictErrs)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerEmpty(c, http.StatusOK)
}

// PIP API.

// handleImportPIPs upserts the PIP declarations of the body into the tenant by
// name and answers 200 with the stored declarations in request order once the
// transaction has committed.
func (s *Server) handleImportPIPs(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber)
	pips, formatErrs := model.ReadImportedPIPs(raw)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	imported, errs, err := s.st.importPIPs(c.Context(), tenant, pips)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusOK, imported)
}

// handleExportPIPs answers every PIP declaration of the tenant, sorted by name,
// without tenantId or MAPPING merging.
func (s *Server) handleExportPIPs(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	pips, err := s.st.exportPIPs(c.Context(), tenant)
	if err != nil {
		return s.internalError(c, err)
	}
	return answerJSON(c, http.StatusOK, pips)
}

// handleReplaceAllPIPs atomically replaces every PIP declaration of the tenant
// with the body and answers 200 with the stored declarations in request order
// once the transaction has committed.
func (s *Server) handleReplaceAllPIPs(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber)
	pips, formatErrs := model.ReadImportedPIPs(raw)
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	replaced, errs, err := s.st.replaceAllPIPs(c.Context(), tenant, pips)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusOK, replaced)
}

// handleDeletePIP removes the PIP declaration with the path name from the
// tenant's configuration and answers 200 with no body whether or not it
// existed.
func (s *Server) handleDeletePIP(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	name, err := url.PathUnescape(c.Params("name"))
	if err != nil {
		name = c.Params("name")
	}
	// Stored PIP names never contain control characters or invalid UTF-8;
	// short-circuit before PostgreSQL, which rejects NUL bytes in text parameters.
	if name == "" || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return answerEmpty(c, http.StatusOK)
	}
	errs, err := s.st.deletePIP(c.Context(), tenant, name)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerEmpty(c, http.StatusOK)
}

// identityEncoded reports whether every coding that the request of c names in
// Content-Encoding is empty or identity. It reads each Content-Encoding line,
// and each comma-separated value in it.
func identityEncoded(c fiber.Ctx) bool {
	for _, line := range c.Request().Header.PeekAll(fiber.HeaderContentEncoding) {
		for coding := range strings.SplitSeq(string(line), ",") {
			coding = strings.TrimSpace(coding)
			if coding != "" && !strings.EqualFold(coding, "identity") {
				return false
			}
		}
	}
	return true
}

// ── v3 config export ──────────────────────────────────────────────────────────

// tenantID returns the JSON string of tenant, the value of tenantId in a v3
// export.
func tenantID(tenant string) (json.RawMessage, error) {
	return encode(tenant)
}

// roleFormError names the stored element and expression field that failed
// role-form projection (ADR-0110 R4).
type roleFormError struct {
	element string
	field   string
	err     error
}

func (e *roleFormError) Error() string {
	return fmt.Sprintf("element %q %s: %v", e.element, e.field, e.err)
}

func (e *roleFormError) Unwrap() error { return e.err }

// roleForm returns expr as [roleform.ToRoleForm] serves it, or nil for nil.
func roleForm(expr *string, element, field string) (*string, error) {
	if expr == nil {
		return nil, nil
	}
	served, err := roleform.ToRoleForm(*expr)
	if err != nil {
		return nil, &roleFormError{element: element, field: field, err: err}
	}
	return &served, nil
}

// rewriteSetRoleForm rewrites every target and condition expression inside set
// and its nested policy sets, policies, and rules to v3 role form in place. It
// returns an error wrapping [roleform.ErrNoRoleForm] when an expression cannot
// be projected into role form (ADR-0110 R4).
func rewriteSetRoleForm(set *model.PolicySet) error {
	var err error
	if set.Target, err = roleForm(set.Target, set.PolicySetID, "target"); err != nil {
		return err
	}
	for i := range set.Policies {
		p := &set.Policies[i]
		if p.Target, err = roleForm(p.Target, p.PolicyID, "target"); err != nil {
			return err
		}
		for j := range p.Rules {
			r := &p.Rules[j]
			if r.Target, err = roleForm(r.Target, r.RuleID, "target"); err != nil {
				return err
			}
			if r.Condition, err = roleForm(r.Condition, r.RuleID, "condition"); err != nil {
				return err
			}
		}
	}
	for i := range set.PolicySets {
		if err := rewriteSetRoleForm(&set.PolicySets[i]); err != nil {
			return err
		}
	}
	return nil
}

// handleApiVersion answers the API version discovery document (ADR-0108 R4,
// ADR-0110 R5) without requiring authentication or database access.
func (s *Server) handleApiVersion(c fiber.Ctx) error {
	return sendJSON(c, http.StatusOK, apiVersionBody)
}

// handleV3PolicySets answers the ACTIVE top-level policy sets of every tenant,
// optionally filtered conservatively by the resource_types query parameter
// (ADR-0110 R2, R4, R7, R8, R12, R15, R16).
func (s *Server) handleV3PolicySets(c fiber.Ctx) error {
	requested, err := parseResourceTypesQuery(c.Request().URI().QueryArgs().PeekMulti("resource_types"))
	if errors.Is(err, errResourceTypesLimit) {
		return refused(c, "resource_types filter exceeds limit", []model.Error{{
			Code:   model.LimitExceeded,
			Record: -1,
			Text:   fmt.Sprintf("resource_types names more than %d entries", maxResourceTypesFilter),
		}})
	}
	vec, err := s.st.snapshotVector(c.Context())
	if err != nil {
		return s.serviceUnavailable(c, err)
	}
	snap, err := s.policySetsCache.get(c.Context(), vec.policySets, s.buildPolicySetsSnapshot)
	if err != nil {
		return s.v3Error(c, err)
	}
	if snap.v3Err != nil {
		s.st.log.Errorf("GET /access/v3/config/policySets refused: %v", snap.v3Err)
		return refuse(c, http.StatusServiceUnavailable, "role-form projection failed for a stored expression")
	}
	body, err := snap.filteredV3Body(requested, s.st.limits.MaxCollectionBytes)
	if err != nil {
		if errors.Is(err, errFilteredResponseLimit) {
			return refused(c, "filtered response exceeds limit", []model.Error{{
				Code:   model.LimitExceeded,
				Record: -1,
				Text:   fmt.Sprintf("filtered v3 policySets response would exceed the limit of %d bytes", s.st.limits.MaxCollectionBytes),
			}})
		}
		return s.internalError(c, err)
	}
	hdrVec := snap.vec
	if snap.vec.policySets == vec.policySets && vec.global >= snap.vec.global {
		hdrVec = vec
	}
	c.Set(snapshotHeaderName, hdrVec.headerValue())
	return sendJSON(c, http.StatusOK, body)
}

// handleV4PolicySets answers the ACTIVE top-level policy sets of every tenant
// with stored target and condition expressions preserved without role-form
// rewriting, optionally filtered conservatively by resource_types (ADR-0110
// R1, R2, R4, R7, R8, R12, R15, R16).
func (s *Server) handleV4PolicySets(c fiber.Ctx) error {
	requested, err := parseResourceTypesQuery(c.Request().URI().QueryArgs().PeekMulti("resource_types"))
	if errors.Is(err, errResourceTypesLimit) {
		return refused(c, "resource_types filter exceeds limit", []model.Error{{
			Code:   model.LimitExceeded,
			Record: -1,
			Text:   fmt.Sprintf("resource_types names more than %d entries", maxResourceTypesFilter),
		}})
	}
	vec, err := s.st.snapshotVector(c.Context())
	if err != nil {
		return s.serviceUnavailable(c, err)
	}
	snap, err := s.policySetsCache.get(c.Context(), vec.policySets, s.buildPolicySetsSnapshot)
	if err != nil {
		return s.v3Error(c, err)
	}
	body, err := snap.filteredV4Body(requested, s.st.limits.MaxCollectionBytes)
	if err != nil {
		if errors.Is(err, errFilteredResponseLimit) {
			return refused(c, "filtered response exceeds limit", []model.Error{{
				Code:   model.LimitExceeded,
				Record: -1,
				Text:   fmt.Sprintf("filtered v4 policySets response would exceed the limit of %d bytes", s.st.limits.MaxCollectionBytes),
			}})
		}
		return s.internalError(c, err)
	}
	hdrVec := snap.vec
	if snap.vec.policySets == vec.policySets && vec.global >= snap.vec.global {
		hdrVec = vec
	}
	c.Set(snapshotHeaderName, hdrVec.headerValue())
	return sendJSON(c, http.StatusOK, body)
}

// handleV1ExportAllActivePolicySets answers the ACTIVE top-level policy sets
// of every tenant as a bare JSON array in v3 role form, optionally filtered
// conservatively by resource_types (ADR-0110 R1, R2, R4, R8, R12, R13, R16).
func (s *Server) handleV1ExportAllActivePolicySets(c fiber.Ctx) error {
	requested, err := parseResourceTypesQuery(c.Request().URI().QueryArgs().PeekMulti("resource_types"))
	if errors.Is(err, errResourceTypesLimit) {
		return refused(c, "resource_types filter exceeds limit", []model.Error{{
			Code:   model.LimitExceeded,
			Record: -1,
			Text:   fmt.Sprintf("resource_types names more than %d entries", maxResourceTypesFilter),
		}})
	}
	rev, err := s.st.collectionRevision(c.Context(), collectionPolicySets)
	if err != nil {
		return s.serviceUnavailable(c, err)
	}
	snap, err := s.policySetsCache.get(c.Context(), rev, s.buildPolicySetsSnapshot)
	if err != nil {
		return s.v3Error(c, err)
	}
	if snap.v3Err != nil {
		s.st.log.Errorf("GET /access/v1/config/export/all/active refused: %v", snap.v3Err)
		return refuse(c, http.StatusServiceUnavailable, "role-form projection failed for a stored expression")
	}
	body, err := snap.filteredV1Body(requested, s.st.limits.MaxCollectionBytes)
	if err != nil {
		if errors.Is(err, errFilteredResponseLimit) {
			return refused(c, "filtered response exceeds limit", []model.Error{{
				Code:   model.LimitExceeded,
				Record: -1,
				Text:   fmt.Sprintf("filtered v1 policySets response would exceed the limit of %d bytes", s.st.limits.MaxCollectionBytes),
			}})
		}
		return s.internalError(c, err)
	}
	return sendJSON(c, http.StatusOK, body)
}

// handleV3PIPs answers the PIP declarations of every tenant, merging each
// tenant's MAPPING declarations into one subject.permissions element
// (ADR-0110 R1, R7, R8, R12, R15).
func (s *Server) handleV3PIPs(c fiber.Ctx) error {
	vec, err := s.st.snapshotVector(c.Context())
	if err != nil {
		return s.serviceUnavailable(c, err)
	}
	snap, err := s.pipsCache.get(c.Context(), vec.pips, s.buildPIPsSnapshot)
	if err != nil {
		return s.v3Error(c, err)
	}
	hdrVec := snap.vec
	if snap.vec.pips == vec.pips && vec.global >= snap.vec.global {
		hdrVec = vec
	}
	c.Set(snapshotHeaderName, hdrVec.headerValue())
	return sendJSON(c, http.StatusOK, snap.allBody)
}

// handleV1ExportAllPIPs answers the PIP declarations of every tenant as a bare
// JSON array with each tenant's MAPPING declarations merged into one
// subject.permissions element (ADR-0110 R1, R8, R12).
func (s *Server) handleV1ExportAllPIPs(c fiber.Ctx) error {
	rev, err := s.st.collectionRevision(c.Context(), collectionPIPs)
	if err != nil {
		return s.serviceUnavailable(c, err)
	}
	snap, err := s.pipsCache.get(c.Context(), rev, s.buildPIPsSnapshot)
	if err != nil {
		return s.v3Error(c, err)
	}
	return sendJSON(c, http.StatusOK, snap.v1Body)
}

// handleV3Obligations streams the merged obligations of every tenant,
// optionally filtered and wildcard-expanded by resource_types (ADR-0110 R1,
// R2, R3, R7, R8, R12, R15, R16).
func (s *Server) handleV3Obligations(c fiber.Ctx) error {
	requested, err := parseResourceTypesOrdered(c.Request().URI().QueryArgs().PeekMulti("resource_types"))
	if errors.Is(err, errResourceTypesLimit) {
		return refused(c, "resource_types filter exceeds limit", []model.Error{{
			Code:   model.LimitExceeded,
			Record: -1,
			Text:   fmt.Sprintf("resource_types names more than %d entries", maxResourceTypesFilter),
		}})
	}
	vec, err := s.st.snapshotVector(c.Context())
	if err != nil {
		return s.serviceUnavailable(c, err)
	}
	snap, err := s.obligationsCache.get(c.Context(), vec.obligations, s.buildObligationsSnapshot)
	if err != nil {
		return s.v3Error(c, err)
	}
	hdrVec := snap.vec
	if snap.vec.obligations == vec.obligations && vec.global >= snap.vec.global {
		hdrVec = vec
	}
	timeout := effectiveWriteTimeout(c, s.obligationsStreamWriteTimeout)
	if err := snap.sendStream(c, requested, s.st.limits.MaxCollectionBytes, hdrVec.headerValue(), timeout, s.obligationsStreamWrap); err != nil {
		if errors.Is(err, errFilteredResponseLimit) {
			return refused(c, "filtered response exceeds limit", []model.Error{{
				Code:   model.LimitExceeded,
				Record: -1,
				Text:   fmt.Sprintf("filtered v3 obligations response would exceed the limit of %d bytes", s.st.limits.MaxCollectionBytes),
			}})
		}
		return s.internalError(c, err)
	}
	return nil
}

// ── Default tenant ────────────────────────────────────────────────────────────

// handleDefaultTenant answers the resolved default tenant key as text/plain,
// the content type that SendString sets.
func (s *Server) handleDefaultTenant(c fiber.Ctx) error {
	id := s.defaultTenant.ID()
	if id == "" {
		return s.internalError(c, errors.New("default tenant missing after authorization"))
	}
	return c.SendString(id)
}

// internalError logs err and answers 500 with a body that carries none of its
// text, so no detail of the database reaches the caller.
func (s *Server) internalError(c fiber.Ctx, err error) error {
	s.st.log.Errorf("answering 500: %v", err)
	return refuse(c, http.StatusInternalServerError, "internal error")
}

// serviceUnavailable logs err and answers 503 with a body that carries none of
// its text, as ADR-0110 R12 requires when the database cannot be read on v3.
func (s *Server) serviceUnavailable(c fiber.Ctx, err error) error {
	s.st.log.Errorf("answering 503: %v", err)
	return refuse(c, http.StatusServiceUnavailable, "service unavailable")
}

// v3Error answers 503 when err reports a database read failure and 500
// otherwise.
func (s *Server) v3Error(c fiber.Ctx, err error) error {
	var unavail dbUnavailableError
	if errors.As(err, &unavail) {
		return s.serviceUnavailable(c, err)
	}
	return s.internalError(c, err)
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const invalidDomainMessage = "invalid domain name: must be 1 to 128 bytes of UTF-8 with no control characters or slashes"

// pathDomain returns `:domainName` of the request of c after percent-decoding,
// and whether it passes [validDomain].
func pathDomain(c fiber.Ctx) (string, bool) {
	domain, err := url.PathUnescape(c.Params("domainName"))
	if err != nil {
		return "", false
	}
	return domain, validDomain(domain)
}

// Domain obligations and permissions administration API.

// handlePutDomainObligations replaces the obligations of the path domain for
// the selected tenant and answers 200 with the stored obligations array.
func (s *Server) handlePutDomainObligations(c fiber.Ctx) error {
	domain, tenant, ok, err := s.domainAndTenant(c)
	if !ok {
		return err
	}
	if model.BlankDomain(domain) {
		return refused(c, "the domain name of the request is refused", []model.Error{{
			Code:   model.FormatInvalid,
			Record: -1,
			Text:   "domain name must not be blank",
		}})
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.ObligationBody, maxStoredNumber)
	obligations, formatErrs := model.ReadObligationsWithBudget(raw, domain, model.MaxObligationDiagnostics-len(errs))
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	stored, errs, err := s.st.putDomainObligations(c.Context(), tenant, domain, obligations)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerJSON(c, http.StatusOK, stored)
}

// handleListPermissions answers the aggregated permissions referenced through
// subject.permissions across ACTIVE top-level policy sets of the tenant.
func (s *Server) handleListPermissions(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	body, exceeded, err := s.st.listPermissions(c.Context(), tenant, s.permissionsExportBudget)
	if err != nil {
		return s.internalError(c, err)
	}
	if exceeded {
		return s.internalError(c, fmt.Errorf("permissions list response exceeds the %d-byte export budget", s.permissionsExportBudget))
	}
	return sendJSON(c, http.StatusOK, body)
}

// handleListPermissionsByRole answers the permissions assigned to the path
// role at the requested or effective mapping level.
func (s *Server) handleListPermissionsByRole(c fiber.Ctx) error {
	role, roleErr := pathRole(c)
	if roleErr != nil {
		return refused(c, "the role of the request is refused", []model.Error{*roleErr})
	}
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	level := c.Query("level")
	if level != "" && !model.ValidPermissionLevel(level) {
		return refused(c, "the level of the request is refused", []model.Error{{
			Code:   model.FormatInvalid,
			Record: -1,
			Text:   fmt.Sprintf("Provided level '%s' is incorrect", level),
		}})
	}
	body, exceeded, err := s.st.listPermissionsByRole(c.Context(), tenant, role, level, s.permissionsExportBudget)
	if err != nil {
		return s.internalError(c, err)
	}
	if exceeded {
		return s.internalError(c, fmt.Errorf("permissions by role response exceeds the %d-byte export budget", s.permissionsExportBudget))
	}
	return sendJSON(c, http.StatusOK, body)
}

// handleAssignPermissions updates the tenant's MAPPING PIP declarations for
// the requested role and mapping level and answers 200 with an empty body.
func (s *Server) handleAssignPermissions(c fiber.Ctx) error {
	tenant, ok, err := s.tenantOnly(c)
	if !ok {
		return err
	}
	if ok, err := writableBody(c); !ok {
		return err
	}
	raw := c.BodyRaw()
	errs := model.CheckStorable(raw, model.ObjectBody, maxStoredNumber)
	req, formatErrs := model.ReadAssignPermissionsWithBudget(raw, model.MaxAssignDiagnostics-len(errs))
	if errs = append(errs, formatErrs...); len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	errs, err = s.st.assignPermissions(c.Context(), tenant, req)
	if err != nil {
		return s.internalError(c, err)
	}
	if len(errs) > 0 {
		return refused(c, bodyRefused, errs)
	}
	return answerEmpty(c, http.StatusOK)
}

// pathRole extracts the verbatim `:role` parameter from the raw unnormalized
// request path after RFC 3986 dot-segment resolution, refusing malformed
// percent-escapes, invalid UTF-8, control characters, and blank strings.
func pathRole(c fiber.Ctx) (string, *model.Error) {
	rawPath := string(c.Request().URI().PathOriginal())
	if rawPath == "" {
		rawPath = string(c.Request().URI().Path())
	}
	var segs []string
	for seg := range strings.SplitSeq(rawPath, "/") {
		switch {
		case seg == "":
			continue
		case isSingleDotRaw(seg):
			continue
		case isDoubleDotRaw(seg):
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, seg)
		}
	}
	if len(segs) == 0 {
		return "", &model.Error{Code: model.FormatInvalid, Record: -1, Text: "role path parameter must not be blank"}
	}
	rawSeg := segs[len(segs)-1]
	for i := 0; i < len(rawSeg); i++ {
		if rawSeg[i] == '%' {
			if i+2 >= len(rawSeg) || !isHexByte(rawSeg[i+1]) || !isHexByte(rawSeg[i+2]) {
				return "", &model.Error{Code: model.FormatInvalid, Record: -1, Text: "role path parameter has an invalid percent-encoding"}
			}
			i += 2
		}
	}
	role, err := url.PathUnescape(rawSeg)
	if err != nil {
		return "", &model.Error{Code: model.FormatInvalid, Record: -1, Text: "role path parameter has an invalid percent-encoding"}
	}
	if !utf8.ValidString(role) {
		return "", &model.Error{Code: model.FormatInvalid, Record: -1, Text: "role path parameter is not valid UTF-8"}
	}
	if strings.ContainsFunc(role, unicode.IsControl) {
		return "", &model.Error{Code: model.FormatInvalid, Record: -1, Text: "role path parameter must not contain control characters"}
	}
	if strings.TrimSpace(role) == "" {
		return "", &model.Error{Code: model.FormatInvalid, Record: -1, Text: "role path parameter must not be blank"}
	}
	return role, nil
}

func isSingleDotRaw(seg string) bool {
	return seg == "." || strings.EqualFold(seg, "%2e")
}

func isDoubleDotRaw(seg string) bool {
	return seg == ".." ||
		strings.EqualFold(seg, ".%2e") ||
		strings.EqualFold(seg, "%2e.") ||
		strings.EqualFold(seg, "%2e%2e")
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
