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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/roleform"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

// maxBodyBytes is the largest body, in bytes, that the public port accepts.
const maxBodyBytes = 10 << 20

// maxStoredNumber is the longest number, in characters of the form the
// database stores, that a body may hold (ADR-0112 R18).
const maxStoredNumber = 64

// Server serves the routes of the public port over one store.
//
// The paths are those of the existing service, prefix included, so that its
// callers reach this service at the URLs they use. Nothing here is
// authenticated: the v3 routes only check that Authorization is not empty.
type Server struct {
	st *store
	// defaultTenant is the tenant of a request that selects none.
	defaultTenant string
}

// New returns the server whose store runs its queries on the pool that open
// returns, and which takes defaultTenant as the tenant of a request that
// selects none.
func New(open Open, log Logger, defaultTenant string) *Server {
	return &Server{st: &store{open: open, log: log, limits: validate.DefaultLimits}, defaultTenant: defaultTenant}
}

// Paths of the public routes that hold a parameter.
const (
	domainPoliciesPath = "/access/v1/simplifiedPolicies/domainPolicies/:domainName"
	domainPIPsPath     = "/access/v1/simplifiedPolicies/domainPIPs/:domainName"
	policySetPath      = "/access/v1/policySets/:id"
	pipDeletePath      = "/access/v1/pip/delete/:name"
)

// PublicPort returns the public port: its routes, and a body of at most
// [maxBodyBytes].
func (s *Server) PublicPort() Port {
	return Port{Routes: s.PublicRoutes(), BodyLimit: maxBodyBytes}
}

// PublicRoutes returns the routes of the public port.
func (s *Server) PublicRoutes() []Route {
	return []Route{
		{http.MethodGet, domainPoliciesPath, s.handleGetDomainPolicies},
		{http.MethodPut, domainPoliciesPath, s.handlePutDomainPolicies},
		{http.MethodGet, domainPIPsPath, s.handleGetDomainPIPs},
		{http.MethodPut, domainPIPsPath, s.handlePutDomainPIPs},
		{http.MethodPost, domainPIPsPath, s.handlePostDomainPIPs},
		{http.MethodDelete, domainPIPsPath, s.handleDeleteDomainPIPs},
		{http.MethodPost, "/access/v1/config/import", s.handleImportPolicySets},
		{http.MethodGet, "/access/v1/config/export", s.handleExportPolicySets},
		{http.MethodPost, "/access/v1/config/clear", s.handleClearPolicySets},
		{http.MethodDelete, policySetPath, s.handleDeletePolicySet},
		{http.MethodPost, "/access/v1/pip/import", s.handleImportPIPs},
		{http.MethodGet, "/access/v1/pip/export", s.handleExportPIPs},
		{http.MethodPut, "/access/v1/pip/replaceAll", s.handleReplaceAllPIPs},
		{http.MethodDelete, pipDeletePath, s.handleDeletePIP},
		{http.MethodGet, "/access/v3/config/policySets", s.handleV3PolicySets},
		{http.MethodGet, "/access/v3/config/pips", s.handleV3PIPs},
		{http.MethodGet, "/access/v1/technical/defaultTenant", s.handleDefaultTenant},
	}
}

// ── Simplified-policy API ─────────────────────────────────────────────────────

// domainAndTenant returns the domain of the path and the tenant of the request
// of c, or answers 400 and returns ok false.
func (s *Server) domainAndTenant(c fiber.Ctx) (domain, tenant string, ok bool, err error) {
	domain, valid := pathDomain(c)
	if !valid {
		return "", "", false, refuse(c, http.StatusBadRequest, invalidDomainMessage)
	}
	tenant, tenantErr := requestTenant(c, s.defaultTenant)
	if tenantErr != nil {
		return "", "", false, refused(c, "the tenant of the request is refused", []model.Error{*tenantErr})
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

// tenantOnly returns the tenant of the request of c, or answers 400 and
// returns ok false.
func (s *Server) tenantOnly(c fiber.Ctx) (string, bool, error) {
	tenant, tenantErr := requestTenant(c, s.defaultTenant)
	if tenantErr != nil {
		return "", false, refused(c, "the tenant of the request is refused", []model.Error{*tenantErr})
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
	rawID, err := url.PathUnescape(c.Params("id"))
	if err != nil {
		rawID = c.Params("id")
	}
	lookupID := strings.ToLower(rawID)
	if !model.IsUUID(lookupID) {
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

// v3Answer answers 200 with the envelope of a v3 export: the hash of the bytes
// of items, the time of last, and items, as {"hash", "lastModificationTimestamp",
// key}.
func v3Answer(c fiber.Ctx, key string, last time.Time, items []byte) error {
	sum := sha256.Sum256(items)
	hash, err := encode(hex.EncodeToString(sum[:])[:16])
	if err != nil {
		return err
	}
	stamp, err := encode(last.UTC().Format("2006-01-02T15:04:05.000000"))
	if err != nil {
		return err
	}
	body := make([]byte, 0, len(items)+len(key)+80)
	body = append(body, `{"hash":`...)
	body = append(body, hash...)
	body = append(body, `,"lastModificationTimestamp":`...)
	body = append(body, stamp...)
	body = append(body, `,"`+key+`":`...)
	body = append(body, items...)
	body = append(body, '}')
	return sendJSON(c, http.StatusOK, body)
}

// tenantID returns the JSON string of tenant, the value of tenantId in a v3
// export.
func tenantID(tenant string) (json.RawMessage, error) {
	return encode(tenant)
}

// withTenant sets tenantId to id in unknown, which it returns.
func withTenant(unknown map[string]json.RawMessage, id json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(unknown)+1)
	for k, v := range unknown {
		out[k] = v
	}
	out["tenantId"] = id
	return out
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

// exportSet changes set, and every set, policy, and rule in it, to the form
// the v3 export serves: targets and conditions in the role form, tenantId
// set, and an empty list of policy sets where it has none. It returns an error
// wrapping [roleform.ErrNoRoleForm] if any stored expression cannot be
// projected into the role form (ADR-0110 R4).
func exportSet(set *model.PolicySet, id json.RawMessage) error {
	var err error
	if set.Target, err = roleForm(set.Target, set.PolicySetID, "target"); err != nil {
		return err
	}
	set.Unknown = withTenant(set.Unknown, id)
	for i := range set.Policies {
		p := &set.Policies[i]
		if p.Target, err = roleForm(p.Target, p.PolicyID, "target"); err != nil {
			return err
		}
		p.Unknown = withTenant(p.Unknown, id)
		for j := range p.Rules {
			r := &p.Rules[j]
			if r.Target, err = roleForm(r.Target, r.RuleID, "target"); err != nil {
				return err
			}
			if r.Condition, err = roleForm(r.Condition, r.RuleID, "condition"); err != nil {
				return err
			}
			r.Unknown = withTenant(r.Unknown, id)
		}
	}
	if set.PolicySets == nil {
		set.PolicySets = []model.PolicySet{}
	}
	for i := range set.PolicySets {
		if err := exportSet(&set.PolicySets[i], id); err != nil {
			return err
		}
	}
	return nil
}

// handleV3PolicySets answers the ACTIVE top-level policy sets of every tenant.
func (s *Server) handleV3PolicySets(c fiber.Ctx) error {
	if c.Get(fiber.HeaderAuthorization) == "" {
		return refuse(c, http.StatusUnauthorized, "missing Authorization header")
	}
	last, docs, err := s.st.exportedPolicySets(c.Context())
	if err != nil {
		return s.internalError(c, err)
	}
	sets := make([]model.PolicySet, len(docs))
	for i, d := range docs {
		if err := json.Unmarshal(d.doc, &sets[i]); err != nil {
			return s.internalError(c, err)
		}
		id, err := tenantID(d.tenant)
		if err != nil {
			return s.internalError(c, err)
		}
		if err := exportSet(&sets[i], id); err != nil {
			if errors.Is(err, roleform.ErrNoRoleForm) {
				s.st.log.Errorf("GET /access/v3/config/policySets refused: tenant %q %v", d.tenant, err)
				return refuse(c, http.StatusServiceUnavailable, "role-form projection failed for a stored expression")
			}
			return s.internalError(c, err)
		}
	}
	items, err := encode(sets)
	if err != nil {
		return s.internalError(c, err)
	}
	return v3Answer(c, "policySets", last, items)
}

// handleV3PIPs answers the PIP declarations of every tenant, merging each
// tenant's MAPPING declarations into one subject.permissions element.
func (s *Server) handleV3PIPs(c fiber.Ctx) error {
	if c.Get(fiber.HeaderAuthorization) == "" {
		return refuse(c, http.StatusUnauthorized, "missing Authorization header")
	}
	last, docs, err := s.st.exportedPIPs(c.Context())
	if err != nil {
		return s.internalError(c, err)
	}
	pips := make([]model.PIP, 0, len(docs))
	for i := 0; i < len(docs); {
		tenant := docs[i].tenant
		id, err := tenantID(tenant)
		if err != nil {
			return s.internalError(c, err)
		}
		j := i
		for j < len(docs) && docs[j].tenant == tenant {
			j++
		}
		group := make([]model.PIP, j-i)
		for k, d := range docs[i:j] {
			if err := json.Unmarshal(d.doc, &group[k]); err != nil {
				return s.internalError(c, err)
			}
			if d.domain.Valid {
				group[k].Domain = &d.domain.String
			} else {
				group[k].Domain = nil
			}
		}
		for _, p := range model.MergeMappingPIPs(group) {
			p.Unknown = withTenant(p.Unknown, id)
			pips = append(pips, p)
		}
		i = j
	}
	items, err := encode(pips)
	if err != nil {
		return s.internalError(c, err)
	}
	return v3Answer(c, "pips", last, items)
}

// ── Default tenant ────────────────────────────────────────────────────────────

// handleDefaultTenant answers the key as text/plain, the content type that
// SendString sets.
func (s *Server) handleDefaultTenant(c fiber.Ctx) error {
	return c.SendString(s.defaultTenant)
}

// internalError logs err and answers 500 with a body that carries none of its
// text, so no detail of the database reaches the caller.
func (s *Server) internalError(c fiber.Ctx, err error) error {
	s.st.log.Errorf("answering 500: %v", err)
	return refuse(c, http.StatusInternalServerError, "internal error")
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
