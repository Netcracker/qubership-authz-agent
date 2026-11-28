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

//go:build integration

package runtimetest

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// checkFamilyRepresentatives is the shared justification for the check-family
// negative-path (400, 401, 403) responses the suite does not exercise. The
// contract of each is identical across the check/resource,
// check/resource/bulk* and check/filter variants; the v1 check/resource,
// check/resource/bulk and check/filter negative-path steps are the
// representative coverage. A step that exercises one of these responses
// makes its entry stale, and the lint then asks for the entry to go.
const checkFamilyRepresentatives = "check-family 400/401/403 is identical across variants; covered by the v1 check/resource, bulk, and filter representatives."

// filterTooBigToLookUp justifies the 400 of v1 check/filter. A filter request
// carries no body, so the agent answers it 400 only when a condition compares
// a value too big to look up, which none of the suite's policies does. The
// unit tests of components/authz-agent/internal/server cover it
// (TestDecide_AValueTooBigToLookUpIsRefusedAsABadRequest).
const filterTooBigToLookUp = "v1 check/filter answers 400 only for a value too big to look up, which no suite policy compares; covered by the server unit tests."

// defaultTenantUnresolved justifies the 503 of every check route. The agent
// answers it only while tenant-manager has not resolved AUTHZ_DEFAULT_TENANT,
// and the harness's tenant-manager emulator resolves it before the suite
// starts, since the suite waits for /ready. The unit tests of
// components/authz-agent/internal/server cover the 503
// (TestDecide_TheDefaultTenantIsRefusedUntilItsNameIsResolved).
const defaultTenantUnresolved = "check-route 503 needs tenant-manager not to resolve AUTHZ_DEFAULT_TENANT; the harness emulator resolves it before the suite runs. Covered by the server unit tests."

// previewBulkOperationsUnexercised justifies the fully-unexercised /preview
// bulk/operations routes. They share their handler with the /access siblings,
// which route_security.{v1,v2}_bulk_operations.implemented exercise, so the
// suite sends none of the /preview requests and all three declared statuses
// (200/400/401/403) stay unexercised.
const previewBulkOperationsUnexercised = "preview bulk/operations shares its handler with the /access sibling, which the suite exercises; the /preview variant is not exercised."

// healthUnavailableUnexercised justifies GET /health 503. The agent returns
// it only while OPA is not ready or the strict-mode JWKS bootstrap has not
// succeeded for every IdP. The harness runs the suite against a healthy agent
// and does not start a degraded one, so the status is unexercised here; the
// transitions are covered by the unit tests in
// components/pap-client/internal/policyadmin/health_test.go.
const healthUnavailableUnexercised = "GET /health 503 needs an agent whose OPA is not ready or whose strict-mode JWKS bootstrap failed; the harness runs the suite against a healthy agent. Covered by the policyadmin unit tests."

// reachabilityWhitelist lists spec-declared responses that a full suite run
// does not exercise, each with the reason it stays unexercised. The lint's pass-2 flags any entry that
// is no longer declared in the spec, or that has become exercised, so the list
// cannot silently rot into a rubber stamp that re-hides drift.
var reachabilityWhitelist = map[responseTriple]string{
	// /access check-family variants whose happy-200 is exercised but whose
	// 400/401 negative paths are not (representative coverage lives on v1).
	{Method: "POST", Path: "/access/v1/check/resource/bulk/operations", Status: 400}: checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v1/check/resource/bulk/operations", Status: 401}: checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v1/check/resource/bulk/operations", Status: 403}: checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/resource", Status: 400}:                 checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/resource", Status: 401}:                 checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/resource", Status: 403}:                 checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/resource/bulk/operations", Status: 400}: checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/resource/bulk/operations", Status: 401}: checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/resource/bulk/operations", Status: 403}: checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/filter", Status: 400}:                   checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/filter", Status: 401}:                   checkFamilyRepresentatives,
	{Method: "POST", Path: "/access/v2/check/filter", Status: 403}:                   checkFamilyRepresentatives,

	// v1 check/filter 400: needs a policy that compares a value too big to
	// look up.
	{Method: "POST", Path: "/access/v1/check/filter", Status: 400}: filterTooBigToLookUp,

	// 503 of every check route: needs a default tenant tenant-manager has
	// not resolved.
	{Method: "POST", Path: "/access/v1/check/resource", Status: 503}:                  defaultTenantUnresolved,
	{Method: "POST", Path: "/access/v1/check/resource/bulk", Status: 503}:             defaultTenantUnresolved,
	{Method: "POST", Path: "/access/v1/check/resource/bulk/operations", Status: 503}:  defaultTenantUnresolved,
	{Method: "POST", Path: "/access/v1/check/filter", Status: 503}:                    defaultTenantUnresolved,
	{Method: "POST", Path: "/access/v2/check/resource", Status: 503}:                  defaultTenantUnresolved,
	{Method: "POST", Path: "/access/v2/check/resource/bulk/operations", Status: 503}:  defaultTenantUnresolved,
	{Method: "POST", Path: "/access/v2/check/filter", Status: 503}:                    defaultTenantUnresolved,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 503}: defaultTenantUnresolved,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 503}: defaultTenantUnresolved,

	// /preview bulk/operations: fully unexercised (200/400/401/403), since
	// the suite only hits the /access siblings; the 503 is listed above.
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 200}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 400}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 401}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 403}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 200}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 400}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 401}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 403}: previewBulkOperationsUnexercised,

	// /health 503: needs a degraded agent the harness does not run.
	{Method: "GET", Path: "/health", Status: 503}: healthUnavailableUnexercised,
}

// TestZZZResponseReachabilityCoverage is the response-reachability
// lint. It runs last in the suite, lexicographically after every other test,
// so the conformance hook's exercised-set is fully populated by every prior
// step. It closes the reverse direction the
// forward-only validator cannot: every (path, method, status) response declared
// in the OpenAPI document must have been exercised by at least one runtime
// exchange or be explicitly whitelisted with a reason.
//
// Gated to the full-suite invocation (FULL_RUNTIME_SUITE=true): a filtered run
// leaves the exercised-set incomplete and would false-flag.
func (s *RuntimeSuite) TestZZZResponseReachabilityCoverage() {
	if os.Getenv("FULL_RUNTIME_SUITE") != "true" {
		s.T().Skip("response-reachability lint requires the full suite (FULL_RUNTIME_SUITE=true)")
	}

	doc, _, err := LoadSpec()
	s.Require().NoError(err, "load openapi spec for reachability lint")

	exercised := exercisedResponseSet()

	// Pass 1: every declared response is exercised or whitelisted.
	declared := map[responseTriple]bool{}
	var orphans []string
	for _, path := range doc.Paths.InMatchingOrder() {
		item := doc.Paths.Find(path)
		for method, op := range item.Operations() {
			if op.Responses == nil {
				continue
			}
			for code := range op.Responses.Map() {
				status, convErr := strconv.Atoi(code)
				if convErr != nil {
					// The spec declares only concrete numeric statuses today.
					// A non-numeric key (default / 5XX pattern) has no single
					// reachable status — surface it so it is handled explicitly.
					orphans = append(orphans, fmt.Sprintf("%s %s [%s] — non-numeric status key; declare explicit numeric responses", method, path, code))
					continue
				}
				triple := responseTriple{Method: method, Path: path, Status: status}
				declared[triple] = true
				if exercised[triple] {
					continue
				}
				if _, ok := reachabilityWhitelist[triple]; ok {
					continue
				}
				orphans = append(orphans, fmt.Sprintf("%s %s %d — declared but never exercised at runtime and not whitelisted", method, path, status))
			}
		}
	}

	// Pass 2: the whitelist cannot rot. Every entry must still be declared and
	// still be genuinely unexercised; otherwise it is stale and must be removed.
	var stale []string
	for triple := range reachabilityWhitelist {
		switch {
		case !declared[triple]:
			stale = append(stale, fmt.Sprintf("%s %s %d — whitelisted but no longer declared in the spec; remove the whitelist entry", triple.Method, triple.Path, triple.Status))
		case exercised[triple]:
			stale = append(stale, fmt.Sprintf("%s %s %d — whitelisted but now exercised by the suite; remove the whitelist entry", triple.Method, triple.Path, triple.Status))
		}
	}

	sort.Strings(orphans)
	sort.Strings(stale)
	s.Assert().Empty(orphans, "orphan spec responses (declared but unreachable):\n%s", strings.Join(orphans, "\n"))
	s.Assert().Empty(stale, "stale response-reachability whitelist entries:\n%s", strings.Join(stale, "\n"))
}
