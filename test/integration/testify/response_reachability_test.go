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

// filterBodyTooLarge justifies the 413 of check/filter, which depends on the
// bytes on the wire alone.
const filterBodyTooLarge = "check/filter decodes no body, so only an uncompressed body over 4 MiB gets 413, and the agent may close the connection before the client has sent it. Covered by TestBothPortsAnswerABodyOverMaxRequestBodyWith413 in components/authz-agent."

// requestTooSlow justifies the 408 of every check route, which the HTTP server
// answers before it looks at the path.
const requestTooSlow = "check-route 408 needs a client that stalls for 5 seconds and does not depend on the route. Covered by TestBothPortsAnswerARequestThatStopsArrivingWith408AfterFiveSeconds in components/authz-agent."

// defaultTenantUnresolved justifies the 503 of every check route. The agent
// answers it only while tenant-manager has not resolved AUTHZ_DEFAULT_TENANT,
// and the harness's tenant-manager emulator resolves it before the suite
// starts, since the suite waits for /ready. The unit tests of
// components/authz-agent/internal/server cover the 503
// (TestDecide_TheDefaultTenantIsRefusedUntilItsNameIsResolved).
const defaultTenantUnresolved = "check-route 503 needs tenant-manager not to resolve AUTHZ_DEFAULT_TENANT; the harness emulator resolves it before the suite runs. Covered by the server unit tests."

// Only the body limit test calls the preview routes. The access routes
// exercise the same handlers for the responses that depend on the request.
const previewBulkOperationsUnexercised = "The access routes cover the shared bulk/operations handlers."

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
	{Method: "POST", Path: "/access/v1/check/filter", Status: 413}:                   filterBodyTooLarge,
	{Method: "POST", Path: "/access/v2/check/filter", Status: 413}:                   filterBodyTooLarge,

	// 408 of every check route: needs a client that stalls.
	{Method: "POST", Path: "/access/v1/check/resource", Status: 408}:                  requestTooSlow,
	{Method: "POST", Path: "/access/v1/check/resource/bulk", Status: 408}:             requestTooSlow,
	{Method: "POST", Path: "/access/v1/check/resource/bulk/operations", Status: 408}:  requestTooSlow,
	{Method: "POST", Path: "/access/v1/check/filter", Status: 408}:                    requestTooSlow,
	{Method: "POST", Path: "/access/v2/check/resource", Status: 408}:                  requestTooSlow,
	{Method: "POST", Path: "/access/v2/check/resource/bulk/operations", Status: 408}:  requestTooSlow,
	{Method: "POST", Path: "/access/v2/check/filter", Status: 408}:                    requestTooSlow,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 408}: requestTooSlow,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 408}: requestTooSlow,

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

	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 200}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 400}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 401}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v1/check/resource/bulk/operations", Status: 403}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 200}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 400}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 401}: previewBulkOperationsUnexercised,
	{Method: "POST", Path: "/preview/v2/check/resource/bulk/operations", Status: 403}: previewBulkOperationsUnexercised,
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
