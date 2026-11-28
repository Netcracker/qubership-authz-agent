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

package paritysuite

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DomainSeeder owns the profile-specific wipe + seed lifecycle for one
// parity-suite run.
type DomainSeeder interface {
	WipeDomain(ctx context.Context, domain string) error
	SeedDomain(ctx context.Context, domain string, fixtureRoot fs.FS) error
}

// legacyPapSeeder preserves the legacy PAP seeding lifecycle byte-for-byte.
type legacyPapSeeder struct {
	cfg    Config
	tokens *TokenFactory
}

// authzAgentInternalSeeder targets authz-agent's internal pap-client upload
// endpoints. Domain and tenant are accepted by the suite config for parity with
// the legacy path but are no-ops on this profile.
type authzAgentInternalSeeder struct {
	cfg Config
}

type regularPolicyFixture struct {
	externalID string
	body       any
}

type simplifiedPolicyFixture struct {
	path  string
	items []any
}

// NewDomainSeeder builds a seeder bound to the suite config and token source.
// A nil TokenFactory falls back to a fresh one using the same PARITY_* config.
func NewDomainSeeder(cfg Config, tokens *TokenFactory) DomainSeeder {
	if tokens == nil {
		tokens = NewTokenFactory(cfg)
	}
	if isAuthzAgentProfile(cfg.Profile) {
		return &authzAgentInternalSeeder{cfg: cfg}
	}
	return &legacyPapSeeder{cfg: cfg, tokens: tokens}
}

// WipeDomain clears both simplified policies and simplified PIPs for the
// given domain using the same PAP bulk-overwrite semantics the old ac-seed
// shell script relied on.
func WipeDomain(ctx context.Context, cfg Config, domain string) error {
	return NewDomainSeeder(cfg, nil).WipeDomain(ctx, domain)
}

// SeedDomain bulk-loads the given fixture tree into the target domain. The FS
// may contain simplified smoke fixtures, simplified suite fixtures, and/or the
// regular full-policy pack under policies/regular/*.json.
func SeedDomain(ctx context.Context, cfg Config, domain string, fixtureRoot fs.FS) error {
	return NewDomainSeeder(cfg, nil).SeedDomain(ctx, domain, fixtureRoot)
}

func (ds *legacyPapSeeder) WipeDomain(ctx context.Context, domain string) error {
	token, err := ds.tokens.M2MToken()
	if err != nil {
		return fmt.Errorf("mint M2M token for wipe: %w", err)
	}
	if err := ds.putSimplifiedArray(ctx, domain, true, token, []any{}); err != nil {
		return fmt.Errorf("wipe policies for domain %s: %w", domain, err)
	}
	if err := ds.putSimplifiedArray(ctx, domain, false, token, []any{}); err != nil {
		return fmt.Errorf("wipe pips for domain %s: %w", domain, err)
	}
	return nil
}

func (ds *legacyPapSeeder) SeedDomain(ctx context.Context, domain string, fixtureRoot fs.FS) error {
	token, err := ds.tokens.M2MToken()
	if err != nil {
		return fmt.Errorf("mint M2M token for seed: %w", err)
	}

	policies, pips, regular, err := loadFixturePayloads(fixtureRoot)
	if err != nil {
		return err
	}

	if len(pips) > 0 {
		if err := ds.putSimplifiedArray(ctx, domain, false, token, pips); err != nil {
			return fmt.Errorf("seed PIPs for domain %s: %w", domain, err)
		}
	}
	if len(policies) > 0 {
		if err := ds.putSimplifiedArray(ctx, domain, true, token, policies); err != nil {
			return fmt.Errorf("seed policies for domain %s: %w", domain, err)
		}
	}
	for _, fixture := range regular {
		if err := ds.putRegularPolicy(ctx, token, fixture); err != nil {
			return fmt.Errorf("seed regular policy %s: %w", fixture.externalID, err)
		}
	}
	return nil
}

func (ds *legacyPapSeeder) putSimplifiedArray(ctx context.Context, domain string, policies bool, token string, payload []any) error {
	kind := "domainPIPs"
	if policies {
		kind = "domainPolicies"
	}
	endpoint := buildURL(
		ds.cfg.ACBaseURL,
		"/access/v1/simplifiedPolicies/"+kind+"/"+url.PathEscape(domain),
		url.Values{"tenant_id": []string{ds.cfg.TenantID}}.Encode(),
	)
	return ds.putJSON(ctx, endpoint, token, payload)
}

func (ds *legacyPapSeeder) putRegularPolicy(ctx context.Context, token string, fixture regularPolicyFixture) error {
	endpoint := buildURL(
		ds.cfg.ACBaseURL,
		"/access/v1/policySets/externalId/"+url.PathEscape(fixture.externalID),
		url.Values{"tenant_id": []string{ds.cfg.TenantID}}.Encode(),
	)
	return ds.putJSON(ctx, endpoint, token, fixture.body)
}

func (ds *legacyPapSeeder) putJSON(ctx context.Context, endpoint, token string, payload any) error {
	req, err := buildRequest(ctx, http.MethodPut, endpoint, payload, TokenBundle{M2M: token}, PerCallOptions{})
	if err != nil {
		return err
	}
	status, raw, err := doRequest(req)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("status=%d body=%s", status, strings.TrimSpace(string(raw)))
	}
	return nil
}

// HelperPutSimplifiedPolicies uploads policies into domain on the legacy PAP and
// returns the status and body instead of failing on a non-2xx status, so a case
// can record that access-control refused the upload.
func HelperPutSimplifiedPolicies(ctx context.Context, cfg Config, m2mToken, domain string, policies []any) (int, []byte, error) {
	endpoint := buildURL(
		cfg.ACBaseURL,
		simplifiedPath("domainPolicies", domain),
		url.Values{"tenant_id": []string{cfg.TenantID}}.Encode(),
	)
	req, err := buildRequest(ctx, http.MethodPut, endpoint, policies, TokenBundle{M2M: m2mToken}, PerCallOptions{})
	if err != nil {
		return 0, nil, err
	}
	return doRequest(req)
}

// HelperPutPolicySets uploads regular policy sets under externalID on the legacy
// PAP, replacing the sets uploaded earlier under the same externalID, and returns
// the status and body instead of failing on a non-2xx status.
func HelperPutPolicySets(ctx context.Context, cfg Config, m2mToken, externalID string, sets []any) (int, []byte, error) {
	endpoint := buildURL(
		cfg.ACBaseURL,
		"/access/v1/policySets/externalId/"+url.PathEscape(externalID),
		url.Values{"tenant_id": []string{cfg.TenantID}}.Encode(),
	)
	req, err := buildRequest(ctx, http.MethodPut, endpoint, sets, TokenBundle{M2M: m2mToken}, PerCallOptions{})
	if err != nil {
		return 0, nil, err
	}
	return doRequest(req)
}

// HelperDeletePolicySetsByExternalID deletes the regular policy sets uploaded
// under externalID on the legacy PAP and returns the status and body. The PAP
// answers 200, also when nothing is uploaded under externalID. Uploading an
// empty list under externalID is not a delete: the PAP takes the externalId to
// replace from the first uploaded set, so with no set it replaces nothing and
// the sets uploaded earlier stay.
func HelperDeletePolicySetsByExternalID(ctx context.Context, cfg Config, m2mToken, externalID string) (int, []byte, error) {
	endpoint := buildURL(
		cfg.ACBaseURL,
		"/access/v1/policySets/externalId/"+url.PathEscape(externalID),
		url.Values{"tenant_id": []string{cfg.TenantID}}.Encode(),
	)
	req, err := buildRequest(ctx, http.MethodDelete, endpoint, nil, TokenBundle{M2M: m2mToken}, PerCallOptions{})
	if err != nil {
		return 0, nil, err
	}
	return doRequest(req)
}

// UploadIsolatedPolicies replaces the PIPs and the policies of domain with the given
// ones and returns the status of the first upload that was not accepted, or of the
// last one. It empties the policies before replacing the PIPs, so no policy still
// references a PIP being removed. On the legacy profile the status is the PAP's,
// which refuses a declaration or a condition it does not accept. On the authz-agent
// profile the uploads go to authz-policy-admin, and the status is its own: it
// refuses part of what the PAP refuses, with a body of its own wording. After an
// accepted upload the call waits for the agent's next pull; the status 200 then
// says nothing about the agent, and a load the agent did not complete returns
// 200 with an *[agentLoadError].
func UploadIsolatedPolicies(ctx context.Context, cfg Config, tokens *TokenFactory, domain string, pips, policies []any) (int, error) {
	status, _, err := UploadIsolatedPoliciesWithQuery(ctx, cfg, tokens, domain, pips, policies, "")
	return status, err
}

// UploadIsolatedPoliciesWithQuery is [UploadIsolatedPolicies] with policiesQuery,
// when not empty, appended as written, after &, to the query of the last
// upload, the one that carries policies. An example is
// applicableForFrontend=true. The authz-agent profile ignores it, since
// authz-policy-admin reads no query. It also returns the response body of the
// upload whose status it returns; on the authz-agent profile that body is nil
// unless the upload was refused.
func UploadIsolatedPoliciesWithQuery(ctx context.Context, cfg Config, tokens *TokenFactory, domain string, pips, policies []any, policiesQuery string) (int, []byte, error) {
	steps := []struct {
		kind    string
		payload []any
		query   string
	}{
		{"domainPolicies", []any{}, ""},
		{"domainPIPs", emptyIfNil(pips), ""},
		{"domainPolicies", emptyIfNil(policies), policiesQuery},
	}
	if isAuthzAgentProfile(cfg.Profile) {
		seeder := &authzAgentInternalSeeder{cfg: cfg}
		for _, step := range steps {
			status, body, err := seeder.putACStubStatus(ctx, simplifiedPath(step.kind, domain), step.payload)
			if err != nil {
				return status, body, err
			}
			if status < http.StatusOK || status >= http.StatusMultipleChoices {
				return status, body, nil
			}
		}
		if err := awaitPull(ctx); err != nil {
			return http.StatusOK, nil, err
		}
		return http.StatusOK, nil, nil
	}
	m2m, err := tokens.M2MToken()
	if err != nil {
		return 0, nil, fmt.Errorf("mint M2M token for upload: %w", err)
	}
	status, body := 0, []byte(nil)
	for _, step := range steps {
		query := url.Values{"tenant_id": []string{cfg.TenantID}}.Encode()
		if step.query != "" {
			query += "&" + step.query
		}
		endpoint := buildURL(cfg.ACBaseURL, simplifiedPath(step.kind, domain), query)
		req, err := buildRequest(ctx, http.MethodPut, endpoint, step.payload, TokenBundle{M2M: m2m}, PerCallOptions{})
		if err != nil {
			return 0, nil, err
		}
		status, body, err = doRequest(req)
		if err != nil {
			return status, body, err
		}
		if status < http.StatusOK || status >= http.StatusMultipleChoices {
			return status, body, nil
		}
	}
	return status, body, nil
}

func emptyIfNil(items []any) []any {
	if items == nil {
		return []any{}
	}
	return items
}

// pullSettleDelay is how long awaitPull waits for the agent's next pull when
// it cannot ask the agent to load the policies.
//
// The delay is the pull interval plus a margin for the fetch, conversion and
// PUT into OPA. It must stay >= AUTHZ_PAP_CLIENT_PULL_INTERVAL in
// test/k8s/parity/values.yaml (1 s there, so 2 s here).
// Raise PARITY_PULL_SETTLE_SECONDS if that interval is raised, or on a slow
// machine where the conversion of a large fixture set overruns the margin.
func pullSettleDelay() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("PARITY_PULL_SETTLE_SECONDS")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return 2 * time.Second
}

// awaitPull returns once the agent can be assumed to have applied what the
// seeder wrote to the authz-policy-admin, or when ctx ends.
//
// Writing to the stub is not the same as loading into the agent, which is the
// substantive difference between this seeder and the legacy one. The legacy
// seeder PUT straight at access-control's PAP and the decision path saw the new
// policies on the next request; here the agent pulls them from the stub, so
// without a wait SetupSuite seeds and immediately asserts against whatever the
// agent still holds.
//
// With PARITY_AGENT_PULL_URL set, awaitPull posts to it and returns on 204,
// which an agent built with the paritytest tag answers once it has stored the
// policies it fetched after the request. With the variable empty, or on the 404
// of an agent built without the tag, it waits pullSettleDelay. Any other
// answer, or no answer, means the agent did not load what the seeder wrote, and
// awaitPull returns an *[agentLoadError] rather than let the case run against
// the policies of the previous one. The wait is a fixed delay, not a poll, for the same
// reason the runtime suite's waitForACPull is: the agent exposes no "applied
// revision" that a poll could compare against.
func awaitPull(ctx context.Context) error {
	loaded, err := pullNow(ctx)
	if err != nil {
		return &agentLoadError{err: err}
	}
	if loaded {
		return nil
	}
	select {
	case <-ctx.Done():
	case <-time.After(pullSettleDelay()):
	}
	return nil
}

// agentLoadError is a load the agent did not complete after the seeder wrote
// the policies, so the agent holds the policies it had before. Its message
// starts with setupBrokenPrefix: a case that fails on it has a broken setup,
// not a wrong answer.
type agentLoadError struct {
	err error
}

func (e *agentLoadError) Error() string { return setupBroken(e.err) }

func (e *agentLoadError) Unwrap() error { return e.err }

// pullNowTimeout bounds one POST to PARITY_AGENT_PULL_URL. A load on the
// parity stand takes well under a second; an agent whose fetch from the stub
// hangs answers only after its own HTTP timeout, 30 s per fetch, so the
// suite gives up first and fails the seed.
const pullNowTimeout = 10 * time.Second

// noPullRoute reports once per run that the agent has no pull route, which
// leaves every case waiting pullSettleDelay.
var noPullRoute sync.Once

// agentAnswers counts the pulls the agent answered over the whole run, with any
// HTTP status, a 502 included. A pull with no answer, such as one whose
// connection was refused or closed, does not count.
var agentAnswers atomic.Uint64

// pullNow posts to PARITY_AGENT_PULL_URL and reports whether the agent stored
// the policies (204). It reports false and no error when the variable is empty
// or the agent has no pull route (404), and an error naming the URL, the status,
// and the body for any other answer or a failed request. It counts each answer of
// the agent in [agentAnswers].
func pullNow(ctx context.Context) (bool, error) {
	target := strings.TrimSpace(os.Getenv("PARITY_AGENT_PULL_URL"))
	if target == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, pullNowTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, nil)
	if err != nil {
		return false, fmt.Errorf("PARITY_AGENT_PULL_URL=%q: %w", target, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("ask the agent to load the policies: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	agentAnswers.Add(1)
	switch resp.StatusCode {
	case http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		noPullRoute.Do(func() {
			fmt.Printf("[paritysuite] POST %s: 404, the agent was built without the paritytest tag; every case waits %s for the pull\n",
				target, pullSettleDelay())
		})
		return false, nil
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return false, &pullStatusError{url: target, status: resp.StatusCode, body: strings.TrimSpace(string(body))}
	}
}

// pullStatusError is an answer of the pull route other than 204 and 404. A
// 502 says the load failed and the agent kept its previous policies: a fetch
// from the source failed, or the agent refused what it fetched. The body
// carries the agent's reason.
type pullStatusError struct {
	url    string
	status int
	body   string
}

func (e *pullStatusError) Error() string {
	return fmt.Sprintf("the agent did not load the policies: POST %s: HTTP %d: %s", e.url, e.status, e.body)
}

func (ds *authzAgentInternalSeeder) WipeDomain(ctx context.Context, domain string) error {
	if err := ds.putACStub(ctx, simplifiedPath("domainPolicies", domain), []any{}); err != nil {
		return fmt.Errorf("wipe policies: %w", err)
	}
	if err := ds.putACStub(ctx, simplifiedPath("domainPIPs", domain), []any{}); err != nil {
		return fmt.Errorf("wipe pips: %w", err)
	}
	return awaitPull(ctx)
}

func (ds *authzAgentInternalSeeder) SeedDomain(ctx context.Context, domain string, fixtureRoot fs.FS) error {
	policyFixtures, pipList, regular, err := loadAuthzInternalFixturePayloads(fixtureRoot)
	if err != nil {
		return err
	}

	if len(pipList) > 0 {
		if err := ds.putACStub(ctx, simplifiedPath("domainPIPs", domain), pipList); err != nil {
			return fmt.Errorf("seed pips: %w", err)
		}
	}
	if len(policyFixtures) > 0 {
		// Collect all fixtures into one array and upload in a single call.
		// The stub replaces the whole domain atomically so the pull loop
		// always sees a consistent snapshot.
		var all []any
		for _, fixture := range policyFixtures {
			all = append(all, fixture.items...)
		}
		if err := ds.putACStub(ctx, simplifiedPath("domainPolicies", domain), all); err != nil {
			return fmt.Errorf("seed policies: %w", err)
		}
	}
	if len(regular) > 0 {
		fmt.Printf("[paritysuite] authz-agent seeder: skipped %d regular full-policy fixture(s) under policies/regular\n", len(regular))
	}
	return awaitPull(ctx)
}

// simplifiedPath builds access-control's simplified-policy path for a domain.
// The stub serves these paths verbatim, so this seeder and
// legacyPapSeeder address the same URLs.
func simplifiedPath(kind, domain string) string {
	return "/access/v1/simplifiedPolicies/" + kind + "/" + url.PathEscape(domain)
}

func (ds *authzAgentInternalSeeder) putACStub(ctx context.Context, path string, payload any) error {
	status, raw, err := ds.putACStubStatus(ctx, path, payload)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("status=%d body=%s", status, strings.TrimSpace(string(raw)))
	}
	return nil
}

// putACStubStatus is putACStub that returns a refusal as its status and body
// rather than as an error.
func (ds *authzAgentInternalSeeder) putACStubStatus(ctx context.Context, path string, payload any) (int, []byte, error) {
	req, err := buildRequest(
		ctx,
		http.MethodPut,
		buildURL(ds.cfg.ACStubBaseURL, path, ""),
		payload,
		TokenBundle{},
		PerCallOptions{},
	)
	if err != nil {
		return 0, nil, err
	}
	return doRequest(req)
}

func loadFixturePayloads(root fs.FS) ([]any, []any, []regularPolicyFixture, error) {
	policyFixtures, pips, regular, err := loadAuthzInternalFixturePayloads(root)
	if err != nil {
		return nil, nil, nil, err
	}

	var policies []any
	for _, fixture := range policyFixtures {
		policies = append(policies, fixture.items...)
	}
	return policies, pips, regular, nil
}

func loadAuthzInternalFixturePayloads(root fs.FS) ([]simplifiedPolicyFixture, []any, []regularPolicyFixture, error) {
	var paths []string
	if err := fs.WalkDir(root, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(rel), ".json") {
			paths = append(paths, rel)
		}
		return nil
	}); err != nil {
		return nil, nil, nil, fmt.Errorf("walk fixture tree: %w", err)
	}
	sort.Strings(paths)

	var (
		policyFixtures []simplifiedPolicyFixture
		smokePips      []any
		suitePips      []any
		regular        []regularPolicyFixture
	)

	for _, rel := range paths {
		raw, err := fs.ReadFile(root, rel)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read fixture %s: %w", rel, err)
		}
		cleaned, err := sanitizeFixtureJSON(raw)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("sanitize fixture %s: %w", rel, err)
		}

		switch {
		case strings.HasPrefix(rel, "regular/"), strings.HasPrefix(rel, "policies/regular/"):
			externalID := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
			regular = append(regular, regularPolicyFixture{externalID: externalID, body: cleaned})
		case strings.HasSuffix(rel, "-pips.json"):
			items, ok := cleaned.([]any)
			if !ok {
				return nil, nil, nil, fmt.Errorf("fixture %s must decode to a JSON array", rel)
			}
			if strings.HasPrefix(rel, "smoke/") {
				smokePips = append(smokePips, items...)
				continue
			}
			suitePips = append(suitePips, items...)
		default:
			items, ok := cleaned.([]any)
			if !ok {
				return nil, nil, nil, fmt.Errorf("fixture %s must decode to a JSON array", rel)
			}
			policyFixtures = append(policyFixtures, simplifiedPolicyFixture{path: rel, items: items})
		}
	}

	return policyFixtures, append(smokePips, suitePips...), regular, nil
}

func sanitizeFixtureJSON(raw []byte) (any, error) {
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	return stripCommentFields(decoded), nil
}

func stripCommentFields(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, v := range typed {
			if k == "_comment" {
				continue
			}
			out[k] = stripCommentFields(v)
		}
		return out
	case []any:
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			out = append(out, stripCommentFields(item))
		}
		return out
	default:
		return value
	}
}
