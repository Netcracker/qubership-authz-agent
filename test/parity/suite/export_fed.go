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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-cmp/cmp"
)

// exportFedProfile is the PARITY_PROFILE under which the agent pulls its
// configuration from v3 exports the suite serves, instead of from
// authz-policy-admin seeded with simplified policies. TestExportFedAgent runs
// under it, and TestParitySuite skips.
const exportFedProfile = "authz-agent-export"

func isExportFedProfile(profile string) bool {
	return normalizeProfile(profile) == exportFedProfile
}

// Paths of the v3 configuration API the agent's pull loop fetches.
const (
	exportPolicySetsPath = "/access/v3/config/policySets"
	exportPIPsPath       = "/access/v3/config/pips"
)

// The empty export, which replay serves before each function. It matches
// PARITY_EXPORT_EMPTY of the Makefile, which the stand serves until the suite
// starts.
var (
	emptyExportPolicySets = json.RawMessage(`{"policySets":[]}`)
	emptyExportPIPs       = json.RawMessage(`{"pips":[]}`)
)

// ExportFedConfig holds the settings of the export-fed profile. They are read
// apart from [Config] because no other test reads them.
type ExportFedConfig struct {
	// BundleDir is the export bundle the specification writes: index.json and
	// exports/<id>.json. PARITY_EXPORT_BUNDLE, default testdata/export-bundle.
	BundleDir string
	// SourceControlURL is the control endpoint of the pipstub instance the
	// agent's AUTHZ_PAP_CLIENT_SOURCE_URL points at, which serves the export
	// under test. PARITY_EXPORT_SOURCE_CONTROL_URL, default
	// http://localhost:$PARITY_EXPORT_SOURCE_PORT, port 28195 unless set.
	SourceControlURL string
	// Run selects the test functions of the bundle whose name it matches.
	// PARITY_EXPORT_RUN, default every function.
	Run *regexp.Regexp
	// PullTimeout bounds the wait for the agent to load a served export.
	// PARITY_EXPORT_PULL_TIMEOUT_SECONDS, default 30.
	PullTimeout time.Duration
}

// LoadExportFedConfig reads the PARITY_EXPORT_* variables.
func LoadExportFedConfig() (ExportFedConfig, error) {
	cfg := ExportFedConfig{
		BundleDir:        envOr("PARITY_EXPORT_BUNDLE", "testdata/export-bundle"),
		SourceControlURL: envOr("PARITY_EXPORT_SOURCE_CONTROL_URL", "http://localhost:"+envOr("PARITY_EXPORT_SOURCE_PORT", "28195")),
		PullTimeout:      30 * time.Second,
	}
	if v := os.Getenv("PARITY_EXPORT_RUN"); v != "" {
		re, err := regexp.Compile(v)
		if err != nil {
			return cfg, fmt.Errorf("PARITY_EXPORT_RUN: %w", err)
		}
		cfg.Run = re
	}
	if v := os.Getenv("PARITY_EXPORT_PULL_TIMEOUT_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("PARITY_EXPORT_PULL_TIMEOUT_SECONDS=%q: want a positive number of seconds", v)
		}
		cfg.PullTimeout = time.Duration(n) * time.Second
	}
	return cfg, nil
}

// exportBundleVersion is the version of index.json this reader understands.
const exportBundleVersion = 1

// exportBundle is index.json of an export bundle: per recorded test function,
// the log the profile replays.
type exportBundle struct {
	Version   int              `json:"version"`
	Functions []exportFunction `json:"functions"`
}

type exportFunction struct {
	Test   string        `json:"test"`
	Events []exportEvent `json:"events"`
}

// exportEvent is one entry of a function's log, by Ev:
//   - "pin", "configure", "pin-reset", "calls-reset": a call to a PIP stub
//     (Mock names the stub by the URL it had when the log was dumped);
//   - "export": serve the export ID;
//   - "http": send a decision request as recorded, with each token label in
//     Headers replaced by a token (tokenHeaderValue);
//   - "golden": compare the answer to the last request with the golden at
//     Path. Status is "pinned" when every export knob the specification
//     read on the way to the export is pinned by goldens, else "inferred";
//     Class is the difference class the specification predicts, "agree" when
//     it predicts none; Agent is the answer it predicts for the agent.
type exportEvent struct {
	Ev        string            `json:"ev"`
	Mock      string            `json:"mock,omitempty"`
	Path      string            `json:"path,omitempty"`
	Responses []PipStubResponse `json:"responses,omitempty"`
	Routes    []pipStubRoute    `json:"routes,omitempty"`
	ID        string            `json:"id,omitempty"`
	Method    string            `json:"method,omitempty"`
	Query     string            `json:"query,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      json.RawMessage   `json:"body,omitempty"`
	Status    string            `json:"status,omitempty"`
	Class     string            `json:"class,omitempty"`
	Families  []string          `json:"families,omitempty"`
	Agent     json.RawMessage   `json:"agent,omitempty"`
}

// readExportBundle reads index.json of dir and refuses a version this reader
// does not know. The file is standard JSON, and a number in a PIP body keeps
// the text it is written with (decodeKeepingNumbers), so the stub serves 5.0,
// 9007199254740993, and 1e400 as the bundle writes them. Infinity and NaN are
// not JSON, and a bundle that holds one is refused.
func readExportBundle(dir string) (exportBundle, error) {
	var b exportBundle
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return b, err
	}
	if err := decodeKeepingNumbers(raw, &b); err != nil {
		return b, fmt.Errorf("decode %s: %w", filepath.Join(dir, "index.json"), err)
	}
	if b.Version != exportBundleVersion {
		return b, fmt.Errorf("export bundle version %d, this suite reads %d", b.Version, exportBundleVersion)
	}
	return b, nil
}

// decodeKeepingNumbers decodes the JSON value raw into v as [json.Unmarshal]
// does, except that a number decoded into an interface value is a
// [json.Number], which encodes again as the text it was read from.
func decodeKeepingNumbers(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("invalid character after the top-level JSON value")
	}
	return nil
}

// bundleExports reads the exports of a bundle: exports/<id>.json lists the
// ids of its elements, elements.json holds each element once.
type bundleExports struct {
	dir      string
	elements map[string]json.RawMessage
}

func openBundleExports(dir string) (*bundleExports, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "elements.json"))
	if err != nil {
		return nil, err
	}
	b := &bundleExports{dir: dir}
	if err := json.Unmarshal(raw, &b.elements); err != nil {
		return nil, fmt.Errorf("decode %s: %w", filepath.Join(dir, "elements.json"), err)
	}
	return b, nil
}

// documents returns the two documents of the export id as the source serves
// them: {"policySets": [...]} and {"pips": [...]}.
func (b *bundleExports) documents(id string) (policySets, pips json.RawMessage, err error) {
	raw, err := os.ReadFile(filepath.Join(b.dir, "exports", id+".json"))
	if err != nil {
		return nil, nil, err
	}
	var doc struct {
		PolicySets []string `json:"policySets"`
		PIPs       []string `json:"pips"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("decode export %s: %w", id, err)
	}
	if policySets, err = b.document("policySets", doc.PolicySets); err != nil {
		return nil, nil, fmt.Errorf("export %s: %w", id, err)
	}
	if pips, err = b.document("pips", doc.PIPs); err != nil {
		return nil, nil, fmt.Errorf("export %s: %w", id, err)
	}
	return policySets, pips, nil
}

func (b *bundleExports) document(member string, ids []string) (json.RawMessage, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "{%q:[", member)
	for i, id := range ids {
		el, ok := b.elements[id]
		if !ok {
			return nil, fmt.Errorf("no element %s in elements.json", id)
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(el)
	}
	buf.WriteString("]}")
	return buf.Bytes(), nil
}

// goldenRow returns the row whose golden directory starts path, and the sub
// case under it.
func goldenRow(path string) (ParityEndpointID, string, bool) {
	best, bestLen := ParityEndpointID(0), 0
	for id, meta := range rowMetas {
		dir := meta.GoldenDir + "/"
		if strings.HasPrefix(path, dir) && len(dir) > bestLen {
			best, bestLen = id, len(dir)
		}
	}
	if bestLen == 0 {
		return 0, "", false
	}
	return best, strings.TrimSuffix(path[bestLen:], ".json"), true
}

// sameOutcome compares two golden targets of row id the way the comparator
// compares an answer with its golden.
func sameOutcome(id ParityEndpointID, subCase string, want, got any) string {
	return cmp.Diff(normalizeComparable(id, subCase, want), normalizeComparable(id, subCase, got), compareOptionsFor(id)...)
}

// tokenLabel is a token as the dump writes it: "<realm>/m2m:<client>" or
// "<realm>/user:<username>@<client>". A JWT and a base64 value hold no colon,
// so neither parses as a label.
type tokenLabel struct {
	realm, client, user string
}

var tokenLabelPattern = regexp.MustCompile(`^([^/]+)/(?:m2m:([^@]+)|user:([^@]+)@(.+))$`)

func parseTokenLabel(s string) (tokenLabel, bool) {
	m := tokenLabelPattern.FindStringSubmatch(s)
	if m == nil {
		return tokenLabel{}, false
	}
	if m[2] != "" {
		return tokenLabel{realm: m[1], client: m[2]}, true
	}
	return tokenLabel{realm: m[1], user: m[3], client: m[4]}, true
}

// labelTokens mints the tokens a recorded request carried, by their labels,
// for every client of [Config].
type labelTokens struct {
	cfg       Config
	factories map[string]*TokenFactory // realm -> factory
	clients   map[string]ClientCredentials
}

func newLabelTokens(cfg Config) *labelTokens {
	lt := &labelTokens{cfg: cfg, factories: map[string]*TokenFactory{}, clients: map[string]ClientCredentials{}}
	lt.factories[realmOf(cfg.IDPBaseURL)] = NewTokenFactory(cfg)
	for _, t := range []TenantRealm{cfg.Tenants.A, cfg.Tenants.B} {
		if t.IDPBaseURL != "" {
			c := cfg
			c.IDPBaseURL = t.IDPBaseURL
			lt.factories[realmOf(t.IDPBaseURL)] = NewTokenFactory(c)
		}
	}
	tc := cfg.TenantClaim
	for _, c := range []ClientCredentials{
		{ID: cfg.M2MClientID, Secret: cfg.M2MClientSecret}, {ID: cfg.EndUserClientID, Secret: cfg.EndUserClientSecret},
		cfg.NoAudience, tc.M2MTenantA, tc.M2MTenantB, tc.M2MTenantUnknown, tc.M2MTenantEmpty, tc.EndUserTenantA,
	} {
		lt.clients[c.ID] = c
	}
	for id, c := range cfg.TokenSubject {
		lt.clients[id] = c
	}
	return lt
}

// realmOf returns the realm name of an identity provider base URL such as
// http://idp:8080/auth/realms/parity, with or without a trailing slash, as
// NewTokenFactory accepts both.
func realmOf(base string) string {
	base = strings.TrimRight(base, "/")
	return base[strings.LastIndex(base, "/")+1:]
}

// errNoRealm marks a request whose token comes from a realm this stand lacks.
var errNoRealm = errors.New("the stand has no such realm")

// errNoIdentity marks a request whose user the stand's realm refuses a token
// for with invalid_grant, such as a user of the two-tenant stand on the kind
// harness. A wrong end-user password gets the same answer, which is why the
// profile first mints a token for a user the parity realm always has
// (checkKnownUser). A transport error, a server error or a refused client is
// not one.
var errNoIdentity = errors.New("the stand cannot issue a token for this user")

func (lt *labelTokens) token(label string) (string, error) {
	l, ok := parseTokenLabel(label)
	if !ok {
		return "", fmt.Errorf("token label %q", label)
	}
	f, ok := lt.factories[l.realm]
	if !ok {
		return "", fmt.Errorf("%w: %s", errNoRealm, l.realm)
	}
	client, ok := lt.clients[l.client]
	if !ok {
		return "", fmt.Errorf("%w: token label %q names a client this suite has no secret for: "+
			"the suite mints tokens only for the clients its Config holds", errNoSecret, label)
	}
	if l.user == "" {
		return f.M2MTokenFor(client)
	}
	tok, err := f.EndUserTokenVia(client, l.user)
	var refused *TokenRequestError
	if errors.As(err, &refused) && refused.InvalidGrant() {
		return "", fmt.Errorf("%w: %s: %v", errNoIdentity, l.user, err)
	}
	return tok, err
}

// errCannotReplay marks a golden the suite cannot replay from the bundle: a
// request it cannot build, such as one whose token label names a client the
// suite has no secret for, or a golden it cannot read. The agent's answer
// plays no part in such a verdict.
var errCannotReplay = errors.New("the suite cannot replay the golden")

// errNoSecret marks a token label whose client the suite holds no secret for.
var errNoSecret = errors.New("no secret for the client")

// tokenHeaderValue returns the value the replay sends for the header name
// recorded with value. In Authorization and Incoming-Token, a value that
// parses as a token label becomes "Bearer " and the token tokens mints for
// it; any other value, and every other header, is sent as recorded, as the
// case runner sent it. An error of tokens is returned wrapped, and also wraps
// errCannotReplay when the label names a client the suite has no secret for
// (errNoSecret). An identity provider that fails is the stand's problem, not
// the bundle's, so its golden is judged differs until
// https://github.com/Netcracker/qubership-authz-agent/issues/390 gives such a
// failure a verdict of its own.
func tokenHeaderValue(name, value string, tokens func(label string) (string, error)) (string, error) {
	switch http.CanonicalHeaderKey(name) {
	case "Authorization", "Incoming-Token":
	default:
		return value, nil
	}
	if _, ok := parseTokenLabel(value); !ok {
		return value, nil
	}
	tok, err := tokens(value)
	switch {
	case errors.Is(err, errNoSecret):
		return "", fmt.Errorf("%w: header %s: %w", errCannotReplay, name, err)
	case err != nil:
		return "", fmt.Errorf("header %s: %w", name, err)
	}
	return "Bearer " + tok, nil
}

// exportSource serves an export to the agent and returns once the agent has
// loaded it.
type exportSource interface {
	Serve(ctx context.Context, policySets, pips json.RawMessage) error
}

// stubExportSource serves the export from a pipstub instance and returns once
// the agent has pulled it. It asks the agent to pull at PARITY_AGENT_PULL_URL,
// as [awaitPull] does, and returns the *[pullStatusError] of a load that
// failed (502 when the agent refused the export or could not fetch it), since
// the agent then keeps its previous policies. Where the agent has no pull
// route, it waits for a pull of the agent's own that fetched both documents
// after the export is served and has finished, which the pull loop shows by
// starting the next one. A refused export is then told only by a canary set
// served beside it, which TestExportFedLegacyAgent and
// TestExportFedOwnerDecisions serve and TestExportFedAgent does not.
type stubExportSource struct {
	stub    *PipController
	timeout time.Duration
	poll    time.Duration
}

func (s *stubExportSource) Serve(ctx context.Context, policySets, pips json.RawMessage) error {
	routes := []pipStubRoute{
		{Path: exportPolicySetsPath, Responses: []PipStubResponse{{StatusCode: http.StatusOK, BodyRaw: string(policySets)}}},
		{Path: exportPIPsPath, Responses: []PipStubResponse{{StatusCode: http.StatusOK, BodyRaw: string(pips)}}},
	}
	if err := s.stub.configure(ctx, routes); err != nil {
		return err
	}
	if err := s.stub.ResetCalls(ctx); err != nil {
		return err
	}
	loaded, err := pullNow(ctx)
	if err != nil || loaded {
		return err
	}
	deadline := time.Now().Add(s.timeout)
	var last []PipStubCall
	for time.Now().Before(deadline) {
		calls, err := s.stub.GetCalls(ctx)
		if err != nil {
			return err
		}
		last = calls
		if loadedAfterServe(calls) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.poll):
		}
	}
	return fmt.Errorf("timed out after %s waiting for the agent to pull the served export; calls since the export was served: %s",
		s.timeout, callPaths(last))
}

// loadedAfterServe reports whether calls, made since the export was served, hold a fetch
// of the policy sets, a fetch of the PIPs after it, and a fetch of the policy
// sets after that. A pull fetches the policy sets first, so a PIP fetch that
// comes first belongs to a pull that fetched the policy sets of the previous
// export, and only the pull that starts after the export is served loads this one.
func loadedAfterServe(calls []PipStubCall) bool {
	step := 0
	for _, c := range calls {
		switch {
		case step == 0 && c.Path == exportPolicySetsPath, step == 1 && c.Path == exportPIPsPath:
			step++
		case step == 2 && c.Path == exportPolicySetsPath:
			return true
		}
	}
	return false
}

func callPaths(calls []PipStubCall) string {
	paths := make([]string, 0, len(calls))
	for _, c := range calls {
		paths = append(paths, c.Path)
	}
	return "[" + strings.Join(paths, " ") + "]"
}

// exportVerdict is the outcome of one golden of the export-fed profile.
type exportVerdict string

const (
	verdictMatch    exportVerdict = "match"
	verdictAccepted exportVerdict = "accepted"
	verdictDiffers  exportVerdict = "differs"
	verdictSkipped  exportVerdict = "skipped"
	// verdictBroken is a golden whose request was never sent, because the
	// agent did not load the export the golden was recorded with.
	verdictBroken exportVerdict = "broken"
	// verdictCannotReplay is a golden the suite cannot replay from the
	// bundle (errCannotReplay): a defect of the bundle or of the suite.
	verdictCannotReplay exportVerdict = "cannot replay"
)

// setupBrokenPrefix starts every report of a configuration the agent did not
// load: the failure of a setup subtest, the reason a decision that waited on it
// was skipped, and the error of a seed or an upload. A grep for it in the
// go test output separates a broken setup from a wrong answer.
const setupBrokenPrefix = "SETUP BROKEN"

// cannotReplayPrefix starts the report of a golden the suite cannot replay
// from the bundle (verdictCannotReplay), so a grep for it separates a defect
// of the bundle or the suite from a wrong answer of the agent.
const cannotReplayPrefix = "CANNOT REPLAY"

// setupBroken returns the report of a setup that failed with err, with
// setupBrokenPrefix in front unless err already starts with it.
func setupBroken(err error) string {
	msg := err.Error()
	if strings.HasPrefix(msg, setupBrokenPrefix) {
		return msg
	}
	return setupBrokenPrefix + ": " + msg
}

// exportResult is the verdict of one golden, with what the report needs.
type exportResult struct {
	Test, Path, Class, Status string
	Families                  []string
	Verdict                   exportVerdict
	Detail                    string
	// StaleAcceptance is set on a match of a golden whose class
	// acceptedExportDivergences lists: the bundle predicts that the agent
	// differs there, and the agent answers as legacy did.
	StaleAcceptance bool
}

// exportReplayer replays the functions of a bundle against the agent.
type exportReplayer struct {
	exports   *bundleExports
	baseURL   string
	source    exportSource
	stubs     func(mockURL string) *PipController
	tokens    func(label string) (string, error)
	client    *http.Client
	goldenDir string
}

// replay runs one function and returns a verdict per golden. The caller resets
// the stubs' pinned routes between functions; every route an event pins is
// recorded for that reset. The function starts from the empty export. From a
// serve that fails until the next one that loads, the agent holds an export
// other than the one the goldens were recorded with, so replay sends none of
// the requests in between and gives their goldens [verdictBroken], with the
// failed serve as the detail.
func (r *exportReplayer) replay(ctx context.Context, fn exportFunction) ([]exportResult, error) {
	var out []exportResult
	broken := ""
	if err := r.source.Serve(ctx, emptyExportPolicySets, emptyExportPIPs); err != nil {
		broken = setupBroken(fmt.Errorf("the empty export: %w", err))
	}
	var status int
	var body []byte
	var sendErr error
	sent := false
	// unsent is why the last request was not sent, "" when it was.
	unsent := ""
	for i := 0; i < len(fn.Events); i++ {
		ev := fn.Events[i]
		switch ev.Ev {
		case "pin":
			if err := pinResponses(ctx, r.stubs(ev.Mock), ev.Path, ev.Responses); err != nil {
				return out, err
			}
		case "configure":
			for _, route := range ev.Routes {
				if err := pinResponses(ctx, r.stubs(ev.Mock), route.Path, route.Responses); err != nil {
					return out, err
				}
			}
		case "pin-reset":
			if err := r.stubs(ev.Mock).ResetPinnedRoutes(ctx); err != nil {
				return out, err
			}
		case "calls-reset":
			if err := r.stubs(ev.Mock).ResetCalls(ctx); err != nil {
				return out, err
			}
		case "export":
			ps, pips, err := r.exports.documents(ev.ID)
			if err != nil {
				return out, err
			}
			broken = ""
			if err := r.source.Serve(ctx, ps, pips); err != nil {
				broken = setupBroken(fmt.Errorf("export %s: %w", ev.ID, err))
			}
		case "http":
			sent, unsent = true, broken
			if broken == "" {
				status, body, sendErr = r.send(ctx, ev)
			}
		case "golden":
			// The variants of a golden the stand recorded by order class follow
			// each other; the agent's answer has to match one of them.
			group := []exportEvent{ev}
			for i+1 < len(fn.Events) && fn.Events[i+1].Ev == "golden" && sameClassified(ev.Path, fn.Events[i+1].Path) {
				i++
				group = append(group, fn.Events[i])
			}
			var res exportResult
			if unsent != "" {
				res = exportResult{Path: ev.Path, Class: ev.Class, Status: ev.Status, Families: ev.Families,
					Verdict: verdictBroken, Detail: unsent}
			} else {
				res = r.judge(group, sent, status, body, sendErr)
			}
			res.Test = fn.Test
			out = append(out, res)
		default:
			return out, fmt.Errorf("unknown event %q in %s", ev.Ev, fn.Test)
		}
	}
	return out, nil
}

var classVariant = regexp.MustCompile(`-when-the-pip-was-(read|skipped)(/|\.json$)`)

func sameClassified(a, b string) bool {
	return classVariant.MatchString(a) && classVariant.ReplaceAllString(a, "$2") == classVariant.ReplaceAllString(b, "$2")
}

func (r *exportReplayer) send(ctx context.Context, ev exportEvent) (int, []byte, error) {
	u := strings.TrimRight(r.baseURL, "/") + ev.Path
	if ev.Query != "" {
		u += "?" + ev.Query
	}
	var reader io.Reader
	trimmed := bytes.TrimSpace(ev.Body)
	if len(trimmed) > 0 && string(trimmed) != "null" {
		payload := []byte(trimmed)
		// The dump writes a body that is not JSON as a JSON string.
		var text string
		if trimmed[0] == '"' && json.Unmarshal(trimmed, &text) == nil {
			payload = []byte(text)
		}
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, ev.Method, u, reader)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", errCannotReplay, err)
	}
	if reader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range ev.Headers {
		v, err := tokenHeaderValue(k, v, r.tokens)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

// judge compares the answer to the last request with a golden, or with the
// variants of a classified one. A difference whose class acceptedExportDivergences
// lists passes when the agent answers as the bundle predicts for that class,
// and a match of such a golden is marked StaleAcceptance.
func (r *exportReplayer) judge(group []exportEvent, sent bool, status int, body []byte, sendErr error) exportResult {
	ev := group[0]
	res := exportResult{Path: ev.Path, Class: ev.Class, Status: ev.Status, Families: ev.Families}
	switch {
	case !sent:
		res.Verdict, res.Detail = verdictSkipped, "no request precedes the golden"
		return res
	case errors.Is(sendErr, errNoRealm), errors.Is(sendErr, errNoIdentity):
		res.Verdict, res.Detail = verdictSkipped, sendErr.Error()
		return res
	case errors.Is(sendErr, errCannotReplay):
		res.Verdict, res.Detail = verdictCannotReplay, "request: "+sendErr.Error()
		return res
	case sendErr != nil:
		res.Verdict, res.Detail = verdictDiffers, "request: "+sendErr.Error()
		return res
	}
	id, subCase, ok := goldenRow(ev.Path)
	if !ok {
		// The bundle names only decision goldens, so an unknown directory means the
		// bundle and this suite disagree on the golden kinds.
		res.Verdict, res.Detail = verdictCannotReplay, "no row has this golden directory"
		return res
	}
	actual, err := outcomeOf(id, status, body, nil)
	if err != nil {
		res.Verdict, res.Detail = verdictDiffers, err.Error()
		return res
	}
	wants := make([]any, len(group))
	for i, g := range group {
		gid, _, _ := goldenRow(g.Path)
		want, err := readGoldenTarget(r.goldenDir, gid, g.Path)
		if err != nil {
			// The bundle names only goldens the specification compared, so a
			// golden the suite cannot read means the bundle and the golden tree
			// differ, not that the case waits for a recording.
			res.Verdict, res.Detail = verdictCannotReplay, "the bundle names a golden the suite cannot read: "+err.Error()
			return res
		}
		wants[i] = want
	}
	var diffs []string
	for i, g := range group {
		gid, gsub, _ := goldenRow(g.Path)
		d := sameOutcome(gid, gsub, wants[i], actual)
		if d == "" {
			_, accepted := acceptedExportDivergences[ev.Class]
			res.Verdict, res.StaleAcceptance = verdictMatch, accepted
			return res
		}
		diffs = append(diffs, d)
	}
	res.Verdict, res.Detail = verdictDiffers, strings.Join(diffs, "\n")
	if accepted, ok := acceptedExportDivergences[ev.Class]; ok && len(ev.Agent) > 0 && !grantsMore(actual, wants) {
		predicted := NewGoldenTarget(id)
		if err := json.Unmarshal(ev.Agent, predicted); err == nil && sameOutcome(id, subCase, predicted, actual) == "" {
			res.Verdict = verdictAccepted
			res.Detail = fmt.Sprintf("class %s, decided in %s: %s", ev.Class, accepted.Decision, accepted.Reason)
		}
	}
	return res
}

// grantsMore reports whether actual allows something that each of the golden
// targets wants (the variants of one golden) withholds: a check that allows
// where the golden denies, an id or an operation the golden leaves out, a
// filter that allows every row where the golden does not, or a filter
// condition other than the golden's where the golden does not allow every row.
// No accepted class covers such an answer.
func grantsMore(actual any, wants []any) bool {
	for _, want := range wants {
		if !allowsMoreThan(actual, want) {
			return false
		}
	}
	return len(wants) > 0
}

// allowsMoreThan reports whether actual allows something want does not, by what
// allowanceOf reads from each. A target that is not of a decision row counts
// as allowing more, so that no accepted class covers it.
func allowsMoreThan(actual, want any) bool {
	allowed, ok := allowanceOf(actual)
	if !ok {
		return true
	}
	wanted, ok := allowanceOf(want)
	if !ok {
		return true
	}
	for g := range allowed {
		if !covers(wanted, g) {
			return true
		}
	}
	return false
}

// exportRunProblem returns why a run of the profile established nothing, or ""
// when at least one golden was compared: a selector that matched no function
// of the bundle, a stand that skipped every golden, an agent that loaded none
// of the exports, or a bundle the suite can replay none of.
func exportRunProblem(results []exportResult) string {
	for _, res := range results {
		if res.Verdict != verdictSkipped && res.Verdict != verdictBroken && res.Verdict != verdictCannotReplay {
			return ""
		}
	}
	return fmt.Sprintf("%d goldens selected, none compared: PARITY_EXPORT_RUN matched no function of the bundle, or "+
		"the stand skipped every golden, or the agent loaded none of the exports, or the suite could replay none of them",
		len(results))
}

// acceptedClassMatch counts the pinned goldens of one class of
// acceptedExportDivergences: those the bundle holds (Pinned), those the agent
// was compared on in this run (Compared), and those it matched (Matched), the
// first of them First. The bundle predicts that the agent differs on each, so
// a match shows the prediction out of date, and a match of every pinned golden
// the bundle holds shows the entry stale. A golden whose export is inferred
// counts in none, since legacy may have held another export.
type acceptedClassMatch struct {
	Class                     string
	Matched, Compared, Pinned int
	First                     string
}

// Stale reports whether the agent matched every pinned golden of the class
// that the bundle holds. A golden the run did not compare, because
// PARITY_EXPORT_RUN left out its function or it broke, keeps the class from
// being stale.
func (m acceptedClassMatch) Stale() bool { return m.Matched == m.Pinned }

func (m acceptedClassMatch) String() string {
	if m.Stale() {
		return fmt.Sprintf("%s class %s: the agent matched all %d pinned goldens of the class in the bundle, on "+
			"which the bundle predicts it differs (first %s). Delete the entry %q of acceptedExportDivergences in "+
			"accepted_divergences.go; the legacy-export check accepts the class through the same entry.",
			staleAcceptancePrefix, m.Class, m.Pinned, m.First, m.Class)
	}
	return fmt.Sprintf("PARTLY MATCHED class %s: the agent matched %d of the %d pinned goldens of the class it was "+
		"compared on, of %d in the bundle, on which the bundle predicts it differs (first %s). The entry stays while "+
		"the agent differs on the others or they were not compared; the bundle's prediction for the agent is out of "+
		"date for the matched ones.", m.Class, m.Matched, m.Compared, m.Pinned, m.First)
}

// pinnedAcceptedGoldens counts, by class, the pinned goldens of functions
// whose class acceptedExportDivergences lists. The variants of one golden
// count once, as replay judges them as one result.
func pinnedAcceptedGoldens(functions []exportFunction) map[string]int {
	pinned := map[string]int{}
	for _, fn := range functions {
		for i := 0; i < len(fn.Events); i++ {
			ev := fn.Events[i]
			if ev.Ev != "golden" {
				continue
			}
			for i+1 < len(fn.Events) && fn.Events[i+1].Ev == "golden" && sameClassified(ev.Path, fn.Events[i+1].Path) {
				i++
			}
			if _, ok := acceptedExportDivergences[ev.Class]; ok && ev.Status == "pinned" {
				pinned[ev.Class]++
			}
		}
	}
	return pinned
}

// acceptedClassMatches returns, sorted by class, the classes of
// acceptedExportDivergences whose pinned goldens the agent matched at least
// once (StaleAcceptance) among results, with pinned the count of each class's
// pinned goldens in the whole bundle (pinnedAcceptedGoldens).
func acceptedClassMatches(results []exportResult, pinned map[string]int) []acceptedClassMatch {
	byClass := map[string]*acceptedClassMatch{}
	for _, r := range results {
		if _, ok := acceptedExportDivergences[r.Class]; !ok || r.Status != "pinned" {
			continue
		}
		switch r.Verdict {
		case verdictMatch, verdictAccepted, verdictDiffers:
		default:
			continue
		}
		m := byClass[r.Class]
		if m == nil {
			m = &acceptedClassMatch{Class: r.Class, Pinned: pinned[r.Class]}
			byClass[r.Class] = m
		}
		m.Compared++
		if r.StaleAcceptance {
			if m.Matched == 0 {
				m.First = r.Path
			}
			m.Matched++
		}
	}
	var out []acceptedClassMatch
	for _, class := range slices.Sorted(maps.Keys(byClass)) {
		if m := byClass[class]; m.Matched > 0 {
			out = append(out, *m)
		}
	}
	return out
}

// staleAcceptancePrefix starts the report of a class of
// acceptedExportDivergences whose every pinned golden the agent matched.
const staleAcceptancePrefix = "STALE ACCEPTANCE"

// checkKnownUser mints the token of a user the parity realm always seeds, so
// that a wrong end-user password or client secret fails the run instead of
// skipping every end-user golden as a user the stand lacks.
func checkKnownUser(lt *labelTokens) error {
	label := realmOf(lt.cfg.IDPBaseURL) + "/user:" + UserProfileReader.Username() + "@" + lt.cfg.EndUserClientID
	if _, err := lt.token(label); err != nil {
		return fmt.Errorf("the parity realm refuses a token for %s: %w", UserProfileReader.Username(), err)
	}
	return nil
}

// readGoldenTarget reads the golden under dir that path names, as
// "<golden key>.json", into the target of row id.
func readGoldenTarget(dir string, id ParityEndpointID, path string) (any, error) {
	goldens := goldensAt(dir)
	key := strings.TrimSuffix(path, ".json")
	raw, ok, err := goldens.Lookup(key)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrGoldenNotRecorded, goldens.Where(key))
	}
	target := NewGoldenTarget(id)
	if err := json.Unmarshal(raw, target); err != nil {
		return nil, fmt.Errorf("decode golden %s: %w", path, err)
	}
	return target, nil
}

// exportReport counts the verdicts per family, lists the goldens the suite
// could not replay apart from the agent's answers, and lists the differences,
// those of classes tenant and conversion first: the bundle's wrong allows are
// of these two classes.
func exportReport(results []exportResult) string {
	type key struct{ family, verdict string }
	counts := map[key]int{}
	families := map[string]bool{}
	var differs, unreplayed []exportResult
	broken := map[string]int{}
	for _, r := range results {
		if r.Verdict == verdictBroken {
			broken[r.Test+": "+r.Detail]++
		}
		fams := r.Families
		if len(fams) == 0 {
			fams = []string{"none"}
		}
		for _, f := range fams {
			counts[key{f, string(r.Verdict)}]++
			families[f] = true
		}
		switch r.Verdict {
		case verdictDiffers:
			differs = append(differs, r)
		case verdictCannotReplay:
			unreplayed = append(unreplayed, r)
		}
	}
	names := make([]string, 0, len(families))
	for f := range families {
		names = append(names, f)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "export-fed agent: %d goldens\n", len(results))
	for _, f := range names {
		fmt.Fprintf(&b, "  family %-14s match %d, accepted %d, differs %d, skipped %d, setup broken %d, cannot replay %d\n", f,
			counts[key{f, string(verdictMatch)}], counts[key{f, string(verdictAccepted)}],
			counts[key{f, string(verdictDiffers)}], counts[key{f, string(verdictSkipped)}],
			counts[key{f, string(verdictBroken)}], counts[key{f, string(verdictCannotReplay)}])
	}
	for _, why := range slices.Sorted(maps.Keys(broken)) {
		fmt.Fprintf(&b, "NOT COMPARED %d goldens of %s\n", broken[why], why)
	}
	for _, r := range unreplayed {
		fmt.Fprintf(&b, "%s %s (%s): %s\n", cannotReplayPrefix, r.Path, r.Test, r.Detail)
	}
	first := func(c string) bool { return c == "tenant" || c == "conversion" }
	sort.SliceStable(differs, func(i, j int) bool { return first(differs[i].Class) && !first(differs[j].Class) })
	for _, r := range differs {
		fmt.Fprintf(&b, "DIFFERS %s (%s, class %s, export %s)\n", r.Path, r.Test, r.Class, r.Status)
	}
	return b.String()
}

// pinResponses pins path to answer with responses in turn, as
// [PipController.PinRoute] pins one response, so that ResetPinnedRoutes
// resets it.
func pinResponses(ctx context.Context, pc *PipController, path string, responses []PipStubResponse) error {
	if err := pc.configure(ctx, []pipStubRoute{{Path: path, Responses: responses}}); err != nil {
		return err
	}
	pc.mu.Lock()
	pc.pinnedPaths[path] = struct{}{}
	pc.mu.Unlock()
	return nil
}

// stubFor maps the URL a dumped log names a stub by to the controller of that
// stub on this stand: the entitlements stub, else the PIP stub.
func stubFor(pip, ea *PipController) func(string) *PipController {
	return func(mock string) *PipController {
		if u, err := url.Parse(mock); err == nil && (u.Port() == "28192" || strings.Contains(u.Host, "entitlements")) {
			return ea
		}
		return pip
	}
}
