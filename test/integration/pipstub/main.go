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

// Command pip-stub is the mock PIP/entitlements endpoint used by test/parity
// and test/integration. It has two layers, additively:
//
//   - Legacy path-routing: register {path -> [responses]} via a JSON
//     PUT/POST /pip-stub/configure, or the hardcoded defaults. Responses are
//     served sequentially per path (clamped to the last). A route that names
//     a method answers any other method 405. This layer keeps every existing
//     test working unchanged.
//   - Static rule engine (opt-in via PIP_STUB_CONFIG, a YAML file, usually
//     bind-mounted read-only): an ordered `rules` list matched against the full
//     request content (method/path/query/headers/body). The first fully-matching
//     rule wins. Supports `echo` (reply with the received request — the parity
//     mechanism), `delayMs` (server-side delay to drive client-timeout cases),
//     stateful `respondSequence`, and explicit status/headers.
//
// Precedence per request: record it, try the configured rules first; on no rule
// match fall back to the legacy path routes, then to the default route; else
// 404. When PIP_STUB_CONFIG is unset there are no rules and behaviour is
// exactly as before.
//
// The default route is the path-route registered under defaultRoute (*): it
// answers every request whose path has no route of its own, in sequence like
// any other route. No request path is *, so it never shadows a real route.
// A stub nobody configures with it answers an unrouted request 404, as it did
// before the default route existed.
//
// GET /pip-stub/calls returns the recorded requests, oldest first: the latest
// maxCalls of them since the last /pip-stub/reset. Its Pip-Stub-Calls-Dropped
// header counts the older requests that are no longer in the list.
// GET /pip-stub/health answers 200 and serves the readiness probe.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ── Legacy path-routing model (extended additively) ──────────────────────────

type pipResponse struct {
	StatusCode int    `json:"statusCode"`
	Body       any    `json:"body"`
	BodyRaw    string `json:"bodyRaw,omitempty"`
	// Headers are set on the response after Content-Type, so a route can
	// replace it and can send Location or Content-Encoding.
	Headers map[string]string `json:"headers,omitempty"`
	// NoBody sends the response without a body, ignoring Body and BodyRaw.
	// Without NoBody, a response with neither BodyRaw nor Body sends the text
	// null.
	NoBody bool `json:"noBody,omitempty"`
}

type pipRoute struct {
	Path string `json:"path"`
	// Method is the one method the route answers. /pip-stub/configure
	// upper-cases it, and a request method is compared with it exactly, as
	// HTTP method names are case-sensitive. A request with another method
	// gets 405, which takes no response from the route's sequence. Empty
	// answers every method.
	Method    string        `json:"method,omitempty"`
	Responses []pipResponse `json:"responses"`
}

// ── Full request capture (extended additively) ───────────────────────────────

type callRecord struct {
	Path string `json:"path"`
	// RequestURI is the request target as it arrived, before the path is
	// decoded and the query is split off, so that a caller that encodes a
	// value in the path differently from one that does not can be told apart.
	RequestURI string              `json:"requestUri"`
	Method     string              `json:"method"`
	Query      map[string][]string `json:"query,omitempty"`
	Headers    map[string]string   `json:"headers,omitempty"`
	BodyRaw    string              `json:"bodyRaw,omitempty"`
	Body       any                 `json:"body,omitempty"`
}

// maxCalls bounds how many requests the call journal keeps between resets.
// The stub answers polling clients for days between test runs, and an
// unbounded journal grows until the container exceeds its memory limit. With
// requests that carry a bearer token, a full journal takes about 3 MB of heap
// and its /pip-stub/calls response about 2.5 MB, well inside the 64Mi a stub
// gets by default.
const maxCalls = 2000

// callsDroppedHeader carries, on the /pip-stub/calls response, how many
// requests the journal dropped since the last reset. A non-zero value means
// the returned list lacks the oldest calls.
const callsDroppedHeader = "Pip-Stub-Calls-Dropped"

// callJournal keeps the latest limit requests in the order handlePIP records
// them. Once full, each new request replaces the oldest one and increments
// dropped.
type callJournal struct {
	limit   int
	records []callRecord
	oldest  int // index of the oldest record once records holds limit of them
	dropped int
}

func newCallJournal(limit int) *callJournal {
	return &callJournal{limit: limit}
}

// add records rec and reports whether it is the first record the journal
// dropped an older one for since the last reset.
func (j *callJournal) add(rec callRecord) (firstDrop bool) {
	if len(j.records) < j.limit {
		j.records = append(j.records, rec)
		return false
	}
	j.records[j.oldest] = rec
	j.oldest = (j.oldest + 1) % j.limit
	j.dropped++
	return j.dropped == 1
}

// snapshot returns a copy of the kept records, oldest first.
func (j *callJournal) snapshot() []callRecord {
	out := make([]callRecord, 0, len(j.records))
	out = append(out, j.records[j.oldest:]...)
	return append(out, j.records[:j.oldest]...)
}

// ── Static rule engine model (YAML) ──────────────────────────────────────────

type stubConfig struct {
	Version int        `yaml:"version"`
	Rules   []stubRule `yaml:"rules"`
}

type stubRule struct {
	Name            string        `yaml:"name"`
	Match           stubMatch     `yaml:"match"`
	Respond         *stubRespond  `yaml:"respond"`
	RespondSequence []stubRespond `yaml:"respondSequence"`
}

type stubMatch struct {
	Method    string            `yaml:"method"`
	Path      string            `yaml:"path"`
	PathRegex string            `yaml:"pathRegex"`
	Query     map[string]string `yaml:"query"`
	Headers   map[string]string `yaml:"headers"`
	Body      []bodyPredicate   `yaml:"body"`
}

type bodyPredicate struct {
	JsonPath string `yaml:"jsonPath"`
	Equals   any    `yaml:"equals"`
}

type stubRespond struct {
	Status  int               `yaml:"status"`
	JSON    any               `yaml:"json"`
	Raw     string            `yaml:"raw"`
	Echo    bool              `yaml:"echo"`
	Headers map[string]string `yaml:"headers"`
	DelayMs int               `yaml:"delayMs"`
}

// defaultRoute is the path under which /pip-stub/configure registers the
// answer to every request whose path has no route of its own.
const defaultRoute = "*"

var (
	routes      map[string]*pipRoute
	calls       *callJournal
	counters    map[string]int // legacy per-path response index
	rules       []stubRule
	ruleCounter map[string]int // per-rule respondSequence index
	compiledRe  map[string]*regexp.Regexp
	mu          sync.Mutex
)

func main() {
	port := envOr("PIP_STUB_PORT", "8090")
	handler := newStub(envOr("PIP_STUB_CONFIG", ""))

	addr := "0.0.0.0:" + port
	log.Printf("pip-stub listening on %s with %d path-routes and %d rules", addr, len(routes), len(rules))
	log.Fatal(http.ListenAndServe(addr, handler))
}

// newStub replaces the stub's state with a fresh one, loads the rules from
// configPath when it is not empty, and returns the handler that main serves.
func newStub(configPath string) http.Handler {
	routes = make(map[string]*pipRoute)
	calls = newCallJournal(maxCalls)
	counters = make(map[string]int)
	rules = nil
	ruleCounter = make(map[string]int)
	compiledRe = make(map[string]*regexp.Regexp)

	if configPath != "" {
		loadRuleConfig(configPath)
	}

	loadDefaultRoutes()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /pip-stub/health", handleHealth)
	mux.HandleFunc("/pip-stub/calls", handleCalls)
	mux.HandleFunc("/pip-stub/reset", handleReset)
	mux.HandleFunc("/pip-stub/configure", handleConfigure)
	mux.HandleFunc("/", handlePIP)
	return mux
}

func loadDefaultRoutes() {
	defaults := []pipRoute{
		{Path: "/api/v1/pip/allowed", Responses: []pipResponse{{StatusCode: 200, Body: []string{"C1", "C2", "C3"}}}},
		{Path: "/api/v1/pip/tenantScope", Responses: []pipResponse{{StatusCode: 200, Body: "TENANT-DEFAULT"}}},
	}
	for i := range defaults {
		if _, exists := routes[defaults[i].Path]; !exists {
			routes[defaults[i].Path] = &defaults[i]
		}
	}
}

func loadRuleConfig(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("warning: cannot read PIP_STUB_CONFIG %s: %v", path, err)
		return
	}
	var cfg stubConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		log.Printf("warning: invalid PIP_STUB_CONFIG YAML: %v", err)
		return
	}
	rules = cfg.Rules
	seenNames := make(map[string]bool, len(rules))
	for i := range rules {
		// respondSequence counters key on rule name; duplicate/blank names alias.
		if seenNames[rules[i].Name] {
			log.Printf("warning: duplicate rule name %q — respondSequence counters will alias", rules[i].Name)
		}
		seenNames[rules[i].Name] = true
		if rules[i].Match.PathRegex != "" {
			re, err := regexp.Compile(rules[i].Match.PathRegex)
			if err != nil {
				log.Printf("warning: rule %q has invalid pathRegex %q: %v", rules[i].Name, rules[i].Match.PathRegex, err)
				continue
			}
			compiledRe[rules[i].Match.PathRegex] = re
		}
		log.Printf("loaded rule: %s", rules[i].Name)
	}
}

func handlePIP(w http.ResponseWriter, r *http.Request) {
	bodyBytes, _ := io.ReadAll(r.Body)
	var parsedBody any
	if len(bodyBytes) > 0 {
		_ = json.Unmarshal(bodyBytes, &parsedBody)
	}

	rec := callRecord{
		Path:       r.URL.Path,
		RequestURI: r.RequestURI,
		Method:     r.Method,
		Query:      map[string][]string(r.URL.Query()),
		Headers:    flattenHeaders(r.Header),
		BodyRaw:    string(bodyBytes),
		Body:       parsedBody,
	}

	mu.Lock()
	firstDrop, limit := calls.add(rec), calls.limit
	// unlock releases mu and only then logs the first dropped call, so a slow
	// log sink holds up no other request and the response waits for no lock.
	unlock := func() {
		mu.Unlock()
		if firstDrop {
			log.Printf("call journal reached %d records and dropped its oldest call; it keeps dropping them until /pip-stub/reset", limit)
		}
	}

	// 1. Rule engine (first fully-matching rule wins).
	if resp, ok := matchRule(rec); ok {
		unlock()
		writeRespond(w, resp, rec)
		return
	}

	// 2. Legacy path routes (fallback so existing tests keep working), then
	// the default route.
	key := r.URL.Path
	route, ok := routes[key]
	if !ok || len(route.Responses) == 0 {
		key = defaultRoute
		route, ok = routes[key]
	}
	if !ok || len(route.Responses) == 0 {
		unlock()
		writeJSONError(w, http.StatusNotFound, "no rule or route for "+r.URL.Path)
		return
	}
	if route.Method != "" && route.Method != r.Method {
		unlock()
		w.Header().Set("Allow", route.Method)
		writeJSONError(w, http.StatusMethodNotAllowed, fmt.Sprintf("route %s answers %s, not %s",
			route.Path, route.Method, r.Method))
		return
	}
	idx := counters[key]
	if idx >= len(route.Responses) {
		idx = len(route.Responses) - 1
	}
	counters[key] = idx + 1
	resp := route.Responses[idx]
	unlock()

	status := resp.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	for name, value := range resp.Headers {
		w.Header().Set(name, value)
	}
	w.WriteHeader(status)
	if resp.NoBody {
		return
	}
	if resp.BodyRaw != "" {
		_, _ = fmt.Fprint(w, resp.BodyRaw)
		return
	}
	_ = json.NewEncoder(w).Encode(resp.Body)
}

// matchRule returns the response for the first rule that fully matches, and
// advances the per-rule sequence counter. Caller holds mu.
func matchRule(rec callRecord) (stubRespond, bool) {
	for i := range rules {
		rule := rules[i]
		if !ruleMatches(rule.Match, rec) {
			continue
		}
		if len(rule.RespondSequence) > 0 {
			idx := ruleCounter[rule.Name]
			if idx >= len(rule.RespondSequence) {
				idx = len(rule.RespondSequence) - 1
			}
			ruleCounter[rule.Name] = idx + 1
			return rule.RespondSequence[idx], true
		}
		if rule.Respond != nil {
			return *rule.Respond, true
		}
		// A matching rule with no response is a 200 empty body.
		return stubRespond{Status: http.StatusOK}, true
	}
	return stubRespond{}, false
}

func ruleMatches(m stubMatch, rec callRecord) bool {
	if m.Method != "" && !strings.EqualFold(m.Method, rec.Method) {
		return false
	}
	if m.Path != "" && m.Path != rec.Path {
		return false
	}
	if m.PathRegex != "" {
		re, ok := compiledRe[m.PathRegex]
		if !ok || !re.MatchString(rec.Path) {
			return false
		}
	}
	for k, want := range m.Query {
		got, present := rec.Query[k]
		if !present || len(got) == 0 {
			return false
		}
		if want != "*" && got[0] != want {
			return false
		}
	}
	for k, want := range m.Headers {
		got, present := rec.Headers[strings.ToLower(k)]
		if !present {
			return false
		}
		if want != "*" && got != want {
			return false
		}
	}
	for _, pred := range m.Body {
		got, ok := jsonPathGet(rec.Body, pred.JsonPath)
		if !ok || !valuesEqual(got, pred.Equals) {
			return false
		}
	}
	return true
}

func writeRespond(w http.ResponseWriter, resp stubRespond, rec callRecord) {
	if resp.DelayMs > 0 {
		time.Sleep(time.Duration(resp.DelayMs) * time.Millisecond)
	}
	for k, v := range resp.Headers {
		w.Header().Set(k, v)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)

	switch {
	case resp.Echo:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"method":  rec.Method,
			"path":    rec.Path,
			"query":   rec.Query,
			"headers": rec.Headers,
			"body":    rec.Body,
		})
	case resp.Raw != "":
		_, _ = fmt.Fprint(w, resp.Raw)
	default:
		_ = json.NewEncoder(w).Encode(resp.JSON)
	}
}

// ── Control surface ──────────────────────────────────────────────

// handleHealth answers 200 for the readiness probe and does not read the call
// journal. The probe runs every two seconds, and reading /pip-stub/calls
// instead would encode the whole journal each time.
func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func handleCalls(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	snapshot := calls.snapshot()
	dropped := calls.dropped
	mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(callsDroppedHeader, strconv.Itoa(dropped))
	_ = json.NewEncoder(w).Encode(snapshot)
}

func handleReset(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	calls = newCallJournal(calls.limit)
	counters = make(map[string]int)
	ruleCounter = make(map[string]int)
	mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprint(w, `{"status":"reset"}`)
}

func handleConfigure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var cfg []pipRoute
	// A number in a route body is kept as its text and answered with the same
	// digits; as a float64, 1e400 would be refused and 9007199254740993 rounded.
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A JSON object may name one header twice in different case, and setting
	// both would leave the response to map iteration order.
	for _, route := range cfg {
		for _, resp := range route.Responses {
			if name := repeatedHeader(resp.Headers); name != "" {
				writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("route %s sets header %s more than once", route.Path, name))
				return
			}
		}
	}
	mu.Lock()
	for i := range cfg {
		cfg[i].Method = strings.ToUpper(cfg[i].Method)
		routes[cfg[i].Path] = &cfg[i]
	}
	mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"status":"configured","routes":%d}`, len(cfg))
}

// ── Helpers ──────────────────────────────────────────────────────────────────

// writeJSONError answers status with {"error": message}, JSON-encoded, so a
// path or a decoder message that holds a quote stays inside the string.
func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// repeatedHeader returns the canonical name of a header that headers names
// more than once, ignoring case, or "" when every name is distinct.
func repeatedHeader(headers map[string]string) string {
	seen := make(map[string]bool, len(headers))
	for name := range headers {
		canonical := http.CanonicalHeaderKey(name)
		if seen[canonical] {
			return canonical
		}
		seen[canonical] = true
	}
	return ""
}

// flattenHeaders lowercases header names (case-insensitive matching) and joins
// multi-value headers with ", " — the last-value-wins convention is avoided so
// tests can see everything sent.
func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	return out
}

// jsonPathGet is a minimal dot/index walker ($.a.b, $.a[0].b) over parsed JSON
// — enough for rule body predicates. Returns (value, true) on a resolved path.
func jsonPathGet(root any, path string) (any, bool) {
	if path == "" || path == "$" {
		return root, true
	}
	p := strings.TrimPrefix(path, "$")
	p = strings.TrimPrefix(p, ".")
	cur := root
	for _, seg := range splitPath(p) {
		if idx, isIdx := parseIndex(seg); isIdx {
			arr, ok := cur.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return nil, false
			}
			cur = arr[idx]
			continue
		}
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = obj[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// splitPath splits `a.b[0].c` into ["a","b","[0]","c"].
func splitPath(p string) []string {
	var out []string
	for _, dotSeg := range strings.Split(p, ".") {
		if dotSeg == "" {
			continue
		}
		for {
			open := strings.IndexByte(dotSeg, '[')
			if open < 0 {
				if dotSeg != "" {
					out = append(out, dotSeg)
				}
				break
			}
			if open > 0 {
				out = append(out, dotSeg[:open])
			}
			close := strings.IndexByte(dotSeg, ']')
			if close < 0 {
				break
			}
			out = append(out, dotSeg[open:close+1])
			dotSeg = dotSeg[close+1:]
		}
	}
	return out
}

func parseIndex(seg string) (int, bool) {
	if len(seg) >= 2 && seg[0] == '[' && seg[len(seg)-1] == ']' {
		n, err := strconv.Atoi(seg[1 : len(seg)-1])
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// valuesEqual compares a parsed-JSON value against a YAML `equals` value.
// Two numbers are equal by value, whatever their Go types (JSON numbers are
// float64, YAML ints are int); objects and lists are equal member by member;
// any other two values are equal only where they have one type and one value,
// so the string "true" matches no boolean and the string "1" no number.
func valuesEqual(got, want any) bool {
	gf, gNum := toFloat(got)
	wf, wNum := toFloat(want)
	if gNum || wNum {
		return gNum && wNum && gf == wf
	}
	switch g := got.(type) {
	case map[string]any:
		w, ok := want.(map[string]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for k, gv := range g {
			if wv, ok := w[k]; !ok || !valuesEqual(gv, wv) {
				return false
			}
		}
		return true
	case []any:
		w, ok := want.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range g {
			if !valuesEqual(g[i], w[i]) {
				return false
			}
		}
		return true
	case string, bool, nil:
		return got == want
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		// yaml.v3 decodes an integer above math.MaxInt64 as uint64
		return float64(n), true
	}
	return 0, false
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
