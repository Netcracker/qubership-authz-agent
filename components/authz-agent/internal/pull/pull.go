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

// Package pull keeps the policies in step with their source, the v3
// configuration API of the policy source, fetched every interval: the
// per-tenant snapshots of [Config.Snapshots], built from the documents as
// sent. [Puller.Status] reports the first successful load, which readiness
// waits for.
package pull

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"authz-agent/components/authz-agent/internal/urltext"
	"authz-agent/internal/httpclient"
)

// Defaults of Config.
const (
	DefaultInterval = 30 * time.Second
	// DefaultHTTPTimeout bounds one fetch of the policy source, from the
	// connection attempt to the end of the response body.
	//
	// The Limits section of components/authz-agent/README.md lists this limit.
	DefaultHTTPTimeout = 30 * time.Second
	// defaultTokenWait bounds how long the first pull waits for the m2m
	// token.
	defaultTokenWait = 15 * time.Second
)

// Config selects the source. A zero Interval or an empty SourceURL
// disables the pull; the status then reports the policies as loaded, so
// that readiness does not wait for a load that never comes.
type Config struct {
	// SourceURL is the base URL of the policy source, whose
	// /access/v3/config/policySets and /access/v3/config/pips are fetched.
	SourceURL string
	// Interval is the pull period.
	Interval time.Duration
	// HTTPTimeout bounds one fetch from the source.
	HTTPTimeout time.Duration
	// Snapshots receives the fetched documents as the source sent them; nil
	// sends them nowhere.
	Snapshots SnapshotLoader
}

// SnapshotLoader builds the per-tenant policies from the documents of
// /access/v3/config/policySets and /access/v3/config/pips. An error means
// the documents could not be read at all, and nothing was published, unless
// it wraps a [PartialLoad].
type SnapshotLoader interface {
	LoadSnapshots(ctx context.Context, policySets, pips []byte) error
}

// PartialLoad is implemented by an error of [SnapshotLoader.LoadSnapshots]
// that reports a load which published the documents for some tenants and
// rejected the others. Rejected names the rejected tenants. Unserved names
// those of them that have no snapshot at all and deny every request; a
// rejected tenant that keeps its previous snapshot is not among them.
type PartialLoad interface {
	Rejected() []string
	Unserved() []string
}

// Tokens supplies the bearer token the source is fetched with; nil fetches
// without one. When Bearer returns an error, such as for a token that has
// expired, the pull sends no request and fails with that error.
type Tokens interface {
	Bearer() (string, error)
	Ready() <-chan struct{}
}

// Logger receives the diagnostics.
type Logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// Status reports the pull. PoliciesLoaded is set by the first load after
// which every tenant the documents name has a snapshot, and never cleared:
// a later load that rejects a tenant, or a source that becomes unreachable,
// leaves the snapshots already published, which are better than none.
// Until it is set, Waiting names the tenants of the last load that have no
// snapshot. Reason explains a PoliciesLoaded set without a load because the
// pull is disabled.
type Status struct {
	PoliciesLoaded bool     `json:"policiesLoaded"`
	FirstSuccessAt string   `json:"firstSuccessAt,omitempty"`
	LastSuccessAt  string   `json:"lastSuccessAt,omitempty"`
	Waiting        []string `json:"waiting,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// Puller loads the documents into the snapshots.
type Puller struct {
	cfg Config
	// shownURL is cfg.SourceURL as [urltext.Shown] shows it, for log lines
	// and errors.
	shownURL string
	tokens   Tokens
	log      Logger
	client   *httpclient.Client
	// tokenWait is [defaultTokenWait] outside tests.
	tokenWait time.Duration
	// maxBody is [maxSourceBody] outside tests.
	maxBody int64
	// failure is the run of failed pulls that [Puller.pull] reports; only
	// the goroutine of [Puller.Run] touches it.
	failure failureRun

	// loadMu serializes the loads and, in PullNow, the record of each
	// outcome, so a load that fetched the documents before a change at the
	// source cannot store them, or its outcome, after a load that fetched
	// them after it.
	loadMu sync.Mutex
	// beforeRecord, when set, runs in PullNow between the load and the
	// record of its outcome; a test sets it.
	beforeRecord func()

	mu           sync.Mutex
	status       Status
	firstSuccess time.Time
	// partial is the number of rejected tenants and the unserved tenants of
	// the last pull that loaded, the zero value when that pull published
	// every tenant. A failed pull leaves it unchanged.
	partial partialState
}

// New returns a puller for cfg; an HTTPTimeout that is zero or negative
// and a negative Interval take the defaults.
func New(cfg Config, tokens Tokens, logger Logger) *Puller {
	if cfg.Interval < 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = DefaultHTTPTimeout
	}
	return &Puller{
		cfg:       cfg,
		shownURL:  urltext.Text(cfg.SourceURL),
		tokens:    tokens,
		log:       logger,
		client:    httpclient.New(cfg.HTTPTimeout, nil, nil),
		tokenWait: defaultTokenWait,
		maxBody:   maxSourceBody,
	}
}

// Status is the state of the pull.
func (p *Puller) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status
}

// Run loads the documents from the source every interval until ctx ends,
// starting with an immediate load. A failed load keeps the previous
// snapshots and is retried on the next tick.
func (p *Puller) Run(ctx context.Context) {
	if strings.TrimSpace(p.cfg.SourceURL) == "" {
		p.log.Infof("policies: pull disabled, no source URL")
		p.disabled("pull disabled: source URL empty")
		return
	}
	if p.cfg.Interval == 0 {
		p.log.Infof("policies: pull disabled, interval is 0")
		p.disabled("pull disabled: interval is 0")
		return
	}
	p.log.Infof("policies: pulling from %s every %s", p.shownURL, p.cfg.Interval)
	p.waitForToken(ctx)
	p.pull(ctx)
	ticker := time.NewTicker(p.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.pull(ctx)
		}
	}
}

// failureRun is a run of consecutive failed pulls.
type failureRun struct {
	// count is the number of failed pulls in the run, 0 when the last pull
	// loaded.
	count int
	// since is the time of the first failed pull of the run.
	since time.Time
	// key is the [failureKey] of the last failed pull.
	key string
}

// keyedError is an error of a fetch with the key of its cause: the document,
// the class of the cause, and, for an answer, its status and the origin that
// answered, without the text the source sent or the path and query it
// redirected to, such as a request id in an error body, which differ between
// two failures of one outage. An error of a pull that carries no key, such
// as one of the load, is keyed as [failureKey] says.
type keyedError struct {
	key string
	err error
}

func (e *keyedError) Error() string { return e.err.Error() }
func (e *keyedError) Unwrap() error { return e.err }

// keyed returns err with key.
func keyed(key string, err error) error { return &keyedError{key: key, err: err} }

// failureKey is the key of the cause of err: the key a [keyedError] in it
// carries, or, for any other error, its text, with the message of a JSON
// syntax error replaced by one constant.
func failureKey(err error) string {
	if ke, ok := errors.AsType[*keyedError](err); ok {
		return ke.key
	}
	text := err.Error()
	// a syntax error quotes the byte it met, which differs between two
	// exports broken the same way
	if se, ok := errors.AsType[*json.SyntaxError](err); ok {
		text = strings.Replace(text, se.Error(), "JSON syntax error", 1)
	}
	return text
}

// origin is the scheme and the host of u, lowercased, with the port the
// scheme implies made explicit, so that two spellings of one origin give
// one key.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// transportClass names the class of err, an error of a request that got no
// answer: a DNS failure (a name not found, a lookup that timed out, or
// another), a timeout, an errno such as ECONNREFUSED, a refused certificate,
// a refused redirect with its reason, or the type of the innermost error.
func transportClass(err error) string {
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		switch {
		case dns.IsNotFound:
			return "dns not found"
		case dns.IsTimeout:
			return "dns timeout"
		}
		return "dns"
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return "timeout"
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return "errno " + errno.Error()
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return "certificate"
	}
	if re, ok := errors.AsType[*httpclient.RedirectError](err); ok {
		return "redirect " + re.Why
	}
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return fmt.Sprintf("%T", err)
}

// pull runs PullNow and reports its outcome as a change of state: a warning
// when pulls start failing, a warning with the number of failed pulls and
// how long they have lasted when a pull fails with another cause than the
// previous one, a debug line for a pull that fails with the cause of the
// previous one, and an info line, with the number of failed pulls and how
// long they lasted, for the first pull that fetches and loads the documents
// after them. Two failures have one cause when [failureKey] gives them one key.
// What the load did to each tenant is reported by [Puller.PullNow].
func (p *Puller) pull(ctx context.Context) {
	err := p.PullNow(ctx)
	run := &p.failure
	if err == nil {
		if run.count > 0 {
			pulls := "pulls"
			if run.count == 1 {
				pulls = "pull"
			}
			p.log.Infof("policies: pulled from %s again after %d failed %s over %s",
				p.shownURL, run.count, pulls, time.Since(run.since).Round(time.Millisecond))
		}
		*run = failureRun{}
		return
	}
	if run.count == 0 {
		run.since = time.Now()
	}
	run.count++
	key := failureKey(err)
	if run.count > 1 && key == run.key {
		p.log.Debugf("policies: pull failed again, %d failed pulls in a row, keeping the previous snapshots: %v",
			run.count, err)
		return
	}
	run.key = key
	if run.count == 1 {
		p.log.Warnf("policies: pull failed, keeping the previous snapshots: %v", err)
		return
	}
	p.log.Warnf("policies: pull failed with another cause, %d failed pulls over %s, keeping the previous snapshots: %v",
		run.count, time.Since(run.since).Round(time.Millisecond), err)
}

// partialState is what [Puller.PullNow] reports of a partial load.
type partialState struct {
	rejected int
	unserved string
}

// PullNow loads the snapshots once, as a tick of [Puller.Run] does, and
// returns once they are loaded or the load has failed. The policies it
// loads were fetched after the call: a load already in progress finishes
// first, and records its outcome before this load starts, so concurrent
// calls record their outcomes in the order of their loads. A failed load
// keeps the previous snapshots and is returned. A partial load published
// the tenants it did not reject, and PullNow returns nil for it. PullNow
// warns of the number of rejected tenants and of the unserved ones when
// either differs from the previous pull's, and logs at info the first pull
// after a partial one that rejects no tenant. A partial load that leaves a
// tenant without a snapshot sets no [Status.PoliciesLoaded] unless an
// earlier load did. It loads whatever the pull interval, even 0; with no
// source URL it returns an error and loads nothing.
func (p *Puller) PullNow(ctx context.Context) error {
	if strings.TrimSpace(p.cfg.SourceURL) == "" {
		return errors.New("pull disabled: source URL empty")
	}
	p.loadMu.Lock()
	defer p.loadMu.Unlock()
	err := p.pullOnce(ctx)
	if p.beforeRecord != nil {
		p.beforeRecord()
	}
	var partial PartialLoad
	if err != nil && !errors.As(err, &partial) {
		return err
	}
	var now partialState
	var unserved []string
	if err != nil {
		unserved = partial.Unserved()
		now = partialState{rejected: len(partial.Rejected()), unserved: strings.Join(unserved, ", ")}
	}
	p.mu.Lock()
	previous := p.partial
	p.partial = now
	waiting := !p.status.PoliciesLoaded && len(unserved) > 0
	if waiting {
		p.status.Waiting = unserved
	}
	p.mu.Unlock()
	switch {
	case now == previous:
	case waiting:
		p.log.Warnf("policies: pulled from %s; tenants rejected: %d; the service is not ready until these tenants have a snapshot: %s",
			p.shownURL, now.rejected, now.unserved)
	case now.unserved != "":
		p.log.Warnf("policies: pulled from %s; tenants rejected: %d; these tenants have no snapshot and deny every request: %s",
			p.shownURL, now.rejected, now.unserved)
	case now.rejected > 0:
		p.log.Warnf("policies: pulled from %s; tenants rejected: %d, each keeps its previous snapshot",
			p.shownURL, now.rejected)
	default:
		p.log.Infof("policies: pulled from %s, and every tenant is updated", p.shownURL)
	}
	if !waiting {
		p.loaded()
	}
	return nil
}

// waitForToken gives the token source a bounded time to obtain the first
// token before the first pull.
func (p *Puller) waitForToken(ctx context.Context) {
	if p.tokens == nil {
		return
	}
	select {
	case <-p.tokens.Ready():
	case <-ctx.Done():
	case <-time.After(p.tokenWait):
		p.log.Warnf("policies: no m2m token after %s; each pull fails until the token source publishes one", p.tokenWait)
	}
}

// PullOnce fetches the policy sets and the PIPs from the source and loads
// them into the snapshots. It returns the error of
// [SnapshotLoader.LoadSnapshots] wrapped, a [PartialLoad] included. Loads
// run one at a time: a call waits for the load in progress to finish.
//
// The load is reported at info until [Puller.PullNow], which every tick of
// [Puller.Run] calls, has recorded a first success, and at debug from then
// on, so a caller that drives PullOnce itself reports every load at info.
func (p *Puller) PullOnce(ctx context.Context) error {
	p.loadMu.Lock()
	defer p.loadMu.Unlock()
	return p.pullOnce(ctx)
}

// pullOnce is [Puller.PullOnce] for a caller that holds loadMu.
func (p *Puller) pullOnce(ctx context.Context) error {
	token := ""
	if p.tokens != nil {
		var err error
		if token, err = p.tokens.Bearer(); err != nil {
			return fmt.Errorf("fetch policySets: no token to present: %w", err)
		}
	}
	policySets, err := p.fetch(ctx, "/access/v3/config/policySets", token)
	if err != nil {
		return fmt.Errorf("fetch policySets: %w", err)
	}
	pipsRaw, err := p.fetch(ctx, "/access/v3/config/pips", token)
	if err != nil {
		return fmt.Errorf("fetch pips: %w", err)
	}
	if p.cfg.Snapshots != nil {
		if err := p.cfg.Snapshots.LoadSnapshots(ctx, policySets, pipsRaw); err != nil {
			return fmt.Errorf("load snapshots: %w", err)
		}
	}
	p.mu.Lock()
	first := p.firstSuccess.IsZero()
	p.mu.Unlock()
	// Every tick loads the source again, changed or not, so after the first
	// load this line only repeats itself: 2880 identical lines a day at the
	// default 30-second interval.
	report := p.log.Debugf
	if first {
		report = p.log.Infof
	}
	report("policies: updated from %s", p.shownURL)
	return nil
}

// maxErrorBody is the most bytes of the body of an answer other than 2xx
// that an error of [Puller.fetch] quotes.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxErrorBody = 256

// maxSourceBody is the largest body of a 2xx answer of the policy source
// that [Puller.fetch] reads, 32 MiB (33554432 bytes); a longer body fails
// the fetch. It bounds the memory one pull holds for one document.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxSourceBody = 32 << 20

// fetch gets path under the source URL, following the redirects
// [httpclient.Check] admits. Its errors name the URL of the request that
// failed or answered, a redirect target included. A redirect it does not
// follow fails with an error that wraps the [*httpclient.RedirectError],
// which names the URL that redirected, and adds AUTHZ_PAP_CLIENT_SOURCE_URL
// as the setting to change. A 2xx body longer than [maxSourceBody] fails
// the fetch.
func (p *Puller) fetch(ctx context.Context, path, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.SourceURL+path, nil)
	if err != nil {
		// the error quotes the URL, password included
		return nil, fmt.Errorf("get %s from the source: the source URL does not parse", path)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")
	resp, at, err := httpclient.Do(p.client, req)
	if _, ok := errors.AsType[*httpclient.RedirectError](err); ok {
		return nil, keyed(path+" transport "+transportClass(err),
			fmt.Errorf("%w; set AUTHZ_PAP_CLIENT_SOURCE_URL to a base url whose routes answer without a redirect", urltext.ErrorAt(err, at)))
	}
	if err != nil {
		return nil, keyed(path+" transport "+transportClass(err), urltext.ErrorAt(err, at))
	}
	defer func() { _ = resp.Body.Close() }()
	shown := urltext.AtText(at)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// the body goes into a log line on every failed pull, so it is cut
		// and quoted: a newline in it cannot start a line of its own
		head, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
		more := ""
		if len(head) > maxErrorBody {
			head, more = head[:maxErrorBody], " and more"
		}
		return nil, keyed(fmt.Sprintf("%s status %d %s", path, resp.StatusCode, origin(at.URL)),
			fmt.Errorf("%s: HTTP %d: %q%s", shown, resp.StatusCode, bytes.TrimSpace(head), more))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, p.maxBody+1))
	if err != nil {
		return nil, keyed(path+" read "+transportClass(err), fmt.Errorf("read response from %s: %w", shown, urltext.CauseAt(err, at)))
	}
	if int64(len(raw)) > p.maxBody {
		return nil, keyed(path+" too big",
			fmt.Errorf("%s: the response body exceeds %d bytes, the limit of one policy source response, which "+
				"bounds the memory a pull holds for one document; no setting raises it, so report to the maintainers "+
				"of the agent that the %s of every tenant together exceed it", shown, p.maxBody,
				path[strings.LastIndex(path, "/")+1:]))
	}
	return raw, nil
}

func (p *Puller) loaded() {
	now := time.Now().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.firstSuccess.IsZero() {
		p.firstSuccess = now
	}
	p.status = Status{
		PoliciesLoaded: true,
		FirstSuccessAt: p.firstSuccess.Format(time.RFC3339),
		LastSuccessAt:  now.Format(time.RFC3339),
	}
}

func (p *Puller) disabled(reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status = Status{PoliciesLoaded: true, Reason: reason}
}
