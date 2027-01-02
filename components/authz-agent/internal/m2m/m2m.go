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

// Package m2m keeps the agent's own bearer token current: the token the
// policy pull presents to the policy source and the PIP calls present, both
// through [Source.Bearer]. A [Source] either obtains the token from the
// identity provider with client credentials and refreshes it before it
// expires, or reads it from a file another party keeps current, such as a
// projected service account token.
package m2m

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"authz-agent/components/authz-agent/internal/urltext"
	"authz-agent/internal/httpclient"
)

// Defaults of Config.
const (
	DefaultClientIDFile     = "/etc/secret/username"
	DefaultClientSecretFile = "/etc/secret/password"
	// DefaultTokenFile is where the platform's charts mount the projected
	// token of the netcracker audience, one directory per audience under
	// /var/run/secrets/tokens.
	DefaultTokenFile     = "/var/run/secrets/tokens/netcracker/token"
	DefaultRenewBefore   = 60 * time.Second
	DefaultWatchInterval = 15 * time.Second

	initialBackoff = 2 * time.Second
	maxBackoff     = 5 * time.Minute
)

// Origin is where a [Source] takes its token from.
type Origin int

const (
	// FromClientCredentials obtains the token from the token endpoint with the
	// client id and the client secret.
	FromClientCredentials Origin = iota
	// FromFile reads the token from a file that another party keeps current.
	FromFile
)

// Config configures a [Source], and Origin chooses its token.
// FromClientCredentials posts the client id and the client secret to TokenURL,
// reading both from their files at every fetch, and renews the token
// RenewBefore its expiry, and at least a tenth of its lifetime before it, so
// that a fetch shorter than that tenth replaces the token before it expires
// whatever RenewBefore is. A slower fetch, or a retry after a failed one, can
// still outlast the token, and Bearer then fails until a token arrives.
// FromFile reads TokenFile every WatchInterval, the default interval where
// WatchInterval is zero or negative, and sends StartToken until a read of
// TokenFile succeeds.
type Config struct {
	Origin Origin

	TokenURL         string
	ClientIDFile     string
	ClientSecretFile string
	RenewBefore      time.Duration

	TokenFile     string
	WatchInterval time.Duration
	// StartToken is the content that the read of TokenFile at the start
	// returned, "" where there was none (ADR-0096 R22).
	StartToken string
}

// Logger receives the diagnostics.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// Errors of [Source.Bearer].
var (
	ErrNoToken      = errors.New("m2m token: no token yet")
	ErrTokenExpired = errors.New("m2m token: expired")
)

// Source holds the current token. Bearer is safe to call from any
// goroutine while Run refreshes it.
type Source struct {
	cfg    Config
	log    Logger
	client *http.Client
	now    func() time.Time

	mu    sync.RWMutex
	token string
	// expires is when token stops being valid, zero when that is unknown:
	// a token from the file that is not a JWT with an exp claim.
	expires time.Time
	hash    string
	ready   chan struct{}
	once    sync.Once
}

// New returns a source for cfg, with the defaults in place of the empty
// files, a negative RenewBefore, and a WatchInterval that is zero or
// negative; Run has to be started for it to hold a token.
func New(cfg Config, log Logger) *Source {
	if cfg.ClientIDFile == "" {
		cfg.ClientIDFile = DefaultClientIDFile
	}
	if cfg.ClientSecretFile == "" {
		cfg.ClientSecretFile = DefaultClientSecretFile
	}
	if cfg.RenewBefore < 0 {
		cfg.RenewBefore = DefaultRenewBefore
	}
	if cfg.TokenFile == "" {
		cfg.TokenFile = DefaultTokenFile
	}
	if cfg.WatchInterval <= 0 {
		cfg.WatchInterval = DefaultWatchInterval
	}
	return &Source{
		cfg:    cfg,
		log:    log,
		client: &http.Client{Timeout: 30 * time.Second},
		now:    time.Now,
		ready:  make(chan struct{}),
	}
}

// redirectError is the refusal of an answer with a 3xx status. location is its
// Location header, "" for none.
type redirectError struct {
	status   int
	location string
}

func (e *redirectError) Error() string {
	return fmt.Sprintf("HTTP %d: redirects are not followed", e.status)
}

// refuseRedirects fails a request that gets a 3xx answer with a
// [redirectError]. A CheckRedirect comes too late for that: [http.Client]
// parses the Location first, and its error quotes one that does not parse.
type refuseRedirects struct{ next http.RoundTripper }

func (t refuseRedirects) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	if err != nil || resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return resp, err
	}
	_ = resp.Body.Close()
	return nil, &redirectError{status: resp.StatusCode, location: resp.Header.Get("Location")}
}

// Bearer returns the token a call presents. It returns [ErrNoToken] before
// the first token arrived, and [ErrTokenExpired] once the current token is
// past its expiry: the expires_in of the grant or, without it and for a token
// from the file, the token's exp claim. A refresh that fails keeps the
// current token until then.
func (s *Source) Bearer() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	switch {
	case s.token == "":
		return "", ErrNoToken
	case !s.expires.IsZero() && !s.now().Before(s.expires):
		return "", fmt.Errorf("%w at %s", ErrTokenExpired, s.expires.UTC().Format(time.RFC3339))
	}
	return s.token, nil
}

// Ready is closed once the first token has been published.
func (s *Source) Ready() <-chan struct{} { return s.ready }

// Run keeps the token current until ctx ends.
func (s *Source) Run(ctx context.Context) {
	if s.cfg.Origin == FromFile {
		s.log.Infof("m2m token: reading %s every %s", s.cfg.TokenFile, s.cfg.WatchInterval)
		s.runFile(ctx)
		return
	}
	s.log.Infof("m2m token: client credentials from %s, refreshed %s or a tenth of its lifetime before expiry, whichever is earlier",
		urltext.Text(s.cfg.TokenURL), s.cfg.RenewBefore)
	s.runClientCredentials(ctx)
}

// runClientCredentials fetches a token, publishes it, and sleeps until the
// renewal is due, as [renewal] computes it. A failed fetch is retried
// with a backoff that doubles up to five minutes.
func (s *Source) runClientCredentials(ctx context.Context) {
	backoff := initialBackoff
	for {
		var sleep time.Duration
		lifetime, err := s.fetchAndPublish(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.log.Warnf("m2m token: fetch failed: %v; retrying in %s", err, backoff)
			sleep, backoff = backoff, min(backoff*2, maxBackoff)
		} else {
			sleep = renewal(lifetime, s.cfg.RenewBefore)
			backoff = initialBackoff
			s.log.Infof("m2m token: refreshed; next refresh in %s", sleep)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(sleep):
		}
	}
}

// renewal is the wait before the next fetch for a token that lives
// lifetime: renewBefore or a tenth of the lifetime before the expiry,
// whichever is earlier, but never sooner than half the lifetime or than one
// second. The tenth leaves the fetch time to complete, which
// Bearer needs, as it refuses an expired token.
func renewal(lifetime, renewBefore time.Duration) time.Duration {
	sleep := lifetime - max(renewBefore, lifetime/10)
	if half := lifetime / 2; sleep < half {
		sleep = half
	}
	if sleep < time.Second {
		sleep = time.Second
	}
	return sleep
}

func (s *Source) fetchAndPublish(ctx context.Context) (time.Duration, error) {
	clientID, err := readRegularFile(s.cfg.ClientIDFile)
	if err != nil {
		return 0, fmt.Errorf("read client id from %s: %w", s.cfg.ClientIDFile, err)
	}
	clientSecret, err := readRegularFile(s.cfg.ClientSecretFile)
	if err != nil {
		return 0, fmt.Errorf("read client secret from %s: %w", s.cfg.ClientSecretFile, err)
	}
	token, lifetime, err := fetchToken(ctx, s.client, s.cfg.TokenURL, clientID, clientSecret)
	if err != nil {
		return 0, err
	}
	s.publish(token, s.now().Add(lifetime))
	return lifetime, nil
}

// runFile reads the token file at once and then every WatchInterval until
// ctx ends, and publishes the content of a read that succeeded where it
// differs from the token published last. StartToken counts as the
// content of a read that succeeded before Run (ADR-0096 R22). A read that
// fails leaves that content as it is. Its warning is logged where the read
// before it succeeded or failed for another reason, so a file that stays
// unusable is reported once.
func (s *Source) runFile(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.WatchInterval)
	defer ticker.Stop()
	current := s.cfg.StartToken // the content of the last read that succeeded
	failure := ""               // why the previous read failed, "" where it succeeded
	readInRun := false          // whether a read in Run has succeeded
	for {
		recovered := false
		token, err := readRegularFile(s.cfg.TokenFile)
		if err != nil {
			if err.Error() != failure {
				s.log.Warnf("m2m token: cannot use %s: %v; the token stays as last read, and the file is read again every %s",
					s.cfg.TokenFile, err, s.cfg.WatchInterval)
			}
			failure = err.Error()
		} else {
			current, recovered, failure, readInRun = token, failure != "", "", true
		}
		if current != "" {
			s.publishFileToken(current, recovered, readInRun)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// publishFileToken publishes token, read from the token file, where it
// differs from the token published last. recovered reports that the read
// before this one failed. Where it is true and the token is unchanged,
// publishFileToken logs that the file can be used again.
// readInRun reports that a read in Run found token, where false means that
// token is StartToken, read before Run.
func (s *Source) publishFileToken(token string, recovered, readInRun bool) {
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	s.mu.RLock()
	unchanged := hash == s.hash
	s.mu.RUnlock()
	if unchanged {
		if recovered {
			s.log.Infof("m2m token: %s can be used again, and its token is unchanged", s.cfg.TokenFile)
		}
		return
	}
	// a token that is not a JWT with exp, such as an opaque one, does not expire here
	expires, _ := jwtExpiry(token)
	s.publish(token, expires)
	s.mu.Lock()
	s.hash = hash
	s.mu.Unlock()
	if readInRun {
		s.log.Infof("m2m token: updated from %s", s.cfg.TokenFile)
	} else {
		s.log.Infof("m2m token: sending the token read from %s at the start", s.cfg.TokenFile)
	}
}

// publish makes token the current token, valid until expires, or with no
// known expiry when expires is zero.
func (s *Source) publish(token string, expires time.Time) {
	s.mu.Lock()
	s.token, s.expires = token, expires
	s.mu.Unlock()
	s.once.Do(func() { close(s.ready) })
}

// fetchToken posts a client_credentials grant and returns the access token
// with its lifetime: expires_in when the response carries it, otherwise
// the time left until the token's exp claim. A redirect is an error, and no
// request goes to its Location. The errors show tokenURL as
// [urltext.Text] does. Where that is [urltext.Hidden], they quote neither the
// url of a redirect nor the body of an answer, since a server can repeat the
// password in them, and name a transport failure by its kind alone.
func fetchToken(ctx context.Context, client *http.Client, tokenURL, clientID, clientSecret string) (string, time.Duration, error) {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, urltext.Error(err)
	}
	at := httpclient.At{URL: req.URL}
	hidden := urltext.AtText(at) == urltext.Hidden
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// net/http sends the POST body, which holds the client secret, to the
	// Location of a 307 or 308 on any host, and follows 301, 302, and 303 as
	// GET.
	reqClient := *client
	if reqClient.Transport == nil {
		reqClient.Transport = http.DefaultTransport
	}
	reqClient.Transport = refuseRedirects{next: reqClient.Transport}
	resp, err := reqClient.Do(req)
	redirect := (*redirectError)(nil)
	switch {
	case errors.As(err, &redirect):
		target := "without a Location"
		if redirect.location != "" {
			target = "to " + locationText(redirect.location, hidden)
		}
		return "", 0, fmt.Errorf("POST %s: HTTP %d %s: redirects are not followed, so set "+
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to the address that answers", urltext.AtText(at), redirect.status, target)
	case err != nil && hidden:
		return "", 0, urltext.ErrorAt(err, at)
	case err != nil:
		return "", 0, urltext.Error(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", 0, fmt.Errorf("read response: %w", urltext.CauseAt(err, at))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if hidden {
			return "", 0, fmt.Errorf("HTTP %d with a body left out, since it can repeat the URL of the token endpoint, "+
				"which may hold a password", resp.StatusCode)
		}
		return "", 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var tr struct {
		AccessToken string  `json:"access_token"`
		ExpiresIn   float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", 0, fmt.Errorf("parse token response: %w", err)
	}
	if tr.AccessToken == "" {
		return "", 0, errors.New("empty access_token in response")
	}
	if tr.ExpiresIn > 0 {
		return tr.AccessToken, time.Duration(tr.ExpiresIn * float64(time.Second)), nil
	}
	exp, err := jwtExpiry(tr.AccessToken)
	if err != nil {
		return "", 0, fmt.Errorf("expires_in absent and JWT exp unreadable: %w", err)
	}
	lifetime := time.Until(exp)
	if lifetime < 0 {
		return "", 0, fmt.Errorf("JWT exp is in the past: %v", exp)
	}
	return tr.AccessToken, lifetime, nil
}

// maxLocationRunes limits a redirect Location header in a warning so a long
// response header cannot bloat the log while still showing ordinary token URLs
// whole. The Limits section of components/authz-agent/README.md lists this limit.
const maxLocationRunes = 200

// locationText returns the Location loc of a refused redirect as an error may
// show it: quoted and cut to [maxLocationRunes], as [urltext.Text] shows it.
// It is [urltext.Hidden] where the URL of the token endpoint is, since the
// server can repeat the password in it.
func locationText(loc string, hidden bool) string {
	text := urltext.Text(loc)
	if hidden || text == urltext.Hidden {
		return urltext.Hidden
	}
	return quoted(text, maxLocationRunes)
}

// quoted quotes s, cut to its first limit runes with "..." after the cut.
func quoted(s string, limit int) string {
	n := 0
	for i := range s {
		if n == limit {
			return strconv.Quote(s[:i]) + "..."
		}
		n++
	}
	return strconv.Quote(s)
}

// jwtExpiry reads the exp claim of a token without verifying it; the token
// was just issued by the provider the service trusts.
func jwtExpiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return time.Time{}, errors.New("not a JWT: too few parts")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return time.Time{}, fmt.Errorf("parse JWT claims: %w", err)
	}
	if claims.Exp == 0 {
		return time.Time{}, errors.New("exp claim absent or zero")
	}
	return time.Unix(int64(claims.Exp), 0), nil
}

var (
	errEmpty      = errors.New("empty or only white space")
	errNotRegular = errors.New("not a regular file")
)

// ReadFile returns the content of the file at path without the white space
// around it, as the agent's token file and the client credentials files have
// to be read at the start (ADR-0096 R20). It refuses what Source refuses at
// every later read: a path that is not a regular file once symbolic links are
// followed, a file it cannot read, and a content that is empty or only white
// space. The reason it returns names no path.
func ReadFile(path string) (string, error) {
	return readRegularFile(path)
}

// Present reports whether path names a file system object of any kind once
// symbolic links are followed. It returns false and nil where the path, or
// the target of a symbolic link on it, does not exist. Where the path cannot
// be resolved for another reason, such as a loop of links, a component that
// is not a directory, or a directory the agent cannot search, it returns
// false and the reason, which names no path.
func Present(path string) (bool, error) {
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, withoutPath(err)
}

// readRegularFile returns the content of the file at path without the white
// space around it. It refuses a file that is not a regular file once symbolic
// links are followed, and a content that is empty or only white space. It
// opens only a path that it found to be a regular file, so a socket or a
// device found at the path is not opened. Its errors name no path.
func readRegularFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", withoutPath(err)
	}
	if !info.Mode().IsRegular() {
		return "", errNotRegular
	}
	raw, err := readOpened(path)
	if err != nil {
		return "", withoutPath(err)
	}
	content := strings.TrimSpace(string(raw))
	if content == "" {
		return "", errEmpty
	}
	return content, nil
}

// readOpened returns the content of the file at path where the file it opened
// is a regular file, and errNotRegular otherwise. It opens without waiting, so
// a FIFO put at the path after the caller checked it does not block the read.
func readOpened(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	return io.ReadAll(f)
}

// withoutPath returns the error that an [*fs.PathError] wraps, and err itself
// where it is no such error.
func withoutPath(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}
