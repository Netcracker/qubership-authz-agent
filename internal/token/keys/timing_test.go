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

package keys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// fakeTransport answers the JWKS requests of the realms of a Keycloak and of
// providers in memory, so that the tests of this package run on the fake clock
// of a synctest bubble, where a real socket never counts as idle. Every
// provider publishes the JWKS jwks, and so does every realm unless realms is
// set.
type fakeTransport struct {
	mu sync.Mutex
	// jwks is the JWKS of every provider, and of every realm unless realms is
	// set.
	jwks []byte
	// realms, when non-nil, holds the keys of each realm of keycloakHost by
	// the name as it appears in an address, and a realm it does not hold
	// answers 404.
	realms map[string][]json.RawMessage
	// requests lists the escaped path of every request, in order, and
	// addresses the whole URL of each.
	requests, addresses []string
	// down, when true, fails every request.
	down bool
	// status, when it holds a host, answers every request to that host with
	// that status.
	status map[string]int
	// hold, when non-nil, holds every JWKS response until it is closed.
	hold chan struct{}
	// fetches counts the JWKS responses, and active those that run now.
	fetches, active int
	// fetched holds the time of the last JWKS request to each address.
	fetched map[string]time.Time
}

func newFakeTransport(t *testing.T) *fakeTransport {
	t.Helper()
	jwks, err := json.Marshal(map[string]any{"keys": []json.RawMessage{ecJWK(t, "k1", nil)}})
	if err != nil {
		t.Fatal(err)
	}
	return &fakeTransport{jwks: jwks, status: map[string]int{}, fetched: map[string]time.Time{}}
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	path := r.URL.EscapedPath()
	f.mu.Lock()
	f.requests = append(f.requests, path)
	f.addresses = append(f.addresses, r.URL.String())
	down, status := f.down, f.status[r.URL.Host]
	jwks, known := f.jwks, true
	if f.realms != nil && r.URL.Host == keycloakHost {
		realm, _, _ := strings.Cut(strings.TrimPrefix(path, realmsPath), "/")
		var keys []json.RawMessage
		if keys, known = f.realms[realm]; known {
			jwks, _ = json.Marshal(map[string]any{"keys": keys})
		}
	}
	f.mu.Unlock()
	switch {
	case down:
		return nil, errors.New("connection refused")
	case status != 0:
		return &http.Response{StatusCode: status, Body: http.NoBody}, nil
	case !known:
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
	}
	f.mu.Lock()
	f.fetches++
	f.active++
	f.fetched[r.URL.String()] = time.Now()
	hold := f.hold
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}
	f.mu.Lock()
	f.active--
	f.mu.Unlock()
	return response(jwks), nil
}

func response(body []byte) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body)))}
}

// publish sets jwks to a JWKS that lists keys.
func (f *fakeTransport) publish(t *testing.T, keys ...json.RawMessage) {
	t.Helper()
	jwks, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jwks = jwks
}

// setJWKS serves body, as it is, in place of jwks.
func (f *fakeTransport) setJWKS(body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jwks = body
}

// setDown makes every request fail before it reaches a server.
func (f *fakeTransport) setDown() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = true
}

// keycloakHost is the host of the Keycloak of [newKeycloakTransport], and
// keycloakURL its address. realmsPath starts the path of every realm there.
const (
	keycloakHost = "keycloak.test"
	keycloakURL  = "http://" + keycloakHost
	realmsPath   = "/auth/realms/"
)

// keycloakProvider is the realms provider identity-provider of the Keycloak
// at keycloakURL, whose tokens name the address public.example, and
// which requires the realms in readiness.
func keycloakProvider(readiness ...string) Provider {
	return Provider{
		ID:              IdentityProviderID,
		Type:            Realms,
		IssuerTemplate:  "https://public.example" + realmsPath + "{realm}",
		JWKSURI:         keycloakURL + realmsPath + "{realm}/protocol/openid-connect/certs",
		ReadinessRealms: readiness,
		Audience:        ignoreAudience,
	}
}

// jwksPath is the path of the JWKS of realm at the Keycloak of
// keycloakProvider, as escaped in a request.
func jwksPath(realm string) string {
	return realmsPath + realm + "/protocol/openid-connect/certs"
}

// newKeycloakTransport returns a fakeTransport whose Keycloak holds no realm
// yet.
func newKeycloakTransport(t *testing.T) *fakeTransport {
	t.Helper()
	f := newFakeTransport(t)
	f.realms = map[string][]json.RawMessage{}
	return f
}

// publishRealm sets the keys of realm, creating it.
func (f *fakeTransport) publishRealm(realm string, keys ...json.RawMessage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.realms[realm] = keys
}

// removeRealm makes realm answer 404, as a realm deleted from Keycloak does.
func (f *fakeTransport) removeRealm(realm string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.realms, realm)
}

// loadCount returns how many requests have arrived.
func (f *fakeTransport) loadCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// loadsOf returns how many requests asked for the JWKS of realm.
func (f *fakeTransport) loadsOf(realm string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := jwksPath(realm)
	count := 0
	for _, path := range f.requests {
		if path == want {
			count++
		}
	}
	return count
}

// urls returns the URL of every request, in order.
func (f *fakeTransport) urls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.addresses)
}

// paths returns the escaped path of every request, in order.
func (f *fakeTransport) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// keycloakSet returns a Set of opts whose one provider is keycloakProvider,
// reached through kc.
func keycloakSet(t *testing.T, kc *fakeTransport, opts Options) *Set {
	t.Helper()
	return bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider()}}, opts, kc)
}

// setStatus answers every request to host with status, or with the JWKS again
// when status is 0.
func (f *fakeTransport) setStatus(host string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[host] = status
}

func (f *fakeTransport) setHold(hold chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hold = hold
}

func (f *fakeTransport) count() (fetches, active int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches, f.active
}

func (f *fakeTransport) fetchTimes() map[string]time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.fetched)
}

// bubbleSet returns a Set that requires the realm cloud-common of the Keycloak
// of keycloakProvider, reached through transport, with no other option set.
func bubbleSet(t *testing.T, transport http.RoundTripper, log Logger) *Set {
	t.Helper()
	return bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider("cloud-common")}}, Options{Log: log}, transport)
}

// bubbleSetOf returns a Set of cfg and opts whose every source is reached
// through transport.
func bubbleSetOf(t *testing.T, cfg Config, opts Options, transport http.RoundTripper) *Set {
	t.Helper()
	set := mustNew(t, cfg, opts)
	for _, p := range set.templates {
		p.client.Transport = transport
	}
	for _, src := range set.single {
		src.fetcher.client.Transport = transport
	}
	return set
}

// providerOf is a single provider with key id of the fake host idp.test. It
// reads its keys over https, as the provider kubernetes has to, and has an
// audience where the key takes one.
func providerOf(id string) Provider {
	p := Provider{ID: id, Type: Single, Issuer: "http://idp.test", JWKSURI: "https://idp.test/jwks"}
	if id == IdentityProviderID {
		p.Audience = ignoreAudience
	}
	return p
}

// runSet starts Run with a context of its own and returns the function that
// ends it and waits for Run to return.
func runSet(t *testing.T, set *Set) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		set.Run(ctx)
		close(done)
	}()
	return func() {
		cancel()
		<-done
	}
}

func TestLookupOrReload_WaitsThreeSecondsForAReloadByDefault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		set := bubbleSet(t, transport, nil)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		hold := make(chan struct{})
		transport.setHold(hold)
		start := time.Now()
		_, err := set.LookupOrReload(t.Context(), Query{Issuer: iss("cloud-common"), KID: "rotated"})
		if want := "the load did not end within 3s"; !unavailable(err, want) {
			t.Errorf("LookupOrReload() error = %v, want the reason %q", err, want)
		}
		if got := time.Since(start); got != 3*time.Second {
			t.Errorf("LookupOrReload() returned after %s, want 3s", got)
		}
		close(hold)
		synctest.Wait()
	})
}

// The hourly reload of a source falls at most 6 minutes after the hour, a tenth
// of the interval.
func TestRun_ReloadsEveryHourByDefault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		set := bubbleSet(t, transport, nil)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			set.Run(ctx)
			close(done)
		}()
		time.Sleep(time.Hour - time.Second)
		synctest.Wait()
		if got, _ := transport.count(); got != 1 {
			t.Errorf("JWKS requests a second before the hour = %d, want 1", got)
		}
		time.Sleep(6*time.Minute + 2*time.Second)
		synctest.Wait()
		if got, _ := transport.count(); got != 2 {
			t.Errorf("JWKS requests a second after the hour and 6 minutes = %d, want 2", got)
		}
		cancel()
		<-done
	})
}

// The delays are random, so ten sources show that each draws its own. A delay
// shared by two sources gives them one time.
func TestRun_ReloadsEachSourceAtATimeOfItsOwnWithinATenthOfTheInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		names := make([]string, 10)
		for i := range names {
			names[i] = fmt.Sprintf("realm-%d", i)
		}
		set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider(names...)}}, Options{}, transport)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		started := time.Now()
		go func() {
			set.Run(ctx)
			close(done)
		}()
		time.Sleep(time.Hour + 6*time.Minute + time.Second)
		synctest.Wait()
		cancel()
		<-done
		seen := map[time.Time]string{}
		for address, at := range transport.fetchTimes() {
			if delay := at.Sub(started) - time.Hour; delay < 0 || delay >= 6*time.Minute {
				t.Errorf("reload of %s fell %s after the hour, want at least 0s and less than 6m0s", address, delay)
			}
			if other, ok := seen[at]; ok {
				t.Errorf("%s and %s reloaded at the same time", other, address)
			}
			seen[at] = address
		}
		if len(seen) != len(names) {
			t.Errorf("sources reloaded = %d, want %d", len(seen), len(names))
		}
	})
}

// The interval is not the default, so a bound fixed at 6 minutes fails the test.
func TestRun_BoundsTheJitterByATenthOfTheInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := bubbleSet(t, newFakeTransport(t), nil)
		set.opts.RefreshInterval = 30 * time.Minute
		var limits []time.Duration
		set.opts.jitter = func(limit time.Duration) time.Duration {
			limits = append(limits, limit)
			return 0
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			set.Run(ctx)
			close(done)
		}()
		time.Sleep(30*time.Minute + time.Second)
		cancel()
		<-done
		if want := []time.Duration{3 * time.Minute}; !slices.Equal(limits, want) {
			t.Errorf("jitter limits = %v, want %v", limits, want)
		}
	})
}

// The jitter is an hour here, so the first load is the only request the run
// can make before its context ends.
func TestRun_StopsWaitingForTheJitterWhenItsContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		set := bubbleSet(t, transport, nil)
		set.opts.jitter = func(time.Duration) time.Duration { return time.Hour }
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			set.Run(ctx)
			close(done)
		}()
		time.Sleep(time.Hour + time.Second)
		started := time.Now()
		cancel()
		<-done
		if got := time.Since(started); got != 0 {
			t.Errorf("Run() returned %s after its context ended, want 0s", got)
		}
		if got, _ := transport.count(); got != 1 {
			t.Errorf("JWKS requests = %d, want the 1 of the first load", got)
		}
	})
}

// The attempts run at 0, 1, 3, 7, 15, 25, 35, and 45 s, so 46 s hold eight
// pauses, and the ones after the fourth stay at the limit of 10 s.
func TestRun_DoublesThePauseBetweenAttemptsUpToTenSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		transport.down = true
		log := &warnRecorder{}
		set := bubbleSet(t, transport, log)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			set.Run(ctx)
			close(done)
		}()
		time.Sleep(46 * time.Second)
		cancel()
		<-done
		var pauses []string
		for _, w := range log.warnings {
			if _, pause, ok := strings.Cut(w, "retrying in "); ok {
				pauses = append(pauses, pause)
			}
		}
		want := []string{"1s", "2s", "4s", "8s", "10s", "10s", "10s", "10s"}
		if !slices.Equal(pauses, want) {
			t.Errorf("pauses = %q, want %q", pauses, want)
		}
	})
}

// Ten realms wait on their JWKS responses, and synctest.Wait returns once all
// that can run are held.
func TestRefresh_FetchesAtMostEightSourcesAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		set := bubbleSet(t, transport, nil)
		for i := range 9 {
			if _, err := lookupRealm(t, set, fmt.Sprintf("realm-%d", i)); err != nil {
				t.Fatalf("LookupOrReload(realm-%d) error = %v", i, err)
			}
		}
		hold := make(chan struct{})
		transport.setHold(hold)
		done := make(chan error, 1)
		go func() { done <- set.Refresh(t.Context()) }()
		synctest.Wait()
		if _, active := transport.count(); active != 8 {
			t.Errorf("JWKS requests running at once = %d, want 8", active)
		}
		close(hold)
		if err := <-done; err != nil {
			t.Errorf("Refresh() error = %v", err)
		}
	})
}

func TestRun_ReloadsOnTheInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		transport.publish(t, ecJWK(t, "old", nil))
		provider := providerOf(IdentityProviderID)
		set := bubbleSetOf(t, Config{Providers: []Provider{provider}}, Options{}, transport)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		transport.publish(t, ecJWK(t, "new", nil))
		stop := runSet(t, set)
		defer stop()
		time.Sleep(time.Hour + 6*time.Minute + time.Second)
		synctest.Wait()
		if !loaded(set, provider, "new") {
			t.Errorf("Lookup(%q) after the hourly reload found nothing, want the new key", "new")
		}
	})
}

// A required source fails in each of the two ways a reload reports, and then
// recovers. The attempts run at 0 s and 1 s, and the third at 3 s finds the
// key. Unready names the source until then, and nothing ends Run.
func TestRun_RetriesARequiredSourceUntilItHasAKey(t *testing.T) {
	tests := []struct {
		name    string
		fail    func(t *testing.T, transport *fakeTransport)
		cause   string
		recover func(t *testing.T, transport *fakeTransport)
	}{
		{
			"provider that answers 503",
			func(_ *testing.T, transport *fakeTransport) {
				transport.setStatus("idp.test", http.StatusServiceUnavailable)
			},
			"HTTP 503",
			func(_ *testing.T, transport *fakeTransport) { transport.setStatus("idp.test", 0) },
		},
		{
			"JWKS without a usable key",
			func(t *testing.T, transport *fakeTransport) {
				transport.publish(t, ecJWK(t, "enc", map[string]any{"use": "enc"}))
			},
			"no usable signing key",
			func(t *testing.T, transport *fakeTransport) { transport.publish(t, ecJWK(t, "k1", nil)) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				transport := newFakeTransport(t)
				tt.fail(t, transport)
				log := &warnRecorder{}
				set := bubbleSetOf(t, Config{Providers: []Provider{providerOf(IdentityProviderID)}}, Options{Log: log}, transport)
				stop := runSet(t, set)
				defer stop()
				time.Sleep(1500 * time.Millisecond)
				synctest.Wait()
				if got := log.count(tt.cause); got != 2 {
					t.Errorf("warnings that name %q after two attempts = %d, want 2; warnings: %q", tt.cause, got, log.warnings)
				}
				if len(set.Unready()) == 0 {
					t.Errorf("Unready() is empty while the provider has no keys, want a source")
				}
				tt.recover(t, transport)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if got := set.Unready(); len(got) != 0 {
					t.Errorf("Unready() after the attempt at 3 s = %v, want none", got)
				}
				if got := log.count("retrying in"); got != 2 {
					t.Errorf("warnings about a retry after the attempt at 3 s found the key = %d, want 2; warnings: %q", got, log.warnings)
				}
			})
		})
	}
}

// The JWKS request of the required provider waits until its context ends, so
// the attempt fails only because Run ends.
func TestRun_WarnsAboutNoRetryWhenItsContextEndsDuringAnAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := roundTripper(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		log := &warnRecorder{}
		set := bubbleSetOf(t, Config{Providers: []Provider{providerOf(KubernetesID)}}, Options{Log: log}, transport)
		stop := runSet(t, set)
		synctest.Wait()
		stop()
		if got := log.count("retrying in"); got != 0 {
			t.Errorf("warnings about a retry after Run ended = %d, want 0; warnings: %q", got, log.warnings)
		}
	})
}

// The provider kubernetes, which is required, stays down, and the realm
// tenant-1 loaded its key before Run started. The hourly reload of the realm
// still takes the key it rotated in.
func TestRun_ReloadsEveryHourWhileARequiredSourceStaysDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		kc.publishRealm("tenant-1", ecJWK(t, "k1", nil))
		kc.setStatus("idp.test", http.StatusServiceUnavailable)
		set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider(), providerOf(KubernetesID)}}, Options{}, kc)
		if _, err := lookupRealm(t, set, "tenant-1"); err != nil {
			t.Fatalf("LookupOrReload(realm tenant-1) error = %v", err)
		}
		kc.publishRealm("tenant-1", ecJWK(t, "rotated", nil))
		stop := runSet(t, set)
		defer stop()
		time.Sleep(time.Hour + 6*time.Minute + time.Second)
		synctest.Wait()
		if _, err := set.Lookup(Query{Issuer: iss("tenant-1"), KID: "rotated"}); err != nil {
			t.Errorf("Lookup(the rotated key) after the hourly reload error = %v, want none", err)
		}
		if len(set.Unready()) == 0 {
			t.Errorf("Unready() is empty while the required provider is down, want a source")
		}
	})
}

// The pause before the next attempt lasts an hour, so only the end of the
// context can end it.
func TestRun_ReturnsWhenItsContextEndsDuringARetryPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		transport.setStatus("idp.test", http.StatusServiceUnavailable)
		log := &warnRecorder{}
		set := bubbleSetOf(t, Config{Providers: []Provider{providerOf(IdentityProviderID)}}, Options{firstRetryDelay: time.Hour, Log: log}, transport)
		stop := runSet(t, set)
		synctest.Wait()
		if got := log.count("retrying in 1h0m0s"); got != 1 {
			t.Errorf("warnings about the pause of an hour = %d, want 1; warnings: %q", got, log.warnings)
		}
		before := set.required[0].current.Load()
		started := time.Now()
		stop()
		if got := time.Since(started); got != 0 {
			t.Errorf("Run() returned %s after its context ended, want 0s", got)
		}
		if after := set.required[0].current.Load(); after != before {
			t.Errorf("source stored a new load result (%p) after context ended during a retry pause, want %p", after, before)
		}
	})
}

// Run returns immediately when ctx ends while one required source already holds
// keys and another is still failing.
func TestRun_ReturnsWhenContextEndsWhileWaitingForOtherRequiredSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		kc.publishRealm("a", ecJWK(t, "k1", nil))
		cfg := Config{Providers: []Provider{keycloakProvider("a", "b")}}
		set := bubbleSetOf(t, cfg, Options{jitter: func(time.Duration) time.Duration { return 0 }}, kc)
		stop := runSet(t, set)
		synctest.Wait()
		started := time.Now()
		stop()
		if got := time.Since(started); got != 0 {
			t.Errorf("Run() returned %s after ctx canceled, want 0s", got)
		}
	})
}

func TestRun_LogsAScheduledReloadThatFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		log := &warnRecorder{}
		set := bubbleSetOf(t, Config{Providers: []Provider{providerOf(IdentityProviderID)}}, Options{Log: log}, transport)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		transport.setStatus("idp.test", http.StatusServiceUnavailable)
		stop := runSet(t, set)
		defer stop()
		time.Sleep(time.Hour + 6*time.Minute + time.Second)
		synctest.Wait()
		if got := log.count("trusted providers: reload: "); got != 1 {
			t.Errorf("warnings about the hourly reload = %d, want 1; warnings: %q", got, log.warnings)
		}
	})
}

// The JWKS response is held, so the reload the call starts is still running
// when the call returns, and it loads the key once the response arrives.
func TestLookupOrReload_StopsWaitingWhenItsContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		provider := providerOf(IdentityProviderID)
		set := bubbleSetOf(t, Config{Providers: []Provider{provider}}, Options{}, transport)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		transport.publish(t, ecJWK(t, "k1", nil), ecJWK(t, "key-2", nil))
		hold := make(chan struct{})
		transport.setHold(hold)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		started := time.Now()
		if _, err := set.LookupOrReload(ctx, Query{Issuer: provider.Issuer, KID: "key-2"}); !unavailable(err, reasonOfAnEndedCaller) {
			t.Errorf("LookupOrReload(%q) with an ended context error = %v while the reload was held, want the reason %q", "key-2", err, reasonOfAnEndedCaller)
		}
		if got := time.Since(started); got != 0 {
			t.Errorf("LookupOrReload() with an ended context returned after %s, want 0s", got)
		}
		close(hold)
		synctest.Wait()
		if !loaded(set, provider, "key-2") {
			t.Errorf("Lookup(%q) after the held reload ended found nothing, want the key", "key-2")
		}
	})
}

// The context of the call reaches its deadline at 10 ms, before the ReloadWait
// of 3 s, while the JWKS response is held. Both end the wait with
// context.DeadlineExceeded, so only the context of the caller tells them apart.
func TestLookupOrReload_StopsWaitingWhenItsContextReachesItsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		provider := providerOf(IdentityProviderID)
		set := bubbleSetOf(t, Config{Providers: []Provider{provider}}, Options{}, transport)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		transport.publish(t, ecJWK(t, "k1", nil), ecJWK(t, "key-2", nil))
		hold := make(chan struct{})
		transport.setHold(hold)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		if _, err := set.LookupOrReload(ctx, Query{Issuer: provider.Issuer, KID: "key-2"}); !unavailable(err, reasonOfAnEndedCaller) {
			t.Errorf("LookupOrReload(%q) with a deadline of 10ms error = %v while the reload was held, want the reason %q", "key-2", err, reasonOfAnEndedCaller)
		}
		close(hold)
		synctest.Wait()
	})
}

// The JWKS response is held past ReloadWait, and the context of the call lasts.
func TestLookupOrReload_StopsWaitingAfterTheReloadWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		provider := providerOf(IdentityProviderID)
		set := bubbleSetOf(t, Config{Providers: []Provider{provider}}, Options{ReloadWait: 20 * time.Millisecond}, transport)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		transport.publish(t, ecJWK(t, "k1", nil), ecJWK(t, "key-2", nil))
		hold := make(chan struct{})
		transport.setHold(hold)
		started := time.Now()
		_, err := set.LookupOrReload(t.Context(), Query{Issuer: provider.Issuer, KID: "key-2"})
		if want := "the load did not end within 20ms"; !unavailable(err, want) {
			t.Errorf("LookupOrReload(%q) error = %v while the reload was held, want the reason %q", "key-2", err, want)
		}
		if got := time.Since(started); got != 20*time.Millisecond {
			t.Errorf("LookupOrReload() returned after %s, want the ReloadWait of 20ms", got)
		}
		close(hold)
		synctest.Wait()
		if !loaded(set, provider, "key-2") {
			t.Errorf("Lookup(%q) after the held reload ended found nothing, want the key", "key-2")
		}
	})
}

// A Refresh holds the reload of the provider when token A starts an on-demand
// load, which queues behind it. The Refresh then stores an answer without the
// kid, the on-demand load is held, and token B joins it. Both waits run out
// before the on-demand load ends, and the answer of the Refresh counts for
// both, because it came after the on-demand load started.
func TestLookupOrReload_CountsAResultStoredAfterItsLoadStartedWhenTheWaitRunsOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		provider := providerOf(IdentityProviderID)
		set := bubbleSetOf(t, Config{Providers: []Provider{provider}}, Options{ReloadWait: 20 * time.Millisecond}, transport)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		first, second := make(chan struct{}), make(chan struct{})
		transport.setHold(first)
		go func() { _ = set.Refresh(t.Context()) }()
		synctest.Wait()
		q := Query{Issuer: provider.Issuer, KID: "rotated"}
		errs := map[string]chan error{"A": make(chan error, 1), "B": make(chan error, 1)}
		lookup := func(token string) {
			_, err := set.LookupOrReload(t.Context(), q)
			errs[token] <- err
		}
		// The on-demand load waits for the mutex that the Refresh holds, so
		// spinUntil stands in for synctest.Wait until it fetches.
		onDemand := &set.single[provider.Issuer].onDemand
		go lookup("A")
		spinUntil(t, "the on-demand load of token A started", func() bool {
			onDemand.mu.Lock()
			defer onDemand.mu.Unlock()
			return onDemand.running != nil
		})
		transport.setHold(second)
		close(first)
		spinUntil(t, "the on-demand load fetched after the Refresh", func() bool {
			fetches, active := transport.count()
			return fetches == 3 && active == 1
		})
		go lookup("B")
		for _, token := range []string{"A", "B"} {
			if err := <-errs[token]; !errors.Is(err, ErrKeyUnknown) {
				t.Errorf("LookupOrReload() of token %s error = %v, want %v", token, err, ErrKeyUnknown)
			}
		}
		close(second)
	})
}

// hookedLog records the warnings and runs onWarn after each one.
type hookedLog struct {
	warnRecorder
	onWarn func(warning string)
}

func (l *hookedLog) Warnf(format string, args ...any) {
	l.warnRecorder.Warnf(format, args...)
	l.onWarn(fmt.Sprintf(format, args...))
}

// lookupDuringRefusedLoad exhausts the per-provider load limit for tenant-1,
// invokes update and Refresh while the refusal warning is logged, and returns
// the transport together with the LookupOrReload result for kid "rotated".
func lookupDuringRefusedLoad(t *testing.T, update func(t *testing.T, kc *fakeTransport)) (*fakeTransport, Query, []Key, error) {
	t.Helper()
	kc := newKeycloakTransport(t)
	kc.publishRealm("tenant-1", ecJWK(t, "k1", nil))
	log := &hookedLog{onWarn: func(string) {}}
	opts := testOptions()
	opts.Log = log
	set := keycloakSet(t, kc, opts)
	if _, err := lookupRealm(t, set, "tenant-1"); err != nil {
		t.Fatalf("LookupOrReload() error = %v", err)
	}
	time.Sleep(30 * time.Second)
	startLoads(t, set, 9)
	time.Sleep(30 * time.Second)
	_, _ = lookupRealm(t, set, "invented-last")
	log.onWarn = func(warning string) {
		if strings.Contains(warning, `realm "tenant-1" of provider "identity-provider" is not reloaded`) {
			update(t, kc)
			_ = set.Refresh(t.Context())
		}
	}
	q := Query{Issuer: iss("tenant-1"), KID: "rotated"}
	found, err := set.LookupOrReload(t.Context(), q)
	return kc, q, found, err
}

// The limit of loads refuses the reload of the realm, and a Refresh stores a
// new answer without the wanted kid (or gets HTTP 404) while the refusal
// warning is written. A token whose on-demand load the limit refused counts no
// result, so LookupOrReload returns ErrKeysUnavailable with the load-limit
// reason (ADR-0091 R38).
func TestLookupOrReload_ARefusedLoadHasNoResult(t *testing.T) {
	tests := []struct {
		name   string
		update func(t *testing.T, kc *fakeTransport)
	}{
		{"refresh stores a JWKS without the kid", func(t *testing.T, kc *fakeTransport) {}},
		{"refresh gets HTTP 404", func(t *testing.T, kc *fakeTransport) { kc.removeRealm("tenant-1") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				kc, q, _, err := lookupDuringRefusedLoad(t, tt.update)
				if !unavailable(err, reasonLoadLimit) {
					t.Errorf("LookupOrReload(%+v) error = %v, want %v with reason %q", q, err, ErrKeysUnavailable, reasonLoadLimit)
				}
				if got := kc.loadsOf("tenant-1"); got != 2 {
					t.Errorf("JWKS requests for the realm = %d, want 2: its first load and the Refresh", got)
				}
			})
		})
	}
}

func TestLookupOrReload_ReturnsAKeyStoredWhileTheLimitRefusesTheLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, q, found, err := lookupDuringRefusedLoad(t, func(t *testing.T, kc *fakeTransport) {
			kc.publishRealm("tenant-1", ecJWK(t, "k1", nil), ecJWK(t, "rotated", nil))
		})
		if err != nil {
			t.Fatalf("LookupOrReload(%+v) error = %v, want the key stored by Refresh", q, err)
		}
		if got := onlyKey(t, found).ID; got != "rotated" {
			t.Errorf("LookupOrReload(%+v) kid = %q, want %q", q, got, "rotated")
		}
	})
}

// A Refresh in progress stores the wanted kid, and the lookup's own on-demand
// load starts right behind it and outlasts ReloadWait. LookupOrReload still
// returns the key that Refresh stored.
func TestLookupOrReload_ReturnsAKeyStoredByAReloadWhileTheOnDemandLoadOutlastsTheWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		kc.publishRealm("tenant-1", ecJWK(t, "k1", nil))
		set := keycloakSet(t, kc, testOptions())
		if _, err := lookupRealm(t, set, "tenant-1"); err != nil {
			t.Fatalf("initial LookupOrReload() error = %v", err)
		}
		time.Sleep(time.Minute)

		kc.publishRealm("tenant-1", ecJWK(t, "k1", nil), ecJWK(t, "rotated", nil))
		firstHold := make(chan struct{})
		releaseFirstHold := sync.OnceFunc(func() { close(firstHold) })
		defer releaseFirstHold()
		kc.setHold(firstHold)
		refreshDone := make(chan error, 1)
		go func() { refreshDone <- set.Refresh(t.Context()) }()
		synctest.Wait()

		// LookupOrReload starts an on-demand load that blocks on src.reloading
		// behind Refresh. Wait with spinUntil because Mutex.Lock is not durably
		// blocking inside synctest.
		src, ok := set.knownRealm(realmKey{set.templates[0], "tenant-1"})
		if !ok {
			t.Fatal("tenant-1 is not in Set")
		}
		lookupDone := make(chan struct {
			keys []Key
			err  error
		}, 1)
		go func() {
			k, err := set.LookupOrReload(t.Context(), Query{Issuer: iss("tenant-1"), KID: "rotated"})
			lookupDone <- struct {
				keys []Key
				err  error
			}{k, err}
		}()
		spinUntil(t, "on-demand load started", func() bool {
			idle, _ := src.onDemand.idle(time.Now())
			return !idle
		})

		// Swap hold so the queued on-demand fetch blocks past ReloadWait, then
		// release Refresh so it stores "rotated".
		secondHold := make(chan struct{})
		releaseSecondHold := sync.OnceFunc(func() { close(secondHold) })
		defer releaseSecondHold()
		kc.setHold(secondHold)
		releaseFirstHold()
		if err := <-refreshDone; err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}

		res := <-lookupDone
		if res.err != nil {
			t.Fatalf("LookupOrReload() error = %v, want the key stored by Refresh", res.err)
		}
		if got := onlyKey(t, res.keys).ID; got != "rotated" {
			t.Errorf("LookupOrReload() kid = %q, want %q", got, "rotated")
		}
		releaseSecondHold()
		synctest.Wait()
	})
}

// Unready is empty only while every required source holds a usable key at the
// same moment (ADR-0091 R14). A required source that loses its keys before the
// service calls StopRetries is retried with pauses of at most 10 s (R19), and
// after that call it waits for the scheduled reload (R20).
func TestUnready_IsEmptyOnlyWhileEveryRequiredSourceHoldsAKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		key := ecJWK(t, "k1", nil)
		kc.publishRealm("a", key)
		cfg := Config{Providers: []Provider{keycloakProvider("a", "b")}}
		set := bubbleSetOf(t, cfg, Options{jitter: func(time.Duration) time.Duration { return 0 }}, kc)
		defer runSet(t, set)()
		synctest.Wait()
		kc.publishRealm("a", ecJWK(t, "", map[string]any{"kid": nil}))
		time.Sleep(time.Hour)
		synctest.Wait()
		kc.publishRealm("b", key)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		wantUnready(t, set, "realm/a")
		kc.publishRealm("a", key)
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if _, err := set.Lookup(Query{Issuer: iss("a"), KID: "k1"}); err != nil {
			t.Errorf("11 s after realm a published k1 again, Lookup() error = %v", err)
		}
		wantUnready(t, set)
		set.StopRetries()
		kc.publishRealm("a", ecJWK(t, "", map[string]any{"kid": nil}))
		time.Sleep(time.Hour)
		synctest.Wait()
		wantUnready(t, set, "realm/a")
		loadsAfterLoss := kc.loadsOf("a")
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if got := kc.loadsOf("a"); got != loadsAfterLoss {
			t.Errorf("loadsOf(a) 15 s after losing keys = %d, want %d (no startup retry after StopRetries)", got, loadsAfterLoss)
		}
	})
}

// The middle source of three loses its keys before the last one loads, so a
// source that once held a key does not count as loaded.
func TestUnready_ListsAMiddleSourceThatLostItsKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		key := ecJWK(t, "k1", nil)
		kc.publishRealm("a", key)
		kc.publishRealm("b", key)
		cfg := Config{Providers: []Provider{keycloakProvider("a", "b", "c")}}
		set := bubbleSetOf(t, cfg, Options{}, kc)
		_ = set.Refresh(t.Context())
		wantUnready(t, set, "realm/c")
		kc.publishRealm("b", ecJWK(t, "", map[string]any{"kid": nil}))
		_ = set.Refresh(t.Context())
		kc.publishRealm("c", key)
		_ = set.Refresh(t.Context())
		wantUnready(t, set, "realm/b")
		kc.publishRealm("b", key)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		wantUnready(t, set)
	})
}

// A loadRequired goroutine whose source holds a key goes on until StopRetries,
// also once every required source holds one, because the service can still wait
// for another condition. It then exits without waiting for ctx to end.
func TestLoadRequired_ReturnsOnStopRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		key := ecJWK(t, "k1", nil)
		kc.publishRealm("a", key)
		cfg := Config{Providers: []Provider{keycloakProvider("a", "b")}}
		set := bubbleSetOf(t, cfg, Options{}, kc)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			set.loadRequired(ctx, set.required[0])
			close(done)
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("loadRequired exited while realm b holds no key")
		default:
		}
		kc.publishRealm("b", key)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		wantUnready(t, set)
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("loadRequired exited before StopRetries")
		default:
		}
		set.StopRetries()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Error("loadRequired stayed parked after StopRetries")
		}
	})
}

// StopRetries during a retry pause ends loadRequired at once, and a source that
// loses its keys before the end of that pause is not retried.
func TestLoadRequired_StopsRetryingOnStopRetriesDuringAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		key := ecJWK(t, "k1", nil)
		cfg := Config{Providers: []Provider{keycloakProvider("a")}}
		set := bubbleSetOf(t, cfg, Options{firstRetryDelay: time.Hour}, kc)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			set.loadRequired(ctx, set.required[0])
			close(done)
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()
		kc.publishRealm("a", key)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		wantUnready(t, set)
		set.StopRetries()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("loadRequired stayed in the retry pause after StopRetries")
		}
		kc.publishRealm("a", ecJWK(t, "", map[string]any{"kid": nil}))
		_ = set.Refresh(t.Context())
		loadsAfter := kc.loadsOf("a")
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := kc.loadsOf("a"); got != loadsAfter {
			t.Errorf("loadsOf(a) after the pause elapsed = %d, want %d", got, loadsAfter)
		}
	})
}

func TestLoadRequired_RequestsNoKeysAfterStopRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		log := &warnRecorder{}
		cfg := Config{Providers: []Provider{keycloakProvider("a")}}
		set := bubbleSetOf(t, cfg, Options{Log: log}, kc)
		set.StopRetries()
		set.loadRequired(t.Context(), set.required[0])
		if got := kc.loadsOf("a"); got != 0 {
			t.Errorf("loadsOf(a) after StopRetries = %d, want 0", got)
		}
		if len(log.warnings) != 0 {
			t.Errorf("warnings after StopRetries = %q, want none", log.warnings)
		}
	})
}

// A required source that fails once (doubling its backoff), then loads keys
// while another required source is still down, and then loses its keys resets
// its retry pause to firstRetryDelay.
func TestLoadRequired_ResetsBackoffAfterHoldingAKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		key := ecJWK(t, "k1", nil)
		log := &warnRecorder{}
		cfg := Config{Providers: []Provider{keycloakProvider("a", "b")}}
		set := bubbleSetOf(t, cfg, Options{firstRetryDelay: time.Second, Log: log, jitter: func(time.Duration) time.Duration { return 0 }}, kc)
		defer runSet(t, set)()
		synctest.Wait()
		// Realm a failed once at t=0 (retrying in 1s, next delay 2s).
		kc.publishRealm("a", key)
		time.Sleep(time.Second)
		synctest.Wait()
		if _, err := set.Lookup(Query{Issuer: iss("a"), KID: "k1"}); err != nil {
			t.Fatalf("Lookup(a, k1) error = %v, want key loaded", err)
		}
		// Remove a's keys via Refresh while b is still down, then verify
		// loadRequired's next retry warning starts again at 1s.
		log.mu.Lock()
		before := len(log.warnings)
		log.mu.Unlock()
		kc.publishRealm("a", ecJWK(t, "", map[string]any{"kid": nil}))
		_ = set.Refresh(t.Context())
		synctest.Wait()
		log.mu.Lock()
		after := slices.Clone(log.warnings[before:])
		log.mu.Unlock()
		found1s := false
		for _, w := range after {
			if strings.Contains(w, `realm "a" of provider "identity-provider"`) && strings.HasSuffix(w, "; retrying in 1s") {
				found1s = true
			}
		}
		if !found1s {
			t.Errorf("warnings after realm a lost keys = %q, want one ending in %q", after, "; retrying in 1s")
		}
	})
}

func TestUnready_CountsARealmNamedTwiceOnce(t *testing.T) {
	for _, readiness := range [][]string{{"a", "a"}, {"a", "b", "a"}} {
		t.Run("Run "+strings.Join(readiness, ", "), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				kc := newKeycloakTransport(t)
				kc.publishRealm("a", ecJWK(t, "k1", nil))
				kc.publishRealm("b", ecJWK(t, "k1", nil))
				cfg := Config{Providers: []Provider{keycloakProvider(readiness...)}}
				set := bubbleSetOf(t, cfg, Options{}, kc)
				defer runSet(t, set)()
				time.Sleep(3 * time.Hour)
				synctest.Wait()
				if _, err := set.Lookup(Query{Issuer: iss("a"), KID: "k1"}); err != nil {
					t.Fatalf("Lookup() error = %v", err)
				}
				wantUnready(t, set)
			})
		})
	}
	t.Run("Refresh a, b, a, a", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("a", ecJWK(t, "k1", nil))
			kc.publishRealm("b", ecJWK(t, "k1", nil))
			cfg := Config{Providers: []Provider{keycloakProvider("a", "b", "a", "a")}}
			set := bubbleSetOf(t, cfg, Options{}, kc)
			if err := set.Refresh(t.Context()); err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			wantUnready(t, set)
		})
	})
	t.Run("duplicate before another required realm still requires the later realm", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("a", ecJWK(t, "k1", nil))
			cfg := Config{Providers: []Provider{keycloakProvider("a", "a", "b")}}
			set := bubbleSetOf(t, cfg, Options{}, kc)
			_ = set.Refresh(t.Context())
			wantUnready(t, set, "realm/b")
			kc.publishRealm("b", ecJWK(t, "k1", nil))
			if err := set.Refresh(t.Context()); err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			wantUnready(t, set)
		})
	})
}

// blockingDeadlineContext blocks inside Deadline until release is closed,
// modeling a caller delayed while LookupOrReload derives its wait context.
type blockingDeadlineContext struct {
	context.Context
	entered chan struct{}
	release chan struct{}
}

func (c *blockingDeadlineContext) Deadline() (time.Time, bool) {
	close(c.entered)
	<-c.release
	return c.Context.Deadline()
}

// A lookup of a failed realm that starts no load (because the load limit
// refuses it or a caller blocks while deriving its wait context) keeps no
// realm in the Set across dropFailedRealms (ADR-0091 R35).
func TestLookupOrReload_ALookupThatStartsNoLoadKeepsNoRealm(t *testing.T) {
	newExhaustedGhostSet := func(t *testing.T, log Logger) *Set {
		t.Helper()
		kc := newKeycloakTransport(t)
		required := make([]string, 10)
		for i := range required {
			required[i] = fmt.Sprintf("tenant-%d", i)
			kc.publishRealm(required[i], ecJWK(t, "k1", nil))
		}
		kc.publishRealm("new-tenant", ecJWK(t, "k1", nil))
		opts := testOptions()
		if log != nil {
			opts.Log = log
		}
		opts.maxRealms = 11
		set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider(required...)}}, opts, kc)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		_, _ = lookupRealm(t, set, "ghost")
		time.Sleep(61 * time.Second)
		for _, realm := range required {
			_, _ = set.LookupOrReload(t.Context(), Query{Issuer: iss(realm), KID: "rotated"})
		}
		return set
	}

	assertGhostDroppedAndNewTenantLoads := func(t *testing.T, set *Set) {
		t.Helper()
		_ = set.Refresh(t.Context())
		if held := len(set.realmSources()); held != 10 {
			t.Errorf("after Refresh the Set holds %d realms, want 10: ghost started no load for 61 s", held)
		}
		time.Sleep(61 * time.Second)
		if _, err := lookupRealm(t, set, "new-tenant"); err != nil {
			t.Errorf("LookupOrReload(new-tenant) error = %v, want its key", err)
		}
	}

	t.Run("slow refusal warning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			log := &hookedLog{onWarn: func(string) {}}
			set := newExhaustedGhostSet(t, log)
			writing, written := make(chan struct{}), make(chan struct{})
			releaseWrite := sync.OnceFunc(func() { close(written) })
			defer releaseWrite()
			log.onWarn = func(warning string) {
				if strings.Contains(warning, `realm "ghost" of provider "identity-provider" is not reloaded`) {
					close(writing)
					<-written
				}
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = lookupRealm(t, set, "ghost")
			}()
			<-writing
			assertGhostDroppedAndNewTenantLoads(t, set)
			releaseWrite()
			<-done
		})
	})

	t.Run("blocking context Deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			set := newExhaustedGhostSet(t, nil)
			entered, release := make(chan struct{}), make(chan struct{})
			releaseDeadline := sync.OnceFunc(func() { close(release) })
			defer releaseDeadline()
			bctx := &blockingDeadlineContext{Context: t.Context(), entered: entered, release: release}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = set.LookupOrReload(bctx, Query{Issuer: iss("ghost"), KID: "k1"})
			}()
			<-entered
			assertGhostDroppedAndNewTenantLoads(t, set)
			releaseDeadline()
			<-done
		})
	})
}

// LookupOrReload serves cached realm hits and known-realm misses without
// taking realmsMu for writing, and keeps an idle failed realm across
// dropFailedRealms while the on-demand load it started is running.
func TestLookupOrReload_KeepsAnIdleRealmOnlyWhileALoadRuns(t *testing.T) {
	t.Run("fast path takes no write lock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("cached", ecJWK(t, "k1", nil))
			set := keycloakSet(t, kc, testOptions())
			if _, err := lookupRealm(t, set, "cached"); err != nil {
				t.Fatalf("initial LookupOrReload(cached) error = %v", err)
			}
			set.realmsMu.RLock()
			defer set.realmsMu.RUnlock()
			type lookupResult struct {
				keys []Key
				err  error
			}
			done := make(chan lookupResult, 1)
			go func() {
				keys, err := lookupRealm(t, set, "cached")
				done <- lookupResult{keys, err}
			}()
			var res lookupResult
			spinUntil(t, "cached realm lookup without write lock", func() bool {
				select {
				case res = <-done:
					return true
				default:
					return false
				}
			})
			if res.err != nil {
				t.Errorf("LookupOrReload(cached) under realmsMu.RLock error = %v", res.err)
			}
			if len(res.keys) != 1 || res.keys[0].ID != "k1" {
				t.Errorf("LookupOrReload(cached) keys = %v, want [k1]", res.keys)
			}
		})
	})

	t.Run("miss on known realm starts load without write lock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("cached", ecJWK(t, "k1", nil))
			set := keycloakSet(t, kc, testOptions())
			if _, err := lookupRealm(t, set, "cached"); err != nil {
				t.Fatalf("initial LookupOrReload(cached) error = %v", err)
			}
			time.Sleep(time.Minute)
			kc.publishRealm("cached", ecJWK(t, "k1", nil), ecJWK(t, "k2", nil))
			set.realmsMu.RLock()
			defer set.realmsMu.RUnlock()
			type lookupResult struct {
				keys []Key
				err  error
			}
			done := make(chan lookupResult, 1)
			go func() {
				keys, err := set.LookupOrReload(t.Context(), Query{Issuer: iss("cached"), KID: "k2"})
				done <- lookupResult{keys, err}
			}()
			var res lookupResult
			spinUntil(t, "known-realm miss reloads without write lock", func() bool {
				select {
				case res = <-done:
					return true
				default:
					return false
				}
			})
			if res.err != nil {
				t.Errorf("LookupOrReload(cached, k2) under realmsMu.RLock error = %v", res.err)
			}
			if len(res.keys) != 1 || res.keys[0].ID != "k2" {
				t.Errorf("LookupOrReload(cached, k2) keys = %v, want [k2]", res.keys)
			}
		})
	})

	t.Run("idle failed realm stays held while on-demand load runs across dropFailedRealms", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("other", ecJWK(t, "k1", nil))
			set := keycloakSet(t, kc, Options{HTTPTimeout: 2 * time.Minute, ReloadWait: time.Minute})
			// First lookup fails (404), then realm becomes idle past 1 minute.
			_, _ = lookupRealm(t, set, "recovering")
			time.Sleep(61 * time.Second)
			kc.publishRealm("recovering", ecJWK(t, "k1", nil))

			hold := make(chan struct{})
			releaseHold := sync.OnceFunc(func() { close(hold) })
			defer releaseHold()
			kc.setHold(hold)

			done := make(chan error, 1)
			go func() {
				_, err := lookupRealm(t, set, "recovering")
				done <- err
			}()
			synctest.Wait()

			// While the on-demand load is in flight, a lookup for a new realm
			// triggers dropFailedRealms. recovering must not be detached.
			kc.setHold(nil)
			if _, err := lookupRealm(t, set, "other"); err != nil {
				t.Fatalf("LookupOrReload(other) error = %v", err)
			}
			releaseHold()
			if err := <-done; err != nil {
				t.Fatalf("LookupOrReload(recovering) error = %v", err)
			}
			if _, err := set.Lookup(Query{Issuer: iss("recovering"), KID: "k1"}); err != nil {
				t.Errorf("Lookup(recovering, k1) error = %v, want fetched key kept in Set", err)
			}
		})
	})

	t.Run("a lookup holds realmsMu until its load has started", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			set := keycloakSet(t, kc, testOptions())
			_, _ = lookupRealm(t, set, "recovering") // 404
			time.Sleep(61 * time.Second)
			kc.publishRealm("recovering", ecJWK(t, "k1", nil))
			tmpl := set.templates[0]
			src, ok := set.knownRealm(realmKey{tmpl, "recovering"})
			if !ok {
				t.Fatal("the Set does not hold the realm recovering")
			}
			// The load limit's lock holds the lookup inside its start of the load.
			tmpl.loads.mu.Lock()
			releaseLoads := sync.OnceFunc(tmpl.loads.mu.Unlock)
			defer releaseLoads()
			done := make(chan error, 1)
			go func() {
				_, err := set.LookupOrReload(t.Context(), Query{Issuer: iss("recovering"), KID: "k1"})
				done <- err
			}()
			spinUntil(t, "the lookup reached the start of its load", func() bool {
				if src.onDemand.mu.TryLock() {
					src.onDemand.mu.Unlock()
					return false
				}
				return true
			})
			if set.realmsMu.TryLock() {
				set.realmsMu.Unlock()
				t.Error("the lookup does not hold realmsMu while it starts its load, so dropFailedRealms can drop the realm first")
			}
			releaseLoads()
			if err := <-done; err != nil {
				t.Errorf("LookupOrReload(recovering, k1) error = %v, want its key", err)
			}
			synctest.Wait()
		})
	})

	t.Run("cached realm hit past reload interval starts no load", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("cached", ecJWK(t, "k1", nil))
			set := keycloakSet(t, kc, testOptions())
			if _, err := lookupRealm(t, set, "cached"); err != nil {
				t.Fatalf("initial LookupOrReload(cached) error = %v", err)
			}
			time.Sleep(61 * time.Second)
			if _, err := lookupRealm(t, set, "cached"); err != nil {
				t.Fatalf("cached LookupOrReload(cached) error = %v", err)
			}
			if loads := kc.loadsOf("cached"); loads != 1 {
				t.Errorf("loads of cached realm = %d, want 1", loads)
			}
		})
	})

	t.Run("canceled context on first load of new realm reports caller stopped", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("slow-new", ecJWK(t, "k1", nil))
			hold := make(chan struct{})
			defer close(hold)
			kc.setHold(hold)
			set := keycloakSet(t, kc, Options{HTTPTimeout: 2 * time.Minute, ReloadWait: time.Minute})
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				_, err := set.LookupOrReload(ctx, Query{Issuer: iss("slow-new"), KID: "k1"})
				done <- err
			}()
			synctest.Wait()
			cancel()
			err := <-done
			var unavail *UnavailableError
			if !errors.As(err, &unavail) || unavail.Reason != reasonCallerStopped {
				t.Errorf("LookupOrReload(canceled) error = %v, want UnavailableError(%q)", err, reasonCallerStopped)
			}
		})
	})

	t.Run("load-limit refusal warning re-emits after one minute", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			required := make([]string, 10)
			for i := range required {
				required[i] = fmt.Sprintf("tenant-%d", i)
				kc.publishRealm(required[i], ecJWK(t, "k1", nil))
			}
			log := &warnRecorder{}
			opts := testOptions()
			opts.Log = log
			set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider(required...)}}, opts, kc)
			if err := set.Refresh(t.Context()); err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			_, _ = lookupRealm(t, set, "ghost")
			for round := range 2 {
				time.Sleep(61 * time.Second)
				for _, realm := range required {
					_, _ = set.LookupOrReload(t.Context(), Query{Issuer: iss(realm), KID: "rotated"})
				}
				_, _ = lookupRealm(t, set, "ghost")
				refusals := 0
				for _, w := range log.warnings {
					if strings.Contains(w, `realm "ghost" of provider "identity-provider" is not reloaded`) {
						refusals++
					}
				}
				if refusals != round+1 {
					t.Errorf("round %d: refusal warnings = %d, want %d", round+1, refusals, round+1)
				}
			}
		})
	})

	t.Run("realmSource returns cached key or joins reload on concurrently added realm", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("raced", ecJWK(t, "k1", nil))
			set := keycloakSet(t, kc, testOptions())
			if _, err := lookupRealm(t, set, "raced"); err != nil {
				t.Fatalf("initial LookupOrReload(raced) error = %v", err)
			}
			existing, ok := set.knownRealm(realmKey{set.templates[0], "raced"})
			if !ok {
				t.Fatal("knownRealm(raced) = false, want true")
			}
			time.Sleep(61 * time.Second)
			// Cached kid must hit immediately without starting a reload.
			keys, src, plan, hit, err := set.realmSource(t.Context(), set.templates[0], "raced", "k1")
			if err != nil {
				t.Fatalf("realmSource(raced, k1) error = %v", err)
			}
			if !hit || src != existing || plan.running != nil || len(keys) != 1 || keys[0].ID != "k1" {
				t.Fatalf("realmSource(raced, k1) = (keys=%v, src=%p, running=%v, hit=%v), want ([k1], %p, false, true)", keys, src, plan.running != nil, hit, existing)
			}
			if loads := kc.loadsOf("raced"); loads != 1 {
				t.Fatalf("loads of raced after cached hit = %d, want 1", loads)
			}
			// Missing kid joins/starts reload on the existing source.
			kc.publishRealm("raced", ecJWK(t, "k1", nil), ecJWK(t, "k2", nil))
			_, src, plan, hit, err = set.realmSource(t.Context(), set.templates[0], "raced", "k2")
			if err != nil {
				t.Fatalf("realmSource(raced, k2) error = %v", err)
			}
			if hit || src != existing {
				t.Fatalf("realmSource(raced, k2) = (src=%p, hit=%v), want (%p, false)", src, hit, existing)
			}
			if _, waitErr := src.onDemand.await(t.Context(), plan); waitErr != nil {
				t.Fatalf("await() error = %v", waitErr)
			}
			if _, ok := src.find("k2"); !ok {
				t.Error("src.find(k2) = false after realmSource joined and awaited reload, want true")
			}
		})
	})
}

// A scheduled reload skips a realm dropped during its jitter, keeps a realm
// whose fetch is already in flight so Lookup finds the fetched keys, and allows
// dropping a realm whose in-flight reload still fails.
func TestRun_KeepsTheKeysThatAReloadFetchesForARealm(t *testing.T) {
	t.Run("skips a realm dropped during jitter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			set := keycloakSet(t, kc, Options{jitter: func(time.Duration) time.Duration { return 3 * time.Minute }})
			defer runSet(t, set)()
			time.Sleep(time.Hour - 10*time.Second)
			_, _ = lookupRealm(t, set, "tenant")
			kc.publishRealm("tenant", ecJWK(t, "k1", nil))
			time.Sleep(70 * time.Second)
			_, _ = lookupRealm(t, set, "invented")
			time.Sleep(3 * time.Minute)
			synctest.Wait()
			if loads := kc.loadsOf("tenant"); loads != 1 {
				t.Errorf("loadsOf(tenant) = %d, want 1 (dropped realm skipped by scheduled reload)", loads)
			}
		})
	})

	t.Run("keeps a realm whose scheduled fetch is already in flight", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			set := keycloakSet(t, kc, Options{HTTPTimeout: 2 * time.Minute, jitter: func(time.Duration) time.Duration { return 0 }})
			defer runSet(t, set)()
			time.Sleep(time.Hour - 10*time.Second)
			_, _ = lookupRealm(t, set, "tenant")
			kc.publishRealm("tenant", ecJWK(t, "k1", nil))
			hold := make(chan struct{})
			releaseHold := sync.OnceFunc(func() { close(hold) })
			defer releaseHold()
			kc.setHold(hold)
			time.Sleep(10 * time.Second)
			synctest.Wait()
			// Scheduled reload of tenant is now in flight; advance past 1 minute
			// from tenant's first load and trigger dropFailedRealms via another realm.
			time.Sleep(time.Minute)
			_, _ = lookupRealm(t, set, "invented")
			releaseHold()
			synctest.Wait()
			if _, err := set.Lookup(Query{Issuer: iss("tenant"), KID: "k1"}); err != nil {
				t.Errorf("Lookup(tenant, k1) after in-flight reload error = %v, want key found", err)
			}
		})
	})

	t.Run("drops an idle failed realm while another realm's reload is in flight and drops the reloading one once it fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			set := keycloakSet(t, kc, Options{HTTPTimeout: 2 * time.Minute, jitter: func(time.Duration) time.Duration { return 0 }, maxRealms: 2})
			defer runSet(t, set)()
			time.Sleep(time.Hour - 10*time.Second)
			_, _ = lookupRealm(t, set, "reloading")
			_, _ = lookupRealm(t, set, "idle-failed")
			// Publish an unusable JWKS only for "reloading" so its scheduled
			// reload blocks on hold while "idle-failed" finishes 404 immediately.
			kc.publishRealm("reloading", ecJWK(t, "", map[string]any{"kid": nil}))
			hold := make(chan struct{})
			releaseHold := sync.OnceFunc(func() { close(hold) })
			defer releaseHold()
			kc.setHold(hold)
			time.Sleep(10 * time.Second)
			synctest.Wait()
			// Past 1 minute: dropFailedRealms must skip "reloading" (in flight,
			// scheduling nextDrop 1 s later) and continue to drop "idle-failed",
			// freeing a slot for "probe" (404 -> ErrKeyUnknown, not maxRealms).
			time.Sleep(time.Minute)
			if _, err := lookupRealm(t, set, "probe"); !errors.Is(err, ErrKeyUnknown) {
				t.Fatalf("LookupOrReload(probe) while reloading is held error = %v, want %v (idle-failed dropped)", err, ErrKeyUnknown)
			}
			releaseHold()
			synctest.Wait()
			// 1 s later, "probe" is still within its minute while "reloading"
			// finished failing and must now be dropped to admit "replacement".
			time.Sleep(time.Second)
			kc.setHold(nil)
			kc.publishRealm("replacement", ecJWK(t, "k1", nil))
			if _, err := lookupRealm(t, set, "replacement"); err != nil {
				t.Errorf("LookupOrReload(replacement) error = %v, want reloading dropped after its failed reload ended", err)
			}
		})
	})
}

// A source that already holds keys returns ErrKeysUnavailable on LookupOrReload
// (and ErrKeyUnknown on Lookup) after a failed 503 load, and ErrKeyUnknown on
// LookupOrReload after a JWKS answer without a usable key.
func TestLookupOrReload_AfterASourceWithKeysStopsAnswering(t *testing.T) {
	t.Run("HTTP 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("tenant-1", ecJWK(t, "k1", nil))
			set := keycloakSet(t, kc, testOptions())
			if _, err := lookupRealm(t, set, "tenant-1"); err != nil {
				t.Fatalf("initial LookupOrReload() error = %v", err)
			}
			time.Sleep(time.Minute)
			kc.setStatus(keycloakHost, http.StatusServiceUnavailable)
			q := Query{Issuer: iss("tenant-1"), KID: "unknown"}
			if _, err := set.LookupOrReload(t.Context(), q); !unavailable(err, reasonFailedLoad) {
				t.Errorf("LookupOrReload(%+v) after 503 error = %v, want %v with reason %q", q, err, ErrKeysUnavailable, reasonFailedLoad)
			}
			if _, err := set.Lookup(q); !errors.Is(err, ErrKeyUnknown) {
				t.Errorf("Lookup(%+v) after 503 error = %v, want %v", q, err, ErrKeyUnknown)
			}
			if _, err := set.Lookup(Query{Issuer: iss("tenant-1"), KID: "k1"}); err != nil {
				t.Errorf("Lookup(k1) after 503 error = %v, want previous key kept", err)
			}
		})
	})

	t.Run("JWKS without a usable key", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			kc := newKeycloakTransport(t)
			kc.publishRealm("tenant-1", ecJWK(t, "k1", nil))
			set := keycloakSet(t, kc, testOptions())
			if _, err := lookupRealm(t, set, "tenant-1"); err != nil {
				t.Fatalf("initial LookupOrReload() error = %v", err)
			}
			time.Sleep(time.Minute)
			kc.publishRealm("tenant-1", ecJWK(t, "enc", map[string]any{"use": "enc"}))
			q := Query{Issuer: iss("tenant-1"), KID: "unknown"}
			if _, err := set.LookupOrReload(t.Context(), q); !errors.Is(err, ErrKeyUnknown) {
				t.Errorf("LookupOrReload(%+v) after JWKS without usable key error = %v, want %v", q, err, ErrKeyUnknown)
			}
			if _, err := set.Lookup(Query{Issuer: iss("tenant-1"), KID: "k1"}); !errors.Is(err, ErrKeyUnknown) {
				t.Errorf("Lookup(k1) after JWKS without usable key error = %v, want %v (keys removed)", err, ErrKeyUnknown)
			}
		})
	})
}

// The callers start together, and the JWKS response is held until all of them
// wait, so a second load would show as a second request.
func TestLookupOrReload_CallersOfANewRealmShareOneLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider()}}, Options{}, transport)
		hold := make(chan struct{})
		transport.setHold(hold)
		errs := make([]error, 32)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { _, errs[i] = lookupRealm(t, set, "tenant-1") })
		}
		synctest.Wait()
		close(hold)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Errorf("LookupOrReload() in goroutine %d error = %v", i, err)
			}
		}
		if fetches, _ := transport.count(); fetches != 1 {
			t.Errorf("JWKS requests = %d, want 1", fetches)
		}
	})
}

// Run loads the required realm, and the provider stays down until the test
// lets it answer: readiness needs both. The provider's next attempt runs at 1 s.
func TestRun_LoadsARequiredRealmAndReadinessWaitsForEveryRequiredSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		transport.setStatus("idp.test", http.StatusServiceUnavailable)
		cfg := Config{Providers: []Provider{keycloakProvider("cloud-common"), providerOf(KubernetesID)}}
		set := bubbleSetOf(t, cfg, Options{}, transport)
		stop := runSet(t, set)
		defer stop()
		synctest.Wait()
		found, err := set.Lookup(Query{Issuer: iss("cloud-common"), KID: "k1"})
		if err != nil {
			t.Fatalf("Lookup(the key of the required realm) error = %v, want none", err)
		}
		if key := onlyKey(t, found); key.Source.Realm != "cloud-common" || key.Source.Provider == nil || key.Source.Provider.ID != IdentityProviderID {
			t.Errorf("Lookup(the key of the required realm).Source = %+v, want the realm cloud-common of provider %q", key.Source, IdentityProviderID)
		}
		if len(set.Unready()) == 0 {
			t.Errorf("Unready() is empty while the provider is down, want a source")
		}
		transport.setStatus("idp.test", 0)
		time.Sleep(time.Second)
		synctest.Wait()
		if got := set.Unready(); len(got) != 0 {
			t.Errorf("Unready() after the provider answered = %v, want none", got)
		}
	})
}

// Realm a loads its key while realm b answers 404, and the hourly reload finds
// a JWKS of a without a usable key. The key that b then publishes leaves a
// alone without keys, until a publishes one again.
func TestUnready_ListsTheRequiredSourcesThatHoldNoKeyNow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		key := ecJWK(t, "k1", nil)
		kc.publishRealm("a", key)
		opts := Options{jitter: func(time.Duration) time.Duration { return 0 }}
		set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider("a", "b")}}, opts, kc)
		defer runSet(t, set)()
		synctest.Wait()
		wantUnready(t, set, "realm/b")

		kc.publishRealm("a", ecJWK(t, "", nil))
		time.Sleep(time.Hour)
		synctest.Wait()
		wantUnready(t, set, "realm/a", "realm/b")

		kc.publishRealm("b", key)
		time.Sleep(maxRetryDelay)
		synctest.Wait()
		wantUnready(t, set, "realm/a")

		kc.publishRealm("a", key)
		time.Sleep(maxRetryDelay)
		synctest.Wait()
		wantUnready(t, set)
	})
}

func TestNew_KeepsOneSourceOfARealmThatReadinessRealmsRepeats(t *testing.T) {
	for _, tt := range []struct {
		name string
		load func(t *testing.T, set *Set)
	}{
		{"loaded by Refresh", func(t *testing.T, set *Set) {
			if err := set.Refresh(t.Context()); err != nil {
				t.Errorf("Refresh() error = %v, want none", err)
			}
		}},
		{"loaded by Run", func(t *testing.T, set *Set) {
			t.Cleanup(runSet(t, set))
			synctest.Wait()
		}},
		{"loaded by LookupOrReload", func(t *testing.T, set *Set) {
			for _, realm := range []string{"a", "b"} {
				if _, err := lookupRealm(t, set, realm); err != nil {
					t.Errorf("LookupOrReload(k1 of realm %s) error = %v, want none", realm, err)
				}
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				kc := newKeycloakTransport(t)
				kc.publishRealm("a", ecJWK(t, "k1", nil))
				kc.publishRealm("b", ecJWK(t, "k1", nil))
				set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider("b", "a", "b")}}, Options{}, kc)
				wantUnready(t, set, "realm/b", "realm/a")

				tt.load(t, set)

				wantUnready(t, set)
				kc.mu.Lock()
				got := slices.Sorted(slices.Values(kc.requests))
				kc.mu.Unlock()
				if want := []string{jwksPath("a"), jwksPath("b")}; !slices.Equal(got, want) {
					t.Errorf("requests for the keys = %q, want %q", got, want)
				}
			})
		})
	}
}

// wantUnready checks that Unready returns the sources with the ids.
func wantUnready(t *testing.T, set *Set, ids ...string) {
	t.Helper()
	var got []string
	for _, src := range set.Unready() {
		got = append(got, src.ID())
	}
	if !slices.Equal(got, ids) {
		t.Errorf("Unready() = %q, want %q", got, ids)
	}
}

// Every required source holds a key, and then the hourly reload of realm a
// finds a JWKS without a usable key. A service that still waits for another
// condition, such as its policies, needs the key back soon. One that became
// ready calls StopRetries and leaves the source to the scheduled reload.
func TestRun_RetriesASourceThatLostItsKeysUntilStopRetries(t *testing.T) {
	for _, tt := range []struct {
		name        string
		stop        bool
		wantUnready []string
	}{
		{"service that is not ready yet", false, nil},
		{"service that called StopRetries", true, []string{"realm/a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				kc := newKeycloakTransport(t)
				key := ecJWK(t, "k1", nil)
				kc.publishRealm("a", key)
				log := &warnRecorder{}
				opts := Options{Log: log, jitter: func(time.Duration) time.Duration { return 0 }}
				set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider("a")}}, opts, kc)
				defer runSet(t, set)()
				synctest.Wait()
				wantUnready(t, set)
				if tt.stop {
					set.StopRetries()
				}

				kc.publishRealm("a", ecJWK(t, "", nil))
				time.Sleep(time.Hour + maxRetryDelay)
				synctest.Wait()
				wantUnready(t, set, "realm/a")
				if got := log.count("retrying in 1s"); got > 0 == tt.stop {
					t.Errorf("warnings about a retry in 1 s = %d, want some: %t; warnings: %q", got, !tt.stop, log.warnings)
				}

				kc.publishRealm("a", key)
				time.Sleep(maxRetryDelay)
				synctest.Wait()
				wantUnready(t, set, tt.wantUnready...)
			})
		})
	}
}

// A provider that is down when the service calls StopRetries gets no further
// attempt before the hourly reload.
func TestStopRetries_EndsTheRetriesOfASourceThatNeverLoaded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		kc.setStatus(keycloakHost, http.StatusServiceUnavailable)
		set := bubbleSetOf(t, Config{Providers: []Provider{keycloakProvider("a")}}, Options{}, kc)
		defer runSet(t, set)()
		synctest.Wait()
		set.StopRetries()
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		if got := kc.loadsOf("a"); got != 1 {
			t.Errorf("JWKS requests for the realm = %d, want 1", got)
		}
	})
}

// The provider publishes key-2 after the first load, as a rotation does;
// key-1 is the control that the first load already loaded, which comes back
// without a request.
func TestLookupOrReload_ReloadsForAKIDNoLoadedKeyHas(t *testing.T) {
	tests := []struct {
		name     string
		kid      string
		requests int
	}{
		{"kid of the first load", "key-1", 1},
		{"kid published after the first load", "key-2", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				transport := newFakeTransport(t)
				transport.publish(t, ecJWK(t, "key-1", nil))
				provider := providerOf(IdentityProviderID)
				set := bubbleSetOf(t, Config{Providers: []Provider{provider}}, testOptions(), transport)
				if err := set.Refresh(t.Context()); err != nil {
					t.Fatalf("Refresh() error = %v", err)
				}
				transport.publish(t, ecJWK(t, "key-1", nil), ecJWK(t, "key-2", nil))
				found, err := set.LookupOrReload(t.Context(), Query{Issuer: provider.Issuer, KID: tt.kid})
				if err != nil {
					t.Fatalf("LookupOrReload(%q) error = %v, want none", tt.kid, err)
				}
				if key := onlyKey(t, found); key.ID != tt.kid || key.Source.Provider == nil || key.Source.Provider.ID != IdentityProviderID || key.JWK == nil {
					t.Errorf("LookupOrReload(%q) = key %q of %+v with JWK %v, want key %q of provider %q", tt.kid, key.ID, key.Source, key.JWK, tt.kid, IdentityProviderID)
				}
				if got := transport.loadCount(); got != tt.requests {
					t.Errorf("JWKS requests after LookupOrReload(%q) = %d, want %d", tt.kid, got, tt.requests)
				}
			})
		})
	}
}

// The provider publishes key-2 after the first on-demand load, within the
// minute in which no other one starts. The JWKS requests count every load, the
// one of Refresh included.
func TestLookupOrReload_ReloadsAProviderAtMostOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := newFakeTransport(t)
		transport.publish(t, ecJWK(t, "key-1", nil))
		provider := providerOf(IdentityProviderID)
		set := bubbleSetOf(t, Config{Providers: []Provider{provider}}, testOptions(), transport)
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		lookup := func(kid string, wantFound bool, wantRequests int) {
			t.Helper()
			_, err := set.LookupOrReload(t.Context(), Query{Issuer: provider.Issuer, KID: kid})
			if got := transport.loadCount(); (err == nil) != wantFound || got != wantRequests {
				t.Errorf("LookupOrReload(%q) error = %v with %d JWKS requests, want found = %t with %d", kid, err, got, wantFound, wantRequests)
			}
		}
		lookup("unknown", false, 2)
		transport.publish(t, ecJWK(t, "key-1", nil), ecJWK(t, "key-2", nil))
		time.Sleep(59 * time.Second)
		lookup("key-2", false, 2)
		time.Sleep(time.Second)
		lookup("key-2", true, 3)
	})
}

func TestLookupOrReload_WarnsWhenTheReloadFails(t *testing.T) {
	tests := []struct {
		name   string
		status int
		warned bool
	}{
		{"provider that answers 503", http.StatusServiceUnavailable, true},
		{"provider that answers", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				transport := newFakeTransport(t)
				log := &warnRecorder{}
				opts := testOptions()
				opts.Log = log
				set := bubbleSetOf(t, Config{Providers: []Provider{providerOf(IdentityProviderID)}}, opts, transport)
				if err := set.Refresh(t.Context()); err != nil {
					t.Fatalf("Refresh() error = %v", err)
				}
				transport.setStatus("idp.test", tt.status)
				_, _ = set.LookupOrReload(t.Context(), Query{Issuer: "http://idp.test", KID: "unknown"})
				if got := log.matches("on-demand load", `provider "identity-provider"`); got != tt.warned {
					t.Errorf("warned = %t, want %t; warnings: %q", got, tt.warned, log.warnings)
				}
			})
		})
	}
}

// spinUntil lets the other goroutines of the bubble run until cond holds. A
// goroutine that waits for a mutex is not durably blocked, so synctest.Wait does
// not return while one does, and this loop stands in for it.
func spinUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 1000000 {
		if cond() {
			return
		}
		runtime.Gosched()
	}
	t.Fatalf("%s did not happen", what)
}

// The Set keeps 1000 realms by default. The realms load ten a minute, so the
// fake clock moves a minute after every ten.
func TestLookupOrReload_KeepsAThousandRealmsByDefault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		set := keycloakSet(t, kc, Options{})
		for i := range 1000 {
			realm := fmt.Sprintf("tenant-%d", i)
			kc.publishRealm(realm, ecJWK(t, "k1", nil))
			if _, err := lookupRealm(t, set, realm); err != nil {
				t.Fatalf("LookupOrReload(realm %s) error = %v", realm, err)
			}
			if i%maxLoadsPerMinute == maxLoadsPerMinute-1 {
				time.Sleep(time.Minute)
			}
		}
		kc.publishRealm("tenant-1000", ecJWK(t, "k1", nil))
		_, err := lookupRealm(t, set, "tenant-1000")
		if want := "the agent holds 1000 realms, the most it keeps"; !unavailable(err, want) {
			t.Errorf("LookupOrReload(realm tenant-1000) error = %v, want the reason %q", err, want)
		}
		if got := kc.loadsOf("tenant-1000"); got != 0 {
			t.Errorf("JWKS requests for realm tenant-1000 = %d, want 0", got)
		}
	})
}

// lookupRealmWhileHolding looks up realm while the test holds the mutex of the
// onDemand of realm held. A search of dropFailedRealms takes that mutex for each
// realm it meets that is not required and never loaded a usable key, so a lookup
// that runs the search waits for it, and the test fails.
func lookupRealmWhileHolding(t *testing.T, set *Set, held, realm string) error {
	t.Helper()
	src, ok := set.knownRealm(realmKey{set.templates[0], held})
	if !ok {
		t.Fatalf("the Set holds no realm %s", held)
	}
	src.onDemand.mu.Lock()
	release := sync.OnceFunc(src.onDemand.mu.Unlock)
	defer release()
	result := make(chan error, 1)
	go func() {
		_, err := lookupRealm(t, set, realm)
		result <- err
	}()
	var err error
	spinUntil(t, "the lookup of realm "+realm+" without a search", func() bool {
		select {
		case err = <-result:
			return true
		default:
			return false
		}
	})
	return err
}

// The Set holds realm a with keys and realm ghost, whose load failed 30 s ago,
// at a limit of two, so the Set can drop ghost only at 60 s.
func TestLookupOrReload_RefusesARealmAtTheLimitWithoutASearchBeforeOneIsDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		kc.publishRealm("a", ecJWK(t, "k1", nil))
		opts := testOptions()
		opts.maxRealms = 2
		set := keycloakSet(t, kc, opts)
		if _, err := lookupRealm(t, set, "a"); err != nil {
			t.Fatalf("LookupOrReload(realm a) error = %v", err)
		}
		_, _ = lookupRealm(t, set, "ghost")
		time.Sleep(30 * time.Second)
		if err := lookupRealmWhileHolding(t, set, "ghost", "c"); !unavailable(err, "the agent holds 2 realms, the most it keeps") {
			t.Errorf("LookupOrReload(realm c) error = %v, want the reason %q", err, "the agent holds 2 realms, the most it keeps")
		}
	})
}

// The load of realm ghost hangs past its minute, so the Set cannot drop ghost
// while it runs. The lookup of ghost waits the 3 s of ReloadWait, so the token
// of realm c comes at 64 s. It searches for realms to drop and finds none, and
// the next search waits a second, so the token of realm d right after it is
// refused without one.
func TestLookupOrReload_RefusesARealmAtTheLimitWithoutASearchWhileALoadOutlastsItsMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		kc.publishRealm("a", ecJWK(t, "k1", nil))
		kc.publishRealm("ghost", ecJWK(t, "k1", nil))
		opts := testOptions()
		opts.maxRealms = 2
		opts.HTTPTimeout = 5 * time.Minute
		set := keycloakSet(t, kc, opts)
		if _, err := lookupRealm(t, set, "a"); err != nil {
			t.Fatalf("LookupOrReload(realm a) error = %v", err)
		}
		hold := make(chan struct{})
		defer close(hold)
		kc.setHold(hold)
		_, _ = lookupRealm(t, set, "ghost")
		time.Sleep(61 * time.Second)
		if _, err := lookupRealm(t, set, "c"); !unavailable(err, "the agent holds 2 realms, the most it keeps") {
			t.Fatalf("LookupOrReload(realm c) error = %v, want the reason %q", err, "the agent holds 2 realms, the most it keeps")
		}
		if err := lookupRealmWhileHolding(t, set, "ghost", "d"); !unavailable(err, "the agent holds 2 realms, the most it keeps") {
			t.Errorf("LookupOrReload(realm d) error = %v, want the reason %q", err, "the agent holds 2 realms, the most it keeps")
		}
	})
}

// The search at 60 s dropped realm old and kept realm young, which is due at
// 90 s, so the token of realm d at 70 s is refused without a search.
func TestLookupOrReload_RefusesARealmAtTheLimitWithoutASearchBeforeTheNextFailedRealmIsDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set, _ := youngFailedRealmAtTheLimit(t)
		time.Sleep(10 * time.Second)
		if err := lookupRealmWhileHolding(t, set, "young", "d"); !unavailable(err, "the agent holds 2 realms, the most it keeps") {
			t.Errorf("LookupOrReload(realm d) at 70 s error = %v, want the reason %q", err, "the agent holds 2 realms, the most it keeps")
		}
	})
}

// The required realm and the provider fail beside three of the four realms
// outside readinessRealms. Realms b and d are deleted from Keycloak and keep
// their keys, and realm c publishes only an encryption key and has no keys
// left. The sources fetch at once, so only the order of the names can order
// the warnings.
func TestRefresh_GivesEachProviderAndRequiredRealmALineAndWarnsAboutEachOtherRealmThatLoadedNoUsableKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kc := newKeycloakTransport(t)
		named := []string{"a", "b", "c", "d"}
		for _, realm := range append([]string{"cloud-common"}, named...) {
			kc.publishRealm(realm, ecJWK(t, "k1", nil))
		}
		log := &warnRecorder{}
		opts := testOptions()
		opts.Log = log
		cfg := Config{Providers: []Provider{keycloakProvider("cloud-common"), providerOf(KubernetesID)}}
		set := bubbleSetOf(t, cfg, opts, kc)
		for _, realm := range named {
			if _, err := lookupRealm(t, set, realm); err != nil {
				t.Fatalf("LookupOrReload(realm %s) error = %v", realm, err)
			}
		}
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
		for _, realm := range []string{"cloud-common", "b", "d"} {
			kc.removeRealm(realm)
		}
		kc.publishRealm("c", ecJWK(t, "enc", map[string]any{"use": "enc"}))
		kc.setStatus("idp.test", http.StatusServiceUnavailable)
		err := set.Refresh(t.Context())
		if err == nil {
			t.Fatal("Refresh() error = nil, want the failures of the provider and the required realm")
		}
		assertPrefixes(t, "line of the Refresh() error", strings.Split(err.Error(), "\n"), []string{
			`provider "kubernetes" keeps its previous keys after a failed load: `,
			`realm "cloud-common" of provider "identity-provider" keeps its previous keys after a load that got HTTP 404: `,
		})
		assertPrefixes(t, "warning", log.warnings, []string{
			`trusted providers: reload: realm "b" of provider "identity-provider" keeps its previous keys after a load that got HTTP 404: GET `,
			`trusted providers: reload: realm "c" of provider "identity-provider" has no keys, and its tokens are refused until a reload finds a usable key: `,
			`trusted providers: reload: realm "d" of provider "identity-provider" keeps its previous keys after a load that got HTTP 404: GET `,
		})
	})
}

// assertPrefixes reports what of got, the items of kind, does not start with
// the prefix of want at its index.
func assertPrefixes(t *testing.T, kind string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%d items of kind %s: %q, want %d", len(got), kind, got, len(want))
		return
	}
	for i, prefix := range want {
		if !strings.HasPrefix(got[i], prefix) {
			t.Errorf("%s %d = %q, want the prefix %q", kind, i+1, got[i], prefix)
		}
	}
}
