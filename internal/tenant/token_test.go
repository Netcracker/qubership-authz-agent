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

package tenant

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// fakeTokens is a token source: Bearer returns token, or err where it is set.
type fakeTokens struct {
	ready chan struct{}
	token string
	err   error
}

func (f *fakeTokens) Bearer() (string, error) { return f.token, f.err }

func (f *fakeTokens) Ready() <-chan struct{} { return f.ready }

// readyTokens returns a source whose Ready is closed.
func readyTokens(token string, err error) *fakeTokens {
	f := &fakeTokens{ready: make(chan struct{}), token: token, err: err}
	close(f.ready)
	return f
}

// sentTokens records the URL and the Authorization header of each request, one
// line per request, and answers a request to location with uuid. Any other
// request is redirected to location, or answered with uuid where location is
// empty.
type sentTokens struct {
	location string
	lines    []string
}

func (s *sentTokens) RoundTrip(r *http.Request) (*http.Response, error) {
	s.lines = append(s.lines, r.URL.String()+" "+r.Header.Get("Authorization"))
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(uuid))}
	if s.location != "" && r.URL.String() != s.location {
		resp.StatusCode = http.StatusTemporaryRedirect
		resp.Header.Set("Location", s.location)
	}
	return resp, nil
}

func TestDefault_SendsTheTokenToTheServerOfTheManagerURLAlone(t *testing.T) {
	first := lookupURL + " Bearer agent-token"
	for _, tc := range []struct {
		name, location string
		want           []string
	}{
		{"no redirect", "", []string{first}},
		{"another path", managerURL + "/moved", []string{first, managerURL + "/moved Bearer agent-token"}},
		{"another host", "http://elsewhere:8080/tenants", []string{first}},
		{"a subdomain of the host", "http://a.tenant-manager:8080/tenants", []string{first}},
		{"another port", "http://tenant-manager:9090/tenants", []string{first}},
		{"https on the same port", "https://tenant-manager:8080/tenants", []string{first}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sent := &sentTokens{location: tc.location}
				d := newDefault(t, Config{ManagerURL: managerURL, Tokens: readyTokens("agent-token", nil), Transport: sent})
				go d.Run(t.Context())
				synctest.Wait()
				if !slices.Equal(sent.lines, tc.want) {
					t.Errorf("requests = %q, want %q", sent.lines, tc.want)
				}
			})
		})
	}
}

func TestDefault_SendsNoAuthorizationWithoutTokens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := &sentTokens{}
		d := newDefault(t, Config{ManagerURL: managerURL, Transport: sent})
		go d.Run(t.Context())
		synctest.Wait()
		if want := []string{lookupURL + " "}; !slices.Equal(sent.lines, want) {
			t.Errorf("requests = %q, want %q", sent.lines, want)
		}
	})
}

// A normal start needs a moment for the first token, and it gives no warning.
func TestDefault_WaitsForTheFirstToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent, log := &sentTokens{}, &recorder{}
		tokens := &fakeTokens{ready: make(chan struct{}), token: "agent-token"}
		d := newDefault(t, Config{ManagerURL: managerURL, Tokens: tokens, Transport: sent, Log: log})
		go d.Run(t.Context())
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if len(sent.lines) != 0 || isReady(d) {
			t.Errorf("before the token: requests = %q, ready = %t, want none, false", sent.lines, isReady(d))
		}

		close(tokens.ready)
		synctest.Wait()

		if got := d.ID(); got != uuid {
			t.Errorf("after the token: ID() = %q, want %q", got, uuid)
		}
		if len(log.warns) != 0 {
			t.Errorf("warnings = %q, want none", log.warns)
		}
	})
}

func TestDefault_SendsNothingWithoutAValidToken(t *testing.T) {
	errExpired := errors.New("m2m token: expired")
	for _, tc := range []struct {
		name   string
		tokens *fakeTokens
	}{
		{"no token yet", &fakeTokens{err: errExpired}},
		{"an expired token", readyTokens("", errExpired)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sent, log := &sentTokens{}, &recorder{}
				d := newDefault(t, Config{ManagerURL: managerURL, Tokens: tc.tokens, Transport: sent, Log: log})
				ctx, cancel := context.WithTimeout(t.Context(), 5500*time.Millisecond)
				defer cancel()

				d.Run(ctx)

				if len(sent.lines) != 0 || isReady(d) {
					t.Errorf("requests = %q, ready = %t, want none, false", sent.lines, isReady(d))
				}
				want := `default tenant: the name of the default tenant "default" is not resolved via tenant-manager at the tenant-manager URL: no token to present: m2m token: expired; the service is not ready, retrying in 1s`
				if len(log.warns) == 0 || log.warns[0] != want {
					t.Errorf("warnings = %q, want the first to be %q", log.warns, want)
				}
			})
		})
	}
}
