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

package m2m

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type store struct {
	mu     sync.Mutex
	tokens []string
	// err, when set, is what Put returns, and the token is not recorded.
	err error
	// refusals is the number of calls that Put refuses before it records a
	// token.
	refusals int
}

func (s *store) Put(ctx context.Context, path []string, value any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.err != nil {
		return s.err
	}
	if s.refusals > 0 {
		s.refusals--
		return errors.New("store unavailable")
	}
	if !reflect.DeepEqual(path, []string{"m2m"}) {
		return fmt.Errorf("unexpected path %v", path)
	}
	s.tokens = append(s.tokens, value.(map[string]any)["bearerToken"].(string))
	return nil
}

func (s *store) published() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.tokens...)
}

type quiet struct{}

func (quiet) Infof(string, ...any) {}
func (quiet) Warnf(string, ...any) {}

// lines records every line logged to it, each prefixed with its level,
// "info: " or "warn: ".
type lines struct {
	mu     sync.Mutex
	logged []string
}

func (l *lines) Infof(format string, args ...any) { l.add("info: ", format, args) }
func (l *lines) Warnf(format string, args ...any) { l.add("warn: ", format, args) }

func (l *lines) add(level, format string, args []any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logged = append(l.logged, level+fmt.Sprintf(format, args...))
}

func (l *lines) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.logged...)
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// projectedToken lays out a token as the kubelet lays out a projected volume,
// token -> ..data/token and ..data -> ..<timestamp>, and returns the path of
// token.
func projectedToken(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "..2026_11_23_00_00_00.000000001"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "..2026_11_23_00_00_00.000000001", "token"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_11_23_00_00_00.000000001", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "token"), filepath.Join(dir, "token")); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "token")
}

// symlink creates a symbolic link to target in a new directory and returns
// the path of the link.
func symlink(t *testing.T, target string) string {
	t.Helper()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	return link
}

// waitFor polls cond for up to two seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after 2s waiting for %s", what)
}

// TestClientCredentials_PublishesTheToken: the grant is posted with the id
// and secret read from their files, and the token comes back through Token
// and as data.m2m.bearerToken.
func TestClientCredentials_PublishesTheToken(t *testing.T) {
	var form map[string][]string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		form = r.PostForm
		_, _ = w.Write([]byte(`{"access_token":"tok1","expires_in":300}`))
	}))
	defer idp.Close()
	st := &store{}
	src := New(Config{
		TokenURL:         idp.URL + "/token",
		ClientIDFile:     writeFile(t, "username", "agent\n"),
		ClientSecretFile: writeFile(t, "password", "s3cret"),
	}, st, quiet{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.Run(ctx)

	select {
	case <-src.Ready():
	case <-time.After(2 * time.Second):
		t.Fatal("no token within 2s")
	}
	if got := src.Token(); got != "tok1" {
		t.Errorf("Token() = %q, want tok1", got)
	}
	if got := st.published(); !reflect.DeepEqual(got, []string{"tok1"}) {
		t.Errorf("published %v, want [tok1]", got)
	}
	want := map[string][]string{"grant_type": {"client_credentials"}, "client_id": {"agent"}, "client_secret": {"s3cret"}}
	if !reflect.DeepEqual(form, want) {
		t.Errorf("grant form = %v, want %v", form, want)
	}
}

// TestClientCredentials_RefreshesBeforeExpiry: a token that lives two
// seconds and is renewed one second before its expiry is fetched again
// within that second, and the new token replaces the old one.
func TestClientCredentials_RefreshesBeforeExpiry(t *testing.T) {
	var fetches int
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches++
		_, _ = fmt.Fprintf(w, `{"access_token":"tok%d","expires_in":2}`, fetches)
	}))
	defer idp.Close()
	st := &store{}
	src := New(Config{TokenURL: idp.URL, ClientIDFile: writeFile(t, "id", "a"), ClientSecretFile: writeFile(t, "secret", "b"), RenewBefore: time.Second}, st, quiet{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.Run(ctx)

	waitFor(t, "the first token", func() bool { return src.Token() == "tok1" })
	waitFor(t, "the refreshed token", func() bool { return src.Token() == "tok2" })
	if got := st.published(); !reflect.DeepEqual(got, []string{"tok1", "tok2"}) {
		t.Errorf("published %v, want [tok1 tok2]", got)
	}
}

// TestClientCredentials_RetriesAfterAFailure: a fetch the provider refuses
// is retried, and the token arrives once the provider answers.
func TestClientCredentials_RetriesAfterAFailure(t *testing.T) {
	var fetches int
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches++
		if fetches == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
	}))
	defer idp.Close()
	st := &store{}
	src := New(Config{TokenURL: idp.URL, ClientIDFile: writeFile(t, "id", "a"), ClientSecretFile: writeFile(t, "secret", "b")}, st, quiet{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.Run(ctx)

	deadline := time.Now().Add(initialBackoff + 2*time.Second)
	for time.Now().Before(deadline) && src.Token() == "" {
		time.Sleep(20 * time.Millisecond)
	}
	if got := src.Token(); got != "tok" || fetches != 2 {
		t.Errorf("Token() = %q after %d fetches, want tok after the retry", got, fetches)
	}
}

// TestFetchAndPublish_AFailedFetchKeepsTheCurrentToken: a fetch the
// provider refuses returns its error and publishes nothing, so the token
// published before it stays in data.m2m and in Token.
func TestFetchAndPublish_AFailedFetchKeepsTheCurrentToken(t *testing.T) {
	var fetches int
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches++
		if fetches > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok1","expires_in":300}`))
	}))
	defer idp.Close()
	st := &store{}
	src := New(Config{TokenURL: idp.URL, ClientIDFile: writeFile(t, "id", "a"), ClientSecretFile: writeFile(t, "secret", "b")}, st, quiet{})
	if _, err := src.fetchAndPublish(context.Background()); err != nil {
		t.Fatalf("fetchAndPublish() of the first token: error = %v", err)
	}

	if _, err := src.fetchAndPublish(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("fetchAndPublish() with the provider answering 500: error = %v, want one naming HTTP 500", err)
	}
	if got := src.Token(); got != "tok1" {
		t.Errorf("Token() = %q, want tok1", got)
	}
	if got := st.published(); !reflect.DeepEqual(got, []string{"tok1"}) {
		t.Errorf("published %v, want [tok1]", got)
	}
}

// TestFetchAndPublish_AFailedPublishIsAnError: a token the store refuses is
// reported as an error, and Token stays empty.
func TestFetchAndPublish_AFailedPublishIsAnError(t *testing.T) {
	idp := tokenEndpoint(t, http.StatusOK, `{"access_token":"tok1","expires_in":300}`)
	refused := errors.New("store unavailable")
	src := New(Config{TokenURL: idp.URL, ClientIDFile: writeFile(t, "id", "a"), ClientSecretFile: writeFile(t, "secret", "b")}, &store{err: refused}, quiet{})

	if _, err := src.fetchAndPublish(context.Background()); !errors.Is(err, refused) {
		t.Errorf("fetchAndPublish() error = %v, want %v", err, refused)
	}
	if got := src.Token(); got != "" {
		t.Errorf("Token() = %q, want none", got)
	}
}

// TestFetchAndPublish_AnUnusableClientFilePostsNoGrant: a client id or client
// secret file that cannot be read, or that holds only white space, is an
// error, and the token endpoint receives no request.
func TestFetchAndPublish_AnUnusableClientFilePostsNoGrant(t *testing.T) {
	tests := []struct {
		name  string
		spoil func(t *testing.T, cfg *Config)
		want  error
	}{
		{"client id file missing", func(t *testing.T, cfg *Config) { cfg.ClientIDFile = filepath.Join(t.TempDir(), "missing") },
			fs.ErrNotExist},
		{"client secret file missing", func(t *testing.T, cfg *Config) { cfg.ClientSecretFile = filepath.Join(t.TempDir(), "missing") },
			fs.ErrNotExist},
		{"client id file of white space", func(t *testing.T, cfg *Config) { cfg.ClientIDFile = writeFile(t, "id", " \n") },
			errEmpty},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fetches int
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fetches++
				_, _ = w.Write([]byte(`{"access_token":"tok1","expires_in":300}`))
			}))
			defer idp.Close()
			cfg := Config{TokenURL: idp.URL, ClientIDFile: writeFile(t, "id", "a"), ClientSecretFile: writeFile(t, "secret", "b")}
			tt.spoil(t, &cfg)
			st := &store{}
			src := New(cfg, st, quiet{})

			if _, err := src.fetchAndPublish(context.Background()); !errors.Is(err, tt.want) {
				t.Errorf("fetchAndPublish() error = %v, want %v", err, tt.want)
			}
			if fetches != 0 {
				t.Errorf("requests at the token endpoint = %d, want 0", fetches)
			}
			if got := st.published(); len(got) != 0 {
				t.Errorf("published %v, want nothing", got)
			}
		})
	}
}

// TestRun_TakesTheTokenThatOriginChooses: with both a token endpoint and a
// token file in the configuration, Origin alone decides which one the source
// reads, and the first line it logs names that one.
func TestRun_TakesTheTokenThatOriginChooses(t *testing.T) {
	for _, tt := range []struct {
		name        string
		origin      Origin
		want        string
		wantFetches int
		wantFirst   string // the first line logged; %[1]s is the token endpoint, %[2]s the token file
	}{
		{"from client credentials", FromClientCredentials, "from-endpoint", 1,
			"info: m2m token: client credentials from %[1]s, refreshed 0s before expiry"},
		{"from the file", FromFile, "from-file", 0,
			"info: m2m token: reading %[2]s every 15s"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var fetches atomic.Int32
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fetches.Add(1)
				_, _ = w.Write([]byte(`{"access_token":"from-endpoint","expires_in":300}`))
			}))
			defer idp.Close()
			tokenFile := writeFile(t, "token", "from-file")
			log := &lines{}
			src := New(Config{
				Origin:           tt.origin,
				TokenURL:         idp.URL,
				ClientIDFile:     writeFile(t, "id", "a"),
				ClientSecretFile: writeFile(t, "secret", "b"),
				TokenFile:        tokenFile,
			}, &store{}, log)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go src.Run(ctx)

			select {
			case <-src.Ready():
			case <-time.After(5 * time.Second):
				t.Fatal("no token within 5s")
			}
			if got := src.Token(); got != tt.want {
				t.Errorf("Token() with Origin %d = %q, want %q", tt.origin, got, tt.want)
			}
			if got := int(fetches.Load()); got != tt.wantFetches {
				t.Errorf("requests at the token endpoint with Origin %d = %d, want %d", tt.origin, got, tt.wantFetches)
			}
			want := fmt.Sprintf(tt.wantFirst, idp.URL, tokenFile)
			if got := log.all(); len(got) == 0 || got[0] != want {
				t.Errorf("lines logged with Origin %d = %q, want the first to be %q", tt.origin, got, want)
			}
		})
	}
}

func TestRenewal(t *testing.T) {
	cases := []struct {
		name                  string
		lifetime, renewBefore time.Duration
		want                  time.Duration
	}{
		{"the margin before expiry", 300 * time.Second, 60 * time.Second, 240 * time.Second},
		{"no earlier than half the lifetime", 100 * time.Second, 60 * time.Second, 50 * time.Second},
		{"never sooner than one second", time.Second, 60 * time.Second, time.Second},
		{"at the expiry when RenewBefore is zero", 300 * time.Second, 0, 300 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := renewal(tc.lifetime, tc.renewBefore); got != tc.want {
				t.Errorf("renewal(%s, %s) = %s, want %s", tc.lifetime, tc.renewBefore, got, tc.want)
			}
		})
	}
}

func jwt(claims string) string {
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
}

// tokenEndpoint answers every request with status and body, as the identity
// provider's token endpoint would.
func tokenEndpoint(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestFetchToken_Refuses: every answer the token endpoint can give that is
// not a token the service can use is refused, with the reason in the error.
// A token whose lifetime cannot be established is one of them: the source
// would otherwise have nothing to schedule its renewal from.
func TestFetchToken_Refuses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		err    string
	}{
		{"exp in the past", 200, fmt.Sprintf(`{"access_token":%q}`, jwt(`{"exp":1}`)), "JWT exp is in the past"},
		{"no exp and no expires_in", 200, fmt.Sprintf(`{"access_token":%q}`, jwt(`{}`)), "exp claim absent"},
		{"an empty token", 200, `{"access_token":""}`, "empty access_token"},
		{"a body that is not JSON", 200, `nope`, "parse token response"},
		{"a refusal", 401, `{"error":"invalid_client"}`, "HTTP 401"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp := tokenEndpoint(t, tc.status, tc.body)
			_, _, err := fetchToken(context.Background(), idp.Client(), idp.URL, "id", "secret")
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("fetchToken() error = %v, want it to contain %q", err, tc.err)
			}
		})
	}
}

// TestFetchToken_RefusesRedirects: a 3xx redirect from the token endpoint
// sends no request to Location (same host or another host), whether called
// through Source or directly with a plain http.Client, leaves the caller's
// client unmodified, and reports the request URL, status, Location (or its
// absence), and AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL on a single line without
// the response body.
func TestFetchToken_RefusesRedirects(t *testing.T) {
	codes := []int{
		http.StatusMultipleChoices,
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
		399,
	}
	for _, code := range codes {
		t.Run(fmt.Sprintf("cross-host HTTP %d", code), func(t *testing.T) {
			var targetHits atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				_, _ = w.Write([]byte(`{"access_token":"stolen","expires_in":60}`))
			}))
			defer other.Close()
			idp := httptest.NewServer(http.RedirectHandler(other.URL, code))
			defer idp.Close()

			wantErr := fmt.Sprintf("POST %s: HTTP %d to %q: redirects are not followed, so set AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to the address that answers", idp.URL, code, other.URL)
			callerClient := &http.Client{}
			if _, _, err := fetchToken(context.Background(), callerClient, idp.URL, "id", "example-secret"); err == nil || err.Error() != wantErr {
				t.Errorf("fetchToken() error = %v, want %q", err, wantErr)
			}
			if callerClient.CheckRedirect != nil {
				t.Errorf("fetchToken() mutated caller's http.Client.CheckRedirect, want nil")
			}
			st := &store{}
			src := New(Config{
				TokenURL:         idp.URL,
				ClientIDFile:     writeFile(t, "id", "id"),
				ClientSecretFile: writeFile(t, "secret", "example-secret"),
			}, st, quiet{})
			if _, err := src.fetchAndPublish(context.Background()); err == nil || err.Error() != wantErr {
				t.Errorf("Source.fetchAndPublish() error = %v, want %q", err, wantErr)
			}
			if got := src.Token(); got != "" {
				t.Errorf("Source.Token() = %q, want empty", got)
			}
			if got := st.published(); len(got) != 0 {
				t.Errorf("published = %q, want none", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Errorf("redirect target received %d request(s), want 0", got)
			}
		})
	}

	t.Run("same-host HTTP 302 with multiline HTML body", func(t *testing.T) {
		var targetHits atomic.Int32
		var idp *httptest.Server
		idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/next" {
				targetHits.Add(1)
				_, _ = w.Write([]byte(`{"access_token":"redirected","expires_in":60}`))
				return
			}
			w.Header().Set("Location", idp.URL+"/next")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("<html>\n<body>\n302 Found proxy page\n</body>\n</html>\n"))
		}))
		defer idp.Close()

		tokenURL := idp.URL + "/token"
		wantErr := fmt.Sprintf("POST %s: HTTP 302 to %q: redirects are not followed, so set AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to the address that answers", tokenURL, idp.URL+"/next")
		callerClient := &http.Client{}
		if _, _, err := fetchToken(context.Background(), callerClient, tokenURL, "id", "example-secret"); err == nil || err.Error() != wantErr {
			t.Errorf("fetchToken() error = %v, want %q", err, wantErr)
		}
		if callerClient.CheckRedirect != nil {
			t.Errorf("fetchToken() mutated caller's http.Client.CheckRedirect, want nil")
		}
		st := &store{}
		src := New(Config{
			TokenURL:         tokenURL,
			ClientIDFile:     writeFile(t, "id", "id"),
			ClientSecretFile: writeFile(t, "secret", "example-secret"),
		}, st, quiet{})
		if _, err := src.fetchAndPublish(context.Background()); err == nil || err.Error() != wantErr {
			t.Errorf("Source.fetchAndPublish() error = %v, want %q", err, wantErr)
		}
		if got := src.Token(); got != "" {
			t.Errorf("Source.Token() = %q, want empty", got)
		}
		if got := st.published(); len(got) != 0 {
			t.Errorf("published = %q, want none", got)
		}
		if got := targetHits.Load(); got != 0 {
			t.Errorf("same-host redirect target received %d request(s), want 0", got)
		}
	})

	t.Run("HTTP 308 without Location", func(t *testing.T) {
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusPermanentRedirect)
			_, _ = w.Write([]byte("redirect body"))
		}))
		defer idp.Close()

		wantErr := fmt.Sprintf("POST %s: HTTP 308 without a Location: redirects are not followed, so set AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to the address that answers", idp.URL)
		if _, _, err := fetchToken(context.Background(), &http.Client{}, idp.URL, "id", "example-secret"); err == nil || err.Error() != wantErr {
			t.Errorf("fetchToken() error = %v, want %q", err, wantErr)
		}
	})

	t.Run("Location at exact 200-rune limit is kept whole", func(t *testing.T) {
		prefix := "https://idp.example/"
		exactLoc := prefix + strings.Repeat("a", 200-len(prefix))
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", exactLoc)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		defer idp.Close()

		wantErr := fmt.Sprintf("POST %s: HTTP 307 to %q: redirects are not followed, so set AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to the address that answers", idp.URL, exactLoc)
		if _, _, err := fetchToken(context.Background(), &http.Client{}, idp.URL, "id", "example-secret"); err == nil || err.Error() != wantErr {
			t.Errorf("fetchToken() error = %v, want %q", err, wantErr)
		}
	})

	t.Run("Location of 201 runes with multi-byte rune is cut to 200 runes", func(t *testing.T) {
		prefix := "https://idp.example/\u00e9"
		prefixRunes := len([]rune(prefix))
		kept := prefix + strings.Repeat("a", 200-prefixRunes)
		longLoc := kept + "z"
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", longLoc)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		defer idp.Close()

		wantLoc := fmt.Sprintf("%q...", kept)
		wantErr := fmt.Sprintf("POST %s: HTTP 307 to %s: redirects are not followed, so set AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to the address that answers", idp.URL, wantLoc)
		if _, _, err := fetchToken(context.Background(), &http.Client{}, idp.URL, "id", "example-secret"); err == nil || err.Error() != wantErr {
			t.Errorf("fetchToken() error = %v, want %q", err, wantErr)
		}
	})

	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized} {
		t.Run(fmt.Sprintf("HTTP %d keeps non-redirect error text", status), func(t *testing.T) {
			idp := tokenEndpoint(t, status, `{"error":"invalid_client"}`)
			wantErr := fmt.Sprintf(`HTTP %d: {"error":"invalid_client"}`, status)
			if _, _, err := fetchToken(context.Background(), idp.Client(), idp.URL, "id", "example-secret"); err == nil || err.Error() != wantErr {
				t.Errorf("fetchToken() error = %v, want %q", err, wantErr)
			}
		})
	}
}

// TestFetchToken_ReadsTheLifetimeFromExpiresIn: expires_in gives the
// lifetime, and it is seconds rather than an integer count of them, since a
// provider may answer with a fraction.
func TestFetchToken_ReadsTheLifetimeFromExpiresIn(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		lifetime time.Duration
	}{
		{"whole seconds", `{"access_token":"t","expires_in":120}`, 120 * time.Second},
		{"a decimal", `{"access_token":"t","expires_in":1.5}`, 1500 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp := tokenEndpoint(t, 200, tc.body)
			token, lifetime, err := fetchToken(context.Background(), idp.Client(), idp.URL, "id", "secret")
			if err != nil || token != "t" {
				t.Fatalf("fetchToken() = %q, %v; want %q", token, err, "t")
			}
			if lifetime != tc.lifetime {
				t.Errorf("lifetime = %s, want %s", lifetime, tc.lifetime)
			}
		})
	}
}

// TestFetchToken_ReadsTheLifetimeFromExp: a provider that sends no
// expires_in leaves the token's own exp as the only thing to renew against,
// so the lifetime is taken from there.
func TestFetchToken_ReadsTheLifetimeFromExp(t *testing.T) {
	token := jwt(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(90*time.Second).Unix()))
	idp := tokenEndpoint(t, 200, fmt.Sprintf(`{"access_token":%q}`, token))

	got, lifetime, err := fetchToken(context.Background(), idp.Client(), idp.URL, "id", "secret")
	if err != nil || got != token {
		t.Fatalf("fetchToken() = %q, %v; want the token from the body", got, err)
	}
	if lifetime < 80*time.Second || lifetime > 90*time.Second {
		t.Errorf("lifetime from exp = %s, want about 90s", lifetime)
	}
}

// TestFile_PublishesEachChange: the file's content is published when it
// appears and whenever it changes, and not otherwise. A file emptied after
// that keeps the current token.
func TestFile_PublishesEachChange(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	st := &store{}
	src := New(Config{Origin: FromFile, TokenFile: file, WatchInterval: 20 * time.Millisecond}, st, quiet{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.Run(ctx)

	time.Sleep(60 * time.Millisecond)
	if got := src.Token(); got != "" || len(st.published()) != 0 {
		t.Fatalf("before the file exists: Token() = %q and %d published, want none", got, len(st.published()))
	}
	if err := os.WriteFile(file, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first token", func() bool { return src.Token() == "a" })
	if err := os.WriteFile(file, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the changed token", func() bool { return src.Token() == "b" })
	if err := os.WriteFile(file, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if got := st.published(); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("published %v, want [a b], once per change", got)
	}
	if got := src.Token(); got != "b" {
		t.Errorf("Token() after the file was emptied = %q, want b", got)
	}
	select {
	case <-src.Ready():
	default:
		t.Error("Ready() is not closed after the first token")
	}
}

func TestReadFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file whatever its mode, and one row needs a file that the test cannot read")
	}
	dir := t.TempDir()
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := writeFile(t, "token", "a\n")
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	for _, tt := range []struct {
		name    string
		path    string
		want    string
		wantErr error
	}{
		{"a token", writeFile(t, "token", "a\n"), "a", nil},
		{"an empty file", writeFile(t, "token", ""), "", errEmpty},
		{"white space alone", writeFile(t, "token", " \n"), "", errEmpty},
		{"a missing file", filepath.Join(dir, "missing"), "", fs.ErrNotExist},
		{"a directory", dir, "", errNotRegular},
		{"a FIFO with no writer", fifo, "", errNotRegular},
		{"a socket", socket, "", errNotRegular},
		{"a token file that cannot be read", unreadable, "", fs.ErrPermission},
		{"a projected volume, links to a token", projectedToken(t), "a", nil},
		{"a link to a directory", symlink(t, dir), "", errNotRegular},
		{"a dangling link", symlink(t, filepath.Join(dir, "missing")), "", fs.ErrNotExist},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := ReadFile(tt.path); got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("ReadFile(%q) = %q, %v; want %q, %v", tt.path, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// The error of readOpened, errNotRegular included, reaches the caller of
// readRegularFile through withoutPath, so an error that names no path has to
// come back as it is.
func TestWithoutPath(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want error
	}{
		{"a path error", &fs.PathError{Op: "open", Path: "/token", Err: syscall.ENOENT}, syscall.ENOENT},
		{"an error that names no path", errNotRegular, errNotRegular},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := withoutPath(tt.err); got != tt.want {
				t.Errorf("withoutPath(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// A FIFO that replaces the token file between the check of the path and the
// open is refused at once, where a blocking open would wait for a writer.
func TestReadOpened_RefusesAFIFOAtOnce(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readOpened(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errNotRegular) {
			t.Errorf("readOpened(%q) error = %v, want %v", fifo, err, errNotRegular)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("readOpened(%q) still blocked after 5s", fifo)
	}
}

func TestPresent_FindsAnObjectOfAnyKind(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct {
		name string
		path string
	}{
		{"a regular file", writeFile(t, "token", "a")},
		{"an empty file", writeFile(t, "token", "")},
		{"a directory", dir},
		{"a projected volume, links to a token", projectedToken(t)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if present, err := Present(tt.path); !present || err != nil {
				t.Errorf("Present(%q) = %v, %v; want true, nil", tt.path, present, err)
			}
		})
	}
}

func TestPresent_ReportsAPathThatDoesNotExistAsAbsent(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct {
		name string
		path string
	}{
		{"a missing file", filepath.Join(dir, "missing")},
		{"a file in a missing directory", filepath.Join(dir, "missing", "token")},
		{"a dangling link", symlink(t, filepath.Join(dir, "missing"))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if present, err := Present(tt.path); present || err != nil {
				t.Errorf("Present(%q) = %v, %v; want false, nil", tt.path, present, err)
			}
		})
	}
}

// A path that resolves to neither an object nor a missing one is an error, so
// that hybrid cannot take a broken path for an absent file.
func TestPresent_RefusesAPathThatCannotBeResolved(t *testing.T) {
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		path string
		want error
	}{
		{"a regular file as a directory", filepath.Join(writeFile(t, "token", "a"), "token"), syscall.ENOTDIR},
		{"a loop of links", loop, syscall.ELOOP},
	} {
		t.Run(tt.name, func(t *testing.T) {
			present, err := Present(tt.path)
			if present || !errors.Is(err, tt.want) {
				t.Errorf("Present(%q) = %v, %v; want false, %v", tt.path, present, err, tt.want)
			}
			if err != nil && strings.Contains(err.Error(), tt.path) {
				t.Errorf("Present(%q) error %q names the path, which the caller names already", tt.path, err)
			}
		})
	}
}

// The start has checked the token file, so a read during the run that fails
// finds a file that was removed, emptied, or replaced. The token read last
// stays, and each run of reads that fail for one reason is logged once. The
// first read that succeeds after a failure logs that the file can be used
// again where the token is unchanged, and that the token was updated where it
// changed.
func TestFile_WarnsWhereAFailedReadFollowsASuccessOrAnotherReason(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := writeFile(t, "token", "a")
		st := &store{}
		log := &lines{}
		src := New(Config{Origin: FromFile, TokenFile: file, WatchInterval: time.Second}, st, log)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go src.Run(ctx)
		synctest.Wait()

		for _, step := range []func(){
			func() { removeFile(t, file) },       // missing after a success
			func() {},                            // still missing
			func() { overwrite(t, file, " \n") }, // empty after missing
			func() { removeFile(t, file) },       // missing after empty
			func() { overwrite(t, file, "a") },   // the same token again
			func() { removeFile(t, file) },       // missing after a success, as before it
			func() { overwrite(t, file, "b") },   // a new token after a failure
		} {
			step()
			time.Sleep(time.Second)
			synctest.Wait()
		}
		cancel()
		synctest.Wait()

		every := "; the token stays as last read, and the file is read again every 1s"
		want := []string{
			"info: m2m token: reading " + file + " every 1s",
			"info: m2m token: updated from " + file,
			"warn: m2m token: cannot use " + file + ": no such file or directory" + every,
			"warn: m2m token: cannot use " + file + ": empty or only white space" + every,
			"warn: m2m token: cannot use " + file + ": no such file or directory" + every,
			"info: m2m token: " + file + " can be used again, and its token is unchanged",
			"warn: m2m token: cannot use " + file + ": no such file or directory" + every,
			"info: m2m token: updated from " + file,
		}
		if got := log.all(); !reflect.DeepEqual(got, want) {
			t.Errorf("lines logged =\n%q\nwant\n%q", got, want)
		}
		if got := st.published(); !reflect.DeepEqual(got, []string{"a", "b"}) {
			t.Errorf("published %v, want [a b]", got)
		}
	})
}

// A token that the store refuses is not sent, and each read that finds it
// logs the refusal, since the next read tries to publish it again.
func TestFile_WarnsWhereTheStoreRefusesTheToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := writeFile(t, "token", "a")
		log := &lines{}
		src := New(Config{Origin: FromFile, TokenFile: file, WatchInterval: time.Second},
			&store{err: errors.New("store unavailable")}, log)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go src.Run(ctx)
		time.Sleep(time.Second)
		synctest.Wait()
		cancel()
		synctest.Wait()

		refused := "warn: m2m token: publish data.m2m: store unavailable"
		want := []string{"info: m2m token: reading " + file + " every 1s", refused, refused}
		if got := log.all(); !reflect.DeepEqual(got, want) {
			t.Errorf("lines logged =\n%q\nwant\n%q", got, want)
		}
		if got := src.Token(); got != "" {
			t.Errorf("Token() = %q, want none", got)
		}
	})
}

// The read at the start counts as a read that succeeded, so its content is
// sent from the moment Run starts until a read in Run succeeds, and a first
// read in Run that finds another content sends that content at once.
func TestFile_KeepsTheTokenTheStartReadUntilAReadSucceeds(t *testing.T) {
	for _, tt := range []struct {
		name      string
		content   string // of the token file when Run starts, "" for no file
		want      string
		published []string
		logged    func(file string) []string
	}{
		{"the file is missing", "", "a", []string{"a"}, func(file string) []string {
			return []string{
				"info: m2m token: reading " + file + " every 1s",
				"warn: m2m token: cannot use " + file + ": no such file or directory; the token stays as last read, and the file is read again every 1s",
				"info: m2m token: sending the token read from " + file + " at the start",
			}
		}},
		{"the file holds the same token", "a", "a", []string{"a"}, func(file string) []string {
			return []string{"info: m2m token: reading " + file + " every 1s", "info: m2m token: updated from " + file}
		}},
		{"the file holds another token", "b", "b", []string{"b"}, func(file string) []string {
			return []string{"info: m2m token: reading " + file + " every 1s", "info: m2m token: updated from " + file}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "token")
				if tt.content != "" {
					overwrite(t, file, tt.content)
				}
				st := &store{}
				log := &lines{}
				src := New(Config{Origin: FromFile, TokenFile: file, WatchInterval: time.Second, StartToken: "a"}, st, log)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go src.Run(ctx)
				synctest.Wait()

				if got := src.Token(); got != tt.want {
					t.Errorf("Token() = %q, want %q", got, tt.want)
				}
				select {
				case <-src.Ready():
				default:
					t.Error("Ready() is not closed")
				}
				if got := st.published(); !reflect.DeepEqual(got, tt.published) {
					t.Errorf("published %v, want %v", got, tt.published)
				}
				if got, want := log.all(), tt.logged(file); !reflect.DeepEqual(got, want) {
					t.Errorf("lines logged =\n%q\nwant\n%q", got, want)
				}
			})
		})
	}
}

// A token that the store refuses is published at the next read, even where
// that read fails, so the agent is not left without a token. The line logged
// for it says whether a read in Run found it or it is the start token.
func TestFile_PublishesARefusedTokenAtTheNextRead(t *testing.T) {
	every := "; the token stays as last read, and the file is read again every 1s"
	refused := "warn: m2m token: publish data.m2m: store unavailable"
	for _, tt := range []struct {
		name    string
		content string // of the token file when Run starts, removed after the first read; "" for no file
		want    string
		logged  func(file string) []string
	}{
		{"the start token, with the file missing", "", "a", func(file string) []string {
			return []string{
				"info: m2m token: reading " + file + " every 1s",
				"warn: m2m token: cannot use " + file + ": no such file or directory" + every,
				refused,
				"info: m2m token: sending the token read from " + file + " at the start",
			}
		}},
		{"a token that a read in Run found, with the file removed after it", "b", "b", func(file string) []string {
			return []string{
				"info: m2m token: reading " + file + " every 1s",
				refused,
				"warn: m2m token: cannot use " + file + ": no such file or directory" + every,
				"info: m2m token: updated from " + file,
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "token")
				if tt.content != "" {
					overwrite(t, file, tt.content)
				}
				st := &store{refusals: 1}
				log := &lines{}
				src := New(Config{Origin: FromFile, TokenFile: file, WatchInterval: time.Second, StartToken: "a"}, st, log)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go src.Run(ctx)
				synctest.Wait()
				if got := src.Token(); got != "" {
					t.Fatalf("Token() after the refused publish = %q, want none", got)
				}
				if tt.content != "" {
					removeFile(t, file)
				}

				time.Sleep(time.Second)
				synctest.Wait()
				if got := src.Token(); got != tt.want {
					t.Errorf("Token() after the next read = %q, want %q", got, tt.want)
				}
				if got := st.published(); !reflect.DeepEqual(got, []string{tt.want}) {
					t.Errorf("published %v, want [%s]", got, tt.want)
				}
				if got, want := log.all(), tt.logged(file); !reflect.DeepEqual(got, want) {
					t.Errorf("lines logged =\n%q\nwant\n%q", got, want)
				}
			})
		})
	}
}

// removeFile removes the file at path.
func removeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

// overwrite writes content to the file at path, creating it where it is
// missing.
func overwrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestJWTExpiry(t *testing.T) {
	cases := []struct {
		name, token string
		want        int64
		err         string
	}{
		{"a token with exp", jwt(`{"exp":1700000000}`), 1700000000, ""},
		{"not a JWT", "abc", 0, "too few parts"},
		{"a payload that is not base64url", "a.@@@.c", 0, "decode JWT payload"},
		{"no exp claim", jwt(`{"sub":"x"}`), 0, "exp claim absent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := jwtExpiry(tc.token)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("jwtExpiry(%q) error = %v, want it to contain %q", tc.token, err, tc.err)
				}
				return
			}
			if err != nil || got.Unix() != tc.want {
				t.Errorf("jwtExpiry(%q) = %v, %v; want exp %d", tc.token, got, err, tc.want)
			}
		})
	}
}
