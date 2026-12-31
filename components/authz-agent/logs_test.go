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

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"authz-agent/internal/token/tokentest"
)

// forged is a line in the format of the platform log, after a line feed.
const forged = "\n[2026-12-30T00:00:00.000] [WARN] forged"

// forgedInLog is forged as a line of the log may hold it.
const forgedInLog = `\n[2026-12-30T00:00:00.000] [WARN] forged`

// lineStart is how the platform log starts a line.
var lineStart = regexp.MustCompile(`^\[[^\]]+\] \[[A-Z]+\] \[request_id=`)

// maxTestLine is above the length of a line with two arguments of 4096 bytes.
const maxTestLine = 10000

// runAsAgentWithoutRoots does what [runAsAgent] does, in a process that trusts
// no certificate authority. The Go verifier then checks certificates on every
// platform, as it does on Linux, and puts the names of a certificate for
// another host into its error.
func runAsAgentWithoutRoots() {
	if os.Getenv("TEST_PROVIDERS_DIR") != "" {
		x509.SetFallbackRoots(x509.NewCertPool())
		runAsAgent()
	}
}

// checkLogOfAgent runs the agent with env in a child process of the current
// test, waits until a line of its log holds marker, and checks that every line
// up to it starts as the platform log starts one and has a limited length. It
// returns the line with marker. The test calls [runAsAgentWithoutRoots] first.
// started, where it is not nil, runs beside the agent with the addresses of its
// two ports, and the agent runs until started returns: the agent logs a failed
// call before it answers the request that made it.
func checkLogOfAgent(t *testing.T, env []string, marker string, started func(ctx context.Context, public, internal string)) string {
	t.Helper()
	parent, _, _ := strings.Cut(t.Name(), "/")
	public, internal := freeAddress(t), freeAddress(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	agent := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+parent+"$")
	agent.Env = append(childOf(t), "GODEBUG=x509usefallbackroots=1", "AUTHZ_PUBLIC_ADDR="+public, "AUTHZ_HTTP_ADDR="+internal)
	agent.Env = append(agent.Env, env...)
	stdout, err := agent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	defer func() {
		cancel()
		<-done
		_ = agent.Wait()
	}()
	go func() {
		defer close(done)
		if started != nil {
			started(ctx, public, internal)
		}
	}()
	out := bufio.NewReader(stdout)
	var last string
	for {
		line, err := out.ReadString('\n')
		if err != nil {
			t.Fatalf("the log of the agent ended with %v before a line with %q; last line: %.500q", err, marker, last)
		}
		last = line
		if !lineStart.MatchString(line) || len(line) > maxTestLine {
			t.Errorf("a line of %d bytes, want one of at most %d that starts as the platform log starts it: %.500q", len(line), maxTestLine, line)
		}
		if strings.Contains(line, marker) {
			<-done
			return line
		}
	}
}

// certifiedFor serves TLS on localhost with a self-signed certificate for
// names, and returns its URL.
func certifiedFor(t *testing.T, names ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
}

// answering serves status and body on every path, and returns its URL.
func answering(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// withTokenEndpoint is the environment of an agent with client credentials
// for the token endpoint at url.
func withTokenEndpoint(t *testing.T, url string) []string {
	t.Helper()
	credentials := clientCredentials(t)
	credentials["AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"] = url
	return environ(credentials)
}

// withToken is the environment of an agent whose token endpoint issues a token.
func withToken(t *testing.T) []string {
	t.Helper()
	return withTokenEndpoint(t, answering(t, http.StatusOK, `{"access_token":"client-credentials-token","expires_in":300}`))
}

func quotedJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStart_LogsAnAnswerOfTheTokenEndpointOnOneShortLine(t *testing.T) {
	runAsAgentWithoutRoots()
	digits := strings.Repeat("0", 300000)
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1` + digits + `}`))
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"a page of 1 MiB with a line break", http.StatusBadGateway, "<html>" + forged + strings.Repeat("0\n", 1<<19),
			"HTTP 502: <html>" + forgedInLog},
		{"an expires_in out of range", http.StatusOK, `{"access_token":"t","expires_in":1` + digits + `}`,
			"parse token response: "},
		{"a JWT whose exp is out of range", http.StatusOK, `{"access_token":"e30.` + payload + `.s"}`,
			"expires_in absent and JWT exp unreadable: "},
		{"a short OAuth error", http.StatusBadRequest, `{"error":"invalid_client"}`,
			`HTTP 400: {"error":"invalid_client"}; retrying in `},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := checkLogOfAgent(t, withTokenEndpoint(t, answering(t, tc.status, tc.body)), "m2m token: fetch failed: ", nil)
			if !strings.Contains(line, tc.want) || !strings.Contains(line, "; retrying in ") {
				t.Errorf("the warning = %q, want one that holds %q and the delay of the retry", line, tc.want)
			}
		})
	}
}

// Each server is one the agent calls at its start.
func TestStart_LogsTheNamesOfACertificateOnOneShortLine(t *testing.T) {
	runAsAgentWithoutRoots()
	many := make([]string, 90)
	for i := range many {
		many[i] = strings.Repeat("n", 2000)
	}
	for _, server := range []struct {
		name   string
		env    func(t *testing.T, url string) []string
		marker string
		end    string
	}{
		{"the token endpoint", withTokenEndpoint, "m2m token: fetch failed: ", "; retrying in "},
		{"the policy source", func(t *testing.T, url string) []string {
			return append(withToken(t), "AUTHZ_PAP_CLIENT_SOURCE_URL="+url)
		}, "policies: pull failed, ", "not localhost"},
		{"tenant-manager", func(t *testing.T, url string) []string {
			return append(withToken(t), "AUTHZ_DEFAULT_TENANT=acme", "AUTHZ_TENANT_MANAGER_URL="+url)
		}, "is not resolved via tenant-manager", "; the service is not ready, retrying in "},
	} {
		for _, tc := range []struct {
			name  string
			names []string
			want  string
		}{
			{"a line feed", []string{"other.example" + forged}, "valid for other.example" + forgedInLog + ", not localhost"},
			{"a carriage return and an escape sequence", []string{"other.example\r\x1b[2K[INFO] forged"},
				`valid for other.example\r\x1b[2K[INFO] forged, not localhost`},
			{"90 names of 2000 bytes", many, "valid for nnn"},
		} {
			t.Run(server.name+"/"+tc.name, func(t *testing.T) {
				line := checkLogOfAgent(t, server.env(t, certifiedFor(t, tc.names...)), server.marker, nil)
				if !strings.Contains(line, tc.want) || !strings.Contains(line, server.end) {
					t.Errorf("the warning = %q, want one that holds %q and %q", line, tc.want, server.end)
				}
			})
		}
	}
}

func TestStart_LogsTextOfThePolicyExportOnOneShortLine(t *testing.T) {
	runAsAgentWithoutRoots()
	const readsPIP = "subject.g == 'x'"
	pip := func(placeholder string) string {
		return `{"tenantId": "default", "name": "subject.g", "pipType": "GENERAL", "url": "http://pip.invalid",
			"requestAttributes": {"p": ` + quotedJSON(t, placeholder) + `}}`
	}
	// unreadable is a set of tenant whose combining algorithm is none.
	unreadable := func(tenant string) string {
		return strings.ReplaceAll(strings.ReplaceAll(policySetOf("TENANT", "true"), `"TENANT"`, quotedJSON(t, tenant)),
			"DENY_UNLESS_PERMIT", "NONE")
	}
	for _, tc := range []struct {
		name, pips, set, marker, want string
	}{
		{"a placeholder of requestAttributes", pip("${subject.zz" + forged + "}"), policySetOf("default", readsPIP),
			"cannot evaluate a part", "${subject.zz" + forgedInLog + "}"},
		{"a condition that does not parse", "", policySetOf("default", "resource.a === "+forged),
			"tenant default: ", forgedInLog},
		{"an unknown key of a set", "", strings.Replace(policySetOf("default", "true"), `"name": "s"`,
			`"name": "s", `+quotedJSON(t, "k"+forged)+`: 1`, 1), "tenant default: ", "k" + forgedInLog},
		{"a tenant with a line feed, in the warning of the load", "", unreadable("b" + forged),
			"candidate snapshot rejected", "policies: tenant b" + forgedInLog + ": "},
		{"a tenant with a line feed, in the warning of the pull", "", unreadable("b" + forged),
			"have no snapshot", "deny every request: b" + forgedInLog},
		{"a tenant of 300000 bytes", "", unreadable(strings.Repeat("b", 300000)),
			"have no snapshot", "deny every request: bbb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/pips") {
					_, _ = io.WriteString(w, `{"pips": [`+tc.pips+`]}`)
					return
				}
				_, _ = io.WriteString(w, `{"policySets": [`+tc.set+`]}`)
			}))
			defer source.Close()
			line := checkLogOfAgent(t, append(withToken(t), "AUTHZ_PAP_CLIENT_SOURCE_URL="+source.URL), tc.marker, nil)
			if !strings.Contains(line, tc.want) {
				t.Errorf("the warning = %q, want one that holds %q", line, tc.want)
			}
		})
	}
}

func TestStart_LogsTextOfAPIPOnOneShortLine(t *testing.T) {
	runAsAgentWithoutRoots()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Location"] = []string{"http://evil\u0085WARN.example/x"}
		w.WriteHeader(http.StatusFound)
	}))
	defer redirecting.Close()
	for _, tc := range []struct{ name, url, want string }{
		{"a certificate name with a line feed", certifiedFor(t, "other.example"+forged),
			"valid for other.example" + forgedInLog + ", not localhost), so the PIP fails until a call of it answers"},
		{"a redirect to a host with a next-line character", redirecting.URL,
			`a redirect to http://evil\u0085WARN.example, and the agent does not follow it`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := tokentest.NewIssuer()
			defer issuer.Close()
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/pips") {
					_, _ = io.WriteString(w, `{"pips": [{"tenantId": "default", "name": "subject.g", "pipType": "GENERAL", "url": "`+tc.url+`"}]}`)
					return
				}
				_, _ = io.WriteString(w, `{"policySets": [`+strings.Replace(policySetOf("default", "subject.g == 'x'"), "'doc'", "'Order'", 1)+`]}`)
			}))
			defer source.Close()
			env := append(withToken(t), "TEST_PROVIDERS_DIR="+providerDir(t, identityProvider(issuer)), "AUTHZ_PAP_CLIENT_SOURCE_URL="+source.URL)
			token := issuer.Sign(issuer.Claims())
			line := checkLogOfAgent(t, env, "so the PIP fails", func(ctx context.Context, public, internal string) {
				if err := askOnceReady(ctx, public, internal, token); err != nil && ctx.Err() == nil {
					t.Errorf("ask the agent for a decision: %v", err)
				}
			})
			if !strings.Contains(line, tc.want) {
				t.Errorf("the warning = %q, want one that holds %q", line, tc.want)
			}
		})
	}
}

// askOnceReady waits until the agent at internal is ready, and asks its public
// port for one decision about an Order.
func askOnceReady(ctx context.Context, public, internal, token string) error {
	for {
		resp, err := http.Get("http://" + internal + "/ready")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("the agent is not ready")
		case <-time.After(20 * time.Millisecond):
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+public+"/access/v1/check/resource",
		strings.NewReader(`{"operation": "read", "type": "Order", "resource": {}}`))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
