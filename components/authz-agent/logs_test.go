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
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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
// test and returns the first line of its output that holds marker. It checks
// every line that the agent writes, to the standard error too: the line starts
// as the platform log starts one, has a limited length, and holds printable
// characters only. The test calls [runAsAgentWithoutRoots] first. started, where
// it is not nil, runs beside the agent with the addresses of its two ports. The
// agent runs until the line is written and started returns: the agent logs a
// failed call before it answers the request that made it.
func checkLogOfAgent(t *testing.T, env []string, marker string, started func(ctx context.Context, public, internal string)) string {
	t.Helper()
	parent, _, _ := strings.Cut(t.Name(), "/")
	public, internal := freeAddress(t), freeAddress(t)
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	agent := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+parent+"$")
	agent.Env = append(childOf(t), "GODEBUG=x509usefallbackroots=1", "AUTHZ_PUBLIC_ADDR="+public, "AUTHZ_HTTP_ADDR="+internal)
	agent.Env = append(agent.Env, env...)
	output, err := agent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	agent.Stderr = agent.Stdout
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if started != nil {
			started(ctx, public, internal)
		}
	}()
	var found, last string
	bad := 0
	// a line that the end of the agent cut short is not complete, and not read
	for out := bufio.NewReader(output); ; {
		line, err := out.ReadString('\n')
		if err != nil {
			break
		}
		last = line
		text := strings.TrimSuffix(line, "\n")
		if fault := faultOfLine(text); fault != "" {
			// a forged text may hold thousands of lines
			if bad++; bad <= 5 {
				t.Errorf("a line %s: %.500q", fault, text)
			}
		}
		if found == "" && strings.Contains(line, marker) {
			found = line
			go func() {
				<-done
				stop()
			}()
		}
	}
	stop()
	<-done
	_ = agent.Wait()
	if bad > 5 {
		t.Errorf("%d lines like these in all", bad)
	}
	if found == "" {
		t.Fatalf("the agent wrote no line with %q; last line: %.500q", marker, last)
	}
	return found
}

// faultOfLine says what makes text no line of the log of the agent, "" where
// nothing does.
func faultOfLine(text string) string {
	if !lineStart.MatchString(text) {
		return "that does not start as the platform log starts one"
	}
	if len(text) > maxTestLine {
		return fmt.Sprintf("of %d bytes, over %d", len(text), maxTestLine)
	}
	if i := strings.IndexFunc(text, func(r rune) bool { return r == utf8.RuneError || !strconv.IsPrint(r) }); i >= 0 {
		return fmt.Sprintf("with an unprintable character at byte %d, %.20q", i, text[i:])
	}
	return ""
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

// net/http writes what arrives on an idle connection through package log.
func TestStart_LogsUnsolicitedBytesOfTheTokenEndpointOnOneShortLine(t *testing.T) {
	runAsAgentWithoutRoots()
	const token = `{"access_token":"client-credentials-token","expires_in":300}`
	unsolicited := "FORGED\n" + strings.Repeat("\x00", 4000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("take the connection over: %v", err)
			return
		}
		t.Cleanup(func() { _ = conn.Close() })
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s%s", len(token), token, unsolicited)
	}))
	defer srv.Close()
	line := checkLogOfAgent(t, withTokenEndpoint(t, srv.URL), "on idle HTTP channel", nil)
	if want := `starting with "FORGED\n\x00`; !strings.Contains(line, want) || !strings.Contains(line, "[WARN]") {
		t.Errorf("the line of net/http = %q, want a warning that holds %q", line, want)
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
			header := http.Header{"Authorization": {"Bearer " + issuer.Sign(issuer.Claims())}}
			line := checkLogOfAgent(t, env, "so the PIP fails", func(ctx context.Context, public, internal string) {
				if _, err := askOnceReady(ctx, public, internal, header); err != nil && ctx.Err() == nil {
					t.Errorf("ask the agent for a decision: %v", err)
				}
			})
			if !strings.Contains(line, tc.want) {
				t.Errorf("the warning = %q, want one that holds %q", line, tc.want)
			}
		})
	}
}

// headersInLog names each header of a request that the log writes, with its
// field in a line.
var headersInLog = []struct{ header, field string }{
	{"X-Request-Id", "request_id"},
	{"Tenant", "tenant_id"},
	{"X-Channel-Request-Id", "x_channel_request_id"},
}

// hostileID holds characters that end a line or change how a terminal shows it,
// a tab, and a byte that is not UTF-8. An HTTP server accepts each of them in
// the value of a header.
const hostileID = "rid\xc2\x85\xe2\x80\xa8\xc2\x9b2K\xe2\x80\xae\t\xffEND"

// hostileIDInLog is hostileID as a line of the log may hold it.
const hostileIDInLog = `rid\u0085\u2028\u009b2K\u202e\t\xffEND`

// The request is refused, and warned about at the default log level, because
// its header Tenant contradicts the tenant-id claim of its Incoming-Token.
func TestStart_LogsTheHeadersOfARequestOnOneShortLine(t *testing.T) {
	runAsAgentWithoutRoots()
	issuer := tokentest.NewIssuer()
	defer issuer.Close()
	claims := issuer.Claims()
	claims["tenant-id"] = "acme"
	caller, user := issuer.Sign(issuer.Claims()), issuer.Sign(claims)
	for _, h := range headersInLog {
		for _, tc := range []struct{ name, value, want string }{
			{"unprintable characters", hostileID, hostileIDInLog},
			{"6000 bytes", strings.Repeat("x", 6000), strings.Repeat("x", 2045) + " … " + strings.Repeat("x", 2045)},
			{"an ordinary ID", "0f8fad5b-d9cb-469f-a165-70867728950e", "0f8fad5b-d9cb-469f-a165-70867728950e"},
		} {
			t.Run(h.header+"/"+tc.name, func(t *testing.T) {
				env := append(withToken(t), "TEST_PROVIDERS_DIR="+providerDir(t, identityProvider(issuer)),
					"AUTHZ_PAP_CLIENT_SOURCE_URL="+answering(t, http.StatusOK, `{"policySets": [], "pips": []}`))
				header := http.Header{"Authorization": {"Bearer " + caller}, "Incoming-Token": {"Bearer " + user}, "Tenant": {"other"}}
				header.Set(h.header, tc.value)
				line := checkLogOfAgent(t, env, "and the tenant-id claim of Incoming-Token names", func(ctx context.Context, public, internal string) {
					if status, err := askOnceReady(ctx, public, internal, header); err != nil || status != http.StatusForbidden {
						t.Errorf("the request is answered %d, %v, want 403", status, err)
					}
				})
				if want := "[" + h.field + "=" + tc.want + "]"; !strings.Contains(line, want) {
					t.Errorf("the warning = %q, want one that holds %q", line, want)
				}
			})
		}
	}
}

// At debug the platform libraries write the headers in lines of their own.
func TestStart_LogsTheHeadersOfARequestAtDebugOnOneShortLine(t *testing.T) {
	runAsAgentWithoutRoots()
	issuer := tokentest.NewIssuer()
	defer issuer.Close()
	env := append(withToken(t), "LOG_LEVEL=debug", "TEST_PROVIDERS_DIR="+providerDir(t, identityProvider(issuer)),
		"AUTHZ_PAP_CLIENT_SOURCE_URL="+answering(t, http.StatusOK, `{"policySets": [], "pips": []}`))
	header := http.Header{"Authorization": {"Bearer none"}, "Accept-Language": {hostileID}}
	for _, h := range headersInLog {
		header.Set(h.header, hostileID)
	}
	line := checkLogOfAgent(t, env, "Will be used tenant = rid", func(ctx context.Context, public, internal string) {
		if status, err := askOnceReady(ctx, public, internal, header); err != nil || status != http.StatusUnauthorized {
			t.Errorf("the request is answered %d, %v, want 401", status, err)
		}
	})
	if !strings.Contains(line, "[class=tenant]") || !strings.HasSuffix(line, "= "+hostileIDInLog+"\n") {
		t.Errorf("the line of the tenant library = %q, want one that ends with %q", line, hostileIDInLog)
	}
}

// askOnceReady waits until the agent at internal is ready, asks its public port
// for one decision about an Order in a request with header, and returns the
// status of the answer.
func askOnceReady(ctx context.Context, public, internal string, header http.Header) (int, error) {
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
			return 0, errors.New("the agent is not ready")
		case <-time.After(20 * time.Millisecond):
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+public+"/access/v1/check/resource",
		strings.NewReader(`{"operation": "read", "type": "Order", "resource": {}}`))
	if err != nil {
		return 0, err
	}
	req.Header = header.Clone()
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, resp.Body.Close()
}
