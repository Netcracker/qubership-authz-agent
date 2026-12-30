package server

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"

	"authz-agent/internal/token/verify"
)

// The public port reads Content-Encoding only on a route that reads the body.
// It reads the header as RFC 9110 defines it: names in any case, x-gzip as
// gzip, identity and empty elements as no coding, several lines as one list,
// and the codings undone from the last to the first.
func TestThePublicPortDecodesTheBodyAsContentEncodingSays(t *testing.T) {
	const check = "/access/v1/check/resource/bulk/operations"
	empty := []byte("[]")
	gz := fasthttp.AppendGzipBytes(nil, empty)
	gzTwice := fasthttp.AppendGzipBytes(nil, gz)
	brOverDeflate := fasthttp.AppendBrotliBytes(nil, fasthttp.AppendDeflateBytes(nil, empty))
	// the message alone, without the text of the decoder
	undecodable := `{"message":"The request body cannot be decoded as `
	unknown := `Content-Encoding names \"zstd\", a coding the agent does not decode`
	app := newPublicApp(t)
	for _, tc := range []struct {
		name   string
		path   string
		lines  []string
		body   []byte
		status int
		want   string
	}{
		{"upper case", check, []string{"GZIP"}, gz, 200, "{}"},
		{"x-gzip", check, []string{"x-gzip"}, gz, 200, "{}"},
		{"identity beside a coding", check, []string{"identity, gzip"}, gz, 200, "{}"},
		{"an empty element", check, []string{", gzip"}, gz, 200, "{}"},
		{"two lines", check, []string{"gzip", "gzip"}, gzTwice, 200, "{}"},
		{"the last coding first", check, []string{"deflate, br"}, brOverDeflate, 200, "{}"},
		{"the codings listed backwards", check, []string{"br, deflate"}, brOverDeflate, 400, undecodable + "deflate"},
		{"br under its full name", check, []string{"brotli"}, fasthttp.AppendBrotliBytes(nil, empty), 200, "{}"},
		{"over the limit of the port after it is undone", check, []string{"gzip"},
			fasthttp.AppendGzipBytes(nil, make([]byte, app.Config().BodyLimit+1)), 413, ""},
		{"identity alone", check, []string{"identity"}, empty, 200, "{}"},
		{"an unknown coding", check, []string{"zstd"}, empty, 400, unknown},
		{"an unknown coding after a known one", check, []string{"gzip, zstd"}, gz, 400, unknown},
		{"three codings", check, []string{"gzip, gzip, gzip"}, gzTwice, 400, "lists more than 2 codings"},
		{"a broken gzip body", check, []string{"gzip"}, empty, 400, undecodable + "gzip"},
		{"an unused body of the filter", "/access/v1/check/filter?resourceType=ORDER", []string{"gzip"}, nil, 200, "USE_FILTER_CONDITION"},
		{"an unused body of the v2 filter", "/access/v2/check/filter?resourceType=ORDER", []string{"zstd"}, empty, 200, "USE_FILTER_CONDITION"},
		{"the version route", "/api-version", []string{"gzip"}, nil, 200, ""},
		{"an unknown path", "/nothing", []string{"gzip"}, nil, 404, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := "POST"
			if tc.path == "/api-version" {
				method = "GET"
			}
			req := httptest.NewRequest(method, tc.path, bytes.NewReader(tc.body))
			for name, value := range admin {
				req.Header.Set(name, value)
			}
			for _, line := range tc.lines {
				req.Header.Add("Content-Encoding", line)
			}
			resp, err := app.Test(req, 5000)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			answer, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status || !strings.Contains(string(answer), tc.want) {
				t.Errorf("%s %s with Content-Encoding %q = %d %s, want %d and a body holding %q",
					method, tc.path, tc.lines, resp.StatusCode, answer, tc.status, tc.want)
			}
		})
	}
}

// keylessVerifier takes "keyless" for a token whose issuer answers with no
// keys, and leaves any other token to the verifier it embeds.
type keylessVerifier struct{ tokenVerifier }

func (v keylessVerifier) Verify(ctx context.Context, raw string) (*verify.Token, error) {
	if raw == "keyless" {
		return nil, &verify.Error{Code: verify.CodeKeysUnavailable}
	}
	return v.tokenVerifier.Verify(ctx, raw)
}

// The routes come from the registration. A route missing from both sets, such
// as a new one, is expected to check the token and to read the body.
func TestARefusedTokenIsAnsweredBeforeTheBodyIsRead(t *testing.T) {
	withoutToken := map[string]bool{"/": true, "/api-version": true, "/health": true}
	withoutBody := map[string]bool{"/access/v1/check/filter": true, "/access/v2/check/filter": true}
	app := publicApp(keylessVerifier{parityTokens.sign(t)}, Options{DefaultTenant: func() string { return "a" }})
	paths := map[string]bool{}
	for _, r := range app.GetRoutes(true) {
		if !withoutToken[r.Path] {
			paths[r.Path] = true
		}
	}
	if len(paths) == 0 {
		t.Fatal("no check route is registered")
	}
	bodies := []struct {
		name, encoding string
		body           []byte
		read           int // the answer to a request that a route reads the body of
	}{
		{"no body", "", nil, 400},
		{"malformed JSON", "", []byte(`{"type":`), 400},
		{"a repeated key", "", []byte(`{"type":"ORDER","type":"ORDER"}`), 400},
		{"text that is not UTF-8", "", []byte("{\"type\":\"\xff\"}"), 400},
		{"a lone surrogate", "", []byte(`{"type":"\ud800"}`), 400},
		{"an unknown coding", "zstd", []byte(`{"type":"ORDER"}`), 400},
		{"three codings", "gzip, gzip, gzip", []byte(`{"type":"ORDER"}`), 400},
		{"a body that is not gzip", "gzip", []byte(`{"type":"ORDER"}`), 400},
		{"a body over the limit once decoded", "gzip", fasthttp.AppendGzipBytes(nil, make([]byte, app.Config().BodyLimit+1)), 413},
	}
	send := func(t *testing.T, path, token, encoding string, body []byte) int {
		t.Helper()
		req := httptest.NewRequest("POST", path, bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if encoding != "" {
			req.Header.Set("Content-Encoding", encoding)
		}
		resp, err := app.Test(req, 5000)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for path := range paths {
		for _, b := range bodies {
			t.Run(path+" "+b.name, func(t *testing.T) {
				verified, address := b.read, path
				if withoutBody[path] {
					verified, address = 200, path+"?resourceType=ORDER"
				}
				for _, c := range []struct {
					token string
					want  int
				}{{"", 401}, {"expired", 401}, {"keyless", 503}, {"m2m", verified}} {
					if got := send(t, address, c.token, b.encoding, b.body); got != c.want {
						t.Errorf("POST with the token %q = %d, want %d", c.token, got, c.want)
					}
				}
			})
		}
	}
}

func TestABodyThatDoesNotParseIsRefusedBeforeTheChecksAfterAuthorization(t *testing.T) {
	app := publicApp(keylessVerifier{parityTokens.sign(t)}, Options{DefaultTenant: func() string { return "a" }})
	for _, tc := range []struct {
		name, authorization, incoming, tenant string
		parsed                                int // the answer to the same request with a body that parses
	}{
		{"the keys of Incoming-Token are not available", "m2m", "keyless", "a", 503},
		{"the caller belongs to another tenant", "of-b", "", "a", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for body, want := range map[string]int{
				`{"type":`: 400,
				`{"type":"ORDER","operation":"READ","resource":{}}`: tc.parsed,
			} {
				req := httptest.NewRequest("POST", "/access/v1/check/resource", strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+tc.authorization)
				req.Header.Set("Tenant", tc.tenant)
				if tc.incoming != "" {
					req.Header.Set("Incoming-Token", "Bearer "+tc.incoming)
				}
				resp, err := app.Test(req, 5000)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != want {
					t.Errorf("POST %s = %d, want %d", body, resp.StatusCode, want)
				}
			}
		})
	}
}
