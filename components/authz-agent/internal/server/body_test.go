package server

import (
	"bytes"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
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
