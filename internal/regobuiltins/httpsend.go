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

package regobuiltins

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"
	"github.com/open-policy-agent/opa/v1/util"

	"authz-agent/internal/jsonvalue"
)

// DefaultTimeout bounds a call of nc.http.send whose request names no
// timeout, where [HTTP.Timeout] is zero.
const DefaultTimeout = 2 * time.Second

// maxResponseBody is the largest body of a response nc.http.send reads, in
// bytes. A PIP answers with attributes, and the body is held in memory
// twice, as raw_body and as body, for the whole decision request.
const maxResponseBody = 8 << 20

// HTTP is how nc.http.send reaches the network: the client, the agent's own
// token, and the timeout of a call. A query reaches the network only through
// the HTTP that [HTTP.Context] put into its context; without one, every call
// fails.
type HTTP struct {
	// Client sends the calls, nil for a zero [http.Client]. Its CheckRedirect
	// is not used: a call follows no redirect, and a redirect is its
	// response.
	Client *http.Client
	// Token returns the agent's own token, which every call presents in
	// Authorization. When it returns an error, the call is not made and
	// fails with that error.
	Token func() (string, error)
	// Timeout bounds a call whose request names no timeout; zero means
	// [DefaultTimeout].
	Timeout time.Duration
}

type httpKey struct{}

// Context returns a copy of ctx that carries h.
func (h *HTTP) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, httpKey{}, h)
}

type requestIDKey struct{}

// WithRequestID returns a copy of ctx in which every call of nc.http.send
// carries id in X-Request-Id, over any value the request names, so that a
// PIP's logs join the decision request that called it. An empty id leaves
// the calls without the header.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

type callsKey struct{}

// calls is the cache of nc.http.send for one decision request.
type calls struct {
	mu sync.Mutex
	m  map[string]*call
	// sent counts the requests that went to the network.
	sent int
	// failed holds the PIPs that failed, for the reason of a decision
	// ([FailedPIPs]).
	failed map[string]bool
}

type call struct {
	done chan struct{}
	resp *ast.Term
	err  error
	// abandoned is set when the query that made the call ended before the
	// call did, so the call has no answer for anyone.
	abandoned bool
}

// WithCalls returns a copy of ctx in which nc.http.send answers a request
// it has answered before from that answer, and a request another query
// sends at the same moment with the one answer both get. A failed call is an
// answer too: within the decision request the same request fails again
// without a call. A call whose own query ended first, such as one cancelled,
// is not: the next query that sends the request calls again. Pass the same
// context to every query of one decision request, such as each item of a
// bulk request, and a new one to the next decision request: no answer
// outlives the request.
func WithCalls(ctx context.Context) context.Context {
	return context.WithValue(ctx, callsKey{}, &calls{m: map[string]*call{}})
}

// StatusRead reports whether a source's answer of status code is read for
// its body: 200 and 204 alone. Any other status fails the source, a redirect
// included, since a call follows none. The legacy service reads 200 alone: a
// GENERAL PIP that answers 204 fails there.
func StatusRead(code int) bool { return code == http.StatusOK || code == http.StatusNoContent }

// Answer is how one call of a source ended, as [ReadAnswer] reads the
// response of nc.http.send. At most one of Failed and Empty is set; with
// neither, Body holds the decoded body.
type Answer struct {
	// Failed is set for a call that failed, for a status other than 200
	// and 204 ([StatusRead]), and for a body that is not empty and does not
	// decode as one JSON value: a page of a proxy, truncated JSON,
	// whitespace alone, or bytes in a content coding the agent does not
	// decode.
	Failed bool
	// Empty is set for a body of zero bytes, which a 204 has.
	Empty bool
	Body  jsonvalue.Value
}

// ReadAnswer returns how the call that answered resp, a response of
// nc.http.send, ended. Every source the agent calls reads its answer
// through it, so a body that does not decode fails each of them alike. A
// response without raw_body, which a mock gives, reads its body member,
// and one without either is empty. The error is for resp that is not an
// object.
func ReadAnswer(bctx rego.BuiltinContext, resp *ast.Term) (Answer, error) {
	o, ok := resp.Value.(ast.Object)
	if !ok {
		return Answer{}, fmt.Errorf("the response %v is not an object", resp)
	}
	if o.Get(ast.InternedTerm("error")) != nil {
		return Answer{Failed: true}, nil
	}
	var status ast.Number
	if t := o.Get(ast.InternedTerm("status_code")); t != nil {
		status, _ = t.Value.(ast.Number)
	}
	if code, ok := status.Int(); !ok || !StatusRead(code) {
		return Answer{Failed: true}, nil
	}
	if t := o.Get(ast.InternedTerm("raw_body")); t != nil {
		raw, ok := t.Value.(ast.String)
		if !ok {
			return Answer{Failed: true}, nil
		}
		if raw == "" {
			return Answer{Empty: true}, nil
		}
		body, err := jsonvalue.Decode([]byte(raw))
		if err != nil {
			return Answer{Failed: true}, nil
		}
		return Answer{Body: body}, nil
	}
	b := o.Get(ast.InternedTerm("body"))
	if b == nil {
		return Answer{Empty: true}, nil
	}
	body, err := JSONOf(bctx, b)
	if err != nil {
		return Answer{}, err
	}
	return Answer{Body: body}, nil
}

// FailedPIPs returns the PIPs that failed under the cache of ctx, in
// lexical order: those whose answer [ReadAnswer] reads as failed, and
// those [NoteFailed] names.
func FailedPIPs(ctx context.Context) []string {
	c, ok := ctx.Value(callsKey{}).(*calls)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.failed))
}

// Sent returns how many requests nc.http.send sent to the network under the
// cache of ctx, zero for a context without one.
func Sent(ctx context.Context) int {
	c, ok := ctx.Value(callsKey{}).(*calls)
	if !ok {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent
}

var record = types.NewObject(nil, types.NewDynamicProperty(types.S, types.A))

var httpSendDecl = &ast.Builtin{
	Name: "nc.http.send",
	Decl: types.NewFunction(types.Args(types.Named("request", record)), types.Named("response", record)),
	// a compiler must not fold a call whose answer changes between queries
	Nondeterministic: true,
}

// sendRequest is the request object of nc.http.send.
type sendRequest struct {
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers"`
	Body       any               `json:"body"`
	Timeout    string            `json:"timeout"`
	RaiseError *bool             `json:"raise_error"`
	PIP        string            `json:"pip"`
}

// Failure codes in the error member of a response of nc.http.send.
const (
	codeNoToken   = "no_token"
	codeTimeout   = "timeout"
	codeTransport = "transport"
)

// httpSend sends one HTTP request and returns its response as http.send
// does: status_code, headers (each name in lower case, with the list of its
// values), raw_body, and body where raw_body parses as JSON.
//
// A failed call (no token, a timeout, a transport error, or a body over
// 8 MiB) is an error of the function, or, with raise_error false, a response
// with status_code 0 and error {code, message}. A status code of any value
// is a response, not a failure: the caller reads it. A request that is not
// an object of the documented shape is always an error.
func httpSend(bctx rego.BuiltinContext, a *ast.Term) (*ast.Term, error) {
	c, _ := bctx.Context.Value(callsKey{}).(*calls)
	if c == nil {
		return send(bctx.Context, a)
	}
	doc, err := ast.JSON(a.Value)
	if err != nil {
		return nil, fmt.Errorf("nc.http.send: %w", err)
	}
	// json.Marshal sorts the members of a map, so equal requests share a key
	text, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("nc.http.send: %w", err)
	}
	key := string(text)
	for {
		c.mu.Lock()
		e, ok := c.m[key]
		if !ok {
			e = &call{done: make(chan struct{})}
			c.m[key] = e
		}
		c.mu.Unlock()
		if !ok {
			e.resp, e.err = send(bctx.Context, a)
			c.note(a, e.resp, e.err)
			if bctx.Context.Err() != nil {
				c.mu.Lock()
				delete(c.m, key)
				c.mu.Unlock()
				e.abandoned = true
			}
			close(e.done)
			return e.resp, e.err
		}
		select {
		case <-e.done:
		case <-bctx.Context.Done():
			return nil, fmt.Errorf("nc.http.send: %w", bctx.Context.Err())
		}
		if !e.abandoned {
			return e.resp, e.err
		}
	}
}

// Send makes the call nc.http.send makes for req, under the calls and the
// HTTP of ctx, for a caller outside a query.
func Send(ctx context.Context, req *ast.Term) (*ast.Term, error) {
	return httpSend(rego.BuiltinContext{Context: ctx}, req)
}

// NoteFailed records under the cache of ctx that pip failed without a call,
// such as a call the agent refuses to make, so that [FailedPIPs] names it
// beside the PIPs whose call failed.
func NoteFailed(ctx context.Context, pip string) {
	if c, ok := ctx.Value(callsKey{}).(*calls); ok && pip != "" {
		c.fail(pip)
	}
}

func (c *calls) fail(pip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed == nil {
		c.failed = map[string]bool{}
	}
	c.failed[pip] = true
}

// note records in c a PIP whose call failed or whose answer [ReadAnswer]
// reads as failed.
func (c *calls) note(a, resp *ast.Term, err error) {
	obj, ok := a.Value.(ast.Object)
	if !ok {
		return
	}
	t := obj.Get(ast.InternedTerm("pip"))
	if t == nil {
		return
	}
	pip, ok := t.Value.(ast.String)
	if !ok || pip == "" {
		return
	}
	if err == nil && resp != nil {
		if ans, err := ReadAnswer(rego.BuiltinContext{}, resp); err == nil && !ans.Failed {
			return
		}
	}
	c.fail(string(pip))
}

func send(ctx context.Context, a *ast.Term) (*ast.Term, error) {
	var req sendRequest
	v, err := ast.JSON(a.Value)
	var raw []byte
	if err == nil {
		raw, err = json.Marshal(v)
	}
	if err == nil {
		err = util.UnmarshalJSON(raw, &req)
	}
	if err != nil {
		return nil, fmt.Errorf("nc.http.send: the request is not an object of method, url, headers, body, timeout, "+
			"raise_error, and pip: %w", err)
	}
	if req.URL == "" {
		return nil, errors.New("nc.http.send: the request has no url")
	}
	var timeout time.Duration
	if req.Timeout != "" {
		var err error
		if timeout, err = time.ParseDuration(req.Timeout); err != nil || timeout <= 0 {
			return nil, fmt.Errorf("nc.http.send: timeout %q is not a positive Go duration such as 500ms", req.Timeout)
		}
	}
	raise := req.RaiseError == nil || *req.RaiseError
	resp, code, err := do(ctx, req, timeout)
	if err == nil {
		return resp, nil
	}
	err = fmt.Errorf("nc.http.send %s %s%s: %w", req.method(), req.URL, req.pipText(), err)
	if raise {
		return nil, err
	}
	return ast.ObjectTerm(
		ast.Item(ast.InternedTerm("status_code"), ast.InternedTerm(0)),
		ast.Item(ast.InternedTerm("error"), ast.ObjectTerm(
			ast.Item(ast.InternedTerm("code"), ast.StringTerm(code)),
			ast.Item(ast.InternedTerm("message"), ast.StringTerm(err.Error()))))), nil
}

func (r *sendRequest) method() string {
	if r.Method == "" {
		return http.MethodGet
	}
	return strings.ToUpper(r.Method)
}

func (r *sendRequest) pipText() string {
	if r.PIP == "" {
		return ""
	}
	return " for PIP " + r.PIP
}

// do sends req within timeout, or within the timeout of the HTTP in ctx
// where timeout is zero, and returns its response, or the code and the error
// of a failed call.
func do(ctx context.Context, req sendRequest, timeout time.Duration) (*ast.Term, string, error) {
	h, _ := ctx.Value(httpKey{}).(*HTTP)
	if h == nil {
		return nil, codeTransport, errors.New("no HTTP client in the query's context")
	}
	token, err := h.Token()
	if err != nil {
		return nil, codeNoToken, fmt.Errorf("no token of the agent to present: %w", err)
	}
	if timeout == 0 {
		timeout = h.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if req.Body != nil {
		b, err := json.Marshal(req.Body)
		if err != nil {
			return nil, codeTransport, err
		}
		body = bytes.NewReader(b)
	}
	hr, err := http.NewRequestWithContext(ctx, req.method(), req.URL, body)
	if err != nil {
		return nil, codeTransport, err
	}
	for k, v := range req.Headers {
		hr.Header.Set(k, v)
	}
	if id, _ := ctx.Value(requestIDKey{}).(string); id != "" {
		hr.Header.Set("X-Request-Id", id)
	}
	// the agent's own token wins over any Authorization the request names
	hr.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		hr.Header.Set("Content-Type", "application/json")
	}
	hc := http.Client{}
	if h.Client != nil {
		hc = *h.Client
	}
	// a redirect would carry the agent's token to a url the declaration
	// does not name, on another port of the same host too
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c, ok := ctx.Value(callsKey{}).(*calls); ok {
		c.mu.Lock()
		c.sent++
		c.mu.Unlock()
	}
	resp, err := hc.Do(hr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, codeTimeout, fmt.Errorf("no response within %s", timeout)
		}
		return nil, codeTransport, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readBody(resp)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, codeTimeout, fmt.Errorf("no complete response within %s", timeout)
		}
		return nil, codeTransport, fmt.Errorf("read the response: %w", err)
	}
	if len(raw) > maxResponseBody {
		return nil, codeTransport, fmt.Errorf("the response body exceeds %d bytes (8 MiB), the limit of a PIP response", maxResponseBody)
	}
	return response(resp, raw), "", nil
}

// readBody reads the body of resp, up to one byte over maxResponseBody after
// decompression. The transport decompresses gzip only where it set
// Accept-Encoding itself; where the request named the header, readBody
// decompresses a gzip body and drops
// Content-Encoding and Content-Length from resp, as the transport does.
// A body in any other encoding stays as sent.
func readBody(resp *http.Response) ([]byte, error) {
	var body io.Reader = resp.Body
	if !resp.Uncompressed && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
		zr, err := gzip.NewReader(resp.Body)
		if errors.Is(err, io.EOF) {
			// an empty body
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		body = zr
	}
	return io.ReadAll(io.LimitReader(body, maxResponseBody+1))
}

func response(resp *http.Response, raw []byte) *ast.Term {
	headers := make([][2]*ast.Term, 0, len(resp.Header))
	for k, vs := range resp.Header {
		terms := make([]*ast.Term, len(vs))
		for i, v := range vs {
			terms[i] = ast.StringTerm(v)
		}
		headers = append(headers, ast.Item(ast.StringTerm(strings.ToLower(k)), ast.ArrayTerm(terms...)))
	}
	items := [][2]*ast.Term{
		ast.Item(ast.InternedTerm("status_code"), ast.InternedTerm(resp.StatusCode)),
		ast.Item(ast.InternedTerm("headers"), ast.ObjectTerm(headers...)),
		ast.Item(ast.InternedTerm("raw_body"), ast.StringTerm(string(raw))),
	}
	var x any
	if json.Valid(raw) && util.UnmarshalJSON(raw, &x) == nil {
		if v, err := ast.InterfaceToValue(x); err == nil {
			items = append(items, ast.Item(ast.InternedTerm("body"), ast.NewTerm(v)))
		}
	}
	return ast.ObjectTerm(items...)
}
