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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"weak"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"
	"github.com/open-policy-agent/opa/v1/util"

	"authz-agent/internal/httpclient"
	"authz-agent/internal/jsonvalue"
)

// DefaultTimeout bounds a call of nc.http.send whose request names no
// timeout, where [HTTP.Timeout] is zero.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const DefaultTimeout = 2 * time.Second

// maxResponseBody bounds the bytes nc.http.send reads after decompression, to
// 2 MiB (2097152 bytes).
// A decision request keeps the text and the decoded answer. A single body of
// many small objects can exceed [maxRequestDecoded] even within this limit.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxResponseBody = 2 << 20

// maxRequestDecoded limits the answers kept for one decision request
// ([WithCalls]) to 128 MiB (134217728 bytes) of estimated heap.
// [decodedCost] estimates that cost before decoding each body. A call
// whose body would take the sum past it fails with the outcome too_big, and
// the answers kept before it stand. Of several calls made at once, the one
// that fails is the one that reserves its estimate when too little of the
// limit is left, which depends on when each call ends reading and estimating
// its body, not on the order in which the bodies arrive. A body equal to one
// kept, or to one that another call is decoding, counts once and is decoded
// once, whichever call got it. A body the limit refuses is not kept and not
// counted; a body that does not decode is kept as its text and counts as its
// length. While a body is decoded it counts its whole estimate, so a call
// whose different body is read in that time can fail where it would fit once
// the decoding fails. The estimate counts the text of a body and one decoded
// copy; a reader that decodes the body again outside the cache holds a copy
// it does not count. A call outside such a cache keeps no answer and is
// bounded by maxResponseBody alone. The bound is on the answers kept, not on
// the memory a body takes while it is decoded. The records the agent derives
// from the answers count against the limit too, as [Charge] adds them, once
// for each answer and way of reading it, however many items of a bulk
// request share it: a record the limit refuses fails its source for each
// item that reads it.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxRequestDecoded = 128 << 20

// Estimated bytes beside the text of an answer. Each array element
// occupies a 16-byte interface slot on a 64-bit host. Allow another slot
// for the spare capacity left by append, in addition to the value itself.
const (
	costScalar       = 32
	costArray        = 48
	costArrayElement = 32
	costObject       = 112
	costMap          = 320
	costMember       = 64
)

// decodedCost estimates the heap an answer whose body is raw keeps: twice
// the length of raw, for the text and for the strings and numbers decoded
// from it, and the cost of each value. It reads raw once and decodes
// nothing, so a body past [maxRequestDecoded] is refused before it is
// decoded. Punctuation inside a string is not counted, a byte of a string
// that is not UTF-8 counts the 3 bytes of the U+FFFD it is decoded as, and
// raw need not be valid JSON.
func decodedCost(raw []byte) int {
	cost := 2 * len(raw)
	values, members := 0, 0
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case c == '"':
			values++
			cost += costScalar
			for i++; i < len(raw) && raw[i] != '"'; i++ {
				switch {
				case raw[i] == '\\':
					i++
				case raw[i] >= utf8.RuneSelf:
					r, size := utf8.DecodeRune(raw[i:])
					if r == utf8.RuneError && size == 1 {
						// decoded as U+FFFD, 3 bytes in place of 1
						cost += 2
					}
					i += size - 1
				}
			}
		case c == '[':
			values++
			cost += costArray
		case c == '{':
			values++
			cost += costObject
			j := i + 1
			for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\n' || raw[j] == '\r') {
				j++
			}
			if j < len(raw) && raw[j] != '}' {
				cost += costMap
			}
		case c == ':':
			members++
			cost += costMember
		case c == '-' || '0' <= c && c <= '9' || c == 't' || c == 'f' || c == 'n':
			values++
			cost += costScalar
			for i+1 < len(raw) && strings.IndexByte(",]}: \t\n\r", raw[i+1]) < 0 {
				i++
			}
		}
	}
	// The scan counts object keys as values. Apart from the root and
	// each member's key and value, every value occupies an array slot.
	// A partial document can have more colons than complete members.
	return cost + max(0, values-1-2*members)*costArrayElement
}

// HTTP is how nc.http.send reaches the network: the transport, the agent's
// own token, and the timeout of a call. A query reaches the network only
// through the [HTTP] that [HTTP.Context] put into its context; without one,
// every call fails.
type HTTP struct {
	// Transport sends the calls, [http.DefaultTransport] where it is nil. A
	// call follows the redirects [httpclient.Check] admits and fails on any
	// other.
	Transport http.RoundTripper
	// Token returns the agent's own token, which every call presents in
	// Authorization. When it returns an error, the call is not made and
	// fails with that error.
	Token func() (string, error)
	// Timeout bounds a call whose request names no timeout; zero means
	// [DefaultTimeout].
	Timeout time.Duration
	// TimeoutSetting names the setting Timeout comes from, such as an
	// environment variable, for the warning of a call that Timeout ends;
	// empty for none.
	TimeoutSetting string
	// Log counts the calls and their redirects and writes the records of
	// the log about them, nil for none.
	Log *PIPLog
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

type incomingTokenKey struct{}

// WithIncomingToken returns a copy of ctx in which a call of nc.http.send
// whose request sets [ForwardIncomingToken] to true carries token in
// Incoming-Token, over any value the request names. The context and not the
// request holds the token because the request is part of the policy input,
// and the input holds no token in its compact form (ADR-0091 R76). Pass the
// value of the header as it was received. Under an empty token, a call that
// forwards the token returns an error, whatever its raise_error is.
//
// The cache of [WithCalls] keys a call by its request alone, so every query
// under one cache has to have the same token.
func WithIncomingToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, incomingTokenKey{}, token)
}

// incomingToken returns the token of [WithIncomingToken], "" for none.
func incomingToken(ctx context.Context) string {
	token, _ := ctx.Value(incomingTokenKey{}).(string)
	return token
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
	// causes holds, for each PIP in failed, why the call of it that ended
	// first with an answer failed ([FailureCauses]). One cause per PIP bounds the
	// reason of a denial by the PIPs of the module, however many items of a
	// bulk request call distinct urls of one PIP.
	causes map[string]string
	// refused holds the key of each call noted as refused ([NoteRefused]).
	refused map[string]bool
	// answers holds the answer of each body a call got, by its text, for
	// [ReadAnswer] and for a call that gets an equal body.
	answers map[string]kept
	// inflight holds, by its text, each body a call is decoding
	// ([calls.answer]).
	inflight map[string]*flight
	// decoded counts reservations against [maxRequestDecoded] for bodies
	// in flight, answers kept (text alone after a decode failure) and
	// derived records added by [Charge].
	decoded int
	// A digest can outlive the input of one bulk item. A weak reference
	// avoids retaining the entire request just to remember its digest.
	keys map[weak.Pointer[ast.Term]]string
}

// EncodedBody carries the complete JSON body of a generated PIP call
// as one string instead of a term for every value.
const EncodedBody = "_pip_body"

// requestJSON writes the same request for both forms of a body. The
// generated string already has sorted keys and JSON escaping.
func requestJSON(a *ast.Term) ([]byte, error) {
	doc, err := ast.JSON(a.Value)
	if err != nil {
		return nil, err
	}
	if o, ok := doc.(map[string]any); ok {
		if encoded, found := o[EncodedBody]; found {
			text, isText := encoded.(string)
			if _, hasBody := o["body"]; hasBody || !isText {
				return nil, errors.New("the encoded request body must be a string and the only body")
			}
			delete(o, EncodedBody)
			o["body"] = json.RawMessage(text)
		}
	}
	return json.Marshal(doc)
}

// ForwardIncomingToken is the member of the request object of nc.http.send
// that, when true, forwards the token of [WithIncomingToken].
const ForwardIncomingToken = "forward_incoming_token"

// key returns the digest of a and, on the first lookup, the JSON the
// sender can read without serializing a again.
func (c *calls) key(a *ast.Term) (string, []byte, error) {
	id := weak.Make(a)
	c.mu.Lock()
	k, ok := c.keys[id]
	c.mu.Unlock()
	if ok {
		return k, nil, nil
	}
	text, err := requestJSON(a)
	if err != nil {
		return "", nil, fmt.Errorf("nc.http.send: %w", err)
	}
	sum := sha256.Sum256(text)
	k = string(sum[:])
	c.mu.Lock()
	if c.keys == nil {
		c.keys = make(map[weak.Pointer[ast.Term]]string)
	}
	c.keys[id] = k
	c.mu.Unlock()
	return k, text, nil
}

type call struct {
	done chan struct{}
	resp *ast.Term
	err  error
	// abandoned tells waiters to retry after a panic or a query that
	// ended before its call did.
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
// its body: 200 alone. Any other status fails the source, 204 and every other
// 2xx included, as in the legacy service. A redirect the call follows is not
// an answer: the status of the answer at its end decides.
func StatusRead(code int) bool { return code == http.StatusOK }

// Answer is how one call of a source ended, as [ReadAnswer] reads the
// response of nc.http.send. At most one of Failed and Empty is set; with
// neither, Body holds the decoded body.
type Answer struct {
	// Failed is set for a call that failed, for a status other than 200
	// ([StatusRead]), and for a body that is not empty and is not one JSON
	// value in valid UTF-8: a page of a proxy, truncated JSON, whitespace
	// alone, or bytes in a content coding the agent does not decode.
	Failed bool
	// Empty is set for a body of zero bytes.
	Empty bool
	// Body is shared by every reader of the answer within a decision
	// request, each item of a bulk request included, so a reader must not
	// change it.
	Body jsonvalue.Value
}

// ReadAnswer returns how the call that answered resp, a response of
// nc.http.send, ended. Every source the agent calls reads its answer
// through it, so a body [Answer.Failed] rules out fails each of them alike. A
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
		if bctx.Context != nil {
			if c, ok := bctx.Context.Value(callsKey{}).(*calls); ok {
				if a, ok := c.keptAnswer(string(raw)); ok {
					return a, nil
				}
			}
		}
		return answerOf([]byte(raw)), nil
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

// decodeBody decodes the body of an answer; a test counts its calls.
var decodeBody = jsonvalue.Decode

// answerOf reads raw, the body of an answer of status 200, as [ReadAnswer]
// does.
func answerOf(raw []byte) Answer {
	if len(raw) == 0 {
		return Answer{Empty: true}
	}
	if !utf8.Valid(raw) {
		// the decoder replaces the invalid bytes of a string with U+FFFD
		return Answer{Failed: true}
	}
	body, err := decodeBody(raw)
	if err != nil {
		return Answer{Failed: true}
	}
	return Answer{Body: body}
}

// FailedPIPs returns the PIPs that failed under the cache of ctx, in
// lexical order: those whose answer [ReadAnswer] reads as failed or the
// check of [WithAnswerCheck] refuses, and those [NoteFailed] names.
func FailedPIPs(ctx context.Context) []string {
	c, ok := ctx.Value(callsKey{}).(*calls)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.failed))
}

// FailureCauses returns, in lexical order, why a call of each PIP
// [FailedPIPs] names failed under the cache of ctx, where the call got an
// answer: a status other than 200, or a redirect the call does not follow.
// Each names the PIP and the status or the condition the redirect breaks,
// without the URL. The warnings of [PIPLog] carry the URLs. A PIP
// with several such calls, as the items of a bulk request make, has the
// cause of the call that ended first, which need not be the one its item
// sent.
func FailureCauses(ctx context.Context) []string {
	c, ok := ctx.Value(callsKey{}).(*calls)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Values(c.causes))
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
	Body       *json.RawMessage  `json:"body"`
	Timeout    string            `json:"timeout"`
	RaiseError *bool             `json:"raise_error"`
	PIP        string            `json:"pip"`
	// ForwardToken is the member ForwardIncomingToken.
	ForwardToken bool `json:"forward_incoming_token"`
}

// Failure codes in the error member of a response of nc.http.send.
const (
	codeNoToken   = "no_token"
	codeTimeout   = "timeout"
	codeTransport = "transport"
	codeRedirect  = "redirect"
	codeURL       = "url"
)

// httpSend sends one HTTP request and returns status_code and raw_body.
// Readers decode raw_body through [ReadAnswer]. The cache of [WithCalls]
// thus holds neither a second decoded copy of the answer nor response
// headers outside [maxRequestDecoded]. A status other than 200 leaves
// raw_body empty because no source reads that body ([StatusRead]).
//
// The call follows up to [httpclient.MaxRedirects] redirects that
// [httpclient.Check] admits, presenting the agent's token on each request.
// The cache keeps the final response under the original request.
//
// A refused URL, missing token, timeout, transport error, refused redirect
// or body over [maxResponseBody] or [maxRequestDecoded] fails the call.
// A failed call returns an error unless raise_error is false. In that
// case the response has status_code 0 and an error with code and message.
// The caller interprets HTTP status codes. A request outside the documented
// shape always returns an error.
func httpSend(bctx rego.BuiltinContext, a *ast.Term) (*ast.Term, error) {
	c, _ := bctx.Context.Value(callsKey{}).(*calls)
	if c == nil {
		r := send(bctx.Context, a, nil)
		return r.resp, r.err
	}
	key, raw, err := c.key(a)
	if err != nil {
		return nil, err
	}
	for {
		c.mu.Lock()
		e, ok := c.m[key]
		if !ok {
			e = &call{done: make(chan struct{})}
			c.m[key] = e
		}
		c.mu.Unlock()
		if !ok {
			// A panic also leaves no answer. Let it propagate after waking
			// the waiters so one of them can retry the call.
			e.abandoned = true
			defer func() {
				if e.abandoned {
					c.mu.Lock()
					delete(c.m, key)
					c.mu.Unlock()
				}
				close(e.done)
			}()
			r := send(bctx.Context, a, raw)
			if !r.abandoned {
				c.note(a, r.failed, r.cause)
				e.resp, e.err, e.abandoned = r.resp, r.err, false
			}
			return r.resp, r.err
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
// [HTTP] in ctx, for a caller outside a query.
func Send(ctx context.Context, req *ast.Term) (*ast.Term, error) {
	return httpSend(rego.BuiltinContext{Context: ctx}, req)
}

// NoteFailed records a failure of pip in the cache of ctx for [FailedPIPs].
// The generated module calls it for a failed call and check/filter for
// a substitution that fails before the call. It ignores a cancelled or
// expired context because a rule can see a call abandoned by its query
// as a failure. [NoteRefused] records a call the agent refuses to make.
func NoteFailed(ctx context.Context, pip string) {
	if ctx.Err() != nil {
		return
	}
	if c, ok := ctx.Value(callsKey{}).(*calls); ok && pip != "" {
		c.fail(pip, "")
	}
}

// CallKey returns the key under which the nc.http.send cache of ctx files
// the request q; requests with equal members get one key. The cache keeps the
// key of each request object, so the items of a bulk request that share a
// request reuse a stored key; items that ask before it is stored each compute
// it. Under a ctx with no cache, or for a request the cache cannot key, it is
// the text of q.
func CallKey(ctx context.Context, q *ast.Term) string {
	if c, ok := ctx.Value(callsKey{}).(*calls); ok {
		if k, _, err := c.key(q); err == nil {
			return k
		}
	}
	return q.String()
}

// firstRefusal reports whether call is the first refused call of its key
// under c; a call with no key is.
func (c *calls) firstRefusal(call *ast.Term) bool {
	key, _, err := c.key(call)
	if err != nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refused[key] {
		return false
	}
	if c.refused == nil {
		c.refused = map[string]bool{}
	}
	c.refused[key] = true
	return true
}

func (c *calls) fail(pip, cause string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed == nil {
		c.failed = map[string]bool{}
	}
	c.failed[pip] = true
	if cause != "" {
		if c.causes == nil {
			c.causes = map[string]string{}
		}
		if _, ok := c.causes[pip]; !ok {
			c.causes[pip] = cause
		}
	}
}

// note records in c the PIP of the request a where its call failed, as
// send reports it, with cause, the reason send gave for it.
func (c *calls) note(a *ast.Term, failed bool, cause string) {
	if !failed {
		return
	}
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
	c.fail(string(pip), cause)
}

// sent is how a call of nc.http.send ended, as send reports it.
type sent struct {
	// resp is the response, nil where err is set.
	resp *ast.Term
	err  error
	// failed is set for a call that failed, its answer included, as
	// [ReadAnswer] reads it or the check of [WithAnswerCheck] refuses it.
	failed bool
	// abandoned is set for a call its query ended first, cancelled or past
	// its deadline, before the call's own timeout: the call has no outcome.
	// Its resp or err is that of a failed call all the same, so a query
	// that still reads it fails closed.
	abandoned bool
	// cause identifies a refused redirect by the condition of its
	// [httpclient.RedirectError] or an unread status by its code
	// ([StatusRead]). It is empty for other calls and names no URL.
	cause string
}

// send makes the call of the request a.
func send(ctx context.Context, a *ast.Term, raw []byte) sent {
	var req sendRequest
	var err error
	if raw == nil {
		raw, err = requestJSON(a)
	}
	if err == nil {
		err = util.UnmarshalJSON(raw, &req)
	}
	if err != nil {
		return sent{failed: true, err: fmt.Errorf("nc.http.send: the request is not an object of method, url, headers, body, timeout, "+
			"raise_error, pip, and "+ForwardIncomingToken+": %w", err)}
	}
	if req.URL == "" {
		return sent{failed: true, err: errors.New("nc.http.send: the request has no url")}
	}
	if req.ForwardToken && incomingToken(ctx) == "" {
		return sent{failed: true, err: errors.New("nc.http.send: the request forwards Incoming-Token, and its context holds none")}
	}
	var timeout time.Duration
	if req.Timeout != "" {
		var err error
		if timeout, err = time.ParseDuration(req.Timeout); err != nil || timeout <= 0 {
			return sent{failed: true, err: fmt.Errorf("nc.http.send: timeout %q is not a positive Go duration such as 500ms", req.Timeout)}
		}
	}
	raise := req.RaiseError == nil || *req.RaiseError
	resp, failed, code, err := do(ctx, req, timeout)
	if err == nil {
		return sent{resp: resp, failed: failed, cause: statusCause(req.PIP, resp)}
	}
	r := sent{failed: true}
	_, r.abandoned = errors.AsType[*abandonedError](err)
	if re, ok := errors.AsType[*httpclient.RedirectError](err); ok {
		r.cause = fmt.Sprintf("PIP %q answered %d with a redirect that is not followed: %s", req.PIP, re.Status, re.Why)
	}
	err = fmt.Errorf("nc.http.send %s %s%s: %w", req.method(), shownURL(req.URL), req.pipText(), err)
	if raise {
		r.err = err
		return r
	}
	r.resp = ast.ObjectTerm(
		ast.Item(ast.InternedTerm("status_code"), ast.InternedTerm(0)),
		ast.Item(ast.InternedTerm("error"), ast.ObjectTerm(
			ast.Item(ast.InternedTerm("code"), ast.StringTerm(code)),
			ast.Item(ast.InternedTerm("message"), ast.StringTerm(err.Error())))))
	return r
}

// abandonedCode returns the code of the error member of a call its query
// ended first, err being its error: timeout for a query past its deadline,
// transport for one cancelled.
func abandonedCode(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return codeTimeout
	}
	return codeTransport
}

// errCallTimeout is the cause of the context of a call that its own
// timeout ended.
var errCallTimeout = errors.New("the call's own timeout passed")

// abandonedError is the error of a call that its query ended first,
// cancelled or past its deadline, before the call's own timeout.
type abandonedError struct{ err error }

func (e *abandonedError) Error() string { return e.err.Error() }
func (e *abandonedError) Unwrap() error { return e.err }

// statusCause returns why the answer resp of a call of pip fails the
// source for its status, empty for a status [StatusRead] reads. It names
// no url, which the warning of [PIPLog] carries.
func statusCause(pip string, resp *ast.Term) string {
	n, _ := resp.Get(ast.InternedTerm("status_code")).Value.(ast.Number)
	code, _ := n.Int()
	if StatusRead(code) {
		return ""
	}
	return fmt.Sprintf("PIP %q answered %d; only 200 is read", pip, code)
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

// do sends req within timeout, or within the timeout of the [HTTP] in ctx
// where timeout is zero, and returns its response and whether it failed,
// as [ReadAnswer] reads it or the check of [WithAnswerCheck] refuses it, or
// the code and the error of a failed call.
func do(ctx context.Context, req sendRequest, timeout time.Duration) (*ast.Term, bool, string, error) {
	h, _ := ctx.Value(httpKey{}).(*HTTP)
	if h == nil {
		return nil, true, codeTransport, errors.New("no HTTP client in the query's context")
	}
	src := sourceOf(ctx, req.PIP)
	if err := CheckURL(req.URL); err != nil {
		h.Log.notMade(src, outcomeURL, urlKind(err.Error()), err.Error())
		return nil, true, codeURL, err
	}
	token, err := h.Token()
	if err != nil {
		h.Log.failed(src, codeNoToken, "", nil)
		return nil, true, codeNoToken, fmt.Errorf("no token of the agent to present: %w", err)
	}
	// setting names where the timeout of the call is set, empty where the
	// request names its own
	setting := ""
	if timeout == 0 {
		timeout, setting = h.Timeout, h.TimeoutSetting
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	// query is the context of the query, which a wait for the decoding of
	// an equal body reads: that wait is not the call's own
	query := ctx
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, errCallTimeout)
	defer cancel()
	// abandoned reports whether err, an error of the call, is the end of
	// its query rather than of the call: the cause the query ended with,
	// while the call's own timeout has not passed. A call that failed on its
	// own is not, though its query ends before this is asked, except a
	// timeout of its transport where the query's deadline passed too: both
	// are context.DeadlineExceeded.
	abandoned := func(err error) bool {
		return ctx.Err() != nil && !errors.Is(context.Cause(ctx), errCallTimeout) && errors.Is(err, context.Cause(ctx))
	}
	var body io.Reader
	if req.Body != nil {
		body = bytes.NewReader(*req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, req.method(), req.URL, body)
	if err != nil {
		return nil, true, codeTransport, err
	}
	for k, v := range req.Headers {
		hr.Header.Set(k, v)
	}
	if req.ForwardToken {
		hr.Header.Set("Incoming-Token", incomingToken(ctx))
	}
	if id, _ := ctx.Value(requestIDKey{}).(string); id != "" {
		hr.Header.Set("X-Request-Id", id)
	}
	// the agent's own token wins over any Authorization the request names
	hr.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		hr.Header.Set("Content-Type", "application/json")
	}
	c, _ := ctx.Value(callsKey{}).(*calls)
	c.count()
	// the hook, not net/http's rule for Authorization, decides which
	// requests carry the token
	hc := httpclient.New(0, h.Transport, func(next *http.Request, via []*http.Request, to httpclient.At,
		refused *httpclient.RedirectError) {
		if refused != nil {
			h.Log.record(src, refused, via[0].URL, to)
			return
		}
		h.Log.record(src, nil, via[0].URL, to)
		next.Header.Set("Authorization", "Bearer "+token)
		c.count()
	})
	resp, at, err := httpclient.Do(hc, hr)
	// fail records a call that failed in outcome at the url at, err not
	// naming the url.
	fail := func(outcome string, err error) {
		h.Log.failed(src, outcome, outcome+" "+httpclient.Origin(at.URL), func() string {
			return fmt.Sprintf("%s: the call of %s failed (%s), so the PIP fails until a call of it answers",
				src, at.RequestText(httpclient.ShownURL), err)
		})
	}
	// timedOut records a call that ended on a deadline and returns its
	// error; what names the part of the answer that did not arrive in time.
	// The warning names the setting only where the call's own timer ended
	// the call and that timer's duration came from the setting.
	timedOut := func(what string) error {
		if !errors.Is(context.Cause(ctx), errCallTimeout) {
			err := errors.New("transport timeout waiting for the response")
			fail(codeTimeout, err)
			return err
		}
		err := fmt.Errorf("%s within %s", what, timeout)
		if setting == "" {
			fail(codeTimeout, err)
			return err
		}
		// a way of its own, so a warning of a timeout that names no setting
		// does not hide this one
		h.Log.failed(src, codeTimeout, codeTimeout+" "+setting+" "+httpclient.Origin(at.URL), func() string {
			return fmt.Sprintf("%s: the call of %s failed (%s, set by %s), so the PIP fails until a call "+
				"of it answers; make the service answer within %s, or raise %s if its calls take longer",
				src, at.RequestText(httpclient.ShownURL), err, setting, timeout, setting)
		})
		return err
	}
	if err != nil {
		if _, ok := errors.AsType[*httpclient.RedirectError](err); ok {
			// the hook recorded it
			return nil, true, codeRedirect, err
		}
		if abandoned(err) {
			// no outcome: the PIP did nothing wrong
			return nil, true, abandonedCode(err), &abandonedError{err: fmt.Errorf("the query ended first: %w", context.Cause(ctx))}
		}
		if errors.Is(err, errCallTimeout) || httpclient.IsTimeout(err) {
			return nil, true, codeTimeout, timedOut("no response")
		}
		if ue, ok := errors.AsType[*url.Error](err); ok {
			// the text of a *url.Error holds the url, query included, and
			// its cause may quote a value of the call
			err = errors.New(quotedRE.ReplaceAllString(httpclient.Cause(ue.Err, at, httpclient.ShownURL).Error(), `"..."`))
		}
		fail(codeTransport, err)
		return nil, true, codeTransport, err
	}
	defer func() { _ = resp.Body.Close() }()
	if !StatusRead(resp.StatusCode) {
		// the status alone fails the source, so a body that stalls or does
		// not decode cannot hide it behind a timeout or a transport error
		h.Log.status(src, resp.StatusCode, at)
		return response(resp, ""), true, "", nil
	}
	raw, err := readBody(resp)
	if err != nil {
		if abandoned(err) {
			return nil, true, abandonedCode(err), &abandonedError{err: fmt.Errorf("the query ended first: %w", context.Cause(ctx))}
		}
		if errors.Is(err, errCallTimeout) || httpclient.IsTimeout(err) {
			return nil, true, codeTimeout, timedOut("no complete response")
		}
		err = fmt.Errorf("read the response: %w", httpclient.Cause(err, at, httpclient.ShownURL))
		fail(codeTransport, err)
		return nil, true, codeTransport, err
	}
	if len(raw) > maxResponseBody {
		err := fmt.Errorf("the response body is over %d MiB, the most the agent reads of one response",
			maxResponseBody>>20)
		h.Log.failed(src, outcomeTooBig, outcomeTooBig+" "+httpclient.Origin(at.URL), func() string {
			return fmt.Sprintf("%s: the call of %s failed (%s), so the PIP fails until a call of it answers; the "+
				"agent holds every answer, decoded, until the decision request ends, so %s",
				src, at.RequestText(httpclient.ShownURL), err, smallerAnswer(src.pip))
		})
		return nil, true, codeTransport, err
	}
	k, err := c.answer(query, raw)
	switch err {
	case nil:
	case errAnswerBudget, errRequestBudget:
		way := "request"
		if err == errAnswerBudget {
			way = "answer"
		}
		h.Log.failed(src, outcomeTooBig, outcomeTooBig+" "+way+" "+httpclient.Origin(at.URL), func() string {
			advice := smallerAnswer(src.pip)
			if err == errRequestBudget {
				advice += " or, if items make distinct calls, send fewer items in one bulk request"
			}
			return fmt.Sprintf("%s: the call of %s failed (%s), so the PIP fails for this decision request; %s",
				src, at.RequestText(httpclient.ShownURL), err, advice)
		})
		return nil, true, codeTransport, err
	default:
		// The query ended while another call decoded an equal body.
		return nil, true, abandonedCode(err), &abandonedError{err: fmt.Errorf("the query ended first: %w", err)}
	}
	failed := logAnswer(ctx, h.Log, src, at, k.ans)
	return response(resp, k.text), failed, "", nil
}

// logAnswer records the answer ans of status 200 that a call of src got,
// read by the check of ctx ([WithAnswerCheck]), and reports whether the
// source fails on it.
func logAnswer(ctx context.Context, l *PIPLog, src source, at httpclient.At, ans Answer) bool {
	if ans.Failed {
		l.body(src, at)
		return true
	}
	if check, ok := ctx.Value(answerCheckKey{}).(func(Answer) *Unread); ok {
		if u := check(ans); u != nil {
			l.unread(src, at, *u)
			return true
		}
	}
	l.ok(src)
	return false
}

// kept is a body a call got, as text, and its answer.
type kept struct {
	text string
	ans  Answer
}

// flight is the decoding of a body that one call does for every call under
// the same cache that gets an equal body meanwhile.
type flight struct {
	// done is closed once k and ok are set.
	done chan struct{}
	k    kept
	// ok reports whether the budget admitted the body.
	ok bool
}

var (
	errAnswerBudget = fmt.Errorf("this answer alone would take over %d MiB of memory once decoded, "+
		"the most the agent keeps for one request", maxRequestDecoded>>20)
	errRequestBudget = fmt.Errorf("the answers of this decision request would take over %d MiB of memory "+
		"together, the most the agent keeps for one request", maxRequestDecoded>>20)
)

// answer returns the text and answer of raw, the body of status 200 a call
// got, kept under c so that [ReadAnswer] does not decode it again, and
// reports [errAnswerBudget] or [errRequestBudget] if the answer alone or
// the sum exceeds [maxRequestDecoded]. A body equal to one c keeps,
// or to one another call is decoding, is neither counted nor decoded again:
// the call takes that text and answer, or waits for the decoding to end.
// Where the budget refused that body, the call tries the budget itself. A
// wait ends with the cause of query where query ends first, and the decoding
// goes on for the call that does it. A nil c decodes raw and admits it.
func (c *calls) answer(query context.Context, raw []byte) (kept, error) {
	if c == nil {
		return kept{text: string(raw), ans: answerOf(raw)}, nil
	}
	for {
		if query.Err() != nil {
			return kept{}, context.Cause(query)
		}
		c.mu.Lock()
		if k, ok := c.answers[string(raw)]; ok {
			c.mu.Unlock()
			return k, nil
		}
		f, decoding := c.inflight[string(raw)]
		if !decoding {
			f = &flight{done: make(chan struct{})}
			text := string(raw)
			if c.inflight == nil {
				c.inflight = map[string]*flight{}
			}
			c.inflight[text] = f
			c.mu.Unlock()
			cost := decodedCost(raw)
			k, ok := c.decode(text, raw, f, cost)
			if ok {
				return k, nil
			}
			if cost > maxRequestDecoded {
				return kept{}, errAnswerBudget
			}
			return kept{}, errRequestBudget
		}
		c.mu.Unlock()
		select {
		case <-f.done:
		case <-query.Done():
			return kept{}, context.Cause(query)
		}
		if f.ok {
			return f.k, nil
		}
	}
}

// RemainingAnswerBudget reports how many bytes of [maxRequestDecoded] are
// left for the answers and records of ctx. The second result is false, and the
// number is then no bound for ruling out a record before building it, without
// a cache or during a decode whose reservation might be returned.
func RemainingAnswerBudget(ctx context.Context) (int, bool) {
	c, _ := ctx.Value(callsKey{}).(*calls)
	if c == nil {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return maxRequestDecoded - c.decoded, len(c.inflight) == 0
}

// Charge adds n bytes, the memory of what a caller derives from an answer
// and keeps until the decision request ends, to what the cache of calls of
// ctx counts against [maxRequestDecoded], and reports whether the sum stays
// within it. n that would take it past is not added; the caller that then
// fails the source for the request notes it ([NoteTooBigRecord]). A ctx
// without such a cache admits every n.
func Charge(ctx context.Context, n int) bool {
	c, _ := ctx.Value(callsKey{}).(*calls)
	return c.admit(n)
}

// NoteTooBigRecord notes under ctx that a record derived from an answer of
// pip did not fit what [Charge] admits, so pip fails for the decision
// request: it counts under [RefusedTooBigRecord] and warns
// ([NoteRefusedAnswer]).
func NoteTooBigRecord(ctx context.Context, pip string) {
	NoteRefusedAnswer(ctx, pip, RefusedTooBigRecord, fmt.Sprintf("the derived record would take the estimated "+
		"memory for answers and records past %d MiB, so the PIP fails for this request; %s",
		maxRequestDecoded>>20, smallerAnswer(pip)))
}

func smallerAnswer(pip string) string {
	if pip == ScopePIP {
		return "make the permission scope service return fewer policies or fewer IDs for one subject"
	}
	return "make the PIP return a smaller body, such as only the attributes the policies read"
}

// Uncharge takes n bytes that [Charge] added under ctx back from the sum,
// for what the caller derived and then dropped.
func Uncharge(ctx context.Context, n int) {
	c, _ := ctx.Value(callsKey{}).(*calls)
	c.release(n)
}

// decode counts raw, whose text is text, against [maxRequestDecoded],
// decodes it, keeps it under c, and ends f with the result. A body that
// does not decode counts as its length: c keeps its text alone, the key of
// the answer and the raw_body of every response.
func (c *calls) decode(text string, raw []byte, f *flight, cost int) (k kept, ok bool) {
	admitted := false
	defer func() {
		// also where answerOf panics: a flight left open would hold every
		// call of an equal body
		c.mu.Lock()
		delete(c.inflight, text)
		switch {
		case ok:
			if c.answers == nil {
				c.answers = map[string]kept{}
			}
			c.answers[text] = k
		case admitted:
			c.decoded -= cost
		}
		f.k, f.ok = k, ok
		c.mu.Unlock()
		close(f.done)
	}()
	if admitted = c.admit(cost); !admitted {
		return kept{}, false
	}
	k = kept{text: text, ans: answerOf(raw)}
	if k.ans.Failed {
		c.release(cost - len(raw))
	}
	return k, true
}

// admit reserves n bytes for a body before decoding or a record derived
// from an answer. A nil cache has no budget. A failed reservation takes
// nothing from the remaining budget.
func (c *calls) admit(n int) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.decoded+n > maxRequestDecoded {
		return false
	}
	c.decoded += n
	return true
}

// release returns n bytes of a reservation for a failed decode or a
// discarded record. A nil cache has no reservation to return.
func (c *calls) release(n int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.decoded -= n
}

// keptAnswer returns the answer [calls.answer] kept for the body raw.
func (c *calls) keptAnswer(raw string) (Answer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.answers[raw]
	return k.ans, ok
}

// count counts a request sent to the network under c, a nil c included.
func (c *calls) count() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sent++
	c.mu.Unlock()
}

// readBody reads the body of resp, up to one byte over maxResponseBody after
// decompression. The transport decompresses gzip only where it set
// Accept-Encoding itself; where the request named the header, readBody
// decompresses a gzip body, as the transport does. A body in any other
// encoding stays as sent.
func readBody(resp *http.Response) ([]byte, error) {
	var body io.Reader = resp.Body
	if !resp.Uncompressed && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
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

// response returns the response of nc.http.send for resp, whose body is
// text.
func response(resp *http.Response, text string) *ast.Term {
	return ast.ObjectTerm(
		ast.Item(ast.InternedTerm("status_code"), ast.InternedTerm(resp.StatusCode)),
		ast.Item(ast.InternedTerm("raw_body"), ast.StringTerm(text)),
	)
}

// quotedRE matches a Go-quoted string in the text of an error, which the
// standard library uses to quote a url or a part of one.
var quotedRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
