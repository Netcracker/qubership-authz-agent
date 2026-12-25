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

// Package legacy translates between the routes of the legacy check API
// and the canonical authorize decision. Each route's
// body and headers become the input the policies evaluate, and the decision
// becomes the response shape of that route, as the Lua filters of the Envoy
// container did before the service took the routes over.
//
// The Check functions parse a request and return its resources; [Input]
// reads the tokens and headers into the input of the admission policies; the
// Response functions shape the decision. A request the legacy API refuses
// before any policy runs comes back as a *RequestError.
package legacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	"github.com/open-policy-agent/opa/v1/util"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen"
)

// RequestError is the error this package gives a request the legacy API
// refuses before any policy runs. It is a [badrequest.Error], so the
// response is status 400 with Message as its message.
type RequestError = badrequest.Error

var (
	errBadRequest  = &RequestError{Message: "bad request"}
	errDuplicateID = &RequestError{Message: "Duplicate resource id in bulk request: resource ids must be unique"}
)

// errRepeatedKey, errInvalidText, and errUnreadable refuse a request body
// that [decode], or the decoder of [array], cannot read, as [malformed]
// chooses. Each names the rules the body may break and quotes none of the
// body.
var (
	errRepeatedKey = &RequestError{Message: "The request body repeats a key within one JSON object. Send each key " +
		"once: parsers differ in which value of a repeated key they read, so a proxy in front of the agent and " +
		"the agent could decide about different resources."}
	errInvalidText = &RequestError{Message: "The request body is not valid UTF-8, or it holds a \\u escape of " +
		"an unpaired surrogate. Send the body as UTF-8, and escape a character outside the Basic " +
		"Multilingual Plane as a pair of \\u escapes."}
	errUnreadable = &RequestError{Message: "The request body cannot be read. Send one JSON value, nested at most " +
		"10000 levels deep, that repeats no key within one JSON object and is valid UTF-8 with no \\u escape " +
		"of an unpaired surrogate."}
)

// malformed is the refusal of raw, a request body or a part of one that the
// route cannot read or refuses before reading it.
//
// It names a repeated key, or invalid text (invalid UTF-8 or a lone surrogate
// escape), only where raw breaks that rule alone: a reader that allows that
// kind of fault reads raw whole as one JSON value. Any other raw that cannot
// be read gets [errUnreadable], which lists every rule. JSON of a kind the
// route does not read, such as an array where it reads an object, is "bad
// request".
func malformed(raw []byte) *RequestError {
	return malformedBody(raw, "")
}

// malformedBody reports offsets from the start of the decoded body.
// items is the JSON Pointer prefix of the route's items, or "" for a
// single resource. Only an array index may appear in the message.
func malformedBody(raw []byte, items string) *RequestError {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	_, err := dec.ReadValue()
	var offset int64
	var item string
	if err == nil {
		rest := bytes.TrimLeft(raw[dec.InputOffset():], " \t\n\r")
		if len(rest) == 0 {
			return errBadRequest
		}
		offset = int64(len(raw) - len(rest))
	} else if fault, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		offset = fault.ByteOffset
		if path, found := strings.CutPrefix(string(fault.JSONPointer), items); found && items != "" {
			if name, _, _ := strings.Cut(path, "/"); name != "" && hasItemArray(raw, items) {
				item = " in bulk item " + name + ","
			}
		}
	}
	reason := errUnreadable
	switch {
	case reads(raw, jsontext.AllowDuplicateNames(true)):
		reason = errRepeatedKey
	case reads(raw, jsontext.AllowInvalidUTF8(true)):
		reason = errInvalidText
	}
	return &RequestError{
		Message: reason.Message + " The JSON reader stopped" + item + " at byte offset " +
			strconv.FormatInt(offset, 10) + " from the start of the decoded request body.",
		Err: reason,
	}
}

// hasItemArray distinguishes an array index from an object key at the
// same JSON Pointer, such as the "1" in {"entries":{"1":{}}}.
func hasItemArray(raw []byte, items string) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if items == "/" {
		return dec.PeekKind() == '['
	}
	if dec.PeekKind() != '{' {
		return false
	}
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	for dec.PeekKind() == '"' {
		rawKey, err := dec.ReadValue()
		var key string
		if err != nil || decode(rawKey, &key) != nil {
			return false
		}
		if key == "entries" {
			return dec.PeekKind() == '['
		}
		if _, err := dec.ReadValue(); err != nil {
			return false
		}
	}
	return false
}

// reads reports whether the reader accepts raw as one JSON value with opts.
func reads(raw []byte, opts ...jsontext.Options) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(raw), opts...)
	if _, err := dec.ReadValue(); err != nil {
		return false
	}
	_, err := dec.ReadToken()
	return errors.Is(err, io.EOF)
}

// trimJSONSpace is raw without the whitespace JSON allows around a value:
// space, tab, line feed, and carriage return.
func trimJSONSpace(raw []byte) []byte {
	return bytes.Trim(raw, " \t\n\r")
}

// maxItems is the most items one check request may ask about: the elements
// of a check/resource/bulk body, or the operations of every item of a
// bulk/operations body together. A production bulk request carries 20 to 50
// items, and the agent holds every item of a request in memory until it
// answers.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxItems = 1000

// errTooManyItems refuses a request of more than [maxItems] items. It
// counts them as decisions, a word that fits the elements of
// check/resource/bulk and the operations of bulk/operations alike.
var errTooManyItems = &RequestError{Message: "The request asks for more than " + strconv.Itoa(maxItems) +
	" decisions: one for each element of a check/resource/bulk body, or one for each operation of every item or " +
	"entry of a bulk/operations body. The limit bounds the memory and the time one request takes; split the " +
	"request into requests of at most " + strconv.Itoa(maxItems) + " decisions."}

// maxOperationIDBytes is the most bytes of ids one bulk/operations request
// may have, with the id of an item counted in UTF-8 once for each of its
// operations. The answer repeats the id for every operation it allows, so the
// length of the answer grows with this sum and not with the length of the
// body.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxOperationIDBytes = 1 << 20

// errTooManyIDBytes refuses a bulk/operations request over
// [maxOperationIDBytes].
var errTooManyIDBytes = &RequestError{Message: "The ids of the request take more than " +
	strconv.Itoa(maxOperationIDBytes) + " bytes when each id is counted once for each operation of its item or " +
	"entry, and the answer repeats an id for each operation it allows. Shorten the ids, or split the request."}

// decode reads a request body, or a part of one, into v. A field takes
// the value of the key spelled exactly as its tag, so "Type" and "TYPE" are
// not the type, and keys no field names are ignored, as legacy does. A key
// that appears twice in one object, at any depth, is an error, where legacy
// takes the last value: a proxy in front of the agent may read the first, and
// the two would then decide about different resources. The same key in two
// different objects is not a repeat. Invalid UTF-8, and an unpaired
// surrogate escape, are errors too.
func decode(raw []byte, v any) error {
	return jsonv2.Unmarshal(raw, v)
}

// errEmpty is the refusal of a required field that carries no value, in the
// words legacy uses for it.
func errEmpty(field string) *RequestError {
	return &RequestError{Message: "The request '" + field + "' cannot be empty"}
}

// required refuses a required field of a request body that carries no
// value: absent, null, and "" alike. A value of any other kind, a blank
// string included, is present.
func required(field string, raw json.RawMessage) *RequestError {
	switch string(bytes.TrimSpace(raw)) {
	case "", "null", `""`:
		return errEmpty(field)
	}
	return nil
}

// FilterQuery is what a check/filter request asks about, as the query sent it.
type FilterQuery struct {
	ResourceType string
	Operation    string
}

// Entry is the legacy id and one operation of an entry of a
// bulk/operations request. The response groups the allowed ids by
// operation and keeps the order of the entries within each operation.
type Entry struct {
	ID        string
	Operation string
}

// checkItem is the body of a check/resource request and one element of a
// check/resource/bulk body.
type checkItem struct {
	ID        json.RawMessage `json:"id"`
	Type      json.RawMessage `json:"type"`
	Operation json.RawMessage `json:"operation"`
	Resource  json.RawMessage `json:"resource"`
}

// operationsItem is one element of a v1 bulk/operations body.
type operationsItem struct {
	ID         json.RawMessage `json:"id"`
	Type       json.RawMessage `json:"type"`
	Operations json.RawMessage `json:"operations"`
	Resource   json.RawMessage `json:"resource"`
}

// v2Body is the body of a v2 bulk/operations request: one resource type for
// every entry.
type v2Body struct {
	Type    json.RawMessage `json:"type"`
	Entries json.RawMessage `json:"entries"`
}

// v2Entry is one element of v2Body.Entries.
type v2Entry struct {
	ID         json.RawMessage `json:"id"`
	Operations json.RawMessage `json:"operations"`
	Resource   json.RawMessage `json:"resource"`
}

// CheckResource parses the body of the check/resource routes: an object
// with type and operation, and an optional resource. The result holds one entry
// with one operation. The type and the operation of an entry are text on every
// route, as legacy binds them: a string as it is, and a number or a
// boolean as the JSON text the request wrote, so 7501 is "7501" and true
// is "true".
//
// A body it cannot read is refused as [malformed] says. An empty body, and
// any other value that is neither an object nor null, is refused as "bad
// request". A type or operation that is absent, null, or "" is refused by
// [required] with the name of the field, so a null body is refused for its
// type. Only the top-level fields count: a type inside the resource is not
// the type.
func CheckResource(body []byte) ([]regogen.Entry, *RequestError) {
	if len(trimJSONSpace(body)) == 0 {
		return nil, errBadRequest
	}
	var it checkItem
	if err := decode(body, &it); err != nil {
		return nil, malformed(body)
	}
	e, err := it.entry()
	if err != nil {
		return nil, err
	}
	return []regogen.Entry{e}, nil
}

// CheckResourceBulk parses the body of check/resource/bulk: an array of
// check/resource objects, each with an optional id. The ids come back in
// the order of the entries, "" for an entry without one, for
// [CheckResourceBulkResponse]. Two entries with the same id are refused.
func CheckResourceBulk(body []byte) ([]regogen.Entry, []string, *RequestError) {
	items, err := array(body, maxItems)
	if err != nil {
		return nil, nil, err
	}
	entries := make([]regogen.Entry, 0, len(items))
	ids := make([]string, 0, len(items))
	rawIDs := make([]json.RawMessage, 0, len(items))
	for _, raw := range items {
		var it checkItem
		if err := decode(raw, &it); err != nil {
			return nil, nil, malformed(raw)
		}
		e, err := it.entry()
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, e)
		ids = append(ids, text(it.ID))
		rawIDs = append(rawIDs, it.ID)
	}
	if err := uniqueIDs(rawIDs); err != nil {
		return nil, nil, err
	}
	return entries, ids, nil
}

// CheckResourceBulkOperations parses the body of the v1 bulk/operations
// routes: an array of objects with type, a non-empty operations array, and
// an optional id and resource. Each item becomes one [regogen.Entry],
// and each of its operations an Entry for [CheckResourceBulkOperationsResponse];
// an empty string is decided like any other operation, and an id that is null
// counts as absent. Two items with the same id are refused. An operation that
// is null refuses the whole request as "bad request", as legacy does, after
// every other refusal of the body.
func CheckResourceBulkOperations(body []byte) ([]regogen.Entry, []Entry, *RequestError) {
	items, err := array(body, maxItems)
	if err != nil {
		return nil, nil, err
	}
	var entries []regogen.Entry
	var asked []Entry
	var nullOperation bool
	// seen counts the operations read so far, null ones included, against
	// maxItems
	seen := 0
	rawIDs := make([]json.RawMessage, 0, len(items))
	for _, raw := range items {
		var it operationsItem
		if err := decode(raw, &it); err != nil {
			return nil, nil, malformed(raw)
		}
		if err := required("type", it.Type); err != nil {
			return nil, nil, err
		}
		ops, err := operations(it.Operations, maxItems-seen)
		if err != nil {
			return nil, nil, err
		}
		seen += len(ops)
		var null bool
		entries, asked, null, err = appendEntry(entries, asked, nil, it.Type, ops, it.Resource, text(it.ID))
		if err != nil {
			return nil, nil, err
		}
		nullOperation = nullOperation || null
		rawIDs = append(rawIDs, it.ID)
	}
	return finishOperations(entries, asked, rawIDs, nullOperation)
}

// CheckResourceBulkOperationsV2 parses the body of the v2 bulk/operations
// routes: an object with type and an entries array, each entry with a
// non-empty operations array and an optional id and resource. The
// results follow the v1 rules of [CheckResourceBulkOperations]
// with the one type shared.
func CheckResourceBulkOperationsV2(body []byte) ([]regogen.Entry, []Entry, *RequestError) {
	if len(trimJSONSpace(body)) == 0 {
		return nil, nil, errBadRequest
	}
	var b v2Body
	if err := decode(body, &b); err != nil {
		return nil, nil, malformedBody(body, "/entries/")
	}
	if err := required("type", b.Type); err != nil {
		return nil, nil, err
	}
	typ, err := scalar(b.Type)
	if err != nil {
		return nil, nil, err
	}
	// one key, which every entry shares
	key := regogen.NewBodyKey(typ)
	if err := required("entries", b.Entries); err != nil {
		return nil, nil, err
	}
	items, err := array(b.Entries, maxItems)
	if err != nil {
		return nil, nil, err
	}
	var entries []regogen.Entry
	var asked []Entry
	var nullOperation bool
	// seen counts the operations read so far, null ones included, against
	// maxItems
	seen := 0
	rawIDs := make([]json.RawMessage, 0, len(items))
	for _, raw := range items {
		var e v2Entry
		if err := decode(raw, &e); err != nil {
			return nil, nil, malformed(raw)
		}
		ops, err := operations(e.Operations, maxItems-seen)
		if err != nil {
			return nil, nil, err
		}
		seen += len(ops)
		var null bool
		entries, asked, null, err = appendEntry(entries, asked, key, nil, ops, e.Resource, text(e.ID))
		if err != nil {
			return nil, nil, err
		}
		nullOperation = nullOperation || null
		rawIDs = append(rawIDs, e.ID)
	}
	return finishOperations(entries, asked, rawIDs, nullOperation)
}

// finishOperations applies to a whole bulk/operations request the refusals
// that both versions of the route make after they read every item: a repeated
// id, [errTooManyIDBytes], and an operation that is null, in this order. The
// sum of the id bytes leaves out the null operations, so a request that passes
// [maxOperationIDBytes] only with them counted is refused for the null instead.
func finishOperations(entries []regogen.Entry, asked []Entry, rawIDs []json.RawMessage, nullOperation bool) ([]regogen.Entry, []Entry, *RequestError) {
	if err := uniqueIDs(rawIDs); err != nil {
		return nil, nil, err
	}
	size := 0
	for _, e := range asked {
		if size += len(e.ID); size > maxOperationIDBytes {
			return nil, nil, errTooManyIDBytes
		}
	}
	if nullOperation {
		return nil, nil, errBadRequest
	}
	return entries, asked, nil
}

// CheckFilter builds the question of the check/filter routes from the query
// parameters. Neither parameter is required: both values are kept as sent,
// spaces included, and a parameter the request left out is empty, so the
// policies decide a request without resourceType for the empty type, as the
// specification's model of legacy does.
func CheckFilter(resourceType, operation string) FilterQuery {
	return FilterQuery{ResourceType: resourceType, Operation: operation}
}

// entry validates the item and converts it.
func (it checkItem) entry() (regogen.Entry, *RequestError) {
	if err := required("type", it.Type); err != nil {
		return regogen.Entry{}, err
	}
	if err := required("operation", it.Operation); err != nil {
		return regogen.Entry{}, err
	}
	e, err := newEntry(nil, it.Type, it.Resource)
	if err != nil {
		return regogen.Entry{}, err
	}
	op, err := scalar(it.Operation)
	if err != nil {
		return regogen.Entry{}, err
	}
	e.Ops = []*regogen.Key{regogen.NewKey(op)}
	return e, nil
}

// newEntry converts the raw fields of an entry without its operations. Its
// type is key, or where key is nil the text of typ. A type or an operation
// that is a list or an object is a bad request: the policies compare both as
// text, and a structure has no text a caller could mean.
func newEntry(key *regogen.Key, typ, res json.RawMessage) (regogen.Entry, *RequestError) {
	if key == nil {
		t, err := scalar(typ)
		if err != nil {
			return regogen.Entry{}, err
		}
		key = regogen.NewKey(t)
	}
	e := regogen.Entry{Type: key, HasResource: len(res) > 0}
	if e.HasResource {
		v, err := jsonvalue.Decode(res)
		if err != nil {
			return regogen.Entry{}, errBadRequest
		}
		e.Resource = v
	}
	return e, nil
}

// scalar is the text of a type or an operation, as [text] gives it, ""
// where the field is absent, and refuses a list or an object.
func scalar(raw json.RawMessage) (string, *RequestError) {
	if len(raw) == 0 {
		return "", nil
	}
	var v any
	if err := util.UnmarshalJSON(raw, &v); err != nil || structure(v) {
		return "", errBadRequest
	}
	return text(raw), nil
}

// structure reports whether v is a list or an object.
func structure(v any) bool {
	switch v.(type) {
	case []any, map[string]any:
		return true
	}
	return false
}

// appendEntry appends to entries the bulk/operations item with the operations
// ops, and to asked its id with each of them, and reports whether an operation
// of the item is null, which it skips:
// the caller refuses the request for it once the rest of the body is checked.
// An empty operation is decided like any other, so the answer lists it, with
// the ids it allows. An operation that is a list or an object is a bad
// request, as in [newEntry], which reads key, typ, and res at the first
// operation that is not null.
func appendEntry(entries []regogen.Entry, asked []Entry, key *regogen.Key, typ json.RawMessage, ops []json.RawMessage, res json.RawMessage, id string) ([]regogen.Entry, []Entry, bool, *RequestError) {
	var entry regogen.Entry
	var null bool
	for _, raw := range ops {
		if string(bytes.TrimSpace(raw)) == "null" {
			null = true
			continue
		}
		op, err := scalar(raw)
		if err != nil {
			return nil, nil, false, err
		}
		if entry.Type == nil {
			if entry, err = newEntry(key, typ, res); err != nil {
				return nil, nil, false, err
			}
		}
		entry.Ops = append(entry.Ops, regogen.NewKey(op))
		asked = append(asked, Entry{ID: id, Operation: op})
	}
	return append(entries, entry), asked, null, nil
}

// array splits a JSON array into its elements, of which it keeps at most
// limit: an array of more is refused with [errTooManyItems] after reading at
// most one element past the limit.
//
// Where reading fails before that point, or raw does not open with an array,
// [malformed] chooses the refusal by reading the whole of raw, so readable
// JSON of another kind is "bad request". A raw that is empty or holds only
// JSON whitespace is refused as "bad request".
func array(raw []byte, limit int) ([]json.RawMessage, *RequestError) {
	trimmed := trimJSONSpace(raw)
	if len(trimmed) == 0 {
		return nil, errBadRequest
	}
	if trimmed[0] != '[' {
		return nil, malformedBody(raw, "/")
	}
	// the decoder reads each element under the rules of [decode]
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed))
	if _, err := dec.ReadToken(); err != nil {
		return nil, malformedBody(raw, "/")
	}
	items := []json.RawMessage{}
	for dec.PeekKind() != ']' {
		if len(items) == limit {
			// one more element makes the request too big; a comma with no
			// element after it makes it malformed
			if _, err := dec.ReadValue(); err != nil {
				return nil, malformedBody(raw, "/")
			}
			return nil, errTooManyItems
		}
		item, err := dec.ReadValue()
		if err != nil {
			return nil, malformedBody(raw, "/")
		}
		// item points into the decoder's buffer, which the next read reuses
		items = append(items, json.RawMessage(item.Clone()))
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, malformedBody(raw, "/")
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, malformedBody(raw, "/")
	}
	return items, nil
}

// operations splits the operations field of a bulk/operations item, of
// which [array] keeps at most limit. The field is required, and an empty
// array counts as no value; a value that is not an array is a bad request.
func operations(raw json.RawMessage, limit int) ([]json.RawMessage, *RequestError) {
	if err := required("operations", raw); err != nil {
		return nil, err
	}
	ops, err := array(raw, limit)
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, errEmpty("operations")
	}
	return ops, nil
}

// text is a scalar field as the response names it: a JSON string decoded,
// any other value as it was written, and "" when the field is absent or
// null.
func text(raw json.RawMessage) string {
	s := string(bytes.TrimSpace(raw))
	if s == "" || s == "null" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		var decoded string
		if decode(raw, &decoded) == nil {
			return decoded
		}
	}
	return s
}

// uniqueIDs refuses a bulk request whose entries share an id. Two ids are
// the same when the response would name them with the same [text] and both
// are strings or both are not: "a" and "\u0061" are one id, and 1 and "1"
// are two. Absent and null ids are not compared.
func uniqueIDs(ids []json.RawMessage) *RequestError {
	type id struct {
		text   string
		quoted bool
	}
	seen := map[id]bool{}
	for _, raw := range ids {
		s := string(bytes.TrimSpace(raw))
		if s == "" || s == "null" {
			continue
		}
		k := id{text(raw), strings.HasPrefix(s, `"`)}
		if seen[k] {
			return errDuplicateID
		}
		seen[k] = true
	}
	return nil
}

// skipHeaders are the request headers left out of input.requestHeaders: the
// pseudo-headers of HTTP/2, the framing and proxy headers, the tokens the
// input carries in their own fields, and the one the agent itself uses for
// the request id. Host, Content-Type, and Accept-Encoding stay, because a
// HEADER PIP over them reads them in legacy as any other header.
var skipHeaders = map[string]bool{
	":authority": true, ":path": true, ":method": true, ":scheme": true, ":status": true, ":protocol": true,
	"content-length": true, "transfer-encoding": true, "connection": true, "x-forwarded-for": true, "x-forwarded-proto": true,
	"x-request-id": true, "x-envoy-expected-rq-timeout-ms": true, "authorization": true,
	"incoming-token": true,
}

// RequestHeaders returns the headers of a request that policies and PIPs
// may read, under their lowercase names: every header but [skipHeaders],
// which leaves out the framing and proxy headers, the caller's admission
// token, and the subject's token. A repeated header has its last value.
func RequestHeaders(headers map[string][]string) map[string]string {
	out := map[string]string{}
	for k, values := range headers {
		name := strings.ToLower(k)
		if skipHeaders[name] || len(values) == 0 {
			continue
		}
		out[name] = values[len(values)-1]
	}
	return out
}

// Header returns the value of the request header called name, matched
// without regard to case: the last value of a repeated one, and "" without
// one.
func Header(headers map[string][]string, name string) string {
	for k, values := range headers {
		if strings.EqualFold(k, name) && len(values) > 0 {
			return values[len(values)-1]
		}
	}
	return ""
}

// IncomingToken returns the Incoming-Token header of a request as sent, the
// last value of a repeated one, and "" without one.
func IncomingToken(headers map[string][]string) string {
	return Header(headers, "Incoming-Token")
}

// Anonymous reports whether a request asks for an anonymous subject: its
// Authorization-Type is anonymous, without regard to case and to the white
// space around it.
func Anonymous(headers map[string][]string) bool {
	return strings.EqualFold(strings.TrimSpace(Header(headers, "Authorization-Type")), "anonymous")
}

// SubjectToken returns the subject's token of a request: Incoming-Token
// when present, else Authorization, and "" for an [Anonymous] request.
func SubjectToken(headers map[string][]string) string {
	if Anonymous(headers) {
		return ""
	}
	if subject := IncomingToken(headers); subject != "" {
		return subject
	}
	return Header(headers, "Authorization")
}

// Input builds the input of the admission policies of a legacy request from
// its headers. The input carries no resource: the policies decide on the
// tokens alone, and a decoded resource would cost its size again. The
// admission token is the Authorization header, and the subject is
// [SubjectToken]. input.requestHeaders carries the remaining headers under
// their lowercase names for the HEADER PIPs, and input.requestId the
// X-Request-Id. A repeated header contributes its last value.
func Input(headers map[string][]string) map[string]any {
	requestHeaders := map[string]any{}
	for name, v := range RequestHeaders(headers) {
		requestHeaders[name] = v
	}
	return map[string]any{
		"authorizationToken": Header(headers, "Authorization"),
		"subject":            SubjectToken(headers),
		"authorizationType":  Header(headers, "Authorization-Type"),
		"requestHeaders":     requestHeaders,
		"requestId":          Header(headers, "X-Request-Id"),
	}
}

// AuthError reports a decision the policy refused before evaluating the
// resources. status is result.authError.status, or 401 when it is not a
// number; body is {"message": result.authError.message}, with
// "unauthorized" when the policy gave no message. ok is false when the
// decision carries no authError.
func AuthError(result any) (status int, body []byte, ok bool) {
	raw, refused := object(result)["authError"]
	if !refused {
		return 0, nil, false
	}
	status = 401
	var message any = "unauthorized"
	fields := object(raw)
	if n, isNumber := number(fields["status"]); isNumber {
		status = n
	}
	if m, given := fields["message"]; given {
		message = m
	}
	return status, mustJSON(map[string]any{"message": message}), true
}

// CheckResourceResponse is the body of the check/resource routes: whether
// the first result is allowed, as a bare boolean for v1 and as
// {"decision": bool} for v2.
func CheckResourceResponse(result any, v2 bool) []byte {
	decision := allowed(first(results(result)))
	if v2 {
		return mustJSON(map[string]bool{"decision": decision})
	}
	return mustJSON(decision)
}

// CheckResourceBulkResponse is the body of check/resource/bulk: the ids of
// the entries whose result is allowed, in request order. An entry without
// an id is left out even when allowed.
func CheckResourceBulkResponse(result any, ids []string) []byte {
	out := []string{}
	for i, r := range results(result) {
		if i < len(ids) && ids[i] != "" && allowed(r) {
			out = append(out, ids[i])
		}
	}
	return mustJSON(out)
}

// CheckResourceBulkOperationsResponse is the body of the bulk/operations
// routes: the allowed ids grouped by operation, with every requested
// operation present even when none of its ids is allowed, and the
// operations in lexical order. v2 wraps the map as {"decision": ...}. With
// no entries the map is empty.
func CheckResourceBulkOperationsResponse(result any, entries []Entry, v2 bool) []byte {
	byOperation := map[string][]string{}
	for _, e := range entries {
		byOperation[e.Operation] = []string{}
	}
	for i, r := range results(result) {
		if i >= len(entries) {
			break
		}
		if e := entries[i]; e.ID != "" && allowed(r) {
			byOperation[e.Operation] = append(byOperation[e.Operation], e.ID)
		}
	}
	if v2 {
		return mustJSON(map[string]any{"decision": byOperation})
	}
	return mustJSON(byOperation)
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func results(result any) []any {
	list, _ := object(result)["results"].([]any)
	return list
}

func first(list []any) any {
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func allowed(item any) bool {
	return object(item)["isAllowed"] == true
}

// number converts a number of the decision, which the engine returns as a
// json.Number, to an int.
func number(v any) (int, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		if err != nil {
			return 0, false
		}
		return int(f), true
	case float64:
		return int(n), true
	case int:
		return n, true
	}
	return 0, false
}

// mustJSON encodes a response body without escaping HTML characters; the
// Lua filters wrote the bytes as they were.
func mustJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}
