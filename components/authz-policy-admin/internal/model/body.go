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

package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Code is the code of an [Error], as ADR-0112 R15 names it.
type Code string

const (
	// FormatInvalid marks a body or a member that is not what the route
	// accepts.
	FormatInvalid Code = "FORMAT_INVALID"
	// DuplicateElement marks an ID or a name that two elements share.
	DuplicateElement Code = "DUPLICATE_ELEMENT"
)

// Error is one error of a write body.
type Error struct {
	Code Code
	// Element is the ID or the name of the element the error is about, or ""
	// when the error has none to name.
	Element string
	// Record is the position of the body element the error is about, counted
	// from zero, or -1 when the error is about the whole body.
	Record int
	// Text says what is wrong. When the error is about one record and has no
	// Element, the text starts with "record <Record>: ".
	Text string
}

// maxDepth is the deepest nesting of arrays and objects that a write body may
// have; the array of the body is level 1.
const maxDepth = 64

// maxPIPName is the longest PIP name, in characters, that a write accepts.
const maxPIPName = 256

// Record is one simplified policy: an element of the body of PUT
// domainPolicies, and of the response of GET domainPolicies, where an absent
// member is written as null.
type Record struct {
	Component             string      `json:"component"`
	ResourceType          string      `json:"resourceType"`
	Operation             string      `json:"operation"`
	Roles                 []string    `json:"roles"`
	ServiceAccounts       []string    `json:"serviceAccounts"`
	AllowM2MAccess        *bool       `json:"allowM2MAccess"`
	Condition             *string     `json:"condition"`
	RSQLPredicate         *string     `json:"rsqlPredicate"`
	Predicates            *Predicates `json:"predicates"`
	Reason                *string     `json:"reason"`
	ApplicableForFrontend *bool       `json:"applicableForFrontend"`
	ID                    *string     `json:"id"`
	// Predicate, SQLPredicate, and MongoDBPredicate are transitional members at
	// the top level of a record; Build copies them into the rule.
	Predicate        *string `json:"predicate"`
	SQLPredicate     *string `json:"sqlPredicate"`
	MongoDBPredicate *string `json:"mongodbPredicate"`
}

// Predicates is the predicates member of a [Record].
type Predicates struct {
	MongoDBPredicate string `json:"mongodbPredicate"`
}

var uuidForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ReadPolicies reads the body of PUT domainPolicies: a JSON array of
// simplified policies. It returns the records in body order, with each id in
// lower case, or every error it finds in the body, never both. A member is
// read only when its name matches exactly; a member of another name, such as
// Component, is dropped (ADR-0112 R6), and a member whose value is null counts
// as absent.
//
// A record is refused with [FormatInvalid] when component, resourceType, or
// operation is missing or blank; when a member has another JSON type than its
// own; when id is not a UUID; when predicates has no mongodbPredicate or an
// empty one; when roles, serviceAccounts, and allowM2MAccess name no subject;
// or when a value of roles or serviceAccounts is empty, holds only white space
// and the control characters up to U+001F, or holds "'", " OR ", or a
// different number of "(" and ")".
//
// A record is also refused with [FormatInvalid] when resourceType is "ALL"
// and component is not "ALL" (ADR-0112 R7). When component is "ALL", it is
// refused unless resourceType and operation are both "ALL" and condition,
// rsqlPredicate, predicates, and mongodbPredicate are all absent or null. Each
// comparison matches "ALL" in exact case with no surrounding white space.
//
// An id two records share gives [DuplicateElement]. The errors of a record
// whose id is a string carry that id as their element: in lower case when it
// is a UUID, as sent otherwise.
func ReadPolicies(body []byte) ([]Record, []Error) {
	elements, errs := readArray(body)
	records := make([]Record, len(elements))
	firstWithID := map[string]int{}
	for i, raw := range elements {
		var e recordErrors
		e.record = i
		readRecord(raw, &records[i], &e)
		if id := records[i].ID; id != nil && len(e.texts) == 0 {
			if first, ok := firstWithID[*id]; ok {
				errs = append(errs, Error{Code: DuplicateElement, Element: *id, Record: i,
					Text: fmt.Sprintf("records %d and %d have this id", first, i)})
			} else {
				firstWithID[*id] = i
			}
		}
		errs = append(errs, e.errors()...)
	}
	if errs != nil {
		return nil, errs
	}
	return records, nil
}

// recordErrors collects the format errors of one record.
type recordErrors struct {
	record  int
	element string
	texts   []string
}

func (e *recordErrors) add(format string, args ...any) {
	e.texts = append(e.texts, fmt.Sprintf(format, args...))
}

func (e *recordErrors) errors() []Error {
	out := make([]Error, 0, len(e.texts))
	for _, text := range e.texts {
		if e.element == "" {
			text = fmt.Sprintf("record %d: %s", e.record, text)
		}
		out = append(out, Error{Code: FormatInvalid, Element: e.element, Record: e.record, Text: text})
	}
	return out
}

func readRecord(raw json.RawMessage, r *Record, e *recordErrors) {
	members, ok := object(raw)
	if !ok {
		e.add("the record is not a JSON object")
		return
	}
	if v, ok := member(members, "id", e, asString); ok {
		e.element = v
		if id := strings.ToLower(v); uuidForm.MatchString(id) {
			r.ID = &id
			e.element = id
		} else {
			e.add("id is not a UUID")
		}
	}
	var componentOK, resourceTypeOK, operationOK bool
	r.Component, componentOK = required(members, "component", e)
	r.ResourceType, resourceTypeOK = required(members, "resourceType", e)
	r.Operation, operationOK = required(members, "operation", e)
	before := len(e.texts)
	r.Roles = optional(members, "roles", e, asStrings)
	r.ServiceAccounts = optional(members, "serviceAccounts", e, asStrings)
	r.AllowM2MAccess = pointer(members, "allowM2MAccess", e, asBool)
	subjectRead := len(e.texts) == before
	r.Condition = pointer(members, "condition", e, asString)
	r.RSQLPredicate = pointer(members, "rsqlPredicate", e, asString)
	r.Reason = pointer(members, "reason", e, asString)
	r.ApplicableForFrontend = pointer(members, "applicableForFrontend", e, asBool)
	r.Predicate = pointer(members, "predicate", e, asString)
	r.SQLPredicate = pointer(members, "sqlPredicate", e, asString)
	r.MongoDBPredicate = pointer(members, "mongodbPredicate", e, asString)
	predicatesPresent := false
	if raw, ok := members["predicates"]; ok && !isNull(raw) {
		predicates, ok := object(raw)
		var mongo string
		if ok {
			// A value that is absent, null, or not a string leaves mongo empty,
			// so that one error names the member.
			_ = json.Unmarshal(predicates["mongodbPredicate"], &mongo)
		}
		switch {
		case !ok:
			e.add("predicates must be a JSON object")
		case r.Component == all:
			predicatesPresent = true
		case mongo == "":
			e.add("predicates.mongodbPredicate must be a non-empty string")
		default:
			r.Predicates = &Predicates{MongoDBPredicate: mongo}
		}
	}
	for _, text := range checkGlobalPolicy(r, componentOK, resourceTypeOK, operationOK, predicatesPresent) {
		e.add("%s", text)
	}
	if subjectRead {
		for _, text := range checkSubject(r) {
			e.add("%s", text)
		}
	}
}

// checkGlobalPolicy enforces the exact-case ALL rules of ADR-0112 R7.
func checkGlobalPolicy(r *Record, componentOK, resourceTypeOK, operationOK, predicatesPresent bool) []string {
	var texts []string
	if r.Component == all {
		if resourceTypeOK && r.ResourceType != all {
			texts = append(texts, "resourceType must be ALL when component is ALL")
		}
		if operationOK && r.Operation != all {
			texts = append(texts, "operation must be ALL when component is ALL")
		}
		if r.Condition != nil {
			texts = append(texts, "condition is not allowed when component is ALL")
		}
		if r.RSQLPredicate != nil {
			texts = append(texts, "rsqlPredicate is not allowed when component is ALL")
		}
		if predicatesPresent {
			texts = append(texts, "predicates is not allowed when component is ALL")
		}
		if r.MongoDBPredicate != nil {
			texts = append(texts, "mongodbPredicate is not allowed when component is ALL")
		}
	} else if componentOK && r.ResourceType == all {
		texts = append(texts, "resourceType ALL is allowed only when component is ALL")
	}
	return texts
}

// checkSubject returns what is wrong with the subject of r: a value of roles
// or serviceAccounts that the rule target cannot carry, or no subject at all.
func checkSubject(r *Record) []string {
	var texts []string
	m2m := r.AllowM2MAccess != nil && *r.AllowM2MAccess
	for _, list := range []struct {
		name   string
		values []string
	}{{"roles", r.Roles}, {"serviceAccounts", r.ServiceAccounts}} {
		for i, v := range list.values {
			place := fmt.Sprintf("%s[%d]", list.name, i)
			switch {
			case strings.TrimFunc(v, blankOrSpace) == "":
				texts = append(texts, place+" is empty or holds only white space and control characters")
			case strings.Contains(v, "'"):
				texts = append(texts, place+` holds "'"`)
			case strings.Contains(v, " OR "):
				texts = append(texts, place+` holds " OR "`)
			case strings.Count(v, "(") != strings.Count(v, ")"):
				texts = append(texts, fmt.Sprintf(`%s holds %d "(" and %d ")"`, place,
					strings.Count(v, "("), strings.Count(v, ")")))
			}
		}
	}
	if len(r.Roles) == 0 && len(r.ServiceAccounts) == 0 && !m2m {
		texts = append(texts, "the record names no subject: roles and serviceAccounts are empty "+
			"and allowM2MAccess is not true")
	}
	return texts
}

// blankOrSpace reports whether c is removed from the ends of a role either by
// [Build], which removes the characters up to U+0020, or by the agent, which
// removes Unicode white space.
func blankOrSpace(c rune) bool { return c <= ' ' || unicode.IsSpace(c) }

// ReadPIPs reads the body of PUT domainPIPs: a JSON array of PIP
// declarations. It returns the declarations in body order, each with domain
// set to domain, or every error it finds in the body, never both. Members are
// read as [ReadPolicies] reads them, and tenantId is known and dropped.
//
// A declaration is refused with [FormatInvalid] when name is missing, empty,
// longer than 256 characters, or holds a control character, or when a member
// has a value that the agent's json.Unmarshal of the v3 pips array refuses:
// query must be an object of strings, requestAttributes an object,
// timeoutSeconds and cachePeriod a JSON integer without a fraction or an
// exponent, cacheable a boolean, and the other members strings, except
// defaultValue, headers, body, response, productMapping, and customMapping,
// which may hold any JSON. A name two declarations share gives
// [DuplicateElement]. The errors of a declaration whose name is a string of at
// most 256 characters carry that name as their element.
func ReadPIPs(body []byte, domain string) ([]PIP, []Error) {
	elements, errs := readArray(body)
	pips := make([]PIP, len(elements))
	first := map[string]int{}
	for i, raw := range elements {
		e := recordErrors{record: i}
		readPIP(raw, &pips[i], &e)
		pips[i].Domain = &domain
		if len(e.texts) == 0 {
			if f, ok := first[pips[i].Name]; ok {
				errs = append(errs, Error{Code: DuplicateElement, Element: pips[i].Name, Record: i,
					Text: fmt.Sprintf("records %d and %d have this name", f, i)})
			} else {
				first[pips[i].Name] = i
			}
		}
		errs = append(errs, e.errors()...)
	}
	if errs != nil {
		return nil, errs
	}
	return pips, nil
}

func readPIP(raw json.RawMessage, p *PIP, e *recordErrors) {
	members, ok := object(raw)
	if !ok {
		e.add("the record is not a JSON object")
		return
	}
	if name, ok := member(members, "name", e, asString); ok {
		n := utf8.RuneCountInString(name)
		if n <= maxPIPName {
			e.element = name
		}
		switch {
		case n == 0:
			e.add("name is empty")
		case n > maxPIPName:
			e.add("name is %d characters long, longer than %d", n, maxPIPName)
		case strings.ContainsFunc(name, unicode.IsControl):
			e.add("name holds a control character")
		default:
			p.Name = name
		}
	} else if _, present := members["name"]; !present || isNull(members["name"]) {
		e.add("name is required")
	}
	for _, s := range []struct {
		name  string
		field **string
	}{
		{"pipType", &p.PipType}, {"type", &p.Type}, {"url", &p.URL}, {"httpMethod", &p.HTTPMethod},
		{"header", &p.Header}, {"claim", &p.Claim}, {"beanName", &p.BeanName}, {"jsonPath", &p.JSONPath},
		{"resourceType", &p.ResourceType},
	} {
		*s.field = pointer(members, s.name, e, asString)
	}
	pointer(members, "domain", e, asString)
	for _, a := range []struct {
		name  string
		field *json.RawMessage
		check func(json.RawMessage) bool
	}{
		{"query", &p.Query, decodes[map[string]string]},
		{"requestAttributes", &p.RequestAttributes, decodes[map[string]json.RawMessage]},
		{"timeoutSeconds", &p.TimeoutSeconds, decodes[int]},
		{"cachePeriod", &p.CachePeriod, decodes[int]},
		{"cacheable", &p.Cacheable, decodes[bool]},
		{"defaultValue", &p.DefaultValue, nil},
		{"headers", &p.Headers, nil},
		{"body", &p.Body, nil},
		{"response", &p.Response, nil},
		{"productMapping", &p.ProductMapping, nil},
		{"customMapping", &p.CustomMapping, nil},
	} {
		raw, ok := members[a.name]
		if !ok || isNull(raw) {
			continue
		}
		if a.check != nil && !a.check(raw) {
			e.add("%s must be %s", a.name, pipKinds[a.name])
			continue
		}
		*a.field = raw
	}
}

// pipKinds names the JSON a PIP member must hold, for the members whose value
// the agent decodes into a Go type.
var pipKinds = map[string]string{
	"query":             "a JSON object of strings",
	"requestAttributes": "a JSON object",
	"timeoutSeconds":    "a JSON integer without a fraction or an exponent",
	"cachePeriod":       "a JSON integer without a fraction or an exponent",
	"cacheable":         "a boolean",
}

// decodes reports whether json.Unmarshal decodes raw into a T, as the agent
// decodes the member into a field of that type.
func decodes[T any](raw json.RawMessage) bool {
	var v T
	return json.Unmarshal(raw, &v) == nil
}

// readArray checks the whole body and returns its elements. The body must be
// valid UTF-8, valid JSON no deeper than maxDepth, and a JSON array.
func readArray(body []byte) ([]json.RawMessage, []Error) {
	whole := func(text string) []Error {
		return []Error{{Code: FormatInvalid, Record: -1, Text: text}}
	}
	if !utf8.Valid(body) {
		return nil, whole("the body is not valid UTF-8")
	}
	if err := checkDepth(body); err != nil {
		return nil, whole(err.Error())
	}
	var elements []json.RawMessage
	// json.Unmarshal reads null into a nil slice without an error.
	if !bytes.HasPrefix(bytes.TrimLeft(body, " \t\r\n"), []byte("[")) ||
		json.Unmarshal(body, &elements) != nil {
		return nil, whole("the body is not a JSON array")
	}
	return elements, nil
}

// checkDepth reports an error when body is not one JSON value or nests arrays
// and objects deeper than maxDepth. Numbers are not converted, so a number
// out of the float64 range, such as 1e400, is valid here.
func checkDepth(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	depth, values := 0, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("the body is not valid JSON: %w", err)
		}
		if depth == 0 {
			values++
		}
		switch tok {
		case json.Delim('['), json.Delim('{'):
			depth++
			if depth > maxDepth {
				return fmt.Errorf("the body nests deeper than %d levels", maxDepth)
			}
		case json.Delim(']'), json.Delim('}'):
			depth--
		}
	}
	if values != 1 {
		return errors.New("the body is not valid JSON: it holds " + strconv.Itoa(values) + " values")
	}
	return nil
}

// object returns the members of raw when raw is a JSON object.
func object(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	// json.Unmarshal reads null into a nil map without an error.
	if !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
		return nil, false
	}
	var members map[string]json.RawMessage
	return members, json.Unmarshal(raw, &members) == nil
}

// kind names the JSON type T stands for, for the text of an error.
type kind[T any] struct {
	name string
}

var (
	asString  = kind[string]{"a string"}
	asBool    = kind[bool]{"a boolean"}
	asStrings = kind[[]string]{"an array of strings"}
)

// member reads the member name of members as a T. It reports false when the
// member is absent or null, and when its value is not a T, which it adds to e.
// An array that holds null is not an array of strings, although
// json.Unmarshal reads null as "".
func member[T any](members map[string]json.RawMessage, name string, e *recordErrors, k kind[T]) (T, bool) {
	var v T
	raw, ok := members[name]
	if !ok || isNull(raw) {
		return v, false
	}
	if err := json.Unmarshal(raw, &v); err != nil || holdsNull(raw) {
		e.add("%s must be %s", name, k.name)
		return v, false
	}
	return v, true
}

// holdsNull reports whether raw is an array with a null element.
func holdsNull(raw json.RawMessage) bool {
	var elements []json.RawMessage
	_ = json.Unmarshal(raw, &elements) // a value that is not an array leaves elements empty
	return slices.ContainsFunc(elements, isNull)
}

func pointer[T any](members map[string]json.RawMessage, name string, e *recordErrors, k kind[T]) *T {
	if v, ok := member(members, name, e, k); ok {
		return &v
	}
	return nil
}

func optional[T any](members map[string]json.RawMessage, name string, e *recordErrors, k kind[T]) T {
	v, _ := member(members, name, e, k)
	return v
}

// required reads a string member that must be present and not blank, and
// reports whether the member is a non-blank string.
func required(members map[string]json.RawMessage, name string, e *recordErrors) (string, bool) {
	v, ok := member(members, name, e, asString)
	switch {
	case ok && trimBlanks(v) == "":
		e.add("%s is blank", name)
		return "", false
	case !ok:
		if raw, present := members[name]; !present || isNull(raw) {
			e.add("%s is required", name)
		}
		return "", false
	}
	return v, true
}
