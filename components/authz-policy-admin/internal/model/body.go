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
	// ElementUnreadable marks a written element that the reader cannot read or
	// isolates (ADR-0112 R1, R15, R19).
	ElementUnreadable Code = "ELEMENT_UNREADABLE"
	// FormNotExecutable marks a written element with an unsupported form or a
	// policy set that fails every evaluation (ADR-0112 R1, R15).
	FormNotExecutable Code = "FORM_NOT_EXECUTABLE"
	// PIPNotDeclared marks a reference to a PIP that the post-write tenant
	// configuration does not declare (ADR-0112 R2, R15).
	PIPNotDeclared Code = "PIP_NOT_DECLARED"
	// DuplicateElement marks an ID or a name that two elements share
	// (ADR-0112 R4, R15).
	DuplicateElement Code = "DUPLICATE_ELEMENT"
	// FormatInvalid marks a body or a member that does not match the request
	// format or storable JSON rules (ADR-0112 R7, R15, R18).
	FormatInvalid Code = "FORMAT_INVALID"
	// LimitExceeded marks a write that exceeds a depth, expression-length,
	// element-count, or stored-size limit (ADR-0112 R9 to R13, R15, R16).
	LimitExceeded Code = "LIMIT_EXCEEDED"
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

// MaxDomainBytes is the longest domain name, in UTF-8 bytes, accepted in a
// request path or PIP import body.
const MaxDomainBytes = 128

// ValidDomain reports whether domain is 1 to [MaxDomainBytes] bytes of valid
// UTF-8 with no control character and no "/", and is neither "." nor "..".
func ValidDomain(domain string) bool {
	return len(domain) > 0 &&
		len(domain) <= MaxDomainBytes &&
		utf8.ValidString(domain) &&
		domain != "." &&
		domain != ".." &&
		!strings.Contains(domain, "/") &&
		!strings.ContainsFunc(domain, unicode.IsControl)
}

// Record is one simplified policy: an element of the body of PUT
// domainPolicies, and of the response of GET domainPolicies, where component
// is omitted when absent and every other absent member is written as null.
type Record struct {
	Component             *string     `json:"component,omitempty"`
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
}

// Predicates is the predicates member of a [Record].
type Predicates struct {
	MongoDBPredicate string `json:"mongodbPredicate"`
}

var uuidForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsUUID reports whether s is a canonical lowercase 36-character UUID.
func IsUUID(s string) bool {
	return uuidForm.MatchString(s)
}

// ReadPolicies reads the body of PUT domainPolicies: a JSON array of
// simplified policies. It returns the records in body order, or every error it
// finds in the body, never both. Each id is in lower case, and every Unicode
// white-space character other than ASCII space in string fields is replaced by
// ASCII space. A member is read only when its name matches exactly; a member
// of another name, such as Component, is dropped (ADR-0112 R6), and a member
// whose value is null counts as absent, except component, which may be omitted
// but may not be null.
//
// A record is refused with [FormatInvalid] when resourceType or operation is
// missing or blank; when component is present and null or blank; when a member
// has another JSON type than its own; when id is not a UUID; when predicates
// has no mongodbPredicate or an empty one; when roles, serviceAccounts, and
// allowM2MAccess name no subject; or when a value of roles or serviceAccounts
// is empty, holds only white space and the control characters up to U+001F, or
// holds "'", " OR ", or a different number of "(" and ")".
//
// A record is also refused with [FormatInvalid] when resourceType is "ALL"
// and component is not "ALL" (ADR-0112 R7). When component is "ALL", it is
// refused unless resourceType and operation are both "ALL" and condition,
// rsqlPredicate, and predicates are all absent or null. Each comparison
// matches "ALL" in exact case with no surrounding white space.
//
// An id two records share gives [DuplicateElement]. The errors of a record
// whose id is a non-empty string carry that id as their element: in lower case
// when it is a UUID, as sent when it is not a UUID and has at most 64
// characters. A record with a longer id that is not a UUID, with an empty id,
// or with no id, has errors without an element, whose text starts with
// "record <i>: ".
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
	e.element = recordElement(members)
	if v, ok := member(members, "id", e, asString); ok {
		if id := strings.ToLower(v); uuidForm.MatchString(id) {
			r.ID = &id
		} else {
			e.add("id is not a UUID")
		}
	}
	componentOK := true
	if rawComp, present := members["component"]; present {
		var comp string
		switch {
		case isNull(rawComp) || json.Unmarshal(rawComp, &comp) != nil:
			e.add("component must be a string")
			componentOK = false
		case strings.TrimFunc(comp, blankOrSpace) == "":
			e.add("component is blank")
			componentOK = false
		default:
			comp = normalizeWhitespace(comp)
			r.Component = &comp
		}
	}
	var resourceTypeOK, operationOK bool
	r.ResourceType, resourceTypeOK = required(members, "resourceType", e)
	r.Operation, operationOK = required(members, "operation", e)
	before := len(e.texts)
	r.Roles = normalizeStrings(optional(members, "roles", e, asStrings))
	r.ServiceAccounts = normalizeStrings(optional(members, "serviceAccounts", e, asStrings))
	r.AllowM2MAccess = pointer(members, "allowM2MAccess", e, asBool)
	subjectRead := len(e.texts) == before
	r.Condition = normalizeStringPtr(pointer(members, "condition", e, asString))
	r.RSQLPredicate = normalizeStringPtr(pointer(members, "rsqlPredicate", e, asString))
	r.Reason = normalizeStringPtr(pointer(members, "reason", e, asString))
	r.ApplicableForFrontend = pointer(members, "applicableForFrontend", e, asBool)
	predicatesPresent := false
	componentIsAll := r.Component != nil && *r.Component == all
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
		case componentIsAll:
			predicatesPresent = true
		case mongo == "":
			e.add("predicates.mongodbPredicate must be a non-empty string")
		default:
			r.Predicates = &Predicates{MongoDBPredicate: normalizeWhitespace(mongo)}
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

// maxIDElement is the longest id that is not a UUID, in characters, that an
// error names as its element.
const maxIDElement = 64

// recordElement returns what an error of the record with members names as its
// element: the id in lower case when it is a UUID, the id as sent when it has
// at most maxIDElement characters, and "" otherwise.
func recordElement(members map[string]json.RawMessage) string {
	return idElement(members, "id")
}

// policySetElement returns what an error of a policy set object with members
// names as its element, using its policySetId member as [ReadPolicySets] reads
// it.
func policySetElement(members map[string]json.RawMessage) string {
	return importIDElement(members, "policySetId")
}

// idElement returns what an error of an object with members names as its
// element for key: the value in lower case when it is a UUID, the value as
// sent when it is a string of at most maxIDElement characters, and ""
// otherwise.
func idElement(members map[string]json.RawMessage, key string) string {
	var id string
	if json.Unmarshal(members[key], &id) != nil {
		return ""
	}
	return idText(id)
}

// importIDElement returns what an error of an object of a policy-set body
// names as its element for key: after trimming the characters up to U+0020
// from both ends of a string value, the value in lower case when it is a UUID,
// the trimmed value when it has at most maxIDElement characters, and ""
// otherwise.
func importIDElement(members map[string]json.RawMessage, key string) string {
	var id string
	if json.Unmarshal(members[key], &id) != nil {
		return ""
	}
	return idText(trimBlanks(id))
}

// idText returns id in lower case when it is a UUID, id as it is when it has
// at most maxIDElement characters, and "" otherwise.
func idText(id string) string {
	if lower := strings.ToLower(id); uuidForm.MatchString(lower) {
		return lower
	}
	if utf8.RuneCountInString(id) > maxIDElement {
		return ""
	}
	return id
}

// pipElement returns what an error of the PIP declaration with members names
// as its element: the name when it is a string of at most maxPIPName
// characters, and "" otherwise.
func pipElement(members map[string]json.RawMessage) string {
	var name string
	if json.Unmarshal(members["name"], &name) != nil || utf8.RuneCountInString(name) > maxPIPName {
		return ""
	}
	return name
}

// checkGlobalPolicy enforces the exact-case ALL rules of ADR-0112 R7.
func checkGlobalPolicy(r *Record, componentOK, resourceTypeOK, operationOK, predicatesPresent bool) []string {
	var texts []string
	if r.Component != nil && *r.Component == all {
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

// ReadPIPs reads the body of PUT or POST domainPIPs: a JSON array of PIP
// declarations. It returns the declarations in body order, each with domain
// set to domain, or every error it finds in the body, never both. Before
// returning, it applies defaults and type-specific normalization and replaces
// every Unicode white-space character other than ASCII space in string values
// with ASCII space. A member is read only when its name matches exactly; a
// member of another name is dropped, tenantId is known and dropped, and a null
// value counts as absent for every optional member.
//
// Defaults and normalization: absent or null pipType becomes GENERAL; absent
// or null type becomes UUID, and surrounding blanks on type are trimmed;
// cacheable defaults to true for GENERAL, MAPPING, and FILTERED, is always
// false for HEADER and TOKEN, and is always true for PERMISSION_SCOPE;
// cachePeriod defaults to 60 for PERMISSION_SCOPE; httpMethod is dropped for
// every pipType other than GENERAL.
//
// A declaration is refused with [FormatInvalid] when name is missing, empty,
// longer than 256 characters, or holds a control character, or when a member
// has a JSON type outside its schema: query must be an object of strings,
// headers a string, an array of strings, or an object of strings,
// requestAttributes an object, productMapping and customMapping objects
// mapping names to objects of string arrays, timeoutSeconds and cachePeriod a
// JSON integer without a fraction or an exponent, cacheable and deprecated
// booleans, and the other named members strings, except defaultValue, body,
// and response, which may hold any JSON. A name two declarations share gives
// [DuplicateElement]. The errors of a declaration whose name is a string of at
// most 256 characters carry that name as their element.
func ReadPIPs(body []byte, domain string) ([]PIP, []Error) {
	return readPIPs(body, &domain)
}

// ReadImportedPIPs reads the body of POST /access/v1/pip/import or PUT
// /access/v1/pip/replaceAll: a JSON array of PIP declarations, applying the
// same format, default, normalization, and duplicate-name rules as [ReadPIPs].
//
// Unlike [ReadPIPs], each declaration's domain comes from its own domain
// member: absent, null, or "" stores a declaration without a domain (nil), and
// any non-empty domain must satisfy [ValidDomain] verbatim without whitespace
// normalization.
func ReadImportedPIPs(body []byte) ([]PIP, []Error) {
	return readPIPs(body, nil)
}

func readPIPs(body []byte, pathDomain *string) ([]PIP, []Error) {
	elements, errs := readArray(body)
	pips := make([]PIP, len(elements))
	first := map[string]int{}
	for i, raw := range elements {
		e := recordErrors{record: i}
		readPIP(raw, &pips[i], &e, pathDomain)
		if len(e.texts) == 0 {
			normalizePIP(&pips[i])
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

func readPIP(raw json.RawMessage, p *PIP, e *recordErrors, pathDomain *string) {
	members, ok := object(raw)
	if !ok {
		e.add("the record is not a JSON object")
		return
	}
	e.element = pipElement(members)
	if name, ok := member(members, "name", e, asString); ok {
		n := utf8.RuneCountInString(name)
		switch {
		case n == 0:
			e.add("name is empty")
		case n > maxPIPName:
			e.add("name is %d characters long, longer than %d", n, maxPIPName)
		case strings.ContainsFunc(name, unicode.IsControl):
			e.add("name holds a control character")
		default:
			p.Name = normalizeWhitespace(name)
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
		{"resourceType", &p.ResourceType}, {"description", &p.Description},
	} {
		*s.field = normalizeStringPtr(pointer(members, s.name, e, asString))
	}
	p.Deprecated = pointer(members, "deprecated", e, asBool)
	rawDomain := pointer(members, "domain", e, asString)
	if pathDomain != nil {
		d := *pathDomain
		p.Domain = &d
	} else if rawDomain != nil && *rawDomain != "" {
		if !ValidDomain(*rawDomain) {
			e.add("domain must be 1 to %d bytes of UTF-8 with no control characters or slashes, and not \".\" or \"..\"", MaxDomainBytes)
		} else {
			p.Domain = rawDomain
		}
	}
	for _, a := range []struct {
		name  string
		field *json.RawMessage
		check func(json.RawMessage) bool
	}{
		{"query", &p.Query, decodesStringMap},
		{"requestAttributes", &p.RequestAttributes, decodesObject},
		{"timeoutSeconds", &p.TimeoutSeconds, decodes[int]},
		{"cachePeriod", &p.CachePeriod, decodes[int]},
		{"cacheable", &p.Cacheable, decodes[bool]},
		{"defaultValue", &p.DefaultValue, nil},
		{"headers", &p.Headers, validPIPHeaders},
		{"body", &p.Body, nil},
		{"response", &p.Response, nil},
		{"productMapping", &p.ProductMapping, validPermissionMapping},
		{"customMapping", &p.CustomMapping, validPermissionMapping},
	} {
		raw, ok := members[a.name]
		if !ok || isNull(raw) {
			continue
		}
		if a.check != nil && !a.check(raw) {
			e.add("%s must be %s", a.name, pipKinds[a.name])
			continue
		}
		*a.field = normalizeJSONStrings(raw)
	}
}

// normalizePIP applies the default values and type-specific normalization of
// a PIP declaration before it is stored.
func normalizePIP(p *PIP) {
	if p.PipType == nil {
		general := pipTypeGeneral
		p.PipType = &general
	}
	if p.Type == nil {
		uuidType := pipReturnUUID
		p.Type = &uuidType
	} else {
		trimmed := trimBlanks(*p.Type)
		p.Type = &trimmed
	}
	switch *p.PipType {
	case pipTypeHeader, pipTypeToken:
		p.Cacheable = json.RawMessage("false")
	case pipTypePermissionScope:
		p.Cacheable = json.RawMessage("true")
		if len(p.CachePeriod) == 0 {
			p.CachePeriod = json.RawMessage("60")
		}
	case pipTypeGeneral, pipTypeMapping, pipTypeFiltered:
		if len(p.Cacheable) == 0 {
			p.Cacheable = json.RawMessage("true")
		}
	}
	if *p.PipType != pipTypeGeneral {
		p.HTTPMethod = nil
	}
}

const (
	pipTypeGeneral         = "GENERAL"
	pipTypeHeader          = "HEADER"
	pipTypeToken           = "TOKEN"
	pipTypeMapping         = "MAPPING"
	pipTypeFiltered        = "FILTERED"
	pipTypePermissionScope = "PERMISSION_SCOPE"
	pipReturnUUID          = "UUID"
)

// pipKinds names the JSON a PIP member must hold for the typed members of a
// PIP declaration.
var pipKinds = map[string]string{
	"query":             "a JSON object of strings",
	"requestAttributes": "a JSON object",
	"timeoutSeconds":    "a JSON integer without a fraction or an exponent",
	"cachePeriod":       "a JSON integer without a fraction or an exponent",
	"cacheable":         "a boolean",
	"headers":           "a string, an array of strings, or a JSON object of strings",
	"productMapping":    "a JSON object mapping names to objects of string arrays",
	"customMapping":     "a JSON object mapping names to objects of string arrays",
}

// validPermissionMapping reports whether raw is a JSON object mapping names to
// objects of non-null string arrays.
func validPermissionMapping(raw json.RawMessage) bool {
	_, ok := parsePermissionMapping(raw)
	return ok
}

// decodes reports whether json.Unmarshal decodes raw into a T.
func decodes[T any](raw json.RawMessage) bool {
	var v T
	return json.Unmarshal(raw, &v) == nil
}

// decodesObject reports whether raw is a JSON object.
func decodesObject(raw json.RawMessage) bool {
	_, ok := object(raw)
	return ok
}

// decodesStringMap reports whether raw is a JSON object whose every value is a
// JSON string (never null).
func decodesStringMap(raw json.RawMessage) bool {
	members, ok := object(raw)
	if !ok {
		return false
	}
	for _, v := range members {
		var s string
		if isNull(v) || json.Unmarshal(v, &s) != nil {
			return false
		}
	}
	return true
}

// validPIPHeaders reports whether raw is a string, an array of non-null
// strings, or a JSON object of non-null strings.
func validPIPHeaders(raw json.RawMessage) bool {
	return decodes[string](raw) ||
		(decodes[[]string](raw) && !holdsNull(raw)) ||
		decodesStringMap(raw)
}

// normalizeWhitespace replaces every Unicode white-space character with an
// ASCII space.
func normalizeWhitespace(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, s)
}

func normalizeStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	s := normalizeWhitespace(*p)
	return &s
}

func normalizeStrings(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = normalizeWhitespace(s)
	}
	return out
}

// normalizeJSONStrings returns raw with every JSON string value (not object
// keys) normalized by [normalizeWhitespace]. Numbers and other tokens keep
// their exact bytes.
func normalizeJSONStrings(raw json.RawMessage) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bytes.Buffer
	if !writeNormalizedJSON(dec, &out) {
		return raw
	}
	return out.Bytes()
}

func writeNormalizedJSON(dec *json.Decoder, out *bytes.Buffer) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch v := tok.(type) {
	case json.Delim:
		out.WriteRune(rune(v))
		first := true
		for dec.More() {
			if !first {
				out.WriteByte(',')
			}
			first = false
			if v == '{' {
				key, err := dec.Token()
				if err != nil {
					return false
				}
				enc, _ := encode(key)
				out.Write(enc)
				out.WriteByte(':')
			}
			if !writeNormalizedJSON(dec, out) {
				return false
			}
		}
		end, err := dec.Token()
		if err != nil {
			return false
		}
		out.WriteRune(rune(end.(json.Delim)))
	case string:
		enc, _ := encode(normalizeWhitespace(v))
		out.Write(enc)
	case json.Number:
		out.WriteString(string(v))
	case bool:
		if v {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case nil:
		out.WriteString("null")
	}
	return true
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
	case ok && strings.TrimFunc(v, blankOrSpace) == "":
		e.add("%s is blank", name)
		return "", false
	case !ok:
		if raw, present := members[name]; !present || isNull(raw) {
			e.add("%s is required", name)
		}
		return "", false
	}
	return normalizeWhitespace(v), true
}
