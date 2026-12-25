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
	// Element, the text starts with "record <Record>: " (or
	// "domainPolicies[<Record>]: " / "domainPIPs[<Record>]: " on allDomains
	// bodies).
	Text string
}

// maxDepth is the deepest nesting of arrays and objects that a write body may
// have; the array of the body is level 1.
const maxDepth = 64

// maxPIPName is the longest PIP name, in characters, that a write accepts.
const maxPIPName = 256

// MaxDomainBytes is the longest domain name, in UTF-8 bytes, accepted in
// request path and query parameters, PIP import/replaceAll, allDomains, and
// POST /access/v1/policySets bodies.
const MaxDomainBytes = 128

// maxAllDomainsUploadEntries is the maximum combined number of entries across
// domainPolicies and domainPIPs accepted in one PUT
// /access/v1/simplifiedPolicies/allDomains request.
const maxAllDomainsUploadEntries = 50000

// DefaultDomain is the domain assigned to domainPolicies and domainPIPs
// entries whose domain is absent, null, or blank in PUT
// /access/v1/simplifiedPolicies/allDomains.
const DefaultDomain = "default"

// DomainRecord is one element of domainPolicies in PUT
// /access/v1/simplifiedPolicies/allDomains.
type DomainRecord struct {
	Domain string `json:"domain,omitempty"`
	Record
}

// AllDomainsUpload is the parsed body of PUT
// /access/v1/simplifiedPolicies/allDomains.
type AllDomainsUpload struct {
	DomainPolicies []DomainRecord
	DomainPIPs     []PIP
}

// AllDomainsPolicy is one element of domainPolicies in GET
// /access/v1/simplifiedPolicies/allDomains. Unlike [Record], optional absent
// scalar and object fields are omitted, allowM2MAccess and
// applicableForFrontend are booleans (never null), and roles and
// serviceAccounts are non-nil arrays (empty [] when absent).
type AllDomainsPolicy struct {
	Domain                string      `json:"domain,omitempty"`
	Component             *string     `json:"component,omitempty"`
	Reason                *string     `json:"reason,omitempty"`
	ResourceType          string      `json:"resourceType"`
	Operation             string      `json:"operation"`
	Condition             *string     `json:"condition,omitempty"`
	RSQLPredicate         *string     `json:"rsqlPredicate,omitempty"`
	Roles                 []string    `json:"roles"`
	ApplicableForFrontend bool        `json:"applicableForFrontend"`
	ID                    string      `json:"id"`
	AllowM2MAccess        bool        `json:"allowM2MAccess"`
	ServiceAccounts       []string    `json:"serviceAccounts"`
	Predicates            *Predicates `json:"predicates,omitempty"`
}

// AllDomainsConfig is the response body of GET
// /access/v1/simplifiedPolicies/allDomains.
type AllDomainsConfig struct {
	DomainPolicies []AllDomainsPolicy `json:"domainPolicies,omitempty"`
	DomainPIPs     []PIP              `json:"domainPIPs,omitempty"`
}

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
	prefix  string
	element string
	texts   []string
}

func (e *recordErrors) add(format string, args ...any) {
	e.texts = append(e.texts, fmt.Sprintf(format, args...))
}

func (e *recordErrors) errors() []Error {
	out := make([]Error, 0, len(e.texts))
	for _, text := range e.texts {
		if e.element == "" && e.record >= 0 {
			if e.prefix != "" {
				text = fmt.Sprintf("%s[%d]: %s", e.prefix, e.record, text)
			} else {
				text = fmt.Sprintf("record %d: %s", e.record, text)
			}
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
	readRecordMembers(members, r, e)
}

func readRecordMembers(members map[string]json.RawMessage, r *Record, e *recordErrors) {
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
	var rolesOK, accountsOK bool
	r.Roles, rolesOK = readSubjectList(members, "roles", e)
	r.ServiceAccounts, accountsOK = readSubjectList(members, "serviceAccounts", e)
	r.AllowM2MAccess = pointer(members, "allowM2MAccess", e, asBool)
	subjectRead := rolesOK && accountsOK && len(e.texts) == before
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
		m2m := r.AllowM2MAccess != nil && *r.AllowM2MAccess
		if len(r.Roles) == 0 && len(r.ServiceAccounts) == 0 && !m2m {
			e.add("the record names no subject: roles and serviceAccounts are empty " +
				"and allowM2MAccess is not true")
		}
	}
}

// readSubjectList validates a roles or serviceAccounts JSON string array in
// Pass 1 without allocating []string, applying whitespace normalization before
// checking the subject rules, and materializes []string in Pass 2 only when
// every element is valid.
func readSubjectList(members map[string]json.RawMessage, name string, e *recordErrors) ([]string, bool) {
	raw, ok := members[name]
	if !ok || isNull(raw) {
		return nil, true
	}
	count := 0
	typeErr := false
	valErr := ""
	isArray, _ := scanJSONArrayElements(raw, func(elem []byte) bool {
		trimmed := bytes.TrimSpace(elem)
		if len(trimmed) == 0 || trimmed[0] != '"' {
			typeErr = true
			return false
		}
		var s string
		if json.Unmarshal(trimmed, &s) != nil {
			typeErr = true
			return false
		}
		if msg := checkSubjectValue(name, count, normalizeWhitespace(s)); msg != "" {
			valErr = msg
			return false
		}
		count++
		return true
	})
	if !isArray || typeErr {
		e.add("%s must be %s", name, asStrings.name)
		return nil, false
	}
	if valErr != "" {
		e.add("%s", valErr)
		return nil, false
	}
	out := make([]string, 0, count)
	scanJSONArrayElements(raw, func(elem []byte) bool {
		var s string
		_ = json.Unmarshal(bytes.TrimSpace(elem), &s)
		out = append(out, normalizeWhitespace(s))
		return true
	})
	return out, true
}

func checkSubjectValue(name string, idx int, v string) string {
	place := fmt.Sprintf("%s[%d]", name, idx)
	switch {
	case strings.TrimFunc(v, blankOrSpace) == "":
		return place + " is empty or holds only white space and control characters"
	case strings.Contains(v, "'"):
		return place + ` holds "'"`
	case strings.Contains(v, " OR "):
		return place + ` holds " OR "`
	case strings.Count(v, "(") != strings.Count(v, ")"):
		return fmt.Sprintf(`%s holds %d "(" and %d ")"`, place,
			strings.Count(v, "("), strings.Count(v, ")"))
	}
	return ""
}

// maxIDElement is the longest id that is not a UUID, in characters, that an
// error names as its element.
const maxIDElement = 64

// maxRawEchoedStringBytes is the maximum raw JSON byte length of a string
// containing at most maxIDElement runes (each surrogate-pair rune can take up
// to 12 bytes as \uD8XX\uDCXX, plus the two surrounding quotes).
const maxRawEchoedStringBytes = maxIDElement*12 + 2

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
	raw, ok := members[key]
	if !ok {
		return ""
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return ""
	}
	inner := trimmed[1 : len(trimmed)-1]
	if len(inner) > maxRawEchoedStringBytes {
		core := trimRawJSONBlanks(inner)
		if len(core) > maxRawEchoedStringBytes {
			return ""
		}
	}
	var id string
	if json.Unmarshal(trimmed, &id) != nil {
		return ""
	}
	return idText(trimBlanks(id))
}

// trimRawJSONBlanks trims leading and trailing ASCII blank bytes (<= ' '),
// UTF-8 NBSP (0xC2 0xA0), and escaped blank sequences from the unquoted
// interior of a JSON string so whitespace-padded short IDs stay below
// maxRawEchoedStringBytes while oversized invalid IDs are rejected without
// unmarshaling.
func trimRawJSONBlanks(b []byte) []byte {
	for len(b) > 0 {
		switch {
		case b[0] <= ' ':
			b = b[1:]
		case len(b) >= 2 && b[0] == 0xc2 && b[1] == 0xa0:
			b = b[2:]
		case len(b) >= 2 && b[0] == '\\' && (b[1] == 't' || b[1] == 'n' || b[1] == 'r' || b[1] == 'f' || b[1] == 'b'):
			b = b[2:]
		case len(b) >= 6 && b[0] == '\\' && b[1] == 'u' && isRawBlankUnicodeEscape(b[2:6]):
			b = b[6:]
		default:
			goto trimRight
		}
	}
trimRight:
	for len(b) > 0 {
		n := len(b)
		switch {
		case b[n-1] <= ' ':
			b = b[:n-1]
		case n >= 2 && b[n-2] == 0xc2 && b[n-1] == 0xa0:
			b = b[:n-2]
		case n >= 2 && b[n-2] == '\\' && (b[n-1] == 't' || b[n-1] == 'n' || b[n-1] == 'r' || b[n-1] == 'f' || b[n-1] == 'b'):
			if trailingBackslashes(b[:n-1])%2 == 1 {
				b = b[:n-2]
				continue
			}
			return b
		case n >= 6 && b[n-6] == '\\' && b[n-5] == 'u' && isRawBlankUnicodeEscape(b[n-4:n]):
			if trailingBackslashes(b[:n-5])%2 == 1 {
				b = b[:n-6]
				continue
			}
			return b
		default:
			return b
		}
	}
	return b
}

func trailingBackslashes(b []byte) int {
	count := 0
	for i := len(b) - 1; i >= 0 && b[i] == '\\'; i-- {
		count++
	}
	return count
}

func isRawBlankUnicodeEscape(hex4 []byte) bool {
	var r rune
	for _, c := range hex4 {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return false
		}
	}
	return blankOrSpace(r)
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
			if msg := checkSubjectValue(list.name, i, v); msg != "" {
				texts = append(texts, msg)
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

type pipDomainMode int

const (
	pipDomainFromPath pipDomainMode = iota
	pipDomainOptional
	pipDomainDefault
)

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
// longer than 256 characters, or holds a control character, when pipType is
// present as an empty or whitespace-only string, or when a member has a JSON
// type outside its schema: query must be an object of strings,
// headers a string, an array of strings, or an object of strings,
// requestAttributes an object, productMapping and customMapping objects
// mapping names to objects of string arrays, timeoutSeconds and cachePeriod a
// JSON integer without a fraction or an exponent, cacheable and deprecated
// booleans, and the other named members strings, except defaultValue, body,
// and response, which may hold any JSON. A name two declarations share gives
// [DuplicateElement]. The errors of a declaration whose name is a string of at
// most 256 characters carry that name as their element.
func ReadPIPs(body []byte, domain string) ([]PIP, []Error) {
	return readPIPs(body, pipDomainFromPath, domain)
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
	return readPIPs(body, pipDomainOptional, "")
}

// ReadAllDomains reads the body of PUT /access/v1/simplifiedPolicies/allDomains:
// a JSON object with optional domainPolicies and domainPIPs arrays. It checks
// request format, enforces [maxAllDomainsUploadEntries] combined entries,
// normalizes absent/null/blank domains to [DefaultDomain], normalizes empty
// subject slices on domainPolicies to nil, and checks PIP name uniqueness
// across domainPIPs. Duplicate policy IDs are deferred to [BuildAllDomains]
// and store-level R17 evaluation.
func ReadAllDomains(body []byte) (AllDomainsUpload, []Error) {
	return readAllDomains(body, maxAllDomainsUploadEntries)
}

func readAllDomains(body []byte, maxEntries int) (AllDomainsUpload, []Error) {
	members, errs := readObject(body)
	if len(errs) > 0 {
		return AllDomainsUpload{}, errs
	}
	var upload AllDomainsUpload
	arrayTypeErr := false
	policyEntries := 0
	pipEntries := 0

	if raw, present := members["domainPolicies"]; present && !isNull(raw) {
		idx := 0
		isArray, stopped := scanJSONArrayElements(raw, func(elem []byte) bool {
			policyEntries++
			if maxEntries > 0 && policyEntries+pipEntries > maxEntries {
				return false
			}
			e := recordErrors{record: idx, prefix: "domainPolicies"}
			var dr DomainRecord
			recMembers, ok := object(elem)
			if !ok {
				e.add("the record is not a JSON object")
			} else {
				readRecordMembers(recMembers, &dr.Record, &e)
				if len(dr.Roles) == 0 {
					dr.Roles = nil
				}
				if len(dr.ServiceAccounts) == 0 {
					dr.ServiceAccounts = nil
				}
				rawDomain := pointer(recMembers, "domain", &e, asString)
				if rawDomain == nil || strings.TrimSpace(*rawDomain) == "" {
					dr.Domain = DefaultDomain
				} else if !ValidDomain(*rawDomain) {
					e.add("domain must be 1 to %d bytes of UTF-8 with no control characters or slashes, and not \".\" or \"..\"", MaxDomainBytes)
				} else {
					dr.Domain = *rawDomain
				}
			}
			if len(e.texts) == 0 {
				upload.DomainPolicies = append(upload.DomainPolicies, dr)
			} else {
				errs = append(errs, e.errors()...)
			}
			idx++
			return true
		})
		if stopped {
			return AllDomainsUpload{}, []Error{{
				Code:   LimitExceeded,
				Record: -1,
				Text:   fmt.Sprintf("simplified configuration holds more than %d entries", maxEntries),
			}}
		}
		if !isArray {
			arrayTypeErr = true
			errs = append(errs, Error{Code: FormatInvalid, Record: -1, Text: "domainPolicies must be a JSON array"})
		}
	}

	if raw, present := members["domainPIPs"]; present && !isNull(raw) {
		idx := 0
		firstPIP := map[string]int{}
		isArray, stopped := scanJSONArrayElements(raw, func(elem []byte) bool {
			pipEntries++
			if maxEntries > 0 && policyEntries+pipEntries > maxEntries {
				return false
			}
			e := recordErrors{record: idx, prefix: "domainPIPs"}
			var pip PIP
			readPIP(elem, &pip, &e, pipDomainDefault, "")
			if len(e.texts) == 0 {
				normalizePIP(&pip)
				if f, ok := firstPIP[pip.Name]; ok {
					errs = append(errs, Error{
						Code:    DuplicateElement,
						Element: pip.Name,
						Record:  idx,
						Text:    fmt.Sprintf("domainPIPs[%d] and domainPIPs[%d] have this name", f, idx),
					})
				} else {
					firstPIP[pip.Name] = idx
					upload.DomainPIPs = append(upload.DomainPIPs, pip)
				}
			} else {
				errs = append(errs, e.errors()...)
			}
			idx++
			return true
		})
		if stopped {
			return AllDomainsUpload{}, []Error{{
				Code:   LimitExceeded,
				Record: -1,
				Text:   fmt.Sprintf("simplified configuration holds more than %d entries", maxEntries),
			}}
		}
		if !isArray {
			arrayTypeErr = true
			errs = append(errs, Error{Code: FormatInvalid, Record: -1, Text: "domainPIPs must be a JSON array"})
		}
	}

	if !arrayTypeErr && policyEntries+pipEntries == 0 {
		errs = append(errs, Error{
			Code:   FormatInvalid,
			Record: -1,
			Text:   "simplified configuration must contain at least one entry in 'domainPolicies' or 'domainPIPs'",
		})
	}
	if len(errs) > 0 {
		return AllDomainsUpload{}, errs
	}
	return upload, nil
}

func readPIPs(body []byte, mode pipDomainMode, pathDomain string) ([]PIP, []Error) {
	elements, errs := readArray(body)
	pips := make([]PIP, len(elements))
	first := map[string]int{}
	for i, raw := range elements {
		e := recordErrors{record: i}
		readPIP(raw, &pips[i], &e, mode, pathDomain)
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

func readPIP(raw json.RawMessage, p *PIP, e *recordErrors, mode pipDomainMode, pathDomain string) {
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
	if p.PipType != nil && strings.TrimSpace(*p.PipType) == "" {
		e.add("pipType must not be blank")
	}
	p.Deprecated = pointer(members, "deprecated", e, asBool)
	rawDomain := pointer(members, "domain", e, asString)
	switch mode {
	case pipDomainFromPath:
		d := pathDomain
		p.Domain = &d
	case pipDomainOptional:
		if rawDomain != nil && *rawDomain != "" {
			if !ValidDomain(*rawDomain) {
				e.add("domain must be 1 to %d bytes of UTF-8 with no control characters or slashes, and not \".\" or \"..\"", MaxDomainBytes)
			} else {
				p.Domain = rawDomain
			}
		}
	case pipDomainDefault:
		if rawDomain == nil || strings.TrimSpace(*rawDomain) == "" {
			d := DefaultDomain
			p.Domain = &d
		} else if !ValidDomain(*rawDomain) {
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
// objects of non-null string arrays, streaming tokens without allocating maps
// or slices.
func validPermissionMapping(raw json.RawMessage) bool {
	if len(raw) == 0 || !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return false
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return false
		}
		if _, ok := keyTok.(string); !ok {
			return false
		}
		innerTok, err := dec.Token()
		if err != nil || innerTok != json.Delim('{') {
			return false
		}
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return false
			}
			if _, ok := valTok.(string); !ok {
				return false
			}
			arrTok, err := dec.Token()
			if err != nil || arrTok != json.Delim('[') {
				return false
			}
			for dec.More() {
				itemTok, err := dec.Token()
				if err != nil {
					return false
				}
				if _, ok := itemTok.(string); !ok {
					return false
				}
			}
			if endArr, err := dec.Token(); err != nil || endArr != json.Delim(']') {
				return false
			}
		}
		if endInner, err := dec.Token(); err != nil || endInner != json.Delim('}') {
			return false
		}
	}
	if endOuter, err := dec.Token(); err != nil || endOuter != json.Delim('}') {
		return false
	}
	_, err = dec.Token()
	return errors.Is(err, io.EOF)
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

// validStringArray reports whether raw is a JSON array whose every element is
// a non-null JSON string, streaming tokens without allocating []string.
func validStringArray(raw json.RawMessage) bool {
	if len(raw) == 0 || !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("[")) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return false
	}
	for dec.More() {
		itemTok, err := dec.Token()
		if err != nil {
			return false
		}
		if _, ok := itemTok.(string); !ok {
			return false
		}
	}
	if endTok, err := dec.Token(); err != nil || endTok != json.Delim(']') {
		return false
	}
	_, err = dec.Token()
	return errors.Is(err, io.EOF)
}

// validPIPHeaders reports whether raw is a string, an array of non-null
// strings, or a JSON object of non-null strings.
func validPIPHeaders(raw json.RawMessage) bool {
	return decodes[string](raw) ||
		validStringArray(raw) ||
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

// readObject checks the whole body and returns its top-level JSON object
// members. The body must be valid UTF-8, valid JSON no deeper than maxDepth,
// and a single JSON object.
func readObject(body []byte) (map[string]json.RawMessage, []Error) {
	whole := func(text string) []Error {
		return []Error{{Code: FormatInvalid, Record: -1, Text: text}}
	}
	if !utf8.Valid(body) {
		return nil, whole("the body is not valid UTF-8")
	}
	if err := checkDepth(body); err != nil {
		return nil, whole(err.Error())
	}
	members, ok := scanJSONObjectMap(body)
	if !ok {
		return nil, whole("the body is not a JSON object")
	}
	return members, nil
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
// and objects deeper than maxDepth. Valid JSON is checked structurally without
// decoding scalar values; invalid JSON or nesting deeper than encoding/json's
// scanner limit falls back to checkDepthFallback to preserve exact error text.
func checkDepth(body []byte) error {
	if !json.Valid(body) {
		return checkDepthFallback(body)
	}
	depth := 0
	for i := 0; i < len(body); {
		switch body[i] {
		case '"':
			i = skipJSONString(body, i)
		case '[', '{':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("the body nests deeper than %d levels", maxDepth)
			}
			i++
		case ']', '}':
			depth--
			i++
		default:
			i++
		}
	}
	return nil
}

func checkDepthFallback(body []byte) error {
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

// holdsNull reports whether raw is an array with a null element, scanning
// without allocating []json.RawMessage.
func holdsNull(raw json.RawMessage) bool {
	found := false
	scanJSONArrayElements(raw, func(elem []byte) bool {
		if isNull(elem) {
			found = true
			return false
		}
		return true
	})
	return found
}

func pointer[T any](members map[string]json.RawMessage, name string, e *recordErrors, k kind[T]) *T {
	if v, ok := member(members, name, e, k); ok {
		return &v
	}
	return nil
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
