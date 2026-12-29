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
	"strconv"
	"strings"
	"unicode/utf8"
)

// BodyKind is the kind of write body [CheckStorable] reads. It decides what an
// error names as its element.
type BodyKind int

const (
	// PolicyBody is the body of PUT domainPolicies: an error names the id of
	// its record, as [ReadPolicies] does.
	PolicyBody BodyKind = iota
	// PIPBody is the body of a PIP write route (PUT or POST domainPIPs, POST
	// pip/import, or PUT pip/replaceAll): an error names the name of its
	// declaration, as [ReadPIPs] and [ReadImportedPIPs] do.
	PIPBody
	// PolicySetBody is the body of POST config/import: an error names the
	// policySetId of its top-level policy set, as [ReadPolicySets] does.
	PolicySetBody
	// SinglePolicySetBody is the body of POST policySets and POST
	// policySets/{id}: a single policy-set object whose error names its
	// policySetId with Record -1 and never splits a top-level array.
	SinglePolicySetBody
	// ObjectBody is a single JSON object body such as PATCH policySets/{id}:
	// at most one error with Record -1 and no element attribution.
	ObjectBody
	// AllDomainsBody is the body of PUT simplifiedPolicies/allDomains: an
	// object holding optional domainPolicies and domainPIPs arrays.
	AllDomainsBody
	// ObligationBody is the body of PUT
	// /access/v2/obligations/domainObligations/{domain}: a JSON array of
	// obligation objects whose errors name the obligation id (up to
	// [MaxObligationDiagnostics] errors).
	ObligationBody
)

// maxPathText is the longest JSON path, in characters, that the text of an
// error of [CheckStorable] carries; a longer path is cut and ends in "...".
const maxPathText = 200

// memberSpec describes the object members kept after ADR-0112 R6 discards
// unknown members. A nil memberSpec marks a subtree discarded by R6: strings
// and decoded object keys are still checked (ADR-0112 R18), while numbers
// inside discarded members are ignored.
type memberSpec struct {
	anyChild bool
	elem     *memberSpec
	children map[string]*memberSpec
}

var (
	anyMemberSpec = &memberSpec{anyChild: true}
	policySpec    = &memberSpec{
		children: map[string]*memberSpec{
			"component":             anyMemberSpec,
			"resourceType":          anyMemberSpec,
			"operation":             anyMemberSpec,
			"roles":                 anyMemberSpec,
			"serviceAccounts":       anyMemberSpec,
			"allowM2MAccess":        anyMemberSpec,
			"condition":             anyMemberSpec,
			"rsqlPredicate":         anyMemberSpec,
			"predicates":            {children: map[string]*memberSpec{"mongodbPredicate": anyMemberSpec}},
			"reason":                anyMemberSpec,
			"applicableForFrontend": anyMemberSpec,
			"id":                    anyMemberSpec,
		},
	}
	pipSpec = &memberSpec{
		children: map[string]*memberSpec{
			"name":              anyMemberSpec,
			"pipType":           anyMemberSpec,
			"type":              anyMemberSpec,
			"domain":            anyMemberSpec,
			"url":               anyMemberSpec,
			"httpMethod":        anyMemberSpec,
			"header":            anyMemberSpec,
			"claim":             anyMemberSpec,
			"beanName":          anyMemberSpec,
			"jsonPath":          anyMemberSpec,
			"resourceType":      anyMemberSpec,
			"description":       anyMemberSpec,
			"deprecated":        anyMemberSpec,
			"defaultValue":      anyMemberSpec,
			"headers":           anyMemberSpec,
			"requestAttributes": anyMemberSpec,
			"productMapping":    anyMemberSpec,
			"customMapping":     anyMemberSpec,
			"cacheable":         anyMemberSpec,
			"cachePeriod":       anyMemberSpec,
			"query":             anyMemberSpec,
			"body":              anyMemberSpec,
			"timeoutSeconds":    anyMemberSpec,
			"response":          anyMemberSpec,
		},
	}
	policySetSpec       *memberSpec
	importPolicySetSpec *memberSpec
	policyItemSpec      *memberSpec
	ruleItemSpec        *memberSpec
	iterateItemSpec     = &memberSpec{
		children: map[string]*memberSpec{
			"foreach":            anyMemberSpec,
			"combiningAlgorithm": anyMemberSpec,
		},
	}
	customPredSpec = &memberSpec{
		children: map[string]*memberSpec{
			"predicate": anyMemberSpec,
			"params":    anyMemberSpec,
		},
	}
)

func init() {
	ruleItemSpec = &memberSpec{
		children: map[string]*memberSpec{
			"ruleId":           anyMemberSpec,
			"name":             anyMemberSpec,
			"ruleType":         anyMemberSpec,
			"target":           anyMemberSpec,
			"condition":        anyMemberSpec,
			"effect":           anyMemberSpec,
			"rsqlPredicate":    anyMemberSpec,
			"sqlPredicate":     anyMemberSpec,
			"mongodbPredicate": anyMemberSpec,
			"predicate":        anyMemberSpec,
			"customPredicate":  customPredSpec,
			"description":      anyMemberSpec,
			"deprecated":       anyMemberSpec,
		},
	}
	policyItemSpec = &memberSpec{
		children: map[string]*memberSpec{
			"policyId":           anyMemberSpec,
			"name":               anyMemberSpec,
			"target":             anyMemberSpec,
			"combiningAlgorithm": anyMemberSpec,
			"rules":              {elem: ruleItemSpec},
			"description":        anyMemberSpec,
			"deprecated":         anyMemberSpec,
		},
	}
	policySetSpec = &memberSpec{
		children: map[string]*memberSpec{
			"policySetId":        anyMemberSpec,
			"name":               anyMemberSpec,
			"type":               anyMemberSpec,
			"domain":             anyMemberSpec,
			"component":          anyMemberSpec,
			"status":             anyMemberSpec,
			"target":             anyMemberSpec,
			"combiningAlgorithm": anyMemberSpec,
			"iterate":            iterateItemSpec,
			"policies":           {elem: policyItemSpec},
			"externalId":         anyMemberSpec,
			"description":        anyMemberSpec,
			"deprecated":         anyMemberSpec,
		},
	}
	policySetSpec.children["policySets"] = &memberSpec{elem: policySetSpec}

	importPolicySetSpec = &memberSpec{
		children: map[string]*memberSpec{
			"policySetId":        anyMemberSpec,
			"name":               anyMemberSpec,
			"type":               anyMemberSpec,
			"domain":             anyMemberSpec,
			"component":          anyMemberSpec,
			"status":             anyMemberSpec,
			"target":             anyMemberSpec,
			"combiningAlgorithm": anyMemberSpec,
			"iterate":            iterateItemSpec,
			"policies":           {elem: policyItemSpec},
			"description":        anyMemberSpec,
			"deprecated":         anyMemberSpec,
		},
	}
	importPolicySetSpec.children["policySets"] = &memberSpec{elem: importPolicySetSpec}
}

func specForBodyKind(kind BodyKind) *memberSpec {
	switch kind {
	case PIPBody:
		return pipSpec
	case PolicySetBody:
		return importPolicySetSpec
	default:
		return policySpec
	}
}

func (m *memberSpec) child(name string) *memberSpec {
	if m == nil {
		return nil
	}
	if m.anyChild {
		return anyMemberSpec
	}
	return m.children[name]
}

// CheckStorable returns an error for each value of body that the database
// cannot store as authz-policy-admin writes it (ADR-0112 R6, R18): across the
// entire raw body (including unknown members), an object with two members whose
// names are equal once their escapes are read, and a string or member name with
// the escape \u0000 or with a \u escape of a surrogate that is not part of a
// pair; and across stored values remaining after R6 discards unknown members, a
// number outside the range of the PostgreSQL type numeric or whose form under
// [NumericText] is longer than numberLimit characters.
//
// When body is a JSON array and kind is [PolicyBody], [PIPBody], or
// [PolicySetBody], each element gets at most one error, for its first such
// value, and the error names the element as the reader of kind does: its text
// starts with "record <i>: " only when it names none. [SinglePolicySetBody]
// and [ObjectBody] never split a top-level array and report at most one error
// with Record -1. [AllDomainsBody] checks top-level keys and non-array members
// with Record -1 and checks elements of domainPolicies and domainPIPs arrays
// up to [maxAllDomainsUploadEntries] combined entries, attributing element IDs
// or names and prefixing unnamed element errors with "domainPolicies[<i>]: "
// or "domainPIPs[<i>]: ". [ObligationBody] scans JSON array elements via
// zero-copy array scanning up to [MaxObligationDiagnostics] errors,
// attributing element IDs or prefixing unnamed element errors with
// "record <i>: ", and returns nil when the array exceeds
// [maxObligationUploadEntries] so [ReadObligationsWithBudget] emits the single
// LIMIT_EXCEEDED error. Any other body gets at most one error, for its first
// such value, with Record -1. A body that is not valid UTF-8 or not valid JSON
// gets no error: the reader of the body refuses it. The check uses no call per
// level of nesting, so a deep body costs it no stack.
func CheckStorable(body []byte, kind BodyKind, numberLimit int) []Error {
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil
	}
	switch kind {
	case SinglePolicySetBody:
		text := firstProblem(body, policySetSpec, numberLimit)
		if text == "" {
			return nil
		}
		element := ""
		if members, ok := object(body); ok {
			element = policySetElement(members)
		}
		return []Error{{Code: FormatInvalid, Element: element, Record: -1, Text: text}}
	case ObjectBody:
		if text := firstProblem(body, nil, numberLimit); text != "" {
			return []Error{{Code: FormatInvalid, Record: -1, Text: text}}
		}
		return nil
	case AllDomainsBody:
		return checkAllDomainsStorable(body, numberLimit)
	case ObligationBody:
		return checkObligationsStorable(body, numberLimit)
	}
	elemSpec := specForBodyKind(kind)
	var elements []json.RawMessage
	if b := strings.TrimLeft(string(body), " \t\r\n"); !strings.HasPrefix(b, "[") ||
		json.Unmarshal(body, &elements) != nil {
		if text := firstProblem(body, nil, numberLimit); text != "" {
			return []Error{{Code: FormatInvalid, Record: -1, Text: text}}
		}
		return nil
	}
	var errs []Error
	for i, raw := range elements {
		text := firstProblem(raw, elemSpec, numberLimit)
		if text == "" {
			continue
		}
		element := ""
		if members, ok := object(raw); ok {
			switch kind {
			case PIPBody:
				element = pipElement(members)
			case PolicySetBody:
				element = policySetElement(members)
			default:
				element = recordElement(members)
			}
		}
		if element == "" {
			text = "record " + strconv.Itoa(i) + ": " + text
		}
		errs = append(errs, Error{Code: FormatInvalid, Element: element, Record: i, Text: text})
	}
	return errs
}

func checkObligationsStorable(body []byte, numberLimit int) []Error {
	count := 0
	isArray, overflow := scanJSONArrayElements(body, func(_ []byte) bool {
		count++
		return count <= maxObligationUploadEntries
	})
	if !isArray {
		if text := firstProblem(body, nil, numberLimit); text != "" {
			return []Error{{Code: FormatInvalid, Record: -1, Text: text}}
		}
		return nil
	}
	if overflow {
		// Return nil so ReadObligationsWithBudget receives the full diagnostic
		// budget and emits the single LIMIT_EXCEEDED error.
		return nil
	}
	var errs []Error
	idx := 0
	scanJSONArrayElements(body, func(elem []byte) bool {
		if text := firstProblem(elem, nil, numberLimit); text != "" {
			element := ""
			if members, ok := object(elem); ok {
				element = importIDElement(members, "id")
			}
			if element == "" {
				text = "record " + strconv.Itoa(idx) + ": " + text
			}
			errs = append(errs, Error{Code: FormatInvalid, Element: element, Record: idx, Text: text})
			if len(errs) >= MaxObligationDiagnostics {
				return false
			}
		}
		idx++
		return true
	})
	return errs
}

func checkAllDomainsStorable(body []byte, numberLimit int) []Error {
	i := skipJSONSpace(body, 0)
	if i >= len(body) || body[i] != '{' {
		if text := firstProblem(body, nil, numberLimit); text != "" {
			return []Error{{Code: FormatInvalid, Record: -1, Text: text}}
		}
		return nil
	}
	s := scan{
		b:     body,
		i:     i + 1,
		stack: []frame{{object: true, names: map[string]struct{}{}}},
		path:  []string{""},
	}
	s.space()
	if s.i < len(s.b) && s.b[s.i] == '}' {
		return nil
	}
	var errs []Error
	hasTopErr := false
	addTopErr := func(text string) {
		if hasTopErr || text == "" {
			return
		}
		hasTopErr = true
		errs = append(errs, Error{Code: FormatInvalid, Record: -1, Text: text})
	}
	entries := 0
	for {
		name, nul, lone := s.str(true)
		s.path[0] = "." + name
		dup := false
		if text := s.stringProblem(nul, lone, "the member name"); text != "" {
			addTopErr(text)
		} else if _, seen := s.stack[0].names[name]; seen {
			dup = true
			addTopErr(s.problem("the object has two members of this name"))
		} else {
			s.stack[0].names[name] = struct{}{}
		}
		s.space()
		s.i++ // ':'
		s.space()
		valStart := s.i
		valEnd := skipJSONValue(s.b, valStart)
		val := s.b[valStart:valEnd]
		s.i = valEnd

		if (name == "domainPolicies" || name == "domainPIPs") && len(val) > 0 && val[0] == '[' {
			idx := 0
			_, stopped := scanJSONArrayElements(val, func(elem []byte) bool {
				entries++
				if entries > maxAllDomainsUploadEntries {
					return false
				}
				if !dup {
					elemSpec := policySpec
					if name == "domainPIPs" {
						elemSpec = pipSpec
					}
					if text := firstProblem(elem, elemSpec, numberLimit); text != "" {
						element := ""
						if members, ok := object(elem); ok {
							if name == "domainPIPs" {
								element = pipElement(members)
							} else {
								element = recordElement(members)
							}
						}
						if element == "" {
							text = name + "[" + strconv.Itoa(idx) + "]: " + text
						}
						errs = append(errs, Error{Code: FormatInvalid, Element: element, Record: idx, Text: text})
					}
				}
				idx++
				return true
			})
			if stopped {
				errs = append(errs, Error{
					Code:   LimitExceeded,
					Record: -1,
					Text:   "simplified configuration holds more than " + strconv.Itoa(maxAllDomainsUploadEntries) + " entries",
				})
				return errs
			}
		} else if !hasTopErr {
			addTopErr(firstProblemAt(val, nil, numberLimit, "."+name))
		}

		s.space()
		if s.i >= len(s.b) || s.b[s.i] != ',' {
			break
		}
		s.i++ // ','
		s.space()
	}
	return errs
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func skipJSONString(b []byte, i int) int {
	i++ // opening '"'
	for i < len(b) {
		switch b[i] {
		case '\\':
			i += 2
		case '"':
			return i + 1
		default:
			i++
		}
	}
	return i
}

// skipJSONValue advances past one valid JSON value starting at i without
// allocating or using recursion.
func skipJSONValue(b []byte, i int) int {
	i = skipJSONSpace(b, i)
	if i >= len(b) {
		return i
	}
	switch b[i] {
	case '"':
		return skipJSONString(b, i)
	case '[', '{':
		depth := 1
		i++
		for i < len(b) && depth > 0 {
			switch b[i] {
			case '"':
				i = skipJSONString(b, i)
			case '[', '{':
				depth++
				i++
			case ']', '}':
				depth--
				i++
			default:
				i++
			}
		}
		return i
	default:
		for i < len(b) {
			switch b[i] {
			case ' ', '\t', '\r', '\n', ',', ']', '}':
				return i
			default:
				i++
			}
		}
		return i
	}
}

// scanJSONArrayElements visits each top-level element of a valid JSON array in
// raw as a zero-copy sub-slice without allocating []json.RawMessage. It
// reports whether raw is a JSON array and whether visit stopped iteration
// early by returning false.
func scanJSONArrayElements(raw []byte, visit func(elem []byte) bool) (isArray bool, stopped bool) {
	i := skipJSONSpace(raw, 0)
	if i >= len(raw) || raw[i] != '[' {
		return false, false
	}
	i = skipJSONSpace(raw, i+1)
	if i < len(raw) && raw[i] == ']' {
		return true, false
	}
	for i < len(raw) {
		start := i
		end := skipJSONValue(raw, start)
		if !visit(raw[start:end]) {
			return true, true
		}
		i = skipJSONSpace(raw, end)
		if i < len(raw) && raw[i] == ',' {
			i = skipJSONSpace(raw, i+1)
			continue
		}
		if i < len(raw) && raw[i] == ']' {
			return true, false
		}
		return false, false
	}
	return false, false
}

// scanJSONObjectMap parses the top-level members of a validated JSON object in
// raw into a map whose values are zero-copy sub-slices of raw. Duplicate member
// names keep the last value, matching encoding/json.
func scanJSONObjectMap(raw []byte) (map[string]json.RawMessage, bool) {
	i := skipJSONSpace(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return nil, false
	}
	i = skipJSONSpace(raw, i+1)
	members := make(map[string]json.RawMessage)
	if i < len(raw) && raw[i] == '}' {
		return members, skipJSONSpace(raw, i+1) == len(raw)
	}
	for i < len(raw) {
		if raw[i] != '"' {
			return nil, false
		}
		keyStart := i
		keyEnd := skipJSONString(raw, keyStart)
		if keyEnd <= keyStart+1 || raw[keyEnd-1] != '"' {
			return nil, false
		}
		keyRaw := raw[keyStart:keyEnd]
		var key string
		if bytes.IndexByte(keyRaw, '\\') < 0 {
			key = string(keyRaw[1 : len(keyRaw)-1])
		} else if json.Unmarshal(keyRaw, &key) != nil {
			return nil, false
		}
		i = skipJSONSpace(raw, keyEnd)
		if i >= len(raw) || raw[i] != ':' {
			return nil, false
		}
		valStart := skipJSONSpace(raw, i+1)
		if valStart >= len(raw) {
			return nil, false
		}
		valEnd := skipJSONValue(raw, valStart)
		if valEnd <= valStart {
			return nil, false
		}
		members[key] = raw[valStart:valEnd]
		i = skipJSONSpace(raw, valEnd)
		if i < len(raw) && raw[i] == ',' {
			i = skipJSONSpace(raw, i+1)
			continue
		}
		if i < len(raw) && raw[i] == '}' {
			return members, skipJSONSpace(raw, i+1) == len(raw)
		}
		return nil, false
	}
	return nil, false
}

// findJSONObjectMember scans the top-level members of a validated JSON object
// in raw without allocating a map and returns the last value matching name as
// a zero-copy sub-slice. Escaped keys longer than 6*len(name)+2 bytes cannot
// decode to name and are skipped without calling json.Unmarshal.
func findJSONObjectMember(raw []byte, name string) (json.RawMessage, bool) {
	i := skipJSONSpace(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return nil, false
	}
	i = skipJSONSpace(raw, i+1)
	if i < len(raw) && raw[i] == '}' {
		return nil, false
	}
	maxEscapedKeyLen := 6*len(name) + 2
	var foundVal json.RawMessage
	found := false
	for i < len(raw) {
		if raw[i] != '"' {
			return nil, false
		}
		keyStart := i
		keyEnd := skipJSONString(raw, keyStart)
		if keyEnd <= keyStart+1 || raw[keyEnd-1] != '"' {
			return nil, false
		}
		keyRaw := raw[keyStart:keyEnd]
		match := false
		if bytes.IndexByte(keyRaw, '\\') < 0 {
			inner := keyRaw[1 : len(keyRaw)-1]
			match = len(inner) == len(name) && string(inner) == name
		} else if len(keyRaw) <= maxEscapedKeyLen {
			var k string
			if json.Unmarshal(keyRaw, &k) == nil && k == name {
				match = true
			}
		}
		i = skipJSONSpace(raw, keyEnd)
		if i >= len(raw) || raw[i] != ':' {
			return nil, false
		}
		valStart := skipJSONSpace(raw, i+1)
		if valStart >= len(raw) {
			return nil, false
		}
		valEnd := skipJSONValue(raw, valStart)
		if valEnd <= valStart {
			return nil, false
		}
		if match {
			foundVal = raw[valStart:valEnd]
			found = true
		}
		i = skipJSONSpace(raw, valEnd)
		if i < len(raw) && raw[i] == ',' {
			i = skipJSONSpace(raw, i+1)
			continue
		}
		if i < len(raw) && raw[i] == '}' {
			if skipJSONSpace(raw, i+1) != len(raw) {
				return nil, false
			}
			return foundVal, found
		}
		return nil, false
	}
	return nil, false
}

// frame is an array or an object that a scan is inside.
type frame struct {
	object bool
	// names holds the member names of an object read so far.
	names map[string]struct{}
	// index is the position of the current element of an array.
	index int
	// spec is the R6 retention spec for this container (nil when discarded).
	spec *memberSpec
}

// scan reads one valid JSON value.
type scan struct {
	b           []byte
	i           int
	stack       []frame
	currentSpec *memberSpec
	// path holds one segment for each frame: ".name" or "[index]".
	path []string
}

// firstProblem returns the text of the first value of b, a valid JSON value,
// that [CheckStorable] refuses, or "" when it refuses none.
func firstProblem(b []byte, rootSpec *memberSpec, numberLimit int) string {
	return firstProblemAt(b, rootSpec, numberLimit, "")
}

func firstProblemAt(b []byte, rootSpec *memberSpec, numberLimit int, prefix string) string {
	s := scan{b: b, currentSpec: rootSpec}
	if prefix != "" {
		s.path = []string{prefix}
	}
	needValue := true
	for {
		s.space()
		if needValue {
			needValue = false
			switch s.b[s.i] {
			case '[':
				s.i++
				var childSpec *memberSpec
				if s.currentSpec != nil {
					if s.currentSpec.anyChild {
						childSpec = anyMemberSpec
					} else {
						childSpec = s.currentSpec.elem
					}
				}
				s.stack = append(s.stack, frame{spec: childSpec})
				s.currentSpec = childSpec
				s.path = append(s.path, "[0]")
				s.space()
				if s.b[s.i] == ']' {
					s.i++
					s.pop()
				} else {
					needValue = true
				}
			case '{':
				s.i++
				s.stack = append(s.stack, frame{object: true, names: map[string]struct{}{}, spec: s.currentSpec})
				s.path = append(s.path, "")
				s.space()
				if s.b[s.i] == '}' {
					s.i++
					s.pop()
				} else {
					if text := s.member(); text != "" {
						return text
					}
					needValue = true
				}
			case '"':
				_, nul, lone := s.str(false)
				if text := s.stringProblem(nul, lone, "the string"); text != "" {
					return text
				}
			case 't', 'f', 'n':
				for s.i < len(s.b) && s.b[s.i] >= 'a' && s.b[s.i] <= 'z' {
					s.i++
				}
			default:
				start := s.i
				for s.i < len(s.b) && strings.IndexByte("+-.0123456789eE", s.b[s.i]) >= 0 {
					s.i++
				}
				if s.currentSpec != nil && len(s.stack) > 0 {
					n, ok := numericLength(string(s.b[start:s.i]))
					switch {
					case !ok:
						return s.problem("the number is outside the range of the PostgreSQL type numeric")
					case n > numberLimit:
						return s.problem("the number takes " + strconv.Itoa(n) +
							" characters in the form the database stores, more than " + strconv.Itoa(numberLimit))
					}
				}
			}
			continue
		}
		if len(s.stack) == 0 {
			return ""
		}
		ch := s.b[s.i]
		s.i++
		if ch != ',' {
			s.pop()
			continue
		}
		top := &s.stack[len(s.stack)-1]
		if top.object {
			s.space()
			if text := s.member(); text != "" {
				return text
			}
		} else {
			top.index++
			s.currentSpec = top.spec
			s.path[len(s.path)-1] = "[" + strconv.Itoa(top.index) + "]"
		}
		needValue = true
	}
}

func (s *scan) pop() {
	s.stack = s.stack[:len(s.stack)-1]
	s.path = s.path[:len(s.path)-1]
	if len(s.stack) > 0 {
		s.currentSpec = s.stack[len(s.stack)-1].spec
	} else {
		s.currentSpec = nil
	}
}

func (s *scan) space() {
	for s.i < len(s.b) && strings.IndexByte(" \t\r\n", s.b[s.i]) >= 0 {
		s.i++
	}
}

// member reads the name of a member of the innermost object and the colon
// after it, and returns the text of what is wrong with the name, or "".
func (s *scan) member() string {
	name, nul, lone := s.str(true)
	s.path[len(s.path)-1] = "." + name
	if text := s.stringProblem(nul, lone, "the member name"); text != "" {
		return text
	}
	top := &s.stack[len(s.stack)-1]
	if _, seen := top.names[name]; seen {
		return s.problem("the object has two members of this name")
	}
	top.names[name] = struct{}{}
	s.currentSpec = top.spec.child(name)
	s.space()
	s.i++ // the colon
	return ""
}

func (s *scan) stringProblem(nul, lone bool, what string) string {
	switch {
	case nul:
		return s.problem(what + ` holds the escape \u0000`)
	case lone:
		return s.problem(what + ` holds a \u escape of a surrogate that is not part of a pair`)
	}
	return ""
}

// problem returns text after the path of the current value, cut to
// maxPathText characters.
func (s *scan) problem(text string) string {
	var path strings.Builder
	n := 0
	for i, segment := range s.path {
		if i == 0 {
			segment = strings.TrimPrefix(segment, ".")
		}
		for _, r := range segment {
			if n == maxPathText {
				path.WriteString("...")
				return path.String() + ": " + text
			}
			path.WriteRune(r)
			n++
		}
	}
	if path.Len() == 0 {
		return text
	}
	return path.String() + ": " + text
}

// str reads the string at s.i and reports whether it holds the escape \u0000
// and whether it holds a \u escape of a surrogate that is not part of a pair.
// With build, it also returns the string with its escapes read, an unpaired
// surrogate read as U+FFFD, as encoding/json reads it.
func (s *scan) str(build bool) (value string, nul, lone bool) {
	var sb strings.Builder
	write := func(r rune) {
		if build {
			sb.WriteRune(r)
		}
	}
	s.i++ // the opening quote
	high := false
	unpaired := func() {
		if high {
			lone = true
			write(utf8.RuneError)
			high = false
		}
	}
	for {
		switch ch := s.b[s.i]; ch {
		case '"':
			s.i++
			unpaired()
			return sb.String(), nul, lone
		case '\\':
			esc := s.b[s.i+1]
			if esc != 'u' {
				unpaired()
				write(rune(map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n',
					'r': '\r', 't': '\t'}[esc]))
				s.i += 2
				continue
			}
			v, _ := strconv.ParseUint(string(s.b[s.i+2:s.i+6]), 16, 32)
			r := rune(v)
			s.i += 6
			switch {
			case r >= 0xD800 && r <= 0xDBFF:
				unpaired()
				high = true
				// The low half follows only as the next escape.
				if s.i+6 <= len(s.b) && s.b[s.i] == '\\' && s.b[s.i+1] == 'u' {
					w, _ := strconv.ParseUint(string(s.b[s.i+2:s.i+6]), 16, 32)
					if w >= 0xDC00 && w <= 0xDFFF {
						write(0x10000 + (r-0xD800)<<10 + (rune(w) - 0xDC00))
						high = false
						s.i += 6
					}
				}
			case r >= 0xDC00 && r <= 0xDFFF:
				unpaired()
				lone = true
				write(utf8.RuneError)
			default:
				unpaired()
				if r == 0 {
					nul = true
				}
				write(r)
			}
		default:
			unpaired()
			j := s.i
			for s.b[j] != '"' && s.b[j] != '\\' {
				j++
			}
			if build {
				sb.Write(s.b[s.i:j])
			}
			s.i = j
		}
	}
}

// numeric holds a JSON number as PostgreSQL's numeric reads it: its sign, its
// digits with leading zeros removed, the position of the decimal point in
// those digits, and its display scale, the count of digits after the point.
type numeric struct {
	negative bool
	zero     bool
	digits   string
	point    int64
	scale    int64
}

// The bounds of the PostgreSQL type numeric (numeric_in): at most 131072
// digits before the decimal point, at most 16383 after it, and an exponent of
// at most 1073741823 in absolute value, which bounds a zero.
const (
	maxNumericIntegerDigits = 131072
	maxNumericScale         = 16383
	maxNumericExponent      = 1073741823
)

// readNumeric reads text, a valid JSON number, and reports whether numeric
// holds it.
func readNumeric(text string) (numeric, bool) {
	var n numeric
	if strings.HasPrefix(text, "-") {
		n.negative = true
		text = text[1:]
	}
	mantissa, exponent, _ := strings.Cut(strings.ToLower(text), "e")
	integer, fraction, _ := strings.Cut(mantissa, ".")
	var exp int64
	if exponent != "" {
		sign := int64(1)
		switch exponent[0] {
		case '-':
			sign = -1
			exponent = exponent[1:]
		case '+':
			exponent = exponent[1:]
		}
		exponent = strings.TrimLeft(exponent, "0")
		if len(exponent) > 10 {
			return n, false
		}
		v, _ := strconv.ParseInt("0"+exponent, 10, 64)
		if v > maxNumericExponent {
			return n, false
		}
		exp = sign * v
	}
	all := integer + fraction
	n.scale = max(0, int64(len(fraction))-exp)
	if n.scale > maxNumericScale {
		return n, false
	}
	trimmed := strings.TrimLeft(all, "0")
	n.zero = trimmed == ""
	n.digits = trimmed
	n.point = int64(len(integer)) + exp - int64(len(all)-len(trimmed))
	if !n.zero && n.point > maxNumericIntegerDigits {
		return n, false
	}
	return n, true
}

// numericLength returns the length of the form under [NumericText] of text, a
// valid JSON number, without writing the form, and reports whether the
// PostgreSQL type numeric holds the number.
func numericLength(text string) (int, bool) {
	canonLen, _, ok := numericAndMeasurementLengths(text)
	return canonLen, ok
}

// numericAndMeasurementLengths returns the exact byte lengths of
// [NumericText](text) and [MeasurementNumber](text) without allocating either
// expanded string.
func numericAndMeasurementLengths(text string) (canonLen, measLen int, ok bool) {
	n, ok := readNumeric(text)
	if !ok {
		return 0, 0, false
	}
	length := max(1, n.point)
	if n.zero {
		length = 1
	}
	if n.negative && !n.zero {
		length++
	}
	if n.scale > 0 {
		length += 1 + n.scale
	}
	if n.zero {
		return int(length), 1, true
	}
	sig := strings.TrimRight(n.digits, "0")
	intPart := max(int64(1), n.point)
	fracPart := max(int64(0), int64(len(sig))-n.point)
	mLen := intPart
	if n.negative {
		mLen++
	}
	if fracPart > 0 {
		mLen += 1 + fracPart
	}
	return int(length), int(mLen), true
}

// NumericText returns the form in which PostgreSQL writes text, a valid JSON
// number that the type numeric holds, back out of a jsonb value (ADR-0109
// R18): no exponent, no leading zero before a first nonzero digit, no sign on
// zero, and as many digits after the point as the number has after its
// exponent is applied, so 1.50e1 is 15.0 and 1e2 is 100. A number numeric
// does not hold is returned as it is.
func NumericText(text string) string {
	n, ok := readNumeric(text)
	if !ok {
		return text
	}
	var b strings.Builder
	if n.negative && !n.zero {
		b.WriteByte('-')
	}
	// digits holds the significant digits; the number is
	// 0.digits * 10^point, with scale digits after the point.
	switch {
	case n.zero || n.point <= 0:
		b.WriteByte('0')
	case n.point <= int64(len(n.digits)):
		b.WriteString(n.digits[:n.point])
	default:
		b.WriteString(n.digits)
		b.WriteString(strings.Repeat("0", int(n.point)-len(n.digits)))
	}
	if n.scale > 0 {
		b.WriteByte('.')
		var fraction string
		switch {
		case n.zero:
		case n.point < 0:
			fraction = strings.Repeat("0", int(-n.point)) + n.digits
		case n.point < int64(len(n.digits)):
			fraction = n.digits[n.point:]
		}
		if int64(len(fraction)) > n.scale {
			fraction = fraction[:n.scale]
		}
		b.WriteString(fraction)
		b.WriteString(strings.Repeat("0", int(n.scale)-len(fraction)))
	}
	return b.String()
}

// MeasurementNumber returns text, a valid JSON number, in the plain decimal
// form of ADR-0112 measurement form: no exponent, no leading zeros (other than
// a single zero before a decimal point), no trailing fractional zeros, no
// trailing decimal point, and "0" for zero.
func MeasurementNumber(text string) string {
	n, ok := readNumeric(text)
	if !ok {
		return text
	}
	if n.zero {
		return "0"
	}
	plain := NumericText(text)
	if strings.ContainsRune(plain, '.') {
		plain = strings.TrimRight(plain, "0")
		plain = strings.TrimRight(plain, ".")
	}
	return plain
}

// NumericNumbers returns data, a valid JSON text, with each number written as
// [NumericText] writes it and every other byte as it is.
func NumericNumbers(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString := false
	for i := 0; i < len(data); i++ {
		ch := data[i]
		switch {
		case inString:
			out = append(out, ch)
			switch ch {
			case '\\':
				i++
				out = append(out, data[i])
			case '"':
				inString = false
			}
		case ch == '"':
			inString = true
			out = append(out, ch)
		case ch == '-' || ch >= '0' && ch <= '9':
			j := i
			for j < len(data) && strings.IndexByte("+-.0123456789eE", data[j]) >= 0 {
				j++
			}
			out = append(out, NumericText(string(data[i:j]))...)
			i = j - 1
		default:
			out = append(out, ch)
		}
	}
	return out
}
