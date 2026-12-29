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
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"authz-agent/internal/legacyvalue"
)

// maxObligationUploadEntries is the maximum number of obligation objects
// accepted in one PUT /access/v2/obligations/domainObligations/{domain} body.
const maxObligationUploadEntries = 50000

// MaxObligationDiagnostics is the maximum number of diagnostic errors reported
// for one obligation write request across body validation or store duplicate
// checks.
const MaxObligationDiagnostics = 64

const (
	fieldPolicyOpRead  = "READ"
	fieldPolicyOpWrite = "WRITE"
	fieldPolicyOpAll   = "ALL"

	fieldPolicyTypeWhitelist  = "WHITELIST"
	fieldPolicyTypeFullAccess = "FULL_ACCESS"
)

// Obligation is one stored field-level obligation of a domain.
type Obligation struct {
	ID                   string   `json:"id"`
	Domain               string   `json:"domain"`
	Component            string   `json:"component"`
	ResourceType         string   `json:"resourceType"`
	Reason               *string  `json:"reason,omitempty"`
	Roles                []string `json:"roles"`
	FieldPolicyOperation string   `json:"fieldPolicyOperation"`
	FieldPolicyType      string   `json:"fieldPolicyType"`
	Fields               []string `json:"fields"`
}

// BlankDomain reports whether domain holds only white space and control
// characters up to U+0020 (including U+00A0 and other Unicode spaces).
func BlankDomain(domain string) bool {
	return strings.TrimFunc(domain, blankOrSpace) == ""
}

// ReadObligations reads the body of PUT
// /access/v2/obligations/domainObligations/{domain}: a JSON array of
// obligation objects. It returns the normalized obligations in body order, or
// up to [MaxObligationDiagnostics] errors, never both.
func ReadObligations(body []byte, domain string) ([]Obligation, []Error) {
	return ReadObligationsWithBudget(body, domain, MaxObligationDiagnostics)
}

// ReadObligationsWithBudget behaves like [ReadObligations] and stops once
// maxErrs diagnostics have been collected. When maxErrs <= 0, it returns
// (nil, nil) immediately.
func ReadObligationsWithBudget(body []byte, domain string, maxErrs int) ([]Obligation, []Error) {
	if maxErrs <= 0 {
		return nil, nil
	}
	whole := func(code Code, text string) []Error {
		return []Error{{Code: code, Record: -1, Text: text}}
	}
	if !utf8.Valid(body) {
		return nil, whole(FormatInvalid, "the body is not valid UTF-8")
	}
	if err := checkDepth(body); err != nil {
		return nil, whole(FormatInvalid, err.Error())
	}
	count := 0
	isArray, overflow := scanJSONArrayElements(body, func(_ []byte) bool {
		count++
		return count <= maxObligationUploadEntries
	})
	if !isArray {
		return nil, whole(FormatInvalid, "the body is not a JSON array")
	}
	if overflow {
		return nil, whole(LimitExceeded, fmt.Sprintf("request body holds more than %d obligations", maxObligationUploadEntries))
	}
	if count == 0 {
		return []Obligation{}, nil
	}

	var obligations []Obligation
	var needIDIdx []int
	firstWithID := make(map[string]int)
	var errs []Error
	idx := 0
	scanJSONArrayElements(body, func(elem []byte) bool {
		if len(errs) >= maxErrs {
			return false
		}
		i := idx
		idx++

		members, ok := scanJSONObjectMap(elem)
		if !ok {
			errs = append(errs, Error{
				Code:   FormatInvalid,
				Record: i,
				Text:   fmt.Sprintf("record %d: the record is not a JSON object", i),
			})
			return len(errs) < maxErrs
		}

		var e recordErrors
		e.record = i
		e.element = importIDElement(members, "id")
		remBudget := func() int {
			return maxErrs - len(errs) - len(e.texts)
		}

		// Type-check optional domain member without decoding its string payload
		// (the stored domain is always overwritten by path domain).
		if remBudget() > 0 {
			if rawDom, present := members["domain"]; present && !isNull(rawDom) {
				if trimmed := bytes.TrimSpace(rawDom); len(trimmed) == 0 || trimmed[0] != '"' {
					e.add("domain must be %s", asString.name)
				}
			}
		}

		var o Obligation
		o.Domain = domain

		var explicitID string
		needGeneratedID := false
		if remBudget() > 0 {
			if rawID, present := members["id"]; !present || isNull(rawID) {
				needGeneratedID = true
			} else if trimmed := bytes.TrimSpace(rawID); len(trimmed) == 0 || trimmed[0] != '"' {
				e.add("id must be %s", asString.name)
			} else if inner := trimmed[1 : len(trimmed)-1]; len(inner) > maxRawEchoedStringBytes && len(trimRawJSONBlanks(inner)) > maxRawEchoedStringBytes {
				e.add("id is not a UUID")
			} else if v, ok := member(members, "id", &e, asString); ok {
				v = trimBlanks(v)
				if v == "" {
					needGeneratedID = true
				} else {
					lower := strings.ToLower(v)
					if !uuidForm.MatchString(lower) {
						e.add("id is not a UUID")
					} else {
						o.ID = lower
						explicitID = lower
					}
				}
			}
		}

		if remBudget() > 0 {
			o.Component, _ = required(members, "component", &e)
		}
		if remBudget() > 0 {
			if rt, ok := required(members, "resourceType", &e); ok {
				if legacyvalue.Fold(rt) == "all" {
					rt = "all"
				}
				o.ResourceType = rt
			}
		}
		if remBudget() > 0 {
			if rawReason, present := members["reason"]; present && !isNull(rawReason) {
				if len(errs) == 0 && len(e.texts) == 0 {
					o.Reason = pointer(members, "reason", &e, asString)
				} else if trimmed := bytes.TrimSpace(rawReason); len(trimmed) == 0 || trimmed[0] != '"' {
					e.add("reason must be %s", asString.name)
				}
			}
		}

		roles, _, rolesOK := readObligationStringList(members, "roles", true, &e, remBudget, len(errs) == 0 && len(e.texts) == 0)
		if rolesOK {
			o.Roles = roles
		}

		if remBudget() > 0 {
			if rawOp, present := members["fieldPolicyOperation"]; !present || isNull(rawOp) {
				e.add("fieldPolicyOperation is required")
			} else if trimmed := bytes.TrimSpace(rawOp); len(trimmed) > maxRawEchoedStringBytes && trimmed[0] == '"' {
				e.add("fieldPolicyOperation must be one of READ, WRITE, ALL")
			} else if v, ok := member(members, "fieldPolicyOperation", &e, asString); ok {
				switch v {
				case fieldPolicyOpRead, fieldPolicyOpWrite, fieldPolicyOpAll:
					o.FieldPolicyOperation = v
				default:
					if utf8.RuneCountInString(v) <= maxIDElement {
						e.add("fieldPolicyOperation %q must be one of READ, WRITE, ALL", v)
					} else {
						e.add("fieldPolicyOperation must be one of READ, WRITE, ALL")
					}
				}
			}
		}

		typeOK := false
		if remBudget() > 0 {
			if rawType, present := members["fieldPolicyType"]; !present || isNull(rawType) {
				e.add("fieldPolicyType is required")
			} else if trimmed := bytes.TrimSpace(rawType); len(trimmed) > maxRawEchoedStringBytes && trimmed[0] == '"' {
				e.add("fieldPolicyType must be one of WHITELIST, FULL_ACCESS")
			} else if v, ok := member(members, "fieldPolicyType", &e, asString); ok {
				switch v {
				case fieldPolicyTypeWhitelist, fieldPolicyTypeFullAccess:
					o.FieldPolicyType = v
					typeOK = true
				default:
					if utf8.RuneCountInString(v) <= maxIDElement {
						e.add("fieldPolicyType %q must be one of WHITELIST, FULL_ACCESS", v)
					} else {
						e.add("fieldPolicyType must be one of WHITELIST, FULL_ACCESS")
					}
				}
			}
		}

		fields, fieldsCount, fieldsOK := readObligationStringList(members, "fields", false, &e, remBudget, len(errs) == 0 && len(e.texts) == 0)
		if typeOK && fieldsOK && remBudget() > 0 {
			switch o.FieldPolicyType {
			case fieldPolicyTypeWhitelist:
				if fieldsCount == 0 {
					e.add("fields must not be empty when fieldPolicyType is WHITELIST")
				}
			case fieldPolicyTypeFullAccess:
				if fieldsCount > 0 {
					e.add("fields must be empty when fieldPolicyType is FULL_ACCESS")
				}
			}
		}
		if fields == nil {
			fields = []string{}
		}
		o.Fields = fields

		if explicitID != "" {
			if first, dup := firstWithID[explicitID]; dup {
				if len(errs) < maxErrs {
					errs = append(errs, Error{
						Code:    DuplicateElement,
						Element: explicitID,
						Record:  i,
						Text:    fmt.Sprintf("records %d and %d have this id", first, i),
					})
				}
			} else {
				firstWithID[explicitID] = i
			}
		}

		for _, recErr := range e.errors() {
			if len(errs) >= maxErrs {
				break
			}
			errs = append(errs, recErr)
		}

		if len(errs) == 0 {
			if needGeneratedID {
				needIDIdx = append(needIDIdx, len(obligations))
			}
			obligations = append(obligations, o)
		}
		return len(errs) < maxErrs
	})

	if len(errs) > 0 {
		return nil, errs
	}
	if len(needIDIdx) > 0 {
		usedIDs := make(map[string]bool, len(firstWithID)+len(needIDIdx))
		for id := range firstWithID {
			usedIDs[id] = true
		}
		for _, recIdx := range needIDIdx {
			obligations[recIdx].ID = newUUID(usedIDs)
		}
	}
	return obligations, nil
}

// readObligationStringList scans a JSON string array member without allocating
// []json.RawMessage, rejecting non-array values, null/non-string items, blank
// items, and items containing '#', while stopping as soon as remBudget() <= 0.
// When collect is false, valid elements are counted without allocating or
// sorting out so downstream emptiness/non-emptiness checks stay accurate.
func readObligationStringList(
	members map[string]json.RawMessage,
	name string,
	requireNonEmpty bool,
	e *recordErrors,
	remBudget func() int,
	collect bool,
) ([]string, int, bool) {
	if remBudget() <= 0 {
		return nil, 0, false
	}
	raw, present := members[name]
	if !present || isNull(raw) {
		if requireNonEmpty {
			e.add("%s is required", name)
			return nil, 0, false
		}
		return []string{}, 0, true
	}
	var out []string
	hadErr := false
	elemIdx := 0
	isArray, _ := scanJSONArrayElements(raw, func(elem []byte) bool {
		if remBudget() <= 0 {
			hadErr = true
			return false
		}
		j := elemIdx
		elemIdx++
		trimmed := bytes.TrimSpace(elem)
		var s string
		if isNull(trimmed) || json.Unmarshal(trimmed, &s) != nil {
			e.add("%s[%d] must be a string", name, j)
			hadErr = true
			return remBudget() > 0
		}
		switch {
		case strings.TrimFunc(s, blankOrSpace) == "":
			e.add("%s[%d] is blank", name, j)
			hadErr = true
			return remBudget() > 0
		case strings.ContainsRune(s, '#'):
			e.add("%s[%d] must not contain '#'", name, j)
			hadErr = true
			return remBudget() > 0
		}
		if collect && !hadErr {
			out = append(out, s)
		}
		return true
	})
	if !isArray {
		if remBudget() > 0 {
			e.add("%s must be %s", name, asStrings.name)
		}
		return nil, 0, false
	}
	if hadErr {
		return nil, 0, false
	}
	if requireNonEmpty && elemIdx == 0 {
		if remBudget() > 0 {
			e.add("%s must not be empty", name)
		}
		return nil, 0, false
	}
	if len(out) == 0 {
		return []string{}, elemIdx, true
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, elemIdx, true
}

// RemovalOnlyObligations reports whether replacing oldDomainCanon with incoming
// only removes stored obligation elements (ADR-0112 R17). Comparison uses the
// raw canonical element bytes from oldDomainCanon so stored elements carrying
// extra members or explicit null values are never treated as unchanged when a
// write would rewrite them. Clearing with an empty slice always returns true.
func RemovalOnlyObligations(oldDomainCanon []byte, incoming []Obligation) bool {
	if len(incoming) == 0 {
		return true
	}
	counts := countStoredObligationElements(oldDomainCanon)
	if len(counts) == 0 {
		return false
	}
	for i := range incoming {
		canon, err := canonicalObligation(&incoming[i])
		if err != nil {
			return false
		}
		if counts[canon] <= 0 {
			return false
		}
		counts[canon]--
	}
	return true
}

// WrittenObligations returns the subset of incoming obligations whose canonical
// JSON does not match an unclaimed raw canonical element of oldDomainCanon.
func WrittenObligations(oldDomainCanon []byte, incoming []Obligation) []Obligation {
	if len(incoming) == 0 {
		return nil
	}
	counts := countStoredObligationElements(oldDomainCanon)
	var written []Obligation
	for i := range incoming {
		canon, err := canonicalObligation(&incoming[i])
		if err == nil && counts[canon] > 0 {
			counts[canon]--
			continue
		}
		written = append(written, incoming[i])
	}
	return written
}

func countStoredObligationElements(oldDomainCanon []byte) map[string]int {
	if len(oldDomainCanon) == 0 || !json.Valid(oldDomainCanon) {
		return nil
	}
	var counts map[string]int
	isArray, _ := scanJSONArrayElements(oldDomainCanon, func(elem []byte) bool {
		canon, err := Canonical(elem)
		if err != nil {
			return true
		}
		if counts == nil {
			counts = make(map[string]int)
		}
		counts[string(canon)]++
		return true
	})
	if !isArray {
		return nil
	}
	return counts
}

func canonicalObligation(o *Obligation) (string, error) {
	raw, err := encode(o)
	if err != nil {
		return "", err
	}
	canon, err := Canonical(raw)
	if err != nil {
		return "", err
	}
	return string(canon), nil
}

// CheckObligationDuplicates returns a [DuplicateElement] error for each
// obligation in written whose ID (compared case-insensitively) appears on a
// JSON object element in another domain of the same tenant, stopping after
// [MaxObligationDiagnostics] errors. Elements with unrelated corrupt fields in
// sibling domains are still scanned for their "id" member.
func CheckObligationDuplicates(otherDomainDocs map[string][]byte, written []Obligation) []Error {
	if len(written) == 0 || len(otherDomainDocs) == 0 {
		return nil
	}
	holders := make(map[string]string)
	for _, otherDom := range slices.Sorted(maps.Keys(otherDomainDocs)) {
		raw := otherDomainDocs[otherDom]
		if len(raw) == 0 || !json.Valid(raw) {
			continue
		}
		scanJSONArrayElements(raw, func(elem []byte) bool {
			rawID, ok := findJSONObjectMember(elem, "id")
			if !ok {
				return true
			}
			var id string
			if json.Unmarshal(rawID, &id) != nil {
				return true
			}
			lower := strings.ToLower(trimBlanks(id))
			if !uuidForm.MatchString(lower) {
				return true
			}
			if _, seen := holders[lower]; !seen {
				holders[lower] = otherDom
			}
			return true
		})
	}
	if len(holders) == 0 {
		return nil
	}
	var errs []Error
	for i := range written {
		lower := strings.ToLower(written[i].ID)
		if otherDom, ok := holders[lower]; ok {
			errs = append(errs, Error{
				Code:    DuplicateElement,
				Element: written[i].ID,
				Record:  -1,
				Text:    fmt.Sprintf("obligation with id %s is stored in the domain %q", written[i].ID, otherDom),
			})
			if len(errs) >= MaxObligationDiagnostics {
				break
			}
		}
	}
	return errs
}

var (
	ctrlJSONLen        [32]int64
	lineSepJSONLen     int64
	paraSepJSONLen     int64
	invalidUTF8JSONLen int64
)

func init() {
	encodedInnerLen := func(s string) int64 {
		raw, err := encode(s)
		if err != nil {
			panic(err)
		}
		return int64(len(raw) - 2)
	}
	for b := range 0x20 {
		ctrlJSONLen[b] = encodedInnerLen(string([]byte{byte(b)}))
	}
	lineSepJSONLen = encodedInnerLen("\u2028")
	paraSepJSONLen = encodedInnerLen("\u2029")
	invalidUTF8JSONLen = encodedInnerLen(string([]byte{0xff}))
}

// jsonEncodedLen returns the exact byte length that encode(s) produces for a
// Go string s (JSON string with SetEscapeHTML(false)), matching the active
// encoding/json implementation (both standard v1 and jsonv2).
func jsonEncodedLen(s string) int64 {
	n := int64(2) // opening and closing quotes
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch {
			case b == '"' || b == '\\':
				n += 2
			case b < 0x20:
				n += ctrlJSONLen[b]
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			n += invalidUTF8JSONLen
		case r == '\u2028':
			n += lineSepJSONLen
		case r == '\u2029':
			n += paraSepJSONLen
		default:
			n += int64(size)
		}
		i += size
	}
	return n
}

// measurementStringLen returns the exact byte length that
// writeMeasurementString produces for s (RFC 8259 measurement form: \b, \f,
// \n, \r, \t, \", \\ are 2 bytes; other bytes < 0x20 are 6 bytes; all other
// bytes including raw UTF-8 U+2028/U+2029 are counted verbatim).
func measurementStringLen(s string) int64 {
	n := int64(2) // opening and closing quotes
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			n++
			continue
		}
		switch c {
		case '"', '\\', '\b', '\f', '\n', '\r', '\t':
			n += 2
		default:
			n += 6
		}
	}
	return n
}

// measurementLenOfEncodedJSON returns the exact RFC 8259 measurement byte
// length of compact Go-encoded JSON holding only string values and object/array
// punctuation (such as permission mapping objects produced by encode or stored
// canonically), adjusting for Go's 6-byte \u0008/\u000c (2-byte \b/\f) and
// \u2028/\u2029 (3-byte UTF-8) escapes in O(N) time and O(1) memory.
func measurementLenOfEncodedJSON(b []byte) int64 {
	var diff int64
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 >= len(b) {
			continue
		}
		if b[i+1] == 'u' && i+5 < len(b) {
			b2, b3, b4, b5 := b[i+2], b[i+3], b[i+4], b[i+5]
			switch {
			case b2 == '0' && b3 == '0' && b4 == '0' && (b5 == '8' || b5 == 'c' || b5 == 'C'):
				diff += 4
			case b2 == '2' && b3 == '0' && b4 == '2' && (b5 == '8' || b5 == '9'):
				diff += 3
			}
			i += 5
			continue
		}
		i++ // skip escaped second byte (including \\, \", \n, \t)
	}
	return int64(len(b)) - diff
}
