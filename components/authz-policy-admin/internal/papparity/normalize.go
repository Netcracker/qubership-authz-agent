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

package papparity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const generatedUUIDPlaceholder = "<generated UUID>"

var (
	idMembers                  = []string{"policySetId", "policyId", "ruleId"}
	configExportEnvelopeFields = []string{"hash", "lastModificationTimestamp"}
	configExportElementFields  = []string{"createdWhen", "lastModifiedWhen", "createdBy", "lastModifiedBy"}
	rawReadEnvelopeFields      = []string{"timestamp", "hash", "lastModificationTimestamp"}

	uuidPattern = `[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`
	anyUUIDRe   = regexp.MustCompile(uuidPattern)
	wholeUUIDRe = regexp.MustCompile(`^` + uuidPattern + `$`)
	writtenIDRe = regexp.MustCompile(`^` + uuidPattern + `(?:/(?:` + uuidPattern + `)?)*$`)
)

// ADR0112R15ErrorCodes is the closed set of machine-readable refusal codes
// defined by ADR-0112 R15.
var ADR0112R15ErrorCodes = map[string]bool{
	"FORM_NOT_EXECUTABLE": true,
	"ELEMENT_UNREADABLE":  true,
	"PIP_NOT_DECLARED":    true,
	"DUPLICATE_ELEMENT":   true,
	"FORMAT_INVALID":      true,
	"LIMIT_EXCEEDED":      true,
}

// MismatchKind identifies the single comparison mismatch class produced for an
// observation.
type MismatchKind string

const (
	MismatchStatus     MismatchKind = "status_mismatch"
	MismatchReadStatus MismatchKind = "read_status_mismatch"
	MismatchErrorCode  MismatchKind = "error_code_mismatch"
	MismatchBody       MismatchKind = "body_mismatch"
)

// Mismatch describes one difference between a live response and a frozen golden
// outcome.
type Mismatch struct {
	Key            string
	Kind           MismatchKind
	WantStatus     int
	GotStatus      int
	GotErrorCodes  []string
	GotBodySHA256  string
	GotNormalized  any
	WantNormalized any
	Detail         string
}

// GeneratedIDs tracks element names written without explicit UUIDs in one case
// so stand-generated UUIDs can be masked deterministically during comparison.
type GeneratedIDs struct {
	unnamed map[string]map[string]bool
	written map[string]bool
}

// CaseGeneratedIDs extracts [GeneratedIDs] from all expanded step bodies of one
// case.
func CaseGeneratedIDs(bodies []any) GeneratedIDs {
	ids := GeneratedIDs{
		unnamed: make(map[string]map[string]bool),
		written: make(map[string]bool),
	}
	for _, body := range bodies {
		text, err := json.Marshal(body)
		if err != nil {
			continue
		}
		for _, id := range anyUUIDRe.FindAllString(string(text), -1) {
			ids.written[strings.ToLower(id)] = true
		}
		ids.collect(decodeRawNumberPreserving(text), false)
	}
	return ids
}

func (ids GeneratedIDs) collect(v any, inRules bool) {
	switch x := v.(type) {
	case map[string]any:
		if name, ok := x["name"].(string); ok {
			implied := map[string]bool{
				"policySetId": x["policies"] != nil || x["policySets"] != nil,
				"policyId":    x["rules"] != nil,
				"ruleId":      inRules,
			}
			for _, member := range idMembers {
				val, present := x[member]
				text, _ := val.(string)
				if (present && !writtenIDRe.MatchString(text)) || (!present && implied[member]) {
					if ids.unnamed[member] == nil {
						ids.unnamed[member] = make(map[string]bool)
					}
					ids.unnamed[member][name] = true
				}
			}
		}
		for k, val := range x {
			ids.collect(val, k == "rules")
		}
	case []any:
		for _, elem := range x {
			ids.collect(elem, inRules)
		}
	}
}

// Mask replaces stand-generated UUIDs in body with "<generated UUID>".
func (ids GeneratedIDs) Mask(body []byte) []byte {
	if len(ids.unnamed) == 0 {
		return body
	}
	decoded := decodeRawNumberPreserving(body)
	if _, isRaw := decoded.(json.RawMessage); isRaw || !ids.replace(decoded) {
		return body
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(decoded); err != nil {
		return body
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func (ids GeneratedIDs) replace(v any) bool {
	masked := false
	switch x := v.(type) {
	case map[string]any:
		if name, ok := x["name"].(string); ok {
			for _, member := range idMembers {
				val, _ := x[member].(string)
				if ids.unnamed[member][name] && wholeUUIDRe.MatchString(val) && !ids.written[strings.ToLower(val)] {
					x[member] = generatedUUIDPlaceholder
					masked = true
				}
			}
		}
		for _, val := range x {
			masked = ids.replace(val) || masked
		}
	case []any:
		for _, elem := range x {
			masked = ids.replace(elem) || masked
		}
	}
	return masked
}

type generatedIDKey struct {
	tenant string
	member string
	path   string
}

// GeneratedIDTracker pins each stand-generated UUID observed in a case across
// successful write responses and subsequent reads before masking.
type GeneratedIDTracker struct {
	ids   GeneratedIDs
	bound map[generatedIDKey][]string
}

// NewGeneratedIDTracker returns a tracker for one case's [GeneratedIDs].
func NewGeneratedIDTracker(ids GeneratedIDs) *GeneratedIDTracker {
	return &GeneratedIDTracker{
		ids:   ids,
		bound: make(map[generatedIDKey][]string),
	}
}

// RecordPrimaryWrite updates generated-UUID bindings after a 2xx primary write
// or delete step. Delete and clear operations drop bindings for effectiveTenant;
// write requests drop prior bindings for unnamed elements rewritten by reqBody,
// then bind and verify any generated UUIDs returned in respBody.
func (t *GeneratedIDTracker) RecordPrimaryWrite(stepKey, op, effectiveTenant string, reqBody, respBody []byte) error {
	if t == nil || len(t.ids.unnamed) == 0 {
		return nil
	}
	switch op {
	case "delete-set", "clear-config", "delete-external-id-sets":
		for k := range t.bound {
			if k.tenant == effectiveTenant {
				delete(t.bound, k)
			}
		}
		return nil
	}
	if len(reqBody) > 0 {
		decodedReq := decodeRawNumberPreserving(reqBody)
		if _, isRaw := decodedReq.(json.RawMessage); !isRaw {
			for k := range t.collectUnnamedRequestKeys(decodedReq, effectiveTenant) {
				delete(t.bound, k)
			}
		}
	}
	if len(respBody) == 0 {
		return nil
	}
	return t.verifyAndBind(stepKey, effectiveTenant, respBody)
}

// VerifyRead checks that every stand-generated UUID in a 2xx read body matches
// any UUID already bound for that element in the case, and pins any newly
// observed generated UUID before masking replaces it with a placeholder.
func (t *GeneratedIDTracker) VerifyRead(obsKey, effectiveTenant string, respBody []byte) error {
	if t == nil || len(t.ids.unnamed) == 0 || len(respBody) == 0 {
		return nil
	}
	return t.verifyAndBind(obsKey, effectiveTenant, respBody)
}

func (t *GeneratedIDTracker) verifyAndBind(label, effectiveTenant string, body []byte) error {
	decoded := decodeRawNumberPreserving(body)
	if _, isRaw := decoded.(json.RawMessage); isRaw {
		return nil
	}
	observed := make(map[generatedIDKey][]string)
	t.walkObservedGeneratedIDs(decoded, effectiveTenant, "", observed)
	if len(observed) == 0 {
		return nil
	}
	keys := make([]generatedIDKey, 0, len(observed))
	for k := range observed {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].tenant != keys[j].tenant {
			return keys[i].tenant < keys[j].tenant
		}
		if keys[i].path != keys[j].path {
			return keys[i].path < keys[j].path
		}
		return keys[i].member < keys[j].member
	})
	for _, k := range keys {
		got := observed[k]
		sort.Strings(got)
		if prev, ok := t.bound[k]; ok {
			if !slices.Equal(prev, got) {
				return fmt.Errorf("%s: generated %s for %q (tenant %q) changed from %v to %v", label, k.member, k.path, k.tenant, prev, got)
			}
			continue
		}
		t.bound[k] = got
	}
	return nil
}

func (t *GeneratedIDTracker) walkObservedGeneratedIDs(v any, tenant, path string, out map[generatedIDKey][]string) {
	switch x := v.(type) {
	case map[string]any:
		curTenant := tenant
		if tid, ok := x["tenantId"].(string); ok && tid != "" {
			curTenant = tid
		}
		curPath := path
		if name, ok := x["name"].(string); ok {
			if curPath == "" {
				curPath = name
			} else {
				curPath = curPath + "/" + name
			}
			for _, member := range idMembers {
				val, _ := x[member].(string)
				if t.ids.unnamed[member][name] && wholeUUIDRe.MatchString(val) && !t.ids.written[strings.ToLower(val)] {
					k := generatedIDKey{tenant: curTenant, member: member, path: curPath}
					out[k] = append(out[k], strings.ToLower(val))
				}
			}
		}
		for _, val := range x {
			t.walkObservedGeneratedIDs(val, curTenant, curPath, out)
		}
	case []any:
		for _, elem := range x {
			t.walkObservedGeneratedIDs(elem, tenant, path, out)
		}
	}
}

func (t *GeneratedIDTracker) collectUnnamedRequestKeys(v any, tenant string) map[generatedIDKey]bool {
	out := make(map[generatedIDKey]bool)
	var walk func(node any, curTenant, path string, inRules bool)
	walk = func(node any, curTenant, path string, inRules bool) {
		switch x := node.(type) {
		case map[string]any:
			nextTenant := curTenant
			if tid, ok := x["tenantId"].(string); ok && tid != "" {
				nextTenant = tid
			}
			curPath := path
			if name, ok := x["name"].(string); ok {
				if curPath == "" {
					curPath = name
				} else {
					curPath = curPath + "/" + name
				}
				implied := map[string]bool{
					"policySetId": x["policies"] != nil || x["policySets"] != nil,
					"policyId":    x["rules"] != nil,
					"ruleId":      inRules,
				}
				for _, member := range idMembers {
					val, present := x[member]
					text, _ := val.(string)
					if (present && !writtenIDRe.MatchString(text)) || (!present && implied[member]) {
						out[generatedIDKey{tenant: nextTenant, member: member, path: curPath}] = true
					}
				}
			}
			for k, val := range x {
				walk(val, nextTenant, curPath, k == "rules")
			}
		case []any:
			for _, elem := range x {
				walk(elem, curTenant, path, inRules)
			}
		}
	}
	walk(v, tenant, "", false)
	return out
}

type exportCanonContext int

const (
	canonRoot exportCanonContext = iota
	canonOpaque
	canonPolicySet
	canonPolicy
	canonRule
	canonPIP
	canonObligation
	canonObligationAccess
	canonObligationFieldList
	canonPermissionMapping
	canonPermissionRoleMap
	canonRolePermission
	canonStringSetArray
	canonPolicySetList
	canonPolicyList
	canonRuleList
	canonPIPList
	canonObligationList
	canonRolePermissionList
)

func collectionElementContext(field string) exportCanonContext {
	switch field {
	case "policySets":
		return canonPolicySet
	case "pips":
		return canonPIP
	case "permissions":
		return canonRolePermission
	case "obligations":
		return canonObligation
	default:
		return canonRoot
	}
}

func readOpArrayElementContext(op string) exportCanonContext {
	switch op {
	case "read-domain-pips":
		return canonPIP
	case "read-domain-sets", "read-all-domains", "read-external-id-sets", "read-sets":
		return canonPolicySet
	case "read-domain-obligations", "read-obligations":
		return canonObligation
	default:
		return canonRoot
	}
}

func readOpRootContext(op string) exportCanonContext {
	switch op {
	case "read-domain-pips":
		return canonPIPList
	case "read-set":
		return canonPolicySet
	case "read-domain-sets", "read-all-domains", "read-external-id-sets", "read-sets":
		return canonPolicySetList
	case "read-domain-obligations", "read-obligations":
		return canonObligationList
	default:
		return canonRoot
	}
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func hasArray(m map[string]any, k string) bool {
	_, ok := m[k].([]any)
	return ok
}

func hasString(m map[string]any, k string) bool {
	_, ok := m[k].(string)
	return ok
}

func classifyRootMap(m map[string]any) exportCanonContext {
	// Envelope shapes first.
	if hasArray(m, "policySets") && !hasAnyKey(m, "policySetId", "policies", "combiningAlgorithm", "type", "status", "name", "domain", "component", "target", "tenantId") {
		return canonRoot
	}
	if hasArray(m, "pips") && !hasAnyKey(m, "name", "pipType", "type", "domain", "tenantId") {
		return canonRoot
	}
	if hasArray(m, "obligations") && !hasAnyKey(m, "obligationId", "resourceType", "name") {
		return canonRoot
	}
	if hasArray(m, "permissions") && hasString(m, "level") {
		return canonRoot
	}
	// Single resource objects (Policy checked before combiningAlgorithm-only PolicySet).
	if hasKey(m, "policySetId") || hasKey(m, "policies") ||
		(hasKey(m, "policySets") && hasAnyKey(m, "type", "status", "name", "domain", "component", "target", "tenantId", "combiningAlgorithm")) {
		return canonPolicySet
	}
	if hasKey(m, "policyId") || hasKey(m, "rules") {
		return canonPolicy
	}
	if hasKey(m, "combiningAlgorithm") {
		return canonPolicySet
	}
	if hasKey(m, "ruleId") || hasKey(m, "ruleType") {
		return canonRule
	}
	if hasKey(m, "obligationId") || (hasKey(m, "resourceType") && hasAnyKey(m, "read", "write", "roles", "fields")) {
		return canonObligation
	}
	if hasAnyKey(m, "pipType", "productMapping", "customMapping", "requestAttributes") || hasString(m, "name") {
		return canonPIP
	}
	if hasString(m, "permission") && hasArray(m, "pipNames") {
		return canonRolePermission
	}
	return canonOpaque
}

// CanonicalExportValue removes write-stamp fields from PAP resource objects
// (never inside opaque application data or permission mappings), normalizes
// JSON numbers to exact canonical decimal form, and sorts only order-insensitive
// PAP collections defined by ADR-0114 item 2 while preserving array order in
// opaque payloads.
func CanonicalExportValue(v any) any {
	return canonicalizeExportValue(v, canonRoot)
}

func canonicalizeExportValue(v any, ctx exportCanonContext) any {
	switch typed := v.(type) {
	case json.Number:
		return canonicalizeJSONNumber(typed)
	case []any:
		switch ctx {
		case canonRoot:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonRoot) })
		case canonPolicySetList:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonPolicySet) })
		case canonPolicyList:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonPolicy) })
		case canonRuleList:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonRule) })
		case canonPIPList:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonPIP) })
		case canonObligationList:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonObligation) })
		case canonRolePermissionList:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonRolePermission) })
		case canonStringSetArray:
			return SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, canonOpaque) })
		default:
			out := make([]any, len(typed))
			for i, el := range typed {
				out[i] = canonicalizeExportValue(el, canonOpaque)
			}
			return out
		}
	case map[string]any:
		if ctx == canonRoot {
			target := classifyRootMap(typed)
			if target != canonRoot {
				return canonicalizeExportValue(typed, target)
			}
			out := make(map[string]any, len(typed))
			for k, val := range typed {
				switch k {
				case "policySets":
					out[k] = canonicalizeExportValue(val, canonPolicySetList)
				case "pips":
					out[k] = canonicalizeExportValue(val, canonPIPList)
				case "obligations":
					out[k] = canonicalizeExportValue(val, canonObligationList)
				case "permissions":
					out[k] = canonicalizeExportValue(val, canonRolePermissionList)
				default:
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
			return out
		}
		out := make(map[string]any, len(typed))
		switch ctx {
		case canonPolicySet:
			for k, val := range typed {
				if slices.Contains(configExportElementFields, k) {
					continue
				}
				switch k {
				case "policySets":
					out[k] = canonicalizeExportValue(val, canonPolicySetList)
				case "policies":
					out[k] = canonicalizeExportValue(val, canonPolicyList)
				default:
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
		case canonPolicy:
			for k, val := range typed {
				if slices.Contains(configExportElementFields, k) {
					continue
				}
				if k == "rules" {
					out[k] = canonicalizeExportValue(val, canonRuleList)
				} else {
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
		case canonRule:
			for k, val := range typed {
				if slices.Contains(configExportElementFields, k) {
					continue
				}
				out[k] = canonicalizeExportValue(val, canonOpaque)
			}
		case canonPIP:
			for k, val := range typed {
				if slices.Contains(configExportElementFields, k) {
					continue
				}
				if k == "productMapping" || k == "customMapping" {
					out[k] = canonicalizeExportValue(val, canonPermissionMapping)
				} else {
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
		case canonPermissionMapping:
			for k, val := range typed {
				out[k] = canonicalizeExportValue(val, canonPermissionRoleMap)
			}
		case canonPermissionRoleMap:
			for k, val := range typed {
				out[k] = canonicalizeExportValue(val, canonStringSetArray)
			}
		case canonRolePermission:
			for k, val := range typed {
				if k == "pipNames" {
					out[k] = canonicalizeExportValue(val, canonStringSetArray)
				} else {
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
		case canonObligation:
			for k, val := range typed {
				if slices.Contains(configExportElementFields, k) {
					continue
				}
				switch k {
				case "roles", "permissions", "fields":
					out[k] = canonicalizeExportValue(val, canonStringSetArray)
				case "read", "write":
					out[k] = canonicalizeExportValue(val, canonObligationAccess)
				default:
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
		case canonObligationAccess:
			for k, val := range typed {
				if k == "whitelist" || k == "blacklist" {
					out[k] = canonicalizeExportValue(val, canonObligationFieldList)
				} else {
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
		case canonObligationFieldList:
			for k, val := range typed {
				if k == "fields" {
					out[k] = canonicalizeExportValue(val, canonStringSetArray)
				} else {
					out[k] = canonicalizeExportValue(val, canonOpaque)
				}
			}
		default:
			for k, val := range typed {
				out[k] = canonicalizeExportValue(val, canonOpaque)
			}
		}
		return out
	default:
		return v
	}
}

func decodeJSONPreserveNumbers(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func canonicalizeJSONNumber(n json.Number) json.Number {
	s := strings.TrimSpace(n.String())
	if s == "" {
		return n
	}
	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	exp := 0
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		parsedExp, err := strconv.Atoi(s[idx+1:])
		if err != nil {
			return n
		}
		exp = parsedExp
		s = s[:idx]
	}
	var digits string
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		intPart := s[:dot]
		fracPart := s[dot+1:]
		exp -= len(fracPart)
		digits = intPart + fracPart
	} else {
		digits = s
	}
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return json.Number("0")
	}
	trimmedRight := strings.TrimRight(digits, "0")
	exp += len(digits) - len(trimmedRight)
	digits = trimmedRight

	sign := ""
	if neg {
		sign = "-"
	}
	const maxPlainExp = 100
	if exp >= 0 && exp <= maxPlainExp {
		return json.Number(sign + digits + strings.Repeat("0", exp))
	}
	if exp < 0 && -exp <= len(digits)+maxPlainExp {
		pos := len(digits) + exp
		if pos > 0 {
			return json.Number(sign + digits[:pos] + "." + digits[pos:])
		}
		return json.Number(sign + "0." + strings.Repeat("0", -pos) + digits)
	}
	sciExp := exp + len(digits) - 1
	if len(digits) == 1 {
		return json.Number(sign + digits + "e" + strconv.Itoa(sciExp))
	}
	return json.Number(sign + digits[:1] + "." + digits[1:] + "e" + strconv.Itoa(sciExp))
}

// SortByJSONText applies canonicalize to each element of elements and returns a
// new slice sorted by canonical JSON text.
func SortByJSONText(elements []any, canonicalize func(any) any) []any {
	type keyed struct {
		text    string
		element any
	}
	kept := make([]keyed, 0, len(elements))
	for _, elem := range elements {
		c := canonicalize(elem)
		text, err := CanonicalJSON(c)
		if err != nil {
			continue
		}
		kept = append(kept, keyed{text: string(text), element: c})
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].text < kept[j].text })
	out := make([]any, 0, len(kept))
	for _, k := range kept {
		out = append(out, k.element)
	}
	return out
}

// CanonicalJSON marshals v as deterministic compact JSON without HTML escaping.
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CanonicalBodySHA256 returns "sha256:<64-lowercase-hex>" for the canonical
// JSON encoding of v.
func CanonicalBodySHA256(v any) (string, error) {
	data, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// IsAllTenantCollectionRead reports whether op is an all-tenant distribution
// export route.
func IsAllTenantCollectionRead(op string) bool {
	return op == "read-config-sets" || op == "read-config-pips"
}

// NarrowStepRead projects a read observation response into its [PapReadOutcome]
// shape matching the frozen golden schema.
func NarrowStepRead(status int, body []byte, markers []string) *PapReadOutcome {
	return narrowStepReadForOp(status, body, markers, "")
}

func narrowStepReadForOp(status int, body []byte, markers []string, op string) *PapReadOutcome {
	outcome := &PapReadOutcome{Status: status}
	if status < 200 || status > 299 {
		return outcome
	}
	var decoded any
	if err := decodeJSONPreserveNumbers(body, &decoded); err != nil {
		outcome.Body = string(body)
		return outcome
	}
	switch typed := decoded.(type) {
	case []any:
		outcome.Body = keepMarked(typed, markers, readOpArrayElementContext(op))
	case map[string]any:
		if op == "read-set" {
			outcome.Body = canonicalizeExportValue(typed, canonPolicySet)
			break
		}
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			if slices.Contains(configExportEnvelopeFields, k) {
				continue
			}
			if elems, ok := val.([]any); ok {
				out[k] = keepMarked(elems, markers, collectionElementContext(k))
			} else {
				out[k] = canonicalizeExportValue(val, canonOpaque)
			}
		}
		outcome.Body = out
	default:
		outcome.Body = canonicalizeExportValue(decoded, readOpRootContext(op))
	}
	tenants := make(map[string]bool)
	collectTenants(outcome.Body, tenants)
	if len(tenants) > 0 {
		outcome.KeptTenants = slices.Sorted(maps.Keys(tenants))
	}
	return outcome
}

func keepMarked(elements []any, markers []string, elemCtx exportCanonContext) []any {
	kept := make([]any, 0)
	for _, elem := range elements {
		text, err := CanonicalJSON(elem)
		if err != nil {
			continue
		}
		for _, m := range markers {
			if m != "" && strings.Contains(string(text), m) {
				kept = append(kept, elem)
				break
			}
		}
	}
	return SortByJSONText(kept, func(el any) any { return canonicalizeExportValue(el, elemCtx) })
}

func collectTenants(v any, into map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && k == "tenantId" {
				into[s] = true
			}
			collectTenants(val, into)
		}
	case []any:
		for _, elem := range x {
			collectTenants(elem, into)
		}
	}
}

// checkScopedReadTenantIsolation verifies that a successful tenant-scoped read
// response contains no element carrying a foreign tenantId before any marker
// filtering runs.
func checkScopedReadTenantIsolation(status int, body []byte, tenant, op string) error {
	if IsAllTenantCollectionRead(op) || tenant == "" || status < 200 || status > 299 {
		return nil
	}
	var decoded any
	if err := decodeJSONPreserveNumbers(body, &decoded); err != nil {
		return nil
	}
	if err := validateNoCrossTenantLeak(decoded, tenant); err != nil {
		return fmt.Errorf("tenant-scoped read %s leaked element: %w", op, err)
	}
	return nil
}

var (
	hashHex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	timestampMicrosRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}$`)
)

// validateReadResponseEnvelope enforces the OpenAPI wire contract on 2xx live
// read responses BEFORE narrowing, marker filtering, or volatile-field
// stripping so missing metadata or malformed/empty objects fail immediately.
func validateReadResponseEnvelope(op string, status int, body []byte) error {
	if status < 200 || status > 299 {
		return nil
	}
	switch op {
	case "read-config-sets", "read-config-pips":
		field := "policySets"
		if op == "read-config-pips" {
			field = "pips"
		}
		var decoded any
		if err := decodeJSONPreserveNumbers(body, &decoded); err != nil {
			return fmt.Errorf("all-tenant %s 2xx body is not valid JSON: %w", op, err)
		}
		obj, ok := decoded.(map[string]any)
		if !ok {
			return fmt.Errorf("all-tenant %s 2xx body must be a JSON object, got %T", op, decoded)
		}
		if err := requireMatchingStringField(obj, "hash", hashHex64Re, op); err != nil {
			return fmt.Errorf("all-tenant %s 2xx body %w", op, err)
		}
		if err := requireMatchingStringField(obj, "lastModificationTimestamp", timestampMicrosRe, op); err != nil {
			return fmt.Errorf("all-tenant %s 2xx body %w", op, err)
		}
		rawList, present := obj[field]
		if !present || rawList == nil {
			return fmt.Errorf("all-tenant %s 2xx body missing non-null %q array", op, field)
		}
		elems, ok := rawList.([]any)
		if !ok {
			return fmt.Errorf("all-tenant %s 2xx body field %q must be an array, got %T", op, field, rawList)
		}
		for i, el := range elems {
			if el == nil {
				return fmt.Errorf("all-tenant %s 2xx body %s[%d] is null", op, field, i)
			}
			elObj, isObj := el.(map[string]any)
			if !isObj {
				return fmt.Errorf("all-tenant %s 2xx body %s[%d] must be a JSON object, got %T", op, field, i, el)
			}
			elemPath := fmt.Sprintf("%s[%d]", field, i)
			if op == "read-config-sets" {
				if err := validateV3PolicySetElement(elObj, elemPath); err != nil {
					return fmt.Errorf("all-tenant %s 2xx body %w", op, err)
				}
			} else {
				if err := validateV3PIPElement(elObj, elemPath); err != nil {
					return fmt.Errorf("all-tenant %s 2xx body %w", op, err)
				}
			}
		}
		return nil

	case "read-domain-pips":
		var decoded any
		if err := decodeJSONPreserveNumbers(body, &decoded); err != nil {
			return fmt.Errorf("scoped %s 2xx body is not valid JSON: %w", op, err)
		}
		elems, ok := decoded.([]any)
		if !ok || elems == nil {
			return fmt.Errorf("scoped %s 2xx body must be a JSON array, got %T", op, decoded)
		}
		for i, el := range elems {
			if el == nil {
				return fmt.Errorf("scoped %s 2xx body [%d] is null", op, i)
			}
			elObj, isObj := el.(map[string]any)
			if !isObj {
				return fmt.Errorf("scoped %s 2xx body [%d] must be a JSON object, got %T", op, i, el)
			}
			elemPath := fmt.Sprintf("pips[%d]", i)
			if err := requireNonEmptyStringField(elObj, "name", elemPath); err != nil {
				return fmt.Errorf("scoped %s 2xx body %w", op, err)
			}
			for _, opt := range []string{"domain", "pipType"} {
				if err := requireOptionalStringField(elObj, opt, elemPath); err != nil {
					return fmt.Errorf("scoped %s 2xx body %w", op, err)
				}
			}
		}
		return nil

	case "read-permissions":
		var decoded any
		if err := decodeJSONPreserveNumbers(body, &decoded); err != nil {
			return fmt.Errorf("scoped %s 2xx body is not valid JSON: %w", op, err)
		}
		obj, ok := decoded.(map[string]any)
		if !ok {
			return fmt.Errorf("scoped %s 2xx body must be a JSON object, got %T", op, decoded)
		}
		levelRaw, ok := obj["level"]
		if !ok || levelRaw == nil {
			return fmt.Errorf("scoped %s 2xx body missing required string \"level\"", op)
		}
		level, ok := levelRaw.(string)
		if !ok || (level != "product" && level != "custom") {
			return fmt.Errorf("scoped %s 2xx body field \"level\" must be \"product\" or \"custom\", got %v", op, levelRaw)
		}
		rawPerms, present := obj["permissions"]
		if !present || rawPerms == nil {
			return fmt.Errorf("scoped %s 2xx body missing non-null \"permissions\" array", op)
		}
		perms, ok := rawPerms.([]any)
		if !ok {
			return fmt.Errorf("scoped %s 2xx body field \"permissions\" must be an array, got %T", op, rawPerms)
		}
		for i, el := range perms {
			if el == nil {
				return fmt.Errorf("scoped %s 2xx body permissions[%d] is null", op, i)
			}
			elObj, isObj := el.(map[string]any)
			if !isObj {
				return fmt.Errorf("scoped %s 2xx body permissions[%d] must be a JSON object, got %T", op, i, el)
			}
			elemPath := fmt.Sprintf("permissions[%d]", i)
			if err := requirePresentStringField(elObj, "permission", elemPath); err != nil {
				return fmt.Errorf("scoped %s 2xx body %w", op, err)
			}
			rawNames, present := elObj["pipNames"]
			if !present || rawNames == nil {
				return fmt.Errorf("scoped %s 2xx body %s missing non-null \"pipNames\" array", op, elemPath)
			}
			names, ok := rawNames.([]any)
			if !ok {
				return fmt.Errorf("scoped %s 2xx body %s field \"pipNames\" must be an array, got %T", op, elemPath, rawNames)
			}
			for j, n := range names {
				if _, isStr := n.(string); !isStr {
					return fmt.Errorf("scoped %s 2xx body %s.pipNames[%d] must be a non-null string, got %T", op, elemPath, j, n)
				}
			}
		}
		return nil

	default:
		return nil
	}
}

func requireMatchingStringField(obj map[string]any, field string, re *regexp.Regexp, path string) error {
	raw, ok := obj[field]
	if !ok || raw == nil {
		return fmt.Errorf("%s missing required string %q", path, field)
	}
	s, ok := raw.(string)
	if !ok {
		return fmt.Errorf("%s field %q must be a string, got %T", path, field, raw)
	}
	if !re.MatchString(s) {
		return fmt.Errorf("%s field %q value %q does not match required format", path, field, s)
	}
	return nil
}

func requirePresentStringField(obj map[string]any, field, path string) error {
	raw, ok := obj[field]
	if !ok || raw == nil {
		return fmt.Errorf("%s missing required string %q", path, field)
	}
	if _, ok := raw.(string); !ok {
		return fmt.Errorf("%s field %q must be a string, got %T", path, field, raw)
	}
	return nil
}

func requireNonEmptyStringField(obj map[string]any, field, path string) error {
	raw, ok := obj[field]
	if !ok || raw == nil {
		return fmt.Errorf("%s missing required string %q", path, field)
	}
	s, ok := raw.(string)
	if !ok {
		return fmt.Errorf("%s field %q must be a string, got %T", path, field, raw)
	}
	if s == "" {
		return fmt.Errorf("%s field %q must be non-empty", path, field)
	}
	return nil
}

func requireOptionalStringField(obj map[string]any, field, path string) error {
	raw, ok := obj[field]
	if !ok {
		return nil
	}
	if raw == nil {
		return fmt.Errorf("%s field %q must not be null", path, field)
	}
	if _, ok := raw.(string); !ok {
		return fmt.Errorf("%s field %q must be a string, got %T", path, field, raw)
	}
	return nil
}

func validateV3PolicySetElement(obj map[string]any, path string) error {
	for _, field := range []string{"policySetId", "type", "status", "combiningAlgorithm", "tenantId"} {
		if err := requireNonEmptyStringField(obj, field, path); err != nil {
			return err
		}
	}
	if err := requirePresentStringField(obj, "name", path); err != nil {
		return err
	}
	if err := requireOptionalStringField(obj, "domain", path); err != nil {
		return err
	}
	rawNested, present := obj["policySets"]
	if !present || rawNested == nil {
		return fmt.Errorf("%s missing required non-null array \"policySets\"", path)
	}
	nested, ok := rawNested.([]any)
	if !ok {
		return fmt.Errorf("%s field \"policySets\" must be an array, got %T", path, rawNested)
	}
	for i, child := range nested {
		childObj, ok := child.(map[string]any)
		if !ok || childObj == nil {
			return fmt.Errorf("%s.policySets[%d] must be a non-null JSON object, got %T", path, i, child)
		}
		if err := validateV3PolicySetElement(childObj, fmt.Sprintf("%s.policySets[%d]", path, i)); err != nil {
			return err
		}
	}
	if rawPols, hasPols := obj["policies"]; hasPols {
		if rawPols == nil {
			return fmt.Errorf("%s field \"policies\" must not be null", path)
		}
		pols, ok := rawPols.([]any)
		if !ok {
			return fmt.Errorf("%s field \"policies\" must be an array, got %T", path, rawPols)
		}
		for i, pol := range pols {
			polPath := fmt.Sprintf("%s.policies[%d]", path, i)
			polObj, ok := pol.(map[string]any)
			if !ok || polObj == nil {
				return fmt.Errorf("%s must be a non-null JSON object, got %T", polPath, pol)
			}
			for _, field := range []string{"policyId", "combiningAlgorithm", "tenantId"} {
				if err := requireNonEmptyStringField(polObj, field, polPath); err != nil {
					return err
				}
			}
			if err := requirePresentStringField(polObj, "name", polPath); err != nil {
				return err
			}
			if rawRules, hasRules := polObj["rules"]; hasRules {
				if rawRules == nil {
					return fmt.Errorf("%s field \"rules\" must not be null", polPath)
				}
				rules, ok := rawRules.([]any)
				if !ok {
					return fmt.Errorf("%s field \"rules\" must be an array, got %T", polPath, rawRules)
				}
				for j, rule := range rules {
					rulePath := fmt.Sprintf("%s.rules[%d]", polPath, j)
					ruleObj, ok := rule.(map[string]any)
					if !ok || ruleObj == nil {
						return fmt.Errorf("%s must be a non-null JSON object, got %T", rulePath, rule)
					}
					for _, field := range []string{"ruleId", "ruleType", "effect", "tenantId"} {
						if err := requireNonEmptyStringField(ruleObj, field, rulePath); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

func validateV3PIPElement(obj map[string]any, path string) error {
	for _, field := range []string{"name", "tenantId"} {
		if err := requireNonEmptyStringField(obj, field, path); err != nil {
			return err
		}
	}
	for _, opt := range []string{"domain", "pipType"} {
		if err := requireOptionalStringField(obj, opt, path); err != nil {
			return err
		}
	}
	return nil
}

// RawStepRead projects a read-raw response into its [PapReadRawOutcome] shape.
// For all-tenant distribution reads ([IsAllTenantCollectionRead]), it validates
// the export envelope and element shapes before dropping outermost objects
// carrying an explicit string tenantId different from tenant. For tenant-scoped
// reads, it returns an error if any returned object carries an explicit string
// tenantId different from tenant, and still canonicalizes and sorts outer arrays.
func RawStepRead(status int, body []byte, tenant, op string) (*PapReadRawOutcome, error) {
	if err := validateReadResponseEnvelope(op, status, body); err != nil {
		return nil, err
	}
	out := &PapReadRawOutcome{Status: status}
	var decoded any
	if err := decodeJSONPreserveNumbers(body, &decoded); err != nil {
		out.Body = string(body)
		return out, nil
	}
	allTenant := IsAllTenantCollectionRead(op)
	if !allTenant && tenant != "" && status >= 200 && status <= 299 {
		if err := validateNoCrossTenantLeak(decoded, tenant); err != nil {
			return nil, fmt.Errorf("tenant-scoped read %s leaked element: %w", op, err)
		}
	}
	switch typed := decoded.(type) {
	case []any:
		elemCtx := readOpArrayElementContext(op)
		if allTenant {
			out.Body = rawElementsFiltered(typed, tenant, elemCtx)
		} else {
			out.Body = SortByJSONText(typed, func(el any) any { return canonicalizeExportValue(el, elemCtx) })
		}
	case map[string]any:
		if op == "read-set" {
			out.Body = canonicalizeExportValue(typed, canonPolicySet)
			break
		}
		res := make(map[string]any, len(typed))
		for k, val := range typed {
			if slices.Contains(rawReadEnvelopeFields, k) {
				continue
			}
			if elems, ok := val.([]any); ok {
				elemCtx := collectionElementContext(k)
				if allTenant {
					res[k] = rawElementsFiltered(elems, tenant, elemCtx)
				} else {
					res[k] = SortByJSONText(elems, func(el any) any { return canonicalizeExportValue(el, elemCtx) })
				}
			} else {
				res[k] = canonicalizeExportValue(val, canonOpaque)
			}
		}
		out.Body = res
	default:
		out.Body = canonicalizeExportValue(decoded, readOpRootContext(op))
	}
	return out, nil
}

func validateNoCrossTenantLeak(v any, tenant string) error {
	switch typed := v.(type) {
	case []any:
		for _, elem := range typed {
			if err := validateNoCrossTenantLeak(elem, tenant); err != nil {
				return err
			}
		}
	case map[string]any:
		if other, ok := typed["tenantId"].(string); ok && other != tenant {
			return fmt.Errorf("found tenantId %q, want %q", other, tenant)
		}
		for _, val := range typed {
			if err := validateNoCrossTenantLeak(val, tenant); err != nil {
				return err
			}
		}
	}
	return nil
}

func rawElementsFiltered(elements []any, tenant string, elemCtx exportCanonContext) []any {
	kept := make([]any, 0, len(elements))
	for _, elem := range elements {
		if obj, ok := elem.(map[string]any); ok && tenant != "" {
			if other, ok := obj["tenantId"].(string); ok && other != tenant {
				continue
			}
		}
		kept = append(kept, elem)
	}
	return SortByJSONText(kept, func(el any) any { return canonicalizeExportValue(el, elemCtx) })
}

// expectsEmptyBody reports whether the OpenAPI and handler contract for
// (op, binding, status) requires an empty response body with no Content-Type.
func expectsEmptyBody(op, binding string, status int) bool {
	switch {
	case op == "write-domain-policies" && binding == "put" && status == http.StatusOK:
		return true
	case op == "delete-set" && binding == "delete" && status == http.StatusOK:
		return true
	case op == "assign-permissions" && binding == "post" && status == http.StatusOK:
		return true
	case op == "read-domain-pips" && binding == "get" && status == http.StatusNotFound:
		return true
	case op == "write-domain-pips" && binding == "post" && status == http.StatusConflict:
		return true
	default:
		return false
	}
}

// CheckResponseContentType validates response body presence, Content-Type media
// type, and JSON validity against the contract for (op, binding, status).
func CheckResponseContentType(op, binding string, status int, contentType string, body []byte) error {
	if expectsEmptyBody(op, binding, status) {
		if len(body) != 0 {
			return fmt.Errorf("%s/%s status %d: expected empty body, got %d bytes", op, binding, status, len(body))
		}
		if contentType != "" {
			return fmt.Errorf("%s/%s status %d: expected empty Content-Type for empty body, got %q", op, binding, status, contentType)
		}
		return nil
	}
	if len(body) == 0 {
		return fmt.Errorf("%s/%s status %d: expected non-empty application/json body, got empty body", op, binding, status)
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("%s/%s status %d: Content-Type = %q, want application/json", op, binding, status, contentType)
	}
	if !json.Valid(body) {
		return fmt.Errorf("%s/%s status %d: response body is not valid JSON", op, binding, status)
	}
	return nil
}

// ExtractGoldenErrorCodes extracts sorted unique machine-readable error codes
// from a frozen golden Message or Body payload. A JSON string holding
// serialized JSON is unwrapped because PolicyLoadOutcome.Message may carry
// either a string or an object.
func ExtractGoldenErrorCodes(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil
		}
		trimmed = bytes.TrimSpace([]byte(s))
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil
		}
	}
	if trimmed[0] != '{' {
		return nil
	}
	var env struct {
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil
	}
	return uniqueSortedCodes(env.Errors)
}

// ExtractLiveErrorCodes validates a live non-2xx response body and returns its
// sorted unique ADR-0112 R15 error codes. Empty bodies return nil, nil.
// Non-empty bodies must decode directly as a top-level JSON object matching the
// refusal envelope (string message and errors array with non-empty string code
// and string text); double-encoded JSON strings, non-objects, and unknown codes
// return an error.
func ExtractLiveErrorCodes(body []byte) ([]string, error) {
	if len(body) == 0 {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("live error body must be a JSON object, got %q", previewBytes(trimmed))
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return nil, fmt.Errorf("parse live error object: %w", err)
	}
	msgRaw, hasMsg := top["message"]
	if !hasMsg {
		return nil, fmt.Errorf("live error object missing \"message\" field")
	}
	if tb := bytes.TrimSpace(msgRaw); len(tb) == 0 || tb[0] != '"' {
		return nil, fmt.Errorf("live error \"message\" must be a JSON string, got %q", previewBytes(tb))
	}
	var msg string
	if err := json.Unmarshal(msgRaw, &msg); err != nil {
		return nil, fmt.Errorf("live error \"message\" is not a string: %w", err)
	}
	errsRaw, hasErrs := top["errors"]
	if !hasErrs {
		return nil, fmt.Errorf("live error object missing \"errors\" field")
	}
	if tb := bytes.TrimSpace(errsRaw); len(tb) == 0 || tb[0] != '[' {
		return nil, fmt.Errorf("live error \"errors\" must be a JSON array, got %q", previewBytes(tb))
	}
	var rawEntries []json.RawMessage
	if err := json.Unmarshal(errsRaw, &rawEntries); err != nil {
		return nil, fmt.Errorf("live error \"errors\" is not an array: %w", err)
	}
	set := make(map[string]bool, len(rawEntries))
	for i, entryRaw := range rawEntries {
		if tb := bytes.TrimSpace(entryRaw); len(tb) == 0 || tb[0] != '{' {
			return nil, fmt.Errorf("live error errors[%d] must be a JSON object, got %q", i, previewBytes(tb))
		}
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(entryRaw, &entry); err != nil {
			return nil, fmt.Errorf("live error errors[%d] is not an object: %w", i, err)
		}
		codeRaw, hasCode := entry["code"]
		if !hasCode {
			return nil, fmt.Errorf("live error errors[%d] missing \"code\"", i)
		}
		if tb := bytes.TrimSpace(codeRaw); len(tb) == 0 || tb[0] != '"' {
			return nil, fmt.Errorf("live error errors[%d] \"code\" must be a JSON string, got %q", i, previewBytes(tb))
		}
		var code string
		if err := json.Unmarshal(codeRaw, &code); err != nil || code == "" {
			return nil, fmt.Errorf("live error errors[%d] has invalid code %s", i, string(codeRaw))
		}
		if !ADR0112R15ErrorCodes[code] {
			return nil, fmt.Errorf("live error errors[%d] code %q is outside ADR-0112 R15", i, code)
		}
		textRaw, hasText := entry["text"]
		if !hasText {
			return nil, fmt.Errorf("live error errors[%d] missing \"text\"", i)
		}
		if tb := bytes.TrimSpace(textRaw); len(tb) == 0 || tb[0] != '"' {
			return nil, fmt.Errorf("live error errors[%d] \"text\" must be a JSON string, got %q", i, previewBytes(tb))
		}
		var text string
		if err := json.Unmarshal(textRaw, &text); err != nil {
			return nil, fmt.Errorf("live error errors[%d] \"text\" is not a string: %w", i, err)
		}
		set[code] = true
	}
	if len(set) == 0 {
		return nil, nil
	}
	return slices.Sorted(maps.Keys(set)), nil
}

func uniqueSortedCodes(entries []struct {
	Code string `json:"code"`
}) []string {
	set := make(map[string]bool)
	for _, e := range entries {
		if e.Code != "" {
			set[e.Code] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(set))
}

func previewBytes(b []byte) string {
	const limit = 80
	if len(b) <= limit {
		return string(b)
	}
	return string(b[:limit]) + "..."
}

// CompareObservation compares one live response against its frozen golden using
// single-mismatch-kind precedence (status > error codes > normalized body).
// When the response matches the golden (and expectedErrCodes for equal-status
// non-2xx observations without golden codes), it returns (nil, true, nil) when
// an expectedErrCodes entry was consumed, or (nil, false, nil) otherwise.
func CompareObservation(
	exp ExpectedObservation,
	liveStatus int,
	liveBody []byte,
	ids GeneratedIDs,
	expectedErrCodes map[string][]string,
) (mismatch *Mismatch, consumedExpectedCode bool, err error) {
	switch exp.ObsKind {
	case "status":
		return compareStatusOrErrorClass(exp, liveStatus, liveBody, false, expectedErrCodes)
	case "error-class":
		return compareStatusOrErrorClass(exp, liveStatus, liveBody, true, expectedErrCodes)
	case "read":
		return compareNarrowRead(exp, liveStatus, liveBody, ids, expectedErrCodes)
	case "read-raw":
		return compareRawRead(exp, liveStatus, liveBody, ids, expectedErrCodes)
	default:
		return nil, false, fmt.Errorf("unsupported observation kind %q", exp.ObsKind)
	}
}

func compareStatusOrErrorClass(
	exp ExpectedObservation,
	liveStatus int,
	liveBody []byte,
	isErrorClass bool,
	expectedErrCodes map[string][]string,
) (*Mismatch, bool, error) {
	var wantStatus int
	var wantCodePayload json.RawMessage
	if isErrorClass {
		var g PapErrorOutcome
		if err := json.Unmarshal(exp.GoldenRaw, &g); err != nil {
			return nil, false, fmt.Errorf("decode error-class golden %s: %w", exp.Key, err)
		}
		wantStatus = g.Status
		wantCodePayload = g.Body
	} else {
		var g PolicyLoadOutcome
		if err := json.Unmarshal(exp.GoldenRaw, &g); err != nil {
			return nil, false, fmt.Errorf("decode status golden %s: %w", exp.Key, err)
		}
		wantStatus = g.Status
		wantCodePayload = g.Message
	}

	var liveCodes []string
	if liveStatus >= 400 {
		var err error
		liveCodes, err = ExtractLiveErrorCodes(liveBody)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", exp.Key, err)
		}
	}
	if liveStatus != wantStatus {
		return &Mismatch{
			Key:           exp.Key,
			Kind:          MismatchStatus,
			WantStatus:    wantStatus,
			GotStatus:     liveStatus,
			GotErrorCodes: liveCodes,
			Detail:        fmt.Sprintf("status got %d, want %d (codes %v)", liveStatus, wantStatus, liveCodes),
		}, false, nil
	}
	if liveStatus >= 400 {
		return compareEqualNon2xxCodes(exp.Key, wantStatus, liveCodes, ExtractGoldenErrorCodes(wantCodePayload), expectedErrCodes)
	}
	// Successful 2xx writes: status projects to HTTP status only, and error-class
	// projects 2xx responses to body: null (live Content-Type was already checked).
	return nil, false, nil
}

func compareNarrowRead(
	exp ExpectedObservation,
	liveStatus int,
	liveBody []byte,
	ids GeneratedIDs,
	expectedErrCodes map[string][]string,
) (*Mismatch, bool, error) {
	var want PapReadOutcome
	if err := decodeJSONPreserveNumbers(exp.GoldenRaw, &want); err != nil {
		return nil, false, fmt.Errorf("decode read golden %s: %w", exp.Key, err)
	}
	want.Body = canonicalizeExportValue(want.Body, readOpRootContext(exp.ReadOp))
	var liveCodes []string
	if liveStatus >= 400 {
		var err error
		liveCodes, err = ExtractLiveErrorCodes(liveBody)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", exp.Key, err)
		}
	}
	masked := ids.Mask(liveBody)
	if err := validateReadResponseEnvelope(exp.ReadOp, liveStatus, masked); err != nil {
		return nil, false, fmt.Errorf("%s: %w", exp.Key, err)
	}
	if err := checkScopedReadTenantIsolation(liveStatus, masked, exp.EffectiveTenant, exp.ReadOp); err != nil {
		return nil, false, fmt.Errorf("%s: %w", exp.Key, err)
	}
	got := narrowStepReadForOp(liveStatus, masked, exp.Step.Markers, exp.ReadOp)
	if liveStatus != want.Status {
		m := &Mismatch{
			Key:            exp.Key,
			Kind:           MismatchReadStatus,
			WantStatus:     want.Status,
			GotStatus:      liveStatus,
			GotErrorCodes:  liveCodes,
			GotNormalized:  got,
			WantNormalized: &want,
			Detail:         fmt.Sprintf("read status got %d, want %d (codes %v)", liveStatus, want.Status, liveCodes),
		}
		if liveStatus >= 200 && liveStatus <= 299 {
			sha, err := CanonicalBodySHA256(got)
			if err != nil {
				return nil, false, fmt.Errorf("hash live read body %s: %w", exp.Key, err)
			}
			m.GotBodySHA256 = sha
		}
		return m, false, nil
	}
	if liveStatus >= 400 {
		// narrowPAPRead omits non-2xx bodies in frozen goldens.
		return compareEqualNon2xxCodes(exp.Key, want.Status, liveCodes, nil, expectedErrCodes)
	}
	wantJSON, err := CanonicalJSON(want)
	if err != nil {
		return nil, false, fmt.Errorf("canonicalize want read %s: %w", exp.Key, err)
	}
	gotJSON, err := CanonicalJSON(got)
	if err != nil {
		return nil, false, fmt.Errorf("canonicalize got read %s: %w", exp.Key, err)
	}
	if !bytes.Equal(wantJSON, gotJSON) {
		sha, err := CanonicalBodySHA256(got)
		if err != nil {
			return nil, false, fmt.Errorf("hash got read %s: %w", exp.Key, err)
		}
		return &Mismatch{
			Key:            exp.Key,
			Kind:           MismatchBody,
			WantStatus:     want.Status,
			GotStatus:      liveStatus,
			GotBodySHA256:  sha,
			GotNormalized:  got,
			WantNormalized: &want,
			Detail:         fmt.Sprintf("read body mismatch (got sha256 %s)", sha),
		}, false, nil
	}
	return nil, false, nil
}

func compareRawRead(
	exp ExpectedObservation,
	liveStatus int,
	liveBody []byte,
	ids GeneratedIDs,
	expectedErrCodes map[string][]string,
) (*Mismatch, bool, error) {
	var rawGolden struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body,omitempty"`
	}
	if err := json.Unmarshal(exp.GoldenRaw, &rawGolden); err != nil {
		return nil, false, fmt.Errorf("decode read-raw golden %s: %w", exp.Key, err)
	}
	var want PapReadRawOutcome
	if err := decodeJSONPreserveNumbers(exp.GoldenRaw, &want); err != nil {
		return nil, false, fmt.Errorf("decode read-raw outcome %s: %w", exp.Key, err)
	}
	want.Body = canonicalizeExportValue(want.Body, readOpRootContext(exp.ReadOp))
	var liveCodes []string
	if liveStatus >= 400 {
		var err error
		liveCodes, err = ExtractLiveErrorCodes(liveBody)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", exp.Key, err)
		}
	}
	masked := ids.Mask(liveBody)
	got, err := RawStepRead(liveStatus, masked, exp.EffectiveTenant, exp.ReadOp)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", exp.Key, err)
	}
	if liveStatus != want.Status {
		m := &Mismatch{
			Key:            exp.Key,
			Kind:           MismatchReadStatus,
			WantStatus:     want.Status,
			GotStatus:      liveStatus,
			GotErrorCodes:  liveCodes,
			GotNormalized:  got,
			WantNormalized: &want,
			Detail:         fmt.Sprintf("read-raw status got %d, want %d (codes %v)", liveStatus, want.Status, liveCodes),
		}
		if liveStatus >= 200 && liveStatus <= 299 {
			sha, err := CanonicalBodySHA256(got)
			if err != nil {
				return nil, false, fmt.Errorf("hash live read-raw body %s: %w", exp.Key, err)
			}
			m.GotBodySHA256 = sha
		}
		return m, false, nil
	}
	if liveStatus >= 400 {
		return compareEqualNon2xxCodes(exp.Key, want.Status, liveCodes, ExtractGoldenErrorCodes(rawGolden.Body), expectedErrCodes)
	}
	wantJSON, err := CanonicalJSON(want)
	if err != nil {
		return nil, false, fmt.Errorf("canonicalize want read-raw %s: %w", exp.Key, err)
	}
	gotJSON, err := CanonicalJSON(got)
	if err != nil {
		return nil, false, fmt.Errorf("canonicalize got read-raw %s: %w", exp.Key, err)
	}
	if !bytes.Equal(wantJSON, gotJSON) {
		sha, err := CanonicalBodySHA256(got)
		if err != nil {
			return nil, false, fmt.Errorf("hash got read-raw %s: %w", exp.Key, err)
		}
		return &Mismatch{
			Key:            exp.Key,
			Kind:           MismatchBody,
			WantStatus:     want.Status,
			GotStatus:      liveStatus,
			GotBodySHA256:  sha,
			GotNormalized:  got,
			WantNormalized: &want,
			Detail:         fmt.Sprintf("read-raw body mismatch (got sha256 %s)", sha),
		}, false, nil
	}
	return nil, false, nil
}

func compareEqualNon2xxCodes(
	key string,
	status int,
	gotCodes []string,
	wantGoldenCodes []string,
	expectedErrCodes map[string][]string,
) (*Mismatch, bool, error) {
	if len(wantGoldenCodes) > 0 {
		if !slices.Equal(gotCodes, wantGoldenCodes) {
			return &Mismatch{
				Key:           key,
				Kind:          MismatchErrorCode,
				WantStatus:    status,
				GotStatus:     status,
				GotErrorCodes: gotCodes,
				Detail:        fmt.Sprintf("golden error codes got %v, want %v", gotCodes, wantGoldenCodes),
			}, false, nil
		}
		return nil, false, nil
	}
	pinned, ok := expectedErrCodes[key]
	if !ok {
		return &Mismatch{
			Key:           key,
			Kind:          MismatchErrorCode,
			WantStatus:    status,
			GotStatus:     status,
			GotErrorCodes: gotCodes,
			Detail:        fmt.Sprintf("equal-status %d refusal missing entry in expected-error-codes.yaml (got codes %v)", status, gotCodes),
		}, false, nil
	}
	if !slices.Equal(gotCodes, pinned) {
		return &Mismatch{
			Key:           key,
			Kind:          MismatchErrorCode,
			WantStatus:    status,
			GotStatus:     status,
			GotErrorCodes: gotCodes,
			Detail:        fmt.Sprintf("equal-status %d error codes got %v, want pinned %v", status, gotCodes, pinned),
		}, true, nil
	}
	return nil, true, nil
}

// VerifyPreseededStandPreservation checks the two golden preservation
// invariants for default_tenant_preseeded_stand read-raw responses:
//  1. Every canonicalized element returned in gotBody exists with at least the
//     same multiplicity in wantBody (sub-multiset inclusion).
//  2. Every canonicalized element in wantBody whose canonical JSON text
//     contains any marker in caseMarkers appears with the exact same
//     multiplicity in gotBody.
func VerifyPreseededStandPreservation(wantOutcome, gotOutcome *PapReadRawOutcome, caseMarkers []string) error {
	if wantOutcome == nil || gotOutcome == nil {
		return fmt.Errorf("missing want or got read-raw outcome")
	}
	wantMap, wOK := wantOutcome.Body.(map[string]any)
	gotMap, gOK := gotOutcome.Body.(map[string]any)
	if !wOK || !gOK {
		return fmt.Errorf("expected object bodies for preseeded stand read-raw, got want=%T got=%T", wantOutcome.Body, gotOutcome.Body)
	}
	for _, field := range []string{"policySets", "pips"} {
		wRaw, hasW := wantMap[field]
		gRaw, hasG := gotMap[field]
		if !hasW && !hasG {
			continue
		}
		if hasW != hasG {
			return fmt.Errorf("field %q presence mismatch: want=%v got=%v", field, hasW, hasG)
		}
		wSlice, wArr := wRaw.([]any)
		gSlice, gArr := gRaw.([]any)
		if !wArr || !gArr {
			return fmt.Errorf("field %q must be array in both want and got", field)
		}
		if err := verifyElementMultisets(field, wSlice, gSlice, caseMarkers); err != nil {
			return err
		}
	}
	return nil
}

func verifyElementMultisets(field string, wantElems, gotElems []any, caseMarkers []string) error {
	elemCtx := collectionElementContext(field)
	wantCounts := make(map[string]int, len(wantElems))
	wantMarked := make(map[string]int)
	for _, el := range wantElems {
		b, err := CanonicalJSON(canonicalizeExportValue(el, elemCtx))
		if err != nil {
			return fmt.Errorf("canonicalize want %s element: %w", field, err)
		}
		text := string(b)
		wantCounts[text]++
		if matchesAnyMarker(text, caseMarkers) {
			wantMarked[text]++
		}
	}
	gotCounts := make(map[string]int, len(gotElems))
	gotMarked := make(map[string]int)
	for _, el := range gotElems {
		b, err := CanonicalJSON(canonicalizeExportValue(el, elemCtx))
		if err != nil {
			return fmt.Errorf("canonicalize got %s element: %w", field, err)
		}
		text := string(b)
		gotCounts[text]++
		if matchesAnyMarker(text, caseMarkers) {
			gotMarked[text]++
		}
	}
	for text, gc := range gotCounts {
		if wc := wantCounts[text]; gc > wc {
			return fmt.Errorf("%s returned element count %d exceeds golden count %d: %s", field, gc, wc, previewBytes([]byte(text)))
		}
	}
	for text, wc := range wantMarked {
		if gc := gotMarked[text]; gc != wc {
			return fmt.Errorf("%s case-owned element count got %d, want %d: %s", field, gc, wc, previewBytes([]byte(text)))
		}
	}
	return nil
}

func matchesAnyMarker(text string, markers []string) bool {
	for _, m := range markers {
		if m != "" && strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// VerifyCustomizationLeakEquality checks that removing only exact approved
// canonical PIP declarations (matched without tenantId, up to multiplicity 1
// per approved shape) from wantOutcome's pips array makes the entire remaining
// normalized outcome (status, keptTenants, and full body) byte-for-byte
// identical to gotOutcome, and verifies at least one approved leaked element
// was removed.
func VerifyCustomizationLeakEquality(wantOutcome, gotOutcome any, approvedLeaks []string) error {
	if len(approvedLeaks) == 0 {
		return fmt.Errorf("missing approved leaked PIP shapes")
	}
	approvedSet := make(map[string]bool, len(approvedLeaks))
	for _, raw := range approvedLeaks {
		var v any
		if err := decodeJSONPreserveNumbers([]byte(raw), &v); err != nil {
			return fmt.Errorf("parse approved leak shape: %w", err)
		}
		b, err := CanonicalJSON(canonicalizeExportValue(v, canonPIP))
		if err != nil {
			return fmt.Errorf("canonicalize approved leak shape: %w", err)
		}
		approvedSet[string(b)] = true
	}

	var wantStatus int
	var wantBody any
	isNarrow := false
	switch w := wantOutcome.(type) {
	case *PapReadOutcome:
		if _, ok := gotOutcome.(*PapReadOutcome); !ok {
			return fmt.Errorf("outcome type mismatch want=%T got=%T", wantOutcome, gotOutcome)
		}
		wantStatus = w.Status
		wantBody = w.Body
		isNarrow = true
	case *PapReadRawOutcome:
		if _, ok := gotOutcome.(*PapReadRawOutcome); !ok {
			return fmt.Errorf("outcome type mismatch want=%T got=%T", wantOutcome, gotOutcome)
		}
		wantStatus = w.Status
		wantBody = w.Body
	default:
		return fmt.Errorf("unsupported outcome type %T for customization leak check", wantOutcome)
	}
	wantMap, wOK := wantBody.(map[string]any)
	if !wOK {
		return fmt.Errorf("expected object body in want outcome, got %T", wantBody)
	}
	wantPIPs, wArr := wantMap["pips"].([]any)
	if !wArr {
		return fmt.Errorf("expected pips array in want outcome")
	}

	filtered := make([]any, 0, len(wantPIPs))
	removedCounts := make(map[string]int, len(approvedSet))
	totalRemoved := 0
	for _, el := range wantPIPs {
		canonEl := canonicalizeExportValue(el, canonPIP)
		if obj, ok := canonEl.(map[string]any); ok {
			withoutTenant := make(map[string]any, len(obj))
			for k, v := range obj {
				if k == "tenantId" {
					continue
				}
				withoutTenant[k] = v
			}
			keyBytes, err := CanonicalJSON(withoutTenant)
			if err != nil {
				return fmt.Errorf("canonicalize want pip without tenantId: %w", err)
			}
			key := string(keyBytes)
			if approvedSet[key] {
				removedCounts[key]++
				if removedCounts[key] > 1 {
					return fmt.Errorf("leaked PIP shape appeared %d times (max 1): %s", removedCounts[key], previewBytes(keyBytes))
				}
				totalRemoved++
				continue
			}
		}
		filtered = append(filtered, canonEl)
	}
	if totalRemoved == 0 {
		return fmt.Errorf("golden pips array contains none of the %d approved leaked PIP shapes", len(approvedSet))
	}

	rebuiltBody := make(map[string]any, len(wantMap))
	for k, v := range wantMap {
		if k == "pips" {
			rebuiltBody[k] = SortByJSONText(filtered, func(el any) any { return canonicalizeExportValue(el, canonPIP) })
		} else {
			rebuiltBody[k] = canonicalizeExportValue(v, canonOpaque)
		}
	}

	var wantClean, gotClean []byte
	var err error
	if isNarrow {
		rebuilt := &PapReadOutcome{Status: wantStatus, Body: rebuiltBody}
		tenants := make(map[string]bool)
		collectTenants(rebuiltBody, tenants)
		if len(tenants) > 0 {
			rebuilt.KeptTenants = slices.Sorted(maps.Keys(tenants))
		}
		wantClean, err = CanonicalJSON(rebuilt)
	} else {
		rebuilt := &PapReadRawOutcome{Status: wantStatus, Body: rebuiltBody}
		wantClean, err = CanonicalJSON(rebuilt)
	}
	if err != nil {
		return fmt.Errorf("canonicalize rebuilt want outcome: %w", err)
	}
	gotClean, err = CanonicalJSON(gotOutcome)
	if err != nil {
		return fmt.Errorf("canonicalize got outcome: %w", err)
	}
	if !bytes.Equal(wantClean, gotClean) {
		return fmt.Errorf("outcome mismatch after removing %d approved leaked PIP(s)", totalRemoved)
	}
	return nil
}

// TenantDomainKey identifies a single (tenant, domain) pair within a causal
// read scope.
type TenantDomainKey struct {
	Tenant string
	Domain string
}

// TenantElementKey identifies a single (tenant, element-id-or-name) pair within
// a causal read scope.
type TenantElementKey struct {
	Tenant  string
	Element string
}

// CausalReadScope describes the exact subset of collection items that cited
// caused_by write refusals can legitimately alter in an all-tenant read.
type CausalReadScope struct {
	WholeTenants                   map[string]bool
	IDLessWholeTenants             map[string]bool
	TenantPIPDomains               map[TenantDomainKey]bool
	TenantSimplifiedPolicyDomains  map[TenantDomainKey]bool
	TenantPolicySetDomains         map[TenantDomainKey]bool
	TenantPIPNames                 map[TenantElementKey]bool
	TenantPolicySetIDs             map[TenantElementKey]bool
	ProtectedPolicySetIDs          map[TenantElementKey]bool
	ProtectedPolicySetFingerprints map[TenantElementKey]int
	MappingTenants                 map[string]bool
}

// IsEmpty reports whether scope authorizes no elements at all.
func (s CausalReadScope) IsEmpty() bool {
	return len(s.WholeTenants) == 0 &&
		len(s.IDLessWholeTenants) == 0 &&
		len(s.TenantPIPDomains) == 0 &&
		len(s.TenantSimplifiedPolicyDomains) == 0 &&
		len(s.TenantPolicySetDomains) == 0 &&
		len(s.TenantPIPNames) == 0 &&
		len(s.TenantPolicySetIDs) == 0 &&
		len(s.MappingTenants) == 0
}

func stripPolicySetIdentity(v any, ctx exportCanonContext) any {
	switch typed := v.(type) {
	case []any:
		switch ctx {
		case canonPolicySetList:
			return SortByJSONText(typed, func(el any) any { return stripPolicySetIdentity(el, canonPolicySet) })
		case canonPolicyList:
			return SortByJSONText(typed, func(el any) any { return stripPolicySetIdentity(el, canonPolicy) })
		case canonRuleList:
			return SortByJSONText(typed, func(el any) any { return stripPolicySetIdentity(el, canonRule) })
		default:
			return typed
		}
	case map[string]any:
		out := make(map[string]any, len(typed))
		switch ctx {
		case canonPolicySet:
			for k, val := range typed {
				if k == "policySetId" || k == "tenantId" {
					continue
				}
				switch k {
				case "policySets":
					out[k] = stripPolicySetIdentity(val, canonPolicySetList)
				case "policies":
					out[k] = stripPolicySetIdentity(val, canonPolicyList)
				default:
					out[k] = val
				}
			}
		case canonPolicy:
			for k, val := range typed {
				if k == "policyId" || k == "tenantId" {
					continue
				}
				if k == "rules" {
					out[k] = stripPolicySetIdentity(val, canonRuleList)
				} else {
					out[k] = val
				}
			}
		case canonRule:
			for k, val := range typed {
				if k == "ruleId" || k == "tenantId" {
					continue
				}
				out[k] = val
			}
		default:
			return typed
		}
		return out
	default:
		return v
	}
}

func policySetIdentityFingerprint(obj map[string]any) (string, error) {
	canon := canonicalizeExportValue(obj, canonPolicySet)
	stripped := stripPolicySetIdentity(canon, canonPolicySet)
	b, err := CanonicalJSON(stripped)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s CausalReadScope) matchesElement(collection string, obj map[string]any, remainingProtectedFP map[TenantElementKey]int) bool {
	tid, _ := obj["tenantId"].(string)
	if tid == "" {
		return false
	}
	if s.WholeTenants[tid] {
		return true
	}
	switch collection {
	case "policySets":
		psID, _ := obj["policySetId"].(string)
		lowerID := strings.ToLower(psID)
		if lowerID != "" && s.TenantPolicySetIDs[TenantElementKey{Tenant: tid, Element: lowerID}] {
			return true
		}
		dom, _ := obj["domain"].(string)
		if dom != "" && s.TenantSimplifiedPolicyDomains[TenantDomainKey{Tenant: tid, Domain: dom}] {
			typ, _ := obj["type"].(string)
			status, _ := obj["status"].(string)
			if typ == "SIMPLIFIED" && status == "ACTIVE" {
				return true
			}
		}
		// ID-less import-sets generate fresh UUIDs and never modify or remove
		// previously committed policy sets (whether explicit-ID or ID-less).
		if lowerID != "" && s.ProtectedPolicySetIDs[TenantElementKey{Tenant: tid, Element: lowerID}] {
			return false
		}
		if len(remainingProtectedFP) > 0 {
			if fp, err := policySetIdentityFingerprint(obj); err == nil {
				key := TenantElementKey{Tenant: tid, Element: fp}
				if remainingProtectedFP[key] > 0 {
					remainingProtectedFP[key]--
					return false
				}
			}
		}
		if dom != "" && s.TenantPolicySetDomains[TenantDomainKey{Tenant: tid, Domain: dom}] {
			return true
		}
		if s.IDLessWholeTenants[tid] {
			return true
		}
	case "pips":
		if dom, _ := obj["domain"].(string); dom != "" && s.TenantPIPDomains[TenantDomainKey{Tenant: tid, Domain: dom}] {
			return true
		}
		if name, _ := obj["name"].(string); name != "" && s.TenantPIPNames[TenantElementKey{Tenant: tid, Element: name}] {
			return true
		}
		if s.MappingTenants[tid] {
			name, _ := obj["name"].(string)
			pt, _ := obj["pipType"].(string)
			if name == "subject.permissions" || pt == "MAPPING" {
				return true
			}
		}
	}
	return false
}

// VerifyOutsideScopePreserved checks that every item outside scope (including
// untouched domains and untouched elements inside cited tenants) is identical
// between wantOutcome and gotOutcome, and recomputes KeptTenants from the
// remaining stripped elements on narrowed reads.
func VerifyOutsideScopePreserved(wantOutcome, gotOutcome any, scope CausalReadScope) error {
	if scope.IsEmpty() {
		return fmt.Errorf("missing causal scope for consequential read preservation check")
	}
	wantStripped, err := stripScopedOutcome(wantOutcome, scope)
	if err != nil {
		return fmt.Errorf("strip want outcome: %w", err)
	}
	gotStripped, err := stripScopedOutcome(gotOutcome, scope)
	if err != nil {
		return fmt.Errorf("strip got outcome: %w", err)
	}
	if wantStripped.kind != gotStripped.kind {
		return fmt.Errorf("outcome type mismatch want=%s got=%s", wantStripped.kind, gotStripped.kind)
	}
	if !bytes.Equal(wantStripped.canonical, gotStripped.canonical) {
		return fmt.Errorf("normalized collection outside cited causal scope differs between golden and live response")
	}
	return nil
}

type strippedOutcome struct {
	kind      string
	canonical []byte
}

func stripScopedOutcome(outcome any, scope CausalReadScope) (strippedOutcome, error) {
	switch o := outcome.(type) {
	case *PapReadOutcome:
		if o == nil {
			return strippedOutcome{}, fmt.Errorf("nil PapReadOutcome")
		}
		body := stripScopedBody(o.Body, scope)
		tenants := make(map[string]bool)
		collectTenants(body, tenants)
		var kept []string
		if len(tenants) > 0 {
			kept = slices.Sorted(maps.Keys(tenants))
		}
		b, err := CanonicalJSON(&PapReadOutcome{
			Status:      o.Status,
			KeptTenants: kept,
			Body:        body,
		})
		if err != nil {
			return strippedOutcome{}, err
		}
		return strippedOutcome{kind: "read", canonical: b}, nil
	case *PapReadRawOutcome:
		if o == nil {
			return strippedOutcome{}, fmt.Errorf("nil PapReadRawOutcome")
		}
		body := stripScopedBody(o.Body, scope)
		b, err := CanonicalJSON(&PapReadRawOutcome{
			Status: o.Status,
			Body:   body,
		})
		if err != nil {
			return strippedOutcome{}, err
		}
		return strippedOutcome{kind: "read-raw", canonical: b}, nil
	default:
		return strippedOutcome{}, fmt.Errorf("unsupported outcome type %T", outcome)
	}
}

func stripScopedBody(body any, scope CausalReadScope) any {
	switch typed := body.(type) {
	case []any:
		return filterOutScopedElements("", typed, scope)
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			if elems, ok := val.([]any); ok {
				out[k] = filterOutScopedElements(k, elems, scope)
			} else {
				out[k] = canonicalizeExportValue(val, canonOpaque)
			}
		}
		return out
	default:
		return CanonicalExportValue(body)
	}
}

func filterOutScopedElements(collection string, elems []any, scope CausalReadScope) []any {
	elemCtx := collectionElementContext(collection)
	canonicalSorted := SortByJSONText(elems, func(el any) any { return canonicalizeExportValue(el, elemCtx) })
	var remainingProtectedFP map[TenantElementKey]int
	if collection == "policySets" && len(scope.ProtectedPolicySetFingerprints) > 0 {
		remainingProtectedFP = maps.Clone(scope.ProtectedPolicySetFingerprints)
	}
	kept := make([]any, 0, len(canonicalSorted))
	for _, el := range canonicalSorted {
		if obj, ok := el.(map[string]any); ok && scope.matchesElement(collection, obj, remainingProtectedFP) {
			continue
		}
		kept = append(kept, el)
	}
	return kept
}
