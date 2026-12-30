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
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"authz-agent/internal/policyir"
)

// maxAssignUploadEntries is the maximum number of entries accepted in the
// mapping array of POST /access/v1/permissions/assign.
const maxAssignUploadEntries = 50000

// MaxAssignDiagnostics is the maximum number of diagnostic errors reported for
// one POST /access/v1/permissions/assign request across body validation or
// target PIP checks.
const MaxAssignDiagnostics = 64

// Mapping levels and the subject attribute key used by permission PIPs.
const (
	PermissionLevelProduct = "product"
	PermissionLevelCustom  = "custom"
	SubjectRolesAttribute  = "subject.roles"
)

// PermissionSummary is one item of GET /access/v1/permissions/list.
type PermissionSummary struct {
	Name                string  `json:"name"`
	DescriptionFromName *string `json:"descriptionFromName"`
	Description         *string `json:"description"`
	Deprecated          bool    `json:"deprecated"`
}

// RolePermission is one item of PermissionsByRoleResponse.
type RolePermission struct {
	Permission string   `json:"permission"`
	PIPNames   []string `json:"pipNames"`
}

// PermissionsByRoleResponse is the response body of GET
// /access/v1/permissions/list/{role}.
type PermissionsByRoleResponse struct {
	Level       string           `json:"level"`
	Permissions []RolePermission `json:"permissions"`
}

// AssignPermissionMapping is one element of AssignPermissionsRequest.Mapping.
type AssignPermissionMapping struct {
	Permission string   `json:"permission"`
	PIPNames   []string `json:"pipNames,omitempty"`
	// HasImplicitTarget reports that at least one occurrence of Permission in
	// the request body omitted pipNames (or supplied an empty array), so
	// fallback targets must be unioned alongside any explicit PIPNames.
	HasImplicitTarget bool `json:"-"`
}

// AssignPermissionsRequest is the parsed body of POST
// /access/v1/permissions/assign.
type AssignPermissionsRequest struct {
	Role    string                    `json:"role"`
	Level   *string                   `json:"level,omitempty"`
	Mapping []AssignPermissionMapping `json:"mapping"`
}

// AssignResult holds the outcome of [ApplyAssignPermissions].
type AssignResult struct {
	// Changed holds the modified or newly created PIP declarations. When
	// BudgetExceeded is true, Changed holds the lightweight already-in-memory
	// affected PIPs (plus a stub newly created subject.permissions if
	// CreatedSubjectPerms is true) so the store can still validate them.
	Changed             []PIP
	CreatedSubjectPerms bool
	BudgetExceeded      bool
	ProjectedDeltaBytes int64
	AfterTenantV3Bytes  int64
	AfterTenantV3Count  int64
}

// ValidPermissionLevel reports whether level is "product" or "custom".
func ValidPermissionLevel(level string) bool {
	return level == PermissionLevelProduct || level == PermissionLevelCustom
}

// IsPermissionsPIP reports whether p is a MAPPING PIP declaration whose name
// contains "subject.permissions".
func IsPermissionsPIP(p *PIP) bool {
	return strings.Contains(p.Name, subjectPermissionsName) && effectiveV3PIPType(p) == pipTypeMapping
}

// -----------------------------------------------------------------------------
// A. GET /access/v1/permissions/list
// -----------------------------------------------------------------------------

type permExpr struct {
	expr       string
	place      policyir.Place
	name       *string
	desc       *string
	deprecated bool
}

// CollectPermissions extracts and aggregates all permissions referenced through
// subject.permissions across activeRoots in deterministic name order.
func CollectPermissions(activeRoots []PolicySet) []PermissionSummary {
	raw, _, err := CollectPermissionsBounded(activeRoots, 0)
	if err != nil || len(raw) == 0 {
		return []PermissionSummary{}
	}
	var out []PermissionSummary
	if err := json.Unmarshal(raw, &out); err != nil {
		return []PermissionSummary{}
	}
	return out
}

// CollectPermissionsBounded extracts and encodes the JSON array of
// [PermissionSummary] entries referenced through subject.permissions across
// activeRoots, aborting early and returning exceeded = true whenever the
// encoded JSON would exceed maxExportBytes (when maxExportBytes > 0).
func CollectPermissionsBounded(activeRoots []PolicySet, maxExportBytes int64) ([]byte, bool, error) {
	var exprs []permExpr
	for i := range activeRoots {
		collectPolicySetPermExprs(&activeRoots[i], false, &exprs)
	}
	if len(exprs) == 0 {
		if maxExportBytes > 0 && 2 > maxExportBytes {
			return nil, true, nil
		}
		return []byte("[]"), false, nil
	}

	slices.SortStableFunc(exprs, func(a, b permExpr) int {
		if cmp := compareNullsLastJavaCI(a.name, b.name); cmp != 0 {
			return cmp
		}
		return compareNullsLastJavaCI(a.desc, b.desc)
	})

	const permAggSeenThreshold = 8
	type permAgg struct {
		nameIDs    []int
		nameSeen   map[int]struct{}
		descIDs    []int
		descSeen   map[int]struct{}
		deprecated bool
	}
	addUniqueAggID := func(ids *[]int, seen *map[int]struct{}, id int) bool {
		s := *ids
		if len(s) > 0 && s[len(s)-1] == id {
			return false
		}
		if *seen != nil {
			if _, dup := (*seen)[id]; dup {
				return false
			}
			(*seen)[id] = struct{}{}
			*ids = append(s, id)
			return true
		}
		if slices.Contains(s, id) {
			return false
		}
		s = append(s, id)
		*ids = s
		if len(s) >= permAggSeenThreshold {
			m := make(map[int]struct{}, len(s)*2)
			for _, existing := range s {
				m[existing] = struct{}{}
			}
			*seen = m
		}
		return true
	}

	nameTable := make([]string, 0)
	nameIndex := make(map[string]int)
	nameEncLens := make([]int64, 0)
	internName := func(s string) int {
		if id, ok := nameIndex[s]; ok {
			return id
		}
		id := len(nameTable)
		nameTable = append(nameTable, s)
		nameEncLens = append(nameEncLens, jsonEncodedLen(s))
		nameIndex[s] = id
		return id
	}

	descTable := make([]string, 0)
	descIndex := make(map[string]int)
	descEncLens := make([]int64, 0)
	internDesc := func(s string) int {
		if id, ok := descIndex[s]; ok {
			return id
		}
		id := len(descTable)
		descTable = append(descTable, s)
		descEncLens = append(descEncLens, jsonEncodedLen(s))
		descIndex[s] = id
		return id
	}

	// Minimum bytes for one PermissionSummary entry with empty name and
	// minimum-width nullable strings/deprecated:
	// {"name": (8) + ,"descriptionFromName": (23) + min(3,4) (3)
	// + ,"description": (15) + min(3,4) (3) + ,"deprecated": (14) + true (4) + } (1) = 71.
	const minSummaryBase int64 = 71

	byPerm := make(map[string]*permAgg)
	permNames := make([]string, 0)
	var runningLowerBound int64 = 2 // "[]"

	for _, pe := range exprs {
		perms := extractSubjectPermissions(pe.expr, pe.place)
		if len(perms) == 0 {
			continue
		}
		nameID := -1
		if pe.name != nil && *pe.name != "" {
			nameID = internName(*pe.name)
		}
		descID := -1
		if pe.desc != nil && *pe.desc != "" {
			descID = internDesc(*pe.desc)
		}
		for _, perm := range perms {
			agg, ok := byPerm[perm]
			if !ok {
				agg = &permAgg{deprecated: pe.deprecated}
				byPerm[perm] = agg
				permNames = append(permNames, perm)
				if len(permNames) > 1 {
					runningLowerBound++ // ','
				}
				runningLowerBound += minSummaryBase + jsonEncodedLen(perm)
			} else {
				agg.deprecated = agg.deprecated && pe.deprecated
			}
			if nameID >= 0 && addUniqueAggID(&agg.nameIDs, &agg.nameSeen, nameID) {
				if len(agg.nameIDs) == 1 {
					if delta := nameEncLens[nameID] - 3; delta > 0 {
						runningLowerBound += delta
					}
				} else {
					// "\n" adds 2 escaped bytes + inner bytes (encLen - 2) = encLen.
					runningLowerBound += nameEncLens[nameID]
				}
			}
			if descID >= 0 && addUniqueAggID(&agg.descIDs, &agg.descSeen, descID) {
				if len(agg.descIDs) == 1 {
					if delta := descEncLens[descID] - 3; delta > 0 {
						runningLowerBound += delta
					}
				} else {
					runningLowerBound += descEncLens[descID]
				}
			}
			if maxExportBytes > 0 && runningLowerBound > maxExportBytes {
				return nil, true, nil
			}
		}
	}

	slices.Sort(permNames)

	var buf bytes.Buffer
	buf.WriteByte('[')
	for idx, perm := range permNames {
		agg := byPerm[perm]
		nameFieldLen := int64(4) // null
		if len(agg.nameIDs) > 0 {
			nameFieldLen = joinedJSONStringLen(agg.nameIDs, nameEncLens)
		}
		descFieldLen := int64(4) // null
		if len(agg.descIDs) > 0 {
			descFieldLen = joinedJSONStringLen(agg.descIDs, descEncLens)
		}
		// Exact entry length:
		// {"name": (8) + perm + ,"descriptionFromName": (23) + nameFieldLen
		// + ,"description": (15) + descFieldLen + ,"deprecated": (14) + bool + } (1)
		entryLen := int64(61) + jsonEncodedLen(perm) + nameFieldLen + descFieldLen + boolJSONLen(agg.deprecated)
		comma := int64(0)
		if idx > 0 {
			comma = 1
		}
		// Include closing ']' (+1).
		if maxExportBytes > 0 && int64(buf.Len())+comma+entryLen+1 > maxExportBytes {
			return nil, true, nil
		}
		if idx > 0 {
			buf.WriteByte(',')
		}
		var descFromName, desc *string
		if len(agg.nameIDs) > 0 {
			s := joinTable(agg.nameIDs, nameTable)
			descFromName = &s
		}
		if len(agg.descIDs) > 0 {
			s := joinTable(agg.descIDs, descTable)
			desc = &s
		}
		raw, err := encode(PermissionSummary{
			Name:                perm,
			DescriptionFromName: descFromName,
			Description:         desc,
			Deprecated:          agg.deprecated,
		})
		if err != nil {
			return nil, false, err
		}
		buf.Write(raw)
	}
	buf.WriteByte(']')
	if maxExportBytes > 0 && int64(buf.Len()) > maxExportBytes {
		return nil, true, nil
	}
	return buf.Bytes(), false, nil
}

func joinedJSONStringLen(ids []int, encLens []int64) int64 {
	// First element contributes encLens[ids[0]] (includes quotes); each
	// subsequent element adds 2 bytes for escaped "\n" plus (encLen - 2) inner
	// bytes = encLen.
	total := encLens[ids[0]]
	for _, id := range ids[1:] {
		total += encLens[id]
	}
	return total
}

func joinTable(ids []int, table []string) string {
	if len(ids) == 1 {
		return table[ids[0]]
	}
	total := len(ids) - 1
	for _, id := range ids {
		total += len(table[id])
	}
	var b strings.Builder
	b.Grow(total)
	for i, id := range ids {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(table[id])
	}
	return b.String()
}

func collectPolicySetPermExprs(ps *PolicySet, parentDep bool, out *[]permExpr) {
	dep := parentDep || (ps.Deprecated != nil && *ps.Deprecated)
	psName := ps.Name
	if ps.Target != nil && strings.Contains(*ps.Target, subjectPermissionsName) {
		*out = append(*out, permExpr{
			expr:       *ps.Target,
			place:      policyir.PlaceSetTarget,
			name:       &psName,
			desc:       ps.Description,
			deprecated: dep,
		})
	}
	for i := range ps.Policies {
		p := &ps.Policies[i]
		pDep := dep || (p.Deprecated != nil && *p.Deprecated)
		pName := p.Name
		if p.Target != nil && strings.Contains(*p.Target, subjectPermissionsName) {
			*out = append(*out, permExpr{
				expr:       *p.Target,
				place:      policyir.PlacePolicyTarget,
				name:       &pName,
				desc:       p.Description,
				deprecated: pDep,
			})
		}
		for j := range p.Rules {
			r := &p.Rules[j]
			rDep := pDep || (r.Deprecated != nil && *r.Deprecated)
			if r.Target != nil && strings.Contains(*r.Target, subjectPermissionsName) {
				*out = append(*out, permExpr{
					expr:       *r.Target,
					place:      policyir.PlaceRuleTarget,
					name:       r.Name,
					desc:       r.Description,
					deprecated: rDep,
				})
			}
			if r.Condition != nil && strings.Contains(*r.Condition, subjectPermissionsName) {
				*out = append(*out, permExpr{
					expr:       *r.Condition,
					place:      policyir.PlaceRuleCondition,
					name:       r.Name,
					desc:       r.Description,
					deprecated: rDep,
				})
			}
		}
	}
	for i := range ps.PolicySets {
		collectPolicySetPermExprs(&ps.PolicySets[i], dep, out)
	}
}

func compareNullsLastJavaCI(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	default:
		return compareJavaCaseInsensitive(*a, *b)
	}
}

// compareJavaCaseInsensitive compares a and b identically to Java's
// String.CASE_INSENSITIVE_ORDER: UTF-16 code units compared after
// Character.toLowerCase(Character.toUpperCase(c)).
func compareJavaCaseInsensitive(a, b string) int {
	var aNext, bNext uint16
	var aHasNext, bHasNext bool
	ai, bi := 0, 0

	nextCodeUnit := func(s string, idx *int, pending *uint16, hasPending *bool) (uint16, bool) {
		if *hasPending {
			*hasPending = false
			return *pending, true
		}
		if *idx >= len(s) {
			return 0, false
		}
		r, size := utf8.DecodeRuneInString(s[*idx:])
		*idx += size
		if r <= 0xFFFF {
			return uint16(r), true
		}
		r1, r2 := utf16.EncodeRune(r)
		*pending = uint16(r2)
		*hasPending = true
		return uint16(r1), true
	}

	for {
		c1, ok1 := nextCodeUnit(a, &ai, &aNext, &aHasNext)
		c2, ok2 := nextCodeUnit(b, &bi, &bNext, &bHasNext)
		if !ok1 || !ok2 {
			switch {
			case !ok1 && !ok2:
				return 0
			case !ok1:
				return -1
			default:
				return 1
			}
		}
		if c1 != c2 {
			f1 := javaFoldChar(c1)
			f2 := javaFoldChar(c2)
			if f1 != f2 {
				if f1 < f2 {
					return -1
				}
				return 1
			}
		}
	}
}

func javaFoldChar(c uint16) uint16 {
	if c < 0x80 {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
	u := unicode.ToUpper(rune(c))
	if u <= 0xFFFF {
		l := unicode.ToLower(u)
		if l <= 0xFFFF {
			return uint16(l)
		}
	}
	return c
}

func extractSubjectPermissions(expr string, place policyir.Place) []string {
	spans, err := policyir.ParseConditionSpans(expr, place, "")
	if err != nil && place != policyir.PlaceRuleCondition {
		spans, err = policyir.ParseConditionSpans(expr, policyir.PlaceRuleCondition, "")
	}
	if err == nil {
		var out []string
		for _, disjunct := range spans {
			for _, sp := range disjunct {
				cmp, ok := sp.Atom.(policyir.Compare)
				if !ok {
					continue
				}
				switch cmp.Op {
				case policyir.OpIn, policyir.OpNotIn:
					if subj, ok := cmp.Right.(policyir.Subject); ok && subj.Attr == policyir.SubjectPermissions {
						if s, ok := cmp.Left.(policyir.String); ok && s.Value != "" {
							out = append(out, s.Value)
						}
					}
				case policyir.OpContains, policyir.OpNotContains:
					if subj, ok := cmp.Left.(policyir.Subject); ok && subj.Attr == policyir.SubjectPermissions {
						if s, ok := cmp.Right.(policyir.String); ok && s.Value != "" {
							out = append(out, s.Value)
						}
					}
				case policyir.OpContainsAny, policyir.OpNotContainsAny:
					if subj, ok := cmp.Left.(policyir.Subject); ok && subj.Attr == policyir.SubjectPermissions {
						if list, ok := cmp.Right.(policyir.List); ok {
							for _, item := range list.Items {
								if s, ok := item.(policyir.String); ok && s.Value != "" {
									out = append(out, s.Value)
								}
							}
						}
					}
				}
			}
		}
		return out
	}
	return extractSubjectPermissionsFallback(expr)
}

type permTokKind int

const (
	tokIdent permTokKind = iota
	tokSingleQuoted
	tokDoubleQuoted
	tokComma
	tokOther
	tokMalformed
)

type permTok struct {
	kind permTokKind
	val  string
}

func extractSubjectPermissionsFallback(expr string) []string {
	var toks []permTok
	for i := 0; i < len(expr); {
		c := expr[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '\'' {
			// Legacy fallback single-quoted scanner: keep literal backslashes
			// verbatim (\\ stays \\), treat an odd backslash run immediately
			// before ' as an escaped apostrophe (emitting bsRun-1 backslashes
			// plus '), and treat an even backslash run before ' as closing.
			i++
			var sb strings.Builder
			bsRun := 0
			closed := false
			for i < len(expr) {
				ch := expr[i]
				if ch == '\\' {
					bsRun++
					i++
					continue
				}
				if ch == '\'' {
					if bsRun%2 == 1 {
						for range bsRun - 1 {
							sb.WriteByte('\\')
						}
						sb.WriteByte('\'')
						bsRun = 0
						i++
						continue
					}
					for range bsRun {
						sb.WriteByte('\\')
					}
					bsRun = 0
					i++
					closed = true
					break
				}
				if bsRun > 0 {
					for range bsRun {
						sb.WriteByte('\\')
					}
					bsRun = 0
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				toks = append(toks, permTok{kind: tokMalformed})
				break
			}
			toks = append(toks, permTok{kind: tokSingleQuoted, val: sb.String()})
			continue
		}
		if c == '"' {
			i++
			var sb strings.Builder
			closed := false
			for i < len(expr) {
				ch := expr[i]
				if ch == '\\' && i+1 < len(expr) && (expr[i+1] == '"' || expr[i+1] == '\\') {
					sb.WriteByte(expr[i+1])
					i += 2
					continue
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				toks = append(toks, permTok{kind: tokMalformed})
				break
			}
			toks = append(toks, permTok{kind: tokDoubleQuoted, val: sb.String()})
			continue
		}
		if c == ',' {
			toks = append(toks, permTok{kind: tokComma})
			i++
			continue
		}
		if isIdentByte(c) {
			start := i
			i++
			for i < len(expr) && isIdentByte(expr[i]) {
				i++
			}
			toks = append(toks, permTok{kind: tokIdent, val: expr[start:i]})
			continue
		}
		toks = append(toks, permTok{kind: tokOther})
		i++
	}

	var out []string
	for i := 0; i < len(toks); i++ {
		// Pattern 1: <singleQuoted> [NOT] IN subject.permissions
		if toks[i].kind == tokSingleQuoted {
			j := i + 1
			if j < len(toks) && toks[j].kind == tokIdent && strings.EqualFold(toks[j].val, "NOT") {
				j++
			}
			if j+1 < len(toks) &&
				toks[j].kind == tokIdent && strings.EqualFold(toks[j].val, "IN") &&
				toks[j+1].kind == tokIdent && toks[j+1].val == subjectPermissionsName {
				if toks[i].val != "" {
					out = append(out, toks[i].val)
				}
				i = j + 1
				continue
			}
		}
		// Pattern 2 & 3: subject.permissions [NOT] CONTAINS [ANY] <singleQuoted> (, <singleQuoted>)*
		if toks[i].kind == tokIdent && toks[i].val == subjectPermissionsName {
			j := i + 1
			if j < len(toks) && toks[j].kind == tokIdent && strings.EqualFold(toks[j].val, "NOT") {
				j++
			}
			if j < len(toks) && toks[j].kind == tokIdent && strings.EqualFold(toks[j].val, "CONTAINS") {
				j++
				if j < len(toks) && toks[j].kind == tokIdent && strings.EqualFold(toks[j].val, "ANY") {
					j++
					if j < len(toks) && toks[j].kind == tokSingleQuoted {
						if toks[j].val != "" {
							out = append(out, toks[j].val)
						}
						j++
						for j+1 < len(toks) && toks[j].kind == tokComma && toks[j+1].kind == tokSingleQuoted {
							if toks[j+1].val != "" {
								out = append(out, toks[j+1].val)
							}
							j += 2
						}
						i = j - 1
						continue
					}
				} else if j < len(toks) && toks[j].kind == tokSingleQuoted {
					if toks[j].val != "" {
						out = append(out, toks[j].val)
					}
					i = j
					continue
				}
			}
		}
	}
	return out
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '.'
}

// -----------------------------------------------------------------------------
// B. GET /access/v1/permissions/list/{role}
// -----------------------------------------------------------------------------

// decodeStrictPermissionMapping decodes raw as a strict mapping object
// map[attr]map[val][]string, rejecting non-objects, null nested maps, null
// slices, and null/non-string elements while preserving slice order. Absent or
// null raw returns (nil, false, nil).
func decodeStrictPermissionMapping(raw json.RawMessage) (map[string]map[string][]string, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false, nil
	}
	if trimmed[0] != '{' {
		return nil, false, errors.New("permission mapping is not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false, errors.New("permission mapping is not a JSON object")
	}
	out := make(map[string]map[string][]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		attr, ok := keyTok.(string)
		if !ok {
			return nil, false, errors.New("permission mapping attribute key is not a string")
		}
		innerTok, err := dec.Token()
		if err != nil || innerTok != json.Delim('{') {
			return nil, false, fmt.Errorf("permission mapping for %q is not a JSON object", attr)
		}
		inner := make(map[string][]string)
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return nil, false, err
			}
			val, ok := valTok.(string)
			if !ok {
				return nil, false, errors.New("permission mapping value key is not a string")
			}
			arrTok, err := dec.Token()
			if err != nil || arrTok != json.Delim('[') {
				return nil, false, fmt.Errorf("permission mapping list for %q is not a JSON array", val)
			}
			perms := make([]string, 0)
			for dec.More() {
				itemTok, err := dec.Token()
				if err != nil {
					return nil, false, err
				}
				perm, ok := itemTok.(string)
				if !ok {
					return nil, false, fmt.Errorf("permission mapping element for %q is not a string", val)
				}
				perms = append(perms, perm)
			}
			if endArr, err := dec.Token(); err != nil || endArr != json.Delim(']') {
				return nil, false, errors.New("unterminated permission mapping array")
			}
			inner[val] = perms
		}
		if endInner, err := dec.Token(); err != nil || endInner != json.Delim('}') {
			return nil, false, errors.New("unterminated permission mapping inner object")
		}
		out[attr] = inner
	}
	if endOuter, err := dec.Token(); err != nil || endOuter != json.Delim('}') {
		return nil, false, errors.New("unterminated permission mapping object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, errors.New("trailing tokens after permission mapping")
	}
	return out, true, nil
}

type mappingRoleMeta struct {
	perms             []string
	present           bool
	outerNonEmpty     bool
	rolesAttrPresent  bool
	rolesAttrNonEmpty bool
	rolePresent       bool
}

// walkStrictPermissionMappingForRole validates raw as a strict
// map[string]map[string][]string JSON object and, when targetRole is non-empty,
// streams each matched permission under subject.roles[targetRole] to onPerm.
// Returning false from onPerm stops decoding immediately with stopped = true.
func walkStrictPermissionMappingForRole(
	raw json.RawMessage,
	targetRole string,
	onPerm func(perm string) bool,
) (mappingRoleMeta, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return mappingRoleMeta{}, false, nil
	}
	if trimmed[0] != '{' {
		return mappingRoleMeta{}, false, errors.New("permission mapping is not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return mappingRoleMeta{}, false, errors.New("permission mapping is not a JSON object")
	}
	meta := mappingRoleMeta{present: true}
	for dec.More() {
		meta.outerNonEmpty = true
		keyTok, err := dec.Token()
		if err != nil {
			return mappingRoleMeta{}, false, err
		}
		attr, ok := keyTok.(string)
		if !ok {
			return mappingRoleMeta{}, false, errors.New("permission mapping attribute key is not a string")
		}
		isRolesAttr := attr == SubjectRolesAttribute
		if isRolesAttr {
			meta.rolesAttrPresent = true
		}
		innerTok, err := dec.Token()
		if err != nil || innerTok != json.Delim('{') {
			return mappingRoleMeta{}, false, fmt.Errorf("permission mapping for %q is not a JSON object", attr)
		}
		for dec.More() {
			if isRolesAttr {
				meta.rolesAttrNonEmpty = true
			}
			valTok, err := dec.Token()
			if err != nil {
				return mappingRoleMeta{}, false, err
			}
			val, ok := valTok.(string)
			if !ok {
				return mappingRoleMeta{}, false, errors.New("permission mapping value key is not a string")
			}
			capture := isRolesAttr && targetRole != "" && len(val) == len(targetRole) && val == targetRole
			arrTok, err := dec.Token()
			if err != nil || arrTok != json.Delim('[') {
				return mappingRoleMeta{}, false, fmt.Errorf("permission mapping list for %q is not a JSON array", val)
			}
			if capture {
				meta.rolePresent = true
			}
			for dec.More() {
				itemTok, err := dec.Token()
				if err != nil {
					return mappingRoleMeta{}, false, err
				}
				perm, ok := itemTok.(string)
				if !ok {
					return mappingRoleMeta{}, false, fmt.Errorf("permission mapping element for %q is not a string", val)
				}
				if capture && onPerm != nil {
					if !onPerm(perm) {
						return meta, true, nil
					}
				}
			}
			if endArr, err := dec.Token(); err != nil || endArr != json.Delim(']') {
				return mappingRoleMeta{}, false, errors.New("unterminated permission mapping array")
			}
		}
		if endInner, err := dec.Token(); err != nil || endInner != json.Delim('}') {
			return mappingRoleMeta{}, false, errors.New("unterminated permission mapping inner object")
		}
	}
	if endOuter, err := dec.Token(); err != nil || endOuter != json.Delim('}') {
		return mappingRoleMeta{}, false, errors.New("unterminated permission mapping object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return mappingRoleMeta{}, false, errors.New("trailing tokens after permission mapping")
	}
	return meta, false, nil
}

func decodeStrictPermissionMappingForRole(raw json.RawMessage, targetRole string) (mappingRoleMeta, error) {
	var rolePerms []string
	var onPerm func(string) bool
	if targetRole != "" {
		onPerm = func(perm string) bool {
			rolePerms = append(rolePerms, perm)
			return true
		}
	}
	meta, _, err := walkStrictPermissionMappingForRole(raw, targetRole, onPerm)
	if err != nil {
		return mappingRoleMeta{}, err
	}
	if meta.rolePresent {
		if rolePerms == nil {
			rolePerms = []string{}
		}
		meta.perms = rolePerms
	}
	return meta, nil
}

// EffectivePermissionsLevel returns "custom" if any permission MAPPING PIP in
// pips holds a valid non-null customMapping object, or "product" otherwise. It
// validates both productMapping and customMapping on every permission MAPPING
// PIP and returns an error if either mapping field is malformed.
func EffectivePermissionsLevel(pips []PIP) (string, error) {
	hasCustom := false
	for i := range pips {
		p := &pips[i]
		if !IsPermissionsPIP(p) {
			continue
		}
		if _, err := decodeStrictPermissionMappingForRole(p.ProductMapping, ""); err != nil {
			return "", fmt.Errorf("PIP %q productMapping: %w", p.Name, err)
		}
		customMeta, err := decodeStrictPermissionMappingForRole(p.CustomMapping, "")
		if err != nil {
			return "", fmt.Errorf("PIP %q customMapping: %w", p.Name, err)
		}
		if customMeta.present {
			hasCustom = true
		}
	}
	if hasCustom {
		return PermissionLevelCustom, nil
	}
	return PermissionLevelProduct, nil
}

// FindPermissionsByRole returns the sorted permissions assigned to role at
// level across permission MAPPING PIPs in pips, together with the sorted names
// of the PIP declarations holding each permission.
func FindPermissionsByRole(pips []PIP, role, level string) ([]RolePermission, error) {
	raw, _, err := FindAndEncodePermissionsByRoleBounded(pips, role, level, 0)
	if err != nil {
		return nil, err
	}
	var resp PermissionsByRoleResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return resp.Permissions, nil
}

// FindAndEncodePermissionsByRoleBounded finds the permissions assigned to role
// at level across permission MAPPING PIPs in pips and encodes
// [PermissionsByRoleResponse], resolving effective level when level is empty
// without pre-decoding mapping arrays, streaming active mappings first to abort
// early with exceeded = true if the encoded response would exceed
// maxExportBytes (when maxExportBytes > 0), and validating inactive mappings
// once the active response fits.
func FindAndEncodePermissionsByRoleBounded(pips []PIP, role, level string, maxExportBytes int64) ([]byte, bool, error) {
	if level != "" && !ValidPermissionLevel(level) {
		return nil, false, fmt.Errorf("invalid permission level %q", level)
	}
	permPIPs := make([]*PIP, 0, len(pips))
	for i := range pips {
		if IsPermissionsPIP(&pips[i]) {
			permPIPs = append(permPIPs, &pips[i])
		}
	}
	slices.SortFunc(permPIPs, func(a, b *PIP) int {
		return strings.Compare(a.Name, b.Name)
	})

	if level == "" {
		hasCustom := false
		for _, p := range permPIPs {
			trimmed := bytes.TrimSpace(p.CustomMapping)
			if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			if trimmed[0] != '{' {
				return nil, false, fmt.Errorf("PIP %q customMapping: permission mapping is not a JSON object", p.Name)
			}
			hasCustom = true
		}
		if hasCustom {
			level = PermissionLevelCustom
		} else {
			level = PermissionLevelProduct
		}
	}

	pipNames := make([]string, len(permPIPs))
	pipNameEncLens := make([]int64, len(permPIPs))
	for i, p := range permPIPs {
		pipNames[i] = p.Name
		pipNameEncLens[i] = jsonEncodedLen(p.Name)
	}

	// {"level":<level>,"permissions":[]}
	baseLen := int64(len(`{"level":,"permissions":[]}`)) + jsonEncodedLen(level)
	const entryBaseLen = int64(len(`{"permission":,"pipNames":[]}`))
	runningLowerBound := baseLen

	byPerm := make(map[string][]int32)
	var permKeys []string

	// Pass 1: stream active mappings first so over-budget responses abort
	// immediately without decoding inactive or remaining active entries.
	for pipIdx, p := range permPIPs {
		activeRaw, activeField := p.ProductMapping, "productMapping"
		if level == PermissionLevelCustom {
			activeRaw, activeField = p.CustomMapping, "customMapping"
		}
		idx32 := int32(pipIdx)
		_, stopped, err := walkStrictPermissionMappingForRole(activeRaw, role, func(perm string) bool {
			ids, ok := byPerm[perm]
			if ok && len(ids) > 0 && ids[len(ids)-1] == idx32 {
				return true
			}
			if !ok {
				permKeys = append(permKeys, perm)
				if len(permKeys) > 1 {
					runningLowerBound++ // ','
				}
				runningLowerBound += entryBaseLen + jsonEncodedLen(perm) + pipNameEncLens[pipIdx]
			} else {
				runningLowerBound += 1 + pipNameEncLens[pipIdx] // ',' + pipName
			}
			byPerm[perm] = append(ids, idx32)
			return maxExportBytes <= 0 || runningLowerBound <= maxExportBytes
		})
		if err != nil {
			return nil, false, fmt.Errorf("PIP %q %s: %w", p.Name, activeField, err)
		}
		if stopped {
			return nil, true, nil
		}
	}

	if maxExportBytes > 0 && runningLowerBound > maxExportBytes {
		return nil, true, nil
	}

	// Pass 2: validate inactive mappings now that the active response fits.
	for _, p := range permPIPs {
		inactiveRaw, inactiveField := p.CustomMapping, "customMapping"
		if level == PermissionLevelCustom {
			inactiveRaw, inactiveField = p.ProductMapping, "productMapping"
		}
		if _, _, err := walkStrictPermissionMappingForRole(inactiveRaw, "", nil); err != nil {
			return nil, false, fmt.Errorf("PIP %q %s: %w", p.Name, inactiveField, err)
		}
	}

	slices.Sort(permKeys)

	var buf bytes.Buffer
	levelJSON, err := encode(level)
	if err != nil {
		return nil, false, err
	}
	buf.WriteString(`{"level":`)
	buf.Write(levelJSON)
	buf.WriteString(`,"permissions":[`)
	for i, perm := range permKeys {
		ids := byPerm[perm]
		entryLen := entryBaseLen + jsonEncodedLen(perm)
		for j, id := range ids {
			if j > 0 {
				entryLen++
			}
			entryLen += pipNameEncLens[id]
		}
		comma := int64(0)
		if i > 0 {
			comma = 1
		}
		if maxExportBytes > 0 && int64(buf.Len())+comma+entryLen+2 > maxExportBytes {
			return nil, true, nil
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		names := make([]string, len(ids))
		for j, id := range ids {
			names[j] = pipNames[id]
		}
		raw, err := encode(RolePermission{Permission: perm, PIPNames: names})
		if err != nil {
			return nil, false, err
		}
		buf.Write(raw)
	}
	buf.WriteString(`]}`)
	if maxExportBytes > 0 && int64(buf.Len()) > maxExportBytes {
		return nil, true, nil
	}
	return buf.Bytes(), false, nil
}

// -----------------------------------------------------------------------------
// C. POST /access/v1/permissions/assign
// -----------------------------------------------------------------------------

// permElement returns s when it is non-empty and within maxIDElement runes so
// diagnostic Element fields stay bounded.
func permElement(s string) string {
	if s != "" && utf8.RuneCountInString(s) <= maxIDElement {
		return s
	}
	return ""
}

// ReadAssignPermissions reads the body of POST /access/v1/permissions/assign,
// returning the parsed request or up to [MaxAssignDiagnostics] errors.
func ReadAssignPermissions(body []byte) (AssignPermissionsRequest, []Error) {
	return ReadAssignPermissionsWithBudget(body, MaxAssignDiagnostics)
}

// ReadAssignPermissionsWithBudget behaves like [ReadAssignPermissions] and
// stops once maxErrs diagnostics have been collected. When maxErrs <= 0, it
// returns (AssignPermissionsRequest{}, nil) immediately.
func ReadAssignPermissionsWithBudget(body []byte, maxErrs int) (AssignPermissionsRequest, []Error) {
	if maxErrs <= 0 {
		return AssignPermissionsRequest{}, nil
	}
	members, wholeErrs := readObject(body)
	if len(wholeErrs) > 0 {
		return AssignPermissionsRequest{}, wholeErrs
	}

	var req AssignPermissionsRequest
	var errs []Error
	addErr := func(code Code, elem string, rec int, format string, args ...any) bool {
		if len(errs) >= maxErrs {
			return false
		}
		errs = append(errs, Error{
			Code:    code,
			Element: elem,
			Record:  rec,
			Text:    fmt.Sprintf(format, args...),
		})
		return len(errs) < maxErrs
	}
	addRecErr := func(code Code, elem string, rec int, format string, args ...any) bool {
		if len(errs) >= maxErrs {
			return false
		}
		text := fmt.Sprintf(format, args...)
		if elem == "" && rec >= 0 {
			text = fmt.Sprintf("record %d: %s", rec, text)
		}
		errs = append(errs, Error{
			Code:    code,
			Element: elem,
			Record:  rec,
			Text:    text,
		})
		return len(errs) < maxErrs
	}

	// role: required verbatim string, no control chars, non-blank.
	if rawRole, present := members["role"]; !present || isNull(rawRole) {
		addErr(FormatInvalid, "", -1, "role is required")
	} else {
		var role string
		if json.Unmarshal(rawRole, &role) != nil {
			addErr(FormatInvalid, "", -1, "role must be a string")
		} else if strings.ContainsFunc(role, unicode.IsControl) {
			addErr(FormatInvalid, "", -1, "role must not contain control characters")
		} else if strings.TrimFunc(role, blankOrSpace) == "" {
			addErr(FormatInvalid, "", -1, "role is blank")
		} else {
			req.Role = role
		}
	}

	// level: optional string; absent or null -> nil (effective level); "" is invalid.
	if len(errs) < maxErrs {
		if rawLevel, present := members["level"]; present && !isNull(rawLevel) {
			if trimmed := bytes.TrimSpace(rawLevel); len(trimmed) > maxRawEchoedStringBytes && trimmed[0] == '"' {
				addErr(FormatInvalid, "", -1, "Provided level is incorrect")
			} else {
				var lvl string
				if json.Unmarshal(rawLevel, &lvl) != nil {
					addErr(FormatInvalid, "", -1, "level must be a string")
				} else if !ValidPermissionLevel(lvl) {
					if utf8.RuneCountInString(lvl) <= maxIDElement {
						addErr(FormatInvalid, "", -1, "Provided level '%s' is incorrect", lvl)
					} else {
						addErr(FormatInvalid, "", -1, "Provided level is incorrect")
					}
				} else {
					req.Level = &lvl
				}
			}
		}
	}

	// mapping: required JSON array scanned with zero-copy scanJSONArrayElements.
	rawMapping, present := members["mapping"]
	if !present || isNull(rawMapping) {
		addErr(FormatInvalid, "", -1, "mapping is required")
		return AssignPermissionsRequest{}, errs
	}

	count := 0
	isArray, overflow := scanJSONArrayElements(rawMapping, func(_ []byte) bool {
		count++
		return count <= maxAssignUploadEntries
	})
	if !isArray {
		addErr(FormatInvalid, "", -1, "mapping must be a JSON array")
		return AssignPermissionsRequest{}, errs
	}
	if overflow {
		return AssignPermissionsRequest{}, []Error{{
			Code:   LimitExceeded,
			Record: -1,
			Text:   fmt.Sprintf("mapping holds more than %d entries", maxAssignUploadEntries),
		}}
	}
	if len(errs) >= maxErrs {
		return AssignPermissionsRequest{}, errs
	}
	if count == 0 {
		if len(errs) > 0 {
			return AssignPermissionsRequest{}, errs
		}
		req.Mapping = []AssignPermissionMapping{}
		return req, nil
	}

	groupedIdx := make(map[string]int)
	idx := 0
	scanJSONArrayElements(rawMapping, func(elem []byte) bool {
		if len(errs) >= maxErrs {
			return false
		}
		i := idx
		idx++

		obj, ok := scanJSONObjectMap(elem)
		if !ok {
			return addRecErr(FormatInvalid, "", i, "mapping element is not a JSON object")
		}

		var entry AssignPermissionMapping
		if rawPerm, present := obj["permission"]; !present || isNull(rawPerm) {
			if !addRecErr(FormatInvalid, "", i, "permission is required") {
				return false
			}
		} else {
			var p string
			if json.Unmarshal(rawPerm, &p) != nil {
				if !addRecErr(FormatInvalid, "", i, "permission must be a string") {
					return false
				}
			} else if strings.TrimFunc(p, blankOrSpace) == "" {
				if !addRecErr(FormatInvalid, "", i, "permission is blank") {
					return false
				}
			} else {
				entry.Permission = p
			}
		}

		if rawPIPs, present := obj["pipNames"]; present && !isNull(rawPIPs) {
			permElem := permElement(entry.Permission)
			var pipNames []string
			hadPIPErr := false
			j := 0
			arrOK, _ := scanJSONArrayElements(rawPIPs, func(pe []byte) bool {
				if len(errs) >= maxErrs {
					hadPIPErr = true
					return false
				}
				k := j
				j++
				trimmed := bytes.TrimSpace(pe)
				var s string
				if isNull(trimmed) || json.Unmarshal(trimmed, &s) != nil {
					hadPIPErr = true
					return addRecErr(FormatInvalid, permElem, i, "pipNames[%d] must be a string", k)
				}
				if strings.TrimFunc(s, blankOrSpace) == "" {
					hadPIPErr = true
					return addRecErr(FormatInvalid, permElem, i, "pipNames[%d] is blank", k)
				}
				if !hadPIPErr && len(errs) == 0 {
					pipNames = append(pipNames, s)
				}
				return true
			})
			if !arrOK {
				if !addRecErr(FormatInvalid, permElem, i, "pipNames must be an array of strings") {
					return false
				}
			} else if !hadPIPErr && len(pipNames) > 0 {
				entry.PIPNames = pipNames
			}
		}

		if len(errs) == 0 {
			hasImplicit := len(entry.PIPNames) == 0
			if prevIdx, seen := groupedIdx[entry.Permission]; seen {
				req.Mapping[prevIdx].PIPNames = append(req.Mapping[prevIdx].PIPNames, entry.PIPNames...)
				if hasImplicit {
					req.Mapping[prevIdx].HasImplicitTarget = true
				}
			} else {
				entry.HasImplicitTarget = hasImplicit
				groupedIdx[entry.Permission] = len(req.Mapping)
				req.Mapping = append(req.Mapping, entry)
			}
		}
		return len(errs) < maxErrs
	})

	if len(errs) > 0 {
		return AssignPermissionsRequest{}, errs
	}
	for i := range req.Mapping {
		if len(req.Mapping[i].PIPNames) > 1 {
			slices.Sort(req.Mapping[i].PIPNames)
			req.Mapping[i].PIPNames = slices.Compact(req.Mapping[i].PIPNames)
		}
	}
	return req, nil
}

// ApplyAssignPermissions computes the PIP updates for POST
// /access/v1/permissions/assign for tenant, role, level, and mapping against
// storedPIPs (already aligned to SQL name/domain) and corruptByName. When
// maxProjectedBytes > 0 and multi-PIP fan-out or mapping re-encoding exceeds
// maxProjectedBytes, it aborts before allocating oversized per-PIP mapping
// JSON and returns BudgetExceeded = true with the lightweight affected PIPs
// (for validation) plus exact post-assignment tenant v3_pips sizing.
func ApplyAssignPermissions(
	tenant string,
	storedPIPs []PIP,
	corruptByName map[string]error,
	role, level string,
	mapping []AssignPermissionMapping,
	maxProjectedBytes int64,
) (AssignResult, []Error, error) {
	if !ValidPermissionLevel(level) {
		return AssignResult{}, nil, fmt.Errorf("invalid permission level %q", level)
	}

	// Step 1 & 2: index storedPIPs, discover permPIPs, check corrupt permission PIPs.
	for name, err := range corruptByName {
		if strings.Contains(name, subjectPermissionsName) {
			return AssignResult{}, nil, fmt.Errorf("corrupt permission PIP %q: %w", name, err)
		}
	}
	byName := make(map[string]*PIP, len(storedPIPs))
	var permPIPs []*PIP
	totalMappingPIPs := 0
	for i := range storedPIPs {
		p := &storedPIPs[i]
		byName[p.Name] = p
		if effectiveV3PIPType(p) == pipTypeMapping {
			totalMappingPIPs++
		}
		if IsPermissionsPIP(p) {
			permPIPs = append(permPIPs, p)
		}
	}
	slices.SortFunc(permPIPs, func(a, b *PIP) int {
		return strings.Compare(a.Name, b.Name)
	})

	// Step 3: validate BOTH mapping levels on all permPIPs and capture
	// target mapping metadata without building per-permission inner maps.
	roleMetaByPIP := make(map[string]mappingRoleMeta, len(permPIPs))
	validatedTarget := make(map[string]bool, len(permPIPs))

	for _, p := range permPIPs {
		var meta mappingRoleMeta
		if level == PermissionLevelCustom {
			if _, err := decodeStrictPermissionMappingForRole(p.ProductMapping, ""); err != nil {
				return AssignResult{}, nil, fmt.Errorf("PIP %q productMapping: %w", p.Name, err)
			}
			var err error
			meta, err = decodeStrictPermissionMappingForRole(p.CustomMapping, role)
			if err != nil {
				return AssignResult{}, nil, fmt.Errorf("PIP %q customMapping: %w", p.Name, err)
			}
		} else {
			var err error
			meta, err = decodeStrictPermissionMappingForRole(p.ProductMapping, role)
			if err != nil {
				return AssignResult{}, nil, fmt.Errorf("PIP %q productMapping: %w", p.Name, err)
			}
			if _, err := decodeStrictPermissionMappingForRole(p.CustomMapping, ""); err != nil {
				return AssignResult{}, nil, fmt.Errorf("PIP %q customMapping: %w", p.Name, err)
			}
		}
		roleMetaByPIP[p.Name] = meta
		validatedTarget[p.Name] = true
	}

	// Build fallbackPerms for incoming permissions with omitted/empty pipNames
	// or a merged implicit-target occurrence.
	fallbackPerms := make(map[string][]string)
	for i := range mapping {
		if len(mapping[i].PIPNames) == 0 || mapping[i].HasImplicitTarget {
			fallbackPerms[mapping[i].Permission] = nil
		}
	}
	if len(fallbackPerms) > 0 {
		for _, p := range permPIPs {
			for _, perm := range roleMetaByPIP[p.Name].perms {
				list, wanted := fallbackPerms[perm]
				if !wanted {
					continue
				}
				if len(list) == 0 || list[len(list)-1] != p.Name {
					fallbackPerms[perm] = append(list, p.Name)
				}
			}
		}
	}

	// Step 4: intern incoming mapping permissions in ascending UTF-8 order ONCE,
	// then resolve and validate targets BEFORE inserting into targetPermIDsByPIP.
	permOrder := make([]int, len(mapping))
	for i := range mapping {
		permOrder[i] = i
	}
	slices.SortFunc(permOrder, func(a, b int) int {
		return strings.Compare(mapping[a].Permission, mapping[b].Permission)
	})
	permTable := make([]string, len(mapping))
	permIDByString := make(map[string]int32, len(mapping))
	permMeasLen := make([]int64, len(mapping))
	for pid, origIdx := range permOrder {
		s := mapping[origIdx].Permission
		permTable[pid] = s
		permIDByString[s] = int32(pid)
		permMeasLen[pid] = measurementStringLen(s)
	}

	var errs []Error
	reportedBadPIP := make(map[string]bool)
	recordBadPIP := func(name string, missing bool) {
		if reportedBadPIP[name] || len(errs) >= MaxAssignDiagnostics {
			return
		}
		reportedBadPIP[name] = true
		short := utf8.RuneCountInString(name) <= maxPIPName
		var elem, text string
		if short {
			elem = name
		}
		if missing {
			if short {
				text = fmt.Sprintf("Pip with name '%s' not found", name)
			} else {
				text = "PIP declaration not found"
			}
		} else {
			text = "PIP declaration must have pipType MAPPING"
		}
		errs = append(errs, Error{
			Code:    FormatInvalid,
			Element: elem,
			Record:  -1,
			Text:    text,
		})
	}

	needCreateSubjectPerms := false
	bareCreate := false
	if len(mapping) == 0 && totalMappingPIPs == 0 {
		if _, exists := byName[subjectPermissionsName]; exists {
			recordBadPIP(subjectPermissionsName, false)
		} else {
			bareCreate = true
			needCreateSubjectPerms = true
		}
	}
	targetPermIDsByPIP := make(map[string][]int32)
	var explicitNonPermTargets []string
	seenExplicitNonPerm := make(map[string]bool)

	for pid, origIdx := range permOrder {
		entry := &mapping[origIdx]
		var targets []string
		wantImplicit := len(entry.PIPNames) == 0 || entry.HasImplicitTarget
		switch {
		case len(entry.PIPNames) > 0 && !wantImplicit:
			targets = entry.PIPNames
		case len(entry.PIPNames) == 0:
			if existing := fallbackPerms[entry.Permission]; len(existing) > 0 {
				targets = existing
			} else {
				targets = []string{subjectPermissionsName}
			}
		default:
			fallback := fallbackPerms[entry.Permission]
			if len(fallback) == 0 {
				fallback = []string{subjectPermissionsName}
			}
			merged := make([]string, 0, len(entry.PIPNames)+len(fallback))
			merged = append(merged, entry.PIPNames...)
			merged = append(merged, fallback...)
			slices.Sort(merged)
			targets = slices.Compact(merged)
		}

		for _, name := range targets {
			if cerr, isCorrupt := corruptByName[name]; isCorrupt {
				return AssignResult{}, nil, fmt.Errorf("corrupt target PIP %q: %w", name, cerr)
			}
			pip, exists := byName[name]
			if name == subjectPermissionsName {
				if !exists {
					needCreateSubjectPerms = true
					if len(errs) == 0 {
						ids := targetPermIDsByPIP[name]
						if len(ids) == 0 || ids[len(ids)-1] != int32(pid) {
							targetPermIDsByPIP[name] = append(ids, int32(pid))
						}
					}
					continue
				}
				if effectiveV3PIPType(pip) != pipTypeMapping {
					recordBadPIP(name, false)
					continue
				}
			} else {
				if !exists {
					recordBadPIP(name, true)
					continue
				}
				if effectiveV3PIPType(pip) != pipTypeMapping {
					recordBadPIP(name, false)
					continue
				}
			}

			// Always validate BOTH mapping levels on every existing MAPPING target
			// (even after len(errs) >= MaxAssignDiagnostics) so target ordering
			// never hides a 500 corrupt stored mapping.
			if !validatedTarget[name] {
				var meta mappingRoleMeta
				if level == PermissionLevelCustom {
					if _, err := decodeStrictPermissionMappingForRole(pip.ProductMapping, ""); err != nil {
						return AssignResult{}, nil, fmt.Errorf("PIP %q productMapping: %w", pip.Name, err)
					}
					var err error
					meta, err = decodeStrictPermissionMappingForRole(pip.CustomMapping, role)
					if err != nil {
						return AssignResult{}, nil, fmt.Errorf("PIP %q customMapping: %w", pip.Name, err)
					}
				} else {
					var err error
					meta, err = decodeStrictPermissionMappingForRole(pip.ProductMapping, role)
					if err != nil {
						return AssignResult{}, nil, fmt.Errorf("PIP %q productMapping: %w", pip.Name, err)
					}
					if _, err := decodeStrictPermissionMappingForRole(pip.CustomMapping, ""); err != nil {
						return AssignResult{}, nil, fmt.Errorf("PIP %q customMapping: %w", pip.Name, err)
					}
				}
				roleMetaByPIP[name] = meta
				validatedTarget[name] = true
			}

			if !IsPermissionsPIP(pip) && !seenExplicitNonPerm[name] {
				seenExplicitNonPerm[name] = true
				explicitNonPermTargets = append(explicitNonPermTargets, name)
			}

			if len(errs) == 0 {
				ids := targetPermIDsByPIP[name]
				if len(ids) == 0 || ids[len(ids)-1] != int32(pid) {
					targetPermIDsByPIP[name] = append(ids, int32(pid))
				}
			}
		}
	}

	if len(errs) > 0 {
		slices.SortFunc(errs, func(a, b Error) int {
			if cmp := strings.Compare(a.Element, b.Element); cmp != 0 {
				return cmp
			}
			return strings.Compare(a.Text, b.Text)
		})
		return AssignResult{}, errs, nil
	}
	for name, ids := range targetPermIDsByPIP {
		if len(ids) > 1 {
			slices.Sort(ids)
			targetPermIDsByPIP[name] = slices.Compact(ids)
		}
	}

	// Step 5: order-independent change detection & exact preflight byte delta.
	slices.Sort(explicitNonPermTargets)

	var affected []assignAffectedPIP
	var projectedDeltaBytes int64
	roleMeasLen := measurementStringLen(role)

	fieldKeyOverhead := int64(len(`,"productMapping":`))
	if level == PermissionLevelCustom {
		fieldKeyOverhead = int64(len(`,"customMapping":`))
	}
	const (
		absentMappingObjOverhead = int64(len(`{"subject.roles":{:[]}}`)) // 23
		absentRolesAttrOverhead  = int64(len(`"subject.roles":{:[]}`))   // 21
		absentRoleKeyOverhead    = int64(len(`:[]`))                     // 3
	)
	targetRawOf := func(p *PIP) json.RawMessage {
		if level == PermissionLevelCustom {
			return p.CustomMapping
		}
		return p.ProductMapping
	}
	wrapperOverheadFor := func(targetRaw json.RawMessage, meta mappingRoleMeta) int64 {
		if !meta.present {
			if bytes.Equal(bytes.TrimSpace(targetRaw), []byte("null")) {
				return absentMappingObjOverhead - 4 + roleMeasLen
			}
			return fieldKeyOverhead + absentMappingObjOverhead + roleMeasLen
		}
		if meta.rolePresent {
			return 0
		}
		if !meta.rolesAttrPresent {
			ov := absentRolesAttrOverhead + roleMeasLen
			if meta.outerNonEmpty {
				ov++
			}
			return ov
		}
		ov := absentRoleKeyOverhead + roleMeasLen
		if meta.rolesAttrNonEmpty {
			ov++
		}
		return ov
	}

	// Helper to check permPIP exact set equality against desiredIDs (order-independent).
	permPIPDiffers := func(targetRaw json.RawMessage, meta mappingRoleMeta, desired []int32) (bool, int64) {
		existing := meta.perms
		if len(desired) == 0 {
			if !meta.present || len(existing) == 0 {
				return false, 0
			}
			var oldBytes int64
			for i, s := range existing {
				if i > 0 {
					oldBytes++
				}
				oldBytes += measurementStringLen(s)
			}
			return true, -oldBytes
		}
		if !meta.present {
			var added int64
			for i, pid := range desired {
				if i > 0 {
					added++
				}
				added += permMeasLen[pid]
			}
			return true, added + wrapperOverheadFor(targetRaw, meta)
		}
		seenDesired := make([]bool, len(desired))
		matchedCount := 0
		differs := false
		var oldBytes int64
		for i, s := range existing {
			if i > 0 {
				oldBytes++
			}
			oldBytes += measurementStringLen(s)
			pid, ok := permIDByString[s]
			if !ok {
				differs = true
				continue
			}
			pos, found := slices.BinarySearch(desired, pid)
			if !found {
				differs = true
				continue
			}
			if !seenDesired[pos] {
				seenDesired[pos] = true
				matchedCount++
			}
		}
		if !differs && matchedCount == len(desired) {
			return false, 0
		}
		var newBytes int64
		for i, pid := range desired {
			if i > 0 {
				newBytes++
			}
			newBytes += permMeasLen[pid]
		}
		return true, newBytes - oldBytes + wrapperOverheadFor(targetRaw, meta)
	}

	for _, p := range permPIPs {
		desired := targetPermIDsByPIP[p.Name]
		diff, delta := permPIPDiffers(targetRawOf(p), roleMetaByPIP[p.Name], desired)
		if diff {
			affected = append(affected, assignAffectedPIP{
				name:     p.Name,
				pip:      p,
				isPerm:   true,
				desired:  desired,
				addDelta: delta,
			})
			projectedDeltaBytes += delta
		}
	}

	for _, name := range explicitNonPermTargets {
		p := byName[name]
		desired := targetPermIDsByPIP[name]
		meta := roleMetaByPIP[name]
		existing := meta.perms
		presentMask := make([]bool, len(desired))
		presentCount := 0
		seenExisting := make(map[string]struct{}, len(existing))
		var oldBytes, newBytes int64
		newCount := 0
		for i, s := range existing {
			if i > 0 {
				oldBytes++
			}
			sLen := measurementStringLen(s)
			oldBytes += sLen
			if _, dup := seenExisting[s]; !dup {
				seenExisting[s] = struct{}{}
				if newCount > 0 {
					newBytes++
				}
				newBytes += sLen
				newCount++
			}
			if pid, ok := permIDByString[s]; ok {
				if pos, found := slices.BinarySearch(desired, pid); found && !presentMask[pos] {
					presentMask[pos] = true
					presentCount++
				}
			}
		}
		if meta.present && presentCount == len(desired) {
			continue
		}
		for pos, pid := range desired {
			if !presentMask[pos] {
				if newCount > 0 {
					newBytes++
				}
				newBytes += permMeasLen[pid]
				newCount++
			}
		}
		delta := newBytes - oldBytes + wrapperOverheadFor(targetRawOf(p), meta)
		affected = append(affected, assignAffectedPIP{
			name:     name,
			pip:      p,
			isPerm:   false,
			desired:  desired,
			addDelta: delta,
		})
		projectedDeltaBytes += delta
	}

	baseNewPIPRaw, err := encode(newSubjectPermissionsPIP())
	if err != nil {
		return AssignResult{}, nil, err
	}
	newSubjectPermsBaseLen := int64(len(baseNewPIPRaw)) + fieldKeyOverhead
	if needCreateSubjectPerms {
		desired := targetPermIDsByPIP[subjectPermissionsName]
		var delta int64
		if bareCreate {
			delta = int64(len(baseNewPIPRaw))
		} else {
			delta = newSubjectPermsBaseLen + absentMappingObjOverhead + roleMeasLen
			for i, pid := range desired {
				if i > 0 {
					delta++
				}
				delta += permMeasLen[pid]
			}
		}
		affected = append(affected, assignAffectedPIP{
			name:     subjectPermissionsName,
			pip:      nil,
			isPerm:   true,
			desired:  desired,
			addDelta: delta,
		})
		projectedDeltaBytes += delta
	}

	if len(affected) == 0 && !needCreateSubjectPerms {
		return AssignResult{}, nil, nil
	}

	slices.SortFunc(affected, func(a, b assignAffectedPIP) int {
		return strings.Compare(a.name, b.name)
	})

	// Step 6: compute exact post-assignment tenant v3_pips contribution
	// matching BuildTenantV3PIPs(tenant, ..., tolerant=true) byte-for-byte in
	// O(stored tenant + incoming request) memory.
	affectedByName := make(map[string]*assignAffectedPIP, len(affected))
	for i := range affected {
		affectedByName[affected[i].name] = &affected[i]
	}
	afterV3Bytes, afterV3Count, err := computePostAssignTenantV3PIPsSize(
		tenant, storedPIPs, role, level, permTable, affectedByName, needCreateSubjectPerms, bareCreate, targetPermIDsByPIP[subjectPermissionsName],
	)
	if err != nil {
		return AssignResult{}, nil, err
	}

	buildLightweightAffected := func() []PIP {
		out := make([]PIP, 0, len(affected))
		for _, a := range affected {
			if a.pip != nil {
				out = append(out, *a.pip)
			} else {
				out = append(out, newSubjectPermissionsPIP())
			}
		}
		return out
	}

	// Step 7: preflight abort check BEFORE allocating per-PIP mapping JSON.
	if maxProjectedBytes > 0 && projectedDeltaBytes > maxProjectedBytes {
		return AssignResult{
			Changed:             buildLightweightAffected(),
			CreatedSubjectPerms: needCreateSubjectPerms,
			BudgetExceeded:      true,
			ProjectedDeltaBytes: projectedDeltaBytes,
			AfterTenantV3Bytes:  afterV3Bytes,
			AfterTenantV3Count:  afterV3Count,
		}, nil, nil
	}

	// Step 8: mutate only affected PIPs, tracking cumulative measurement bytes
	// and refining actualDelta from preflight estimates to measured deltas.
	changed := make([]PIP, 0, len(affected))
	var cumulativeMeas int64
	actualDelta := projectedDeltaBytes
	for _, a := range affected {
		var p PIP
		if a.pip != nil {
			p = *a.pip
		} else {
			p = newSubjectPermissionsPIP()
		}
		if a.pip == nil && bareCreate {
			changed = append(changed, p)
			continue
		}

		var targetRaw json.RawMessage
		if level == PermissionLevelCustom {
			targetRaw = p.CustomMapping
		} else {
			targetRaw = p.ProductMapping
		}
		m, present, err := decodeStrictPermissionMapping(targetRaw)
		if err != nil {
			return AssignResult{}, nil, fmt.Errorf("PIP %q %sMapping: %w", p.Name, level, err)
		}
		if !present {
			m = make(map[string]map[string][]string)
		}
		byRole := m[SubjectRolesAttribute]
		if byRole == nil {
			byRole = make(map[string][]string)
			m[SubjectRolesAttribute] = byRole
		}

		if a.isPerm {
			next := make([]string, len(a.desired))
			for i, pid := range a.desired {
				next[i] = permTable[pid]
			}
			byRole[role] = next
		} else {
			existing := byRole[role]
			merged := make([]string, 0, len(existing)+len(a.desired))
			merged = append(merged, existing...)
			for _, pid := range a.desired {
				merged = append(merged, permTable[pid])
			}
			slices.Sort(merged)
			byRole[role] = slices.Compact(merged)
		}

		encodedMap, err := encode(m)
		if err != nil {
			return AssignResult{}, nil, err
		}
		encodedMapMeasLen := measurementLenOfEncodedJSON(encodedMap)
		var stepDelta int64
		if a.pip == nil {
			stepDelta = encodedMapMeasLen + newSubjectPermsBaseLen
		} else {
			trimmedOld := bytes.TrimSpace(targetRaw)
			if len(trimmedOld) == 0 {
				stepDelta = encodedMapMeasLen + fieldKeyOverhead
			} else {
				oldMapLen := measurementLenOfEncodedJSON(trimmedOld)
				stepDelta = encodedMapMeasLen - oldMapLen
			}
		}
		actualDelta += stepDelta - a.addDelta
		cumulativeMeas += encodedMapMeasLen
		if maxProjectedBytes > 0 && cumulativeMeas > maxProjectedBytes {
			return AssignResult{
				Changed:             buildLightweightAffected(),
				CreatedSubjectPerms: needCreateSubjectPerms,
				BudgetExceeded:      true,
				ProjectedDeltaBytes: actualDelta,
				AfterTenantV3Bytes:  afterV3Bytes,
				AfterTenantV3Count:  afterV3Count,
			}, nil, nil
		}
		if level == PermissionLevelCustom {
			p.CustomMapping = encodedMap
		} else {
			p.ProductMapping = encodedMap
		}
		changed = append(changed, p)
	}

	return AssignResult{
		Changed:             changed,
		CreatedSubjectPerms: needCreateSubjectPerms,
		AfterTenantV3Bytes:  afterV3Bytes,
		AfterTenantV3Count:  afterV3Count,
	}, nil, nil
}

func newSubjectPermissionsPIP() PIP {
	pipType := pipTypeMapping
	returnType := pipReturnUUID
	return PIP{
		Name:      subjectPermissionsName,
		PipType:   &pipType,
		Type:      &returnType,
		Cacheable: json.RawMessage("true"),
	}
}

type assignAffectedPIP struct {
	name     string
	pip      *PIP // nil when newly created subject.permissions
	isPerm   bool
	desired  []int32
	addDelta int64
}

func computePostAssignTenantV3PIPsSize(
	tenant string,
	storedPIPs []PIP,
	role, level string,
	permTable []string,
	affectedByName map[string]*assignAffectedPIP,
	needCreateSubjectPerms bool,
	bareCreate bool,
	createdDesired []int32,
) (int64, int64, error) {
	tenantJSON, err := encode(tenant)
	if err != nil {
		return 0, 0, err
	}

	var totalBytes, totalCount int64
	mappingCount := 0
	var soleMappingPIP *PIP
	for i := range storedPIPs {
		if effectiveV3PIPType(&storedPIPs[i]) == pipTypeMapping {
			mappingCount++
			soleMappingPIP = &storedPIPs[i]
		}
	}
	if needCreateSubjectPerms {
		mappingCount++
	}
	isLoneSubjectPerms := mappingCount == 1 && (needCreateSubjectPerms || (soleMappingPIP != nil && soleMappingPIP.Name == subjectPermissionsName))

	product := map[string]map[string]map[string]struct{}{}
	custom := map[string]map[string]map[string]struct{}{}
	hasValid := false
	hasProduct := false
	hasCustom := false
	mergedDesiredPID := make([]bool, len(permTable))
	mergedDesired := map[string]struct{}{}
	touchedTargetRole := false

	applyAffectedTarget := func(
		dst map[string]map[string]map[string]struct{},
		hasFlag *bool,
		raw json.RawMessage,
		isPerm bool,
		desired []int32,
	) {
		*hasFlag = true
		mergePermissionMapStreaming(dst, raw, role, isPerm)
		touchedTargetRole = true
		for _, pid := range desired {
			if !mergedDesiredPID[pid] {
				mergedDesiredPID[pid] = true
				mergedDesired[permTable[pid]] = struct{}{}
			}
		}
	}

	for i := range storedPIPs {
		p := storedPIPs[i]
		if effectiveV3PIPType(&p) != pipTypeMapping {
			p.Unknown = withTenantID(p.Unknown, tenantJSON)
			raw, err := encode(p)
			if err != nil {
				return 0, 0, err
			}
			totalBytes += int64(len(raw))
			totalCount++
			continue
		}

		aff, isAffected := affectedByName[p.Name]
		if isLoneSubjectPerms {
			if !isAffected {
				if m, ok := parsePermissionMapping(p.ProductMapping); ok {
					hasProduct = true
					mergePermissionMap(product, m)
				}
				if m, ok := parsePermissionMapping(p.CustomMapping); ok {
					hasCustom = true
					mergePermissionMap(custom, m)
				}
				continue
			}
			if level == PermissionLevelCustom {
				if m, ok := parsePermissionMapping(p.ProductMapping); ok {
					hasProduct = true
					mergePermissionMap(product, m)
				}
				applyAffectedTarget(custom, &hasCustom, p.CustomMapping, aff.isPerm, aff.desired)
			} else {
				applyAffectedTarget(product, &hasProduct, p.ProductMapping, aff.isPerm, aff.desired)
				if m, ok := parsePermissionMapping(p.CustomMapping); ok {
					hasCustom = true
					mergePermissionMap(custom, m)
				}
			}
			continue
		}

		// Multi-declaration / suffixed MAPPING path: match MergeMappingPIPs by
		// discarding the entire declaration whenever either mapping field is
		// non-absent/non-null and malformed.
		if !isAffected {
			pAbsent := isAbsentOrNullJSON(p.ProductMapping)
			cAbsent := isAbsentOrNullJSON(p.CustomMapping)
			var pm map[string]map[string]map[string]struct{}
			pOK := pAbsent
			if !pAbsent {
				pm, pOK = parsePermissionMapping(p.ProductMapping)
			}
			var cm map[string]map[string]map[string]struct{}
			cOK := cAbsent
			if !cAbsent {
				cm, cOK = parsePermissionMapping(p.CustomMapping)
			}
			if !pOK || !cOK {
				continue
			}
			hasValid = true
			mergePermissionMap(product, pm)
			if !cAbsent {
				hasCustom = true
				mergePermissionMap(custom, cm)
			}
			continue
		}

		if level == PermissionLevelCustom {
			pAbsent := isAbsentOrNullJSON(p.ProductMapping)
			var pm map[string]map[string]map[string]struct{}
			pOK := pAbsent
			if !pAbsent {
				pm, pOK = parsePermissionMapping(p.ProductMapping)
			}
			if !pOK {
				continue
			}
			hasValid = true
			mergePermissionMap(product, pm)
			applyAffectedTarget(custom, &hasCustom, p.CustomMapping, aff.isPerm, aff.desired)
		} else {
			cAbsent := isAbsentOrNullJSON(p.CustomMapping)
			var cm map[string]map[string]map[string]struct{}
			cOK := cAbsent
			if !cAbsent {
				cm, cOK = parsePermissionMapping(p.CustomMapping)
			}
			if !cOK {
				continue
			}
			hasValid = true
			applyAffectedTarget(product, &hasProduct, p.ProductMapping, aff.isPerm, aff.desired)
			if !cAbsent {
				hasCustom = true
				mergePermissionMap(custom, cm)
			}
		}
	}

	if needCreateSubjectPerms {
		hasValid = true
		if !bareCreate {
			if level == PermissionLevelCustom {
				applyAffectedTarget(custom, &hasCustom, nil, true, createdDesired)
			} else {
				applyAffectedTarget(product, &hasProduct, nil, true, createdDesired)
			}
		}
	}

	if touchedTargetRole {
		targetDst := product
		if level == PermissionLevelCustom {
			targetDst = custom
		}
		byRole := targetDst[SubjectRolesAttribute]
		if byRole == nil {
			byRole = map[string]map[string]struct{}{}
			targetDst[SubjectRolesAttribute] = byRole
		}
		roleSet := byRole[role]
		if roleSet == nil {
			roleSet = map[string]struct{}{}
			byRole[role] = roleSet
		}
		for perm := range mergedDesired {
			roleSet[perm] = struct{}{}
		}
	}

	if isLoneSubjectPerms {
		projected := newSubjectPermissionsPIP()
		if soleMappingPIP != nil {
			if raw := bytes.TrimSpace(soleMappingPIP.Cacheable); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
				projected.Cacheable = slices.Clone(raw)
			}
			if soleMappingPIP.Domain != nil && *soleMappingPIP.Domain != "" {
				d := *soleMappingPIP.Domain
				projected.Domain = &d
			}
		}
		if hasProduct {
			raw, err := encode(sortPermissionMap(product))
			if err != nil {
				return 0, 0, err
			}
			projected.ProductMapping = raw
		}
		if hasCustom {
			raw, err := encode(sortPermissionMap(custom))
			if err != nil {
				return 0, 0, err
			}
			projected.CustomMapping = raw
		}
		projected.Unknown = withTenantID(nil, tenantJSON)
		raw, err := encode(projected)
		if err != nil {
			return 0, 0, err
		}
		totalBytes += int64(len(raw))
		totalCount++
	} else if hasValid {
		merged := newSubjectPermissionsPIP()
		rawProduct, err := encode(sortPermissionMap(product))
		if err != nil {
			return 0, 0, err
		}
		merged.ProductMapping = rawProduct
		if hasCustom {
			raw, err := encode(sortPermissionMap(custom))
			if err != nil {
				return 0, 0, err
			}
			merged.CustomMapping = raw
		}
		merged.Unknown = withTenantID(nil, tenantJSON)
		raw, err := encode(merged)
		if err != nil {
			return 0, 0, err
		}
		totalBytes += int64(len(raw))
		totalCount++
	}

	return totalBytes, totalCount, nil
}

// mergePermissionMapStreaming merges a strictly validated permission mapping
// JSON object directly into dst without allocating intermediate per-PIP maps,
// skipping (SubjectRolesAttribute, skipRole) when skipTargetRole is true.
func mergePermissionMapStreaming(
	dst map[string]map[string]map[string]struct{},
	raw json.RawMessage,
	skipRole string,
	skipTargetRole bool,
) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return
		}
		attr, ok := keyTok.(string)
		if !ok {
			return
		}
		innerTok, err := dec.Token()
		if err != nil || innerTok != json.Delim('{') {
			return
		}
		inner := dst[attr]
		if inner == nil {
			inner = map[string]map[string]struct{}{}
			dst[attr] = inner
		}
		isRolesAttr := attr == SubjectRolesAttribute
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return
			}
			val, ok := valTok.(string)
			if !ok {
				return
			}
			arrTok, err := dec.Token()
			if err != nil || arrTok != json.Delim('[') {
				return
			}
			skip := skipTargetRole && isRolesAttr && len(val) == len(skipRole) && val == skipRole
			var permSet map[string]struct{}
			if !skip {
				permSet = inner[val]
				if permSet == nil {
					permSet = map[string]struct{}{}
					inner[val] = permSet
				}
			}
			for dec.More() {
				itemTok, err := dec.Token()
				if err != nil {
					return
				}
				if !skip {
					if perm, ok := itemTok.(string); ok {
						permSet[perm] = struct{}{}
					}
				}
			}
			if endArr, err := dec.Token(); err != nil || endArr != json.Delim(']') {
				return
			}
		}
		if endInner, err := dec.Token(); err != nil || endInner != json.Delim('}') {
			return
		}
	}
}
