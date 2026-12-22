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
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"authz-agent/components/authz-policy-admin/internal/roleform"
)

// MaxExprCharsForSizing is the 65536-rune expression threshold above which
// [ExportPolicySetV3Bytes] skips roleform.ToRoleForm rewriting for
// already-refused candidate writes and [Build] switches from
// roleform.ToStored to its linear stored-role builder. Stored documents and
// snapshot builds always run full rewriting. The value aligns with
// validate.DefaultLimits.MaxExprChars so accepted expressions never cross it.
const MaxExprCharsForSizing = 64 << 10

// ApplyStoredPolicySetMetadata applies the authoritative SQL root metadata
// columns (id, status, type, domain) to out so stale or omitted JSON fields
// cannot disagree with SQL state. A JSON policySetId that matches id
// case-insensitively keeps its stored case so no-op reads do not rewrite
// uppercase migrated UUIDs.
func ApplyStoredPolicySetMetadata(out *PolicySet, id, status, typ, domain string, hasDomain bool) {
	if id != "" && (out.PolicySetID == "" || !strings.EqualFold(out.PolicySetID, id)) {
		out.PolicySetID = id
	}
	if status != "" {
		out.Status = status
	}
	if typ != "" {
		out.Type = typ
	}
	if hasDomain {
		out.Domain = domain
	} else {
		out.Domain = ""
	}
}

// CanonicalPolicySetWithMetadata canonicalizes raw, a stored policy-set JSON
// object, and aligns its top-level policySetId, status, type, and domain
// members with the authoritative SQL columns without losing unknown keys or
// exact numeric formatting.
//
// A JSON policySetId string matching id case-insensitively keeps its stored
// case. When hasDomain is false, an absent "domain" key stays absent and an
// existing "" stays ""; only a present non-empty or non-string "domain" is
// overwritten to "".
func CanonicalPolicySetWithMetadata(raw []byte, id, status, typ, domain string, hasDomain bool) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		if bytes.Equal(trimmed, []byte("null")) {
			return nil, errors.New("stored policy set document is null")
		}
		return nil, errors.New("stored policy set document is not a JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("stored policy set document is null")
	}
	if id != "" {
		keepCase := false
		if existing, ok := obj["policySetId"]; ok {
			var curID string
			if json.Unmarshal(existing, &curID) == nil && strings.EqualFold(curID, id) {
				keepCase = true
			}
		}
		if !keepCase {
			idJSON, err := encode(id)
			if err != nil {
				return nil, err
			}
			obj["policySetId"] = idJSON
		}
	}
	if status != "" {
		stJSON, err := encode(status)
		if err != nil {
			return nil, err
		}
		obj["status"] = stJSON
	}
	if typ != "" {
		typJSON, err := encode(typ)
		if err != nil {
			return nil, err
		}
		obj["type"] = typJSON
	}
	if hasDomain {
		domJSON, err := encode(domain)
		if err != nil {
			return nil, err
		}
		obj["domain"] = domJSON
	} else if existing, ok := obj["domain"]; ok {
		var curDom *string
		if json.Unmarshal(existing, &curDom) != nil || curDom == nil || *curDom != "" {
			obj["domain"] = []byte(`""`)
		}
	}
	return canonicalObjectMap(obj)
}

// TenantJSON returns tenant encoded as a JSON string without HTML escaping,
// matching the tenantId value written into v3 exports.
func TenantJSON(tenant string) (json.RawMessage, error) {
	return encode(tenant)
}

// ExportPolicySetV4Bytes encodes one canonical stored policy set document in
// the v4 response shape: tenantId stamped on every set, policy, and rule, and
// non-nil policySets arrays, with every target and condition preserved as
// stored (ADR-0110 R4).
func ExportPolicySetV4Bytes(canonDoc []byte, tenantJSON json.RawMessage) ([]byte, error) {
	var ps PolicySet
	if err := json.Unmarshal(canonDoc, &ps); err != nil {
		return nil, err
	}
	StampTenantV4(&ps, tenantJSON)
	return encode(ps)
}

// StampTenantV4 stamps tenantJSON onto set and every nested policy set,
// policy, and rule and replaces any nil policySets slice with an empty slice,
// leaving stored target and condition expressions unchanged.
func StampTenantV4(set *PolicySet, tenantJSON json.RawMessage) {
	set.Unknown = withTenantID(set.Unknown, tenantJSON)
	for i := range set.Policies {
		p := &set.Policies[i]
		p.Unknown = withTenantID(p.Unknown, tenantJSON)
		for j := range p.Rules {
			r := &p.Rules[j]
			r.Unknown = withTenantID(r.Unknown, tenantJSON)
		}
	}
	if set.PolicySets == nil {
		set.PolicySets = []PolicySet{}
	}
	for i := range set.PolicySets {
		StampTenantV4(&set.PolicySets[i], tenantJSON)
	}
}

// ExportPolicySetV3Bytes encodes one canonical stored policy set document in
// the v3 response shape (role form, tenantId on every set, policy, and rule,
// and non-nil policySets array). When skipOversizedRewrite is true (used only
// for already-refused candidate writes), expressions longer than
// [MaxExprCharsForSizing] runes skip [roleform.ToRoleForm].
func ExportPolicySetV3Bytes(canonDoc []byte, tenantJSON json.RawMessage, skipOversizedRewrite bool) ([]byte, error) {
	var ps PolicySet
	if err := json.Unmarshal(canonDoc, &ps); err != nil {
		return nil, err
	}
	exportSetV3(&ps, tenantJSON, skipOversizedRewrite)
	return encode(ps)
}

func roleFormV3(expr *string, skipOversized bool) *string {
	if expr == nil {
		return nil
	}
	if skipOversized && utf8.RuneCountInString(*expr) > MaxExprCharsForSizing {
		s := *expr
		return &s
	}
	served := roleform.ToRoleForm(*expr)
	return &served
}

func exportSetV3(set *PolicySet, id json.RawMessage, skipOversized bool) {
	set.Target = roleFormV3(set.Target, skipOversized)
	set.Unknown = withTenantID(set.Unknown, id)
	for i := range set.Policies {
		p := &set.Policies[i]
		p.Target = roleFormV3(p.Target, skipOversized)
		p.Unknown = withTenantID(p.Unknown, id)
		for j := range p.Rules {
			r := &p.Rules[j]
			r.Target = roleFormV3(r.Target, skipOversized)
			r.Condition = roleFormV3(r.Condition, skipOversized)
			r.Unknown = withTenantID(r.Unknown, id)
		}
	}
	if set.PolicySets == nil {
		set.PolicySets = []PolicySet{}
	}
	for i := range set.PolicySets {
		exportSetV3(&set.PolicySets[i], id, skipOversized)
	}
}

func canonicalObjectMap(obj map[string]json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range slices.Sorted(maps.Keys(obj)) {
		if i > 0 {
			buf.WriteByte(',')
		}
		keyJSON, err := encode(k)
		if err != nil {
			return nil, err
		}
		valCanon, err := Canonical(obj[k])
		if err != nil {
			return nil, err
		}
		buf.Write(keyJSON)
		buf.WriteByte(':')
		buf.Write(valCanon)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}
