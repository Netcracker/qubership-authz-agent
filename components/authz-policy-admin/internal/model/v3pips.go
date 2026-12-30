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
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// TenantPIPInput is one stored PIP row of a single tenant fed into
// [BuildTenantV3PIPs].
type TenantPIPInput struct {
	Name      string
	Domain    string
	HasDomain bool
	Raw       []byte
}

// CanonicalPIPWithIdentity canonicalizes raw, a stored PIP JSON object, aligns
// its top-level "name" member to name (when non-empty), and aligns its
// top-level "domain" member to domain (when hasDomain is true) or deletes it
// otherwise, without decoding into [PIP] struct fields or materializing nested
// []any slices.
func CanonicalPIPWithIdentity(raw []byte, name, domain string, hasDomain bool) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		if bytes.Equal(trimmed, []byte("null")) {
			return nil, errors.New("stored PIP document is null")
		}
		return nil, errors.New("stored PIP document is not a JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("stored PIP document is null")
	}
	if name != "" {
		nameJSON, err := encode(name)
		if err != nil {
			return nil, err
		}
		obj["name"] = nameJSON
	}
	if hasDomain {
		domJSON, err := encode(domain)
		if err != nil {
			return nil, err
		}
		obj["domain"] = domJSON
	} else {
		delete(obj, "domain")
	}
	return canonicalObjectMap(obj)
}

// CanonicalPIPWithName canonicalizes raw, a stored PIP JSON object, and aligns
// only its top-level "name" member to name (when non-empty), leaving "domain"
// and every other member intact.
func CanonicalPIPWithName(raw []byte, name string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		if bytes.Equal(trimmed, []byte("null")) {
			return nil, errors.New("stored PIP document is null")
		}
		return nil, errors.New("stored PIP document is not a JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("stored PIP document is null")
	}
	if name != "" {
		nameJSON, err := encode(name)
		if err != nil {
			return nil, err
		}
		obj["name"] = nameJSON
	}
	return canonicalObjectMap(obj)
}

// BuildTenantV3PIPs produces the v3 encoded PIP items (each carrying tenantId)
// and aligned canonical documents for one tenant, sorted by name with MAPPING
// PIPs merged via [MergeMappingPIPs]. When tolerant is true, rows whose JSON
// cannot decode into [PIP] are skipped rather than returning an error.
func BuildTenantV3PIPs(tenant string, rows []TenantPIPInput, tolerant bool) (items [][]byte, canonicals [][]byte, err error) {
	return BuildTenantV3PIPsContext(context.Background(), tenant, rows, tolerant)
}

// BuildTenantV3PIPsContext behaves like [BuildTenantV3PIPs], stopping with
// ctx.Err() when ctx ends while processing rows.
func BuildTenantV3PIPsContext(ctx context.Context, tenant string, rows []TenantPIPInput, tolerant bool) (items [][]byte, canonicals [][]byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	tenantJSON, err := encode(tenant)
	if err != nil {
		return nil, nil, err
	}
	sorted := slices.Clone(rows)
	slices.SortFunc(sorted, func(a, b TenantPIPInput) int {
		return strings.Compare(a.Name, b.Name)
	})

	type nonMappingRow struct {
		pip   PIP
		canon []byte
	}
	var nonMapping []nonMappingRow
	var mapping []PIP

	for _, r := range sorted {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var check PIP
		if err := json.Unmarshal(r.Raw, &check); err != nil {
			if tolerant {
				continue
			}
			return nil, nil, err
		}
		canonDoc, err := CanonicalPIPWithIdentity(r.Raw, r.Name, r.Domain, r.HasDomain)
		if err != nil {
			if tolerant {
				continue
			}
			return nil, nil, err
		}
		var pip PIP
		if err := json.Unmarshal(canonDoc, &pip); err != nil {
			if tolerant {
				continue
			}
			return nil, nil, err
		}
		if effectiveV3PIPType(&pip) == pipTypeMapping {
			mapping = append(mapping, pip)
		} else {
			nonMapping = append(nonMapping, nonMappingRow{pip: pip, canon: canonDoc})
		}
	}

	mergedSlice, err := MergeMappingPIPsContext(ctx, mapping)
	if err != nil {
		return nil, nil, err
	}
	var hasMerged bool
	var mergedPIP PIP
	var mergedCanon []byte
	if len(mergedSlice) == 1 {
		hasMerged = true
		mergedPIP = mergedSlice[0]
		rawMerged, err := encode(mergedPIP)
		if err != nil {
			return nil, nil, err
		}
		mergedCanon, err = Canonical(rawMerged)
		if err != nil {
			return nil, nil, err
		}
	}

	capHint := len(nonMapping)
	if hasMerged {
		capHint++
	}
	items = make([][]byte, 0, capHint)
	canonicals = make([][]byte, 0, capHint)
	insertedMerged := !hasMerged

	emitMerged := func() error {
		canonicals = append(canonicals, mergedCanon)
		raw, err := EncodeV3PIPWithTenant(mergedPIP, tenantJSON)
		if err != nil {
			return err
		}
		items = append(items, raw)
		return nil
	}

	for _, nm := range nonMapping {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if !insertedMerged && strings.Compare(mergedPIP.Name, nm.pip.Name) < 0 {
			if err := emitMerged(); err != nil {
				return nil, nil, err
			}
			insertedMerged = true
		}
		canonicals = append(canonicals, nm.canon)
		raw, err := EncodeV3PIPWithTenant(nm.pip, tenantJSON)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, raw)
	}
	if !insertedMerged {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if err := emitMerged(); err != nil {
			return nil, nil, err
		}
	}
	return items, canonicals, nil
}

// EncodeV3PIPWithTenant encodes one v3 PIP item with tenantJSON stamped as
// "tenantId", matching the exact per-item encoding of [BuildTenantV3PIPs].
func EncodeV3PIPWithTenant(p PIP, tenantJSON json.RawMessage) ([]byte, error) {
	p.Unknown = withTenantID(p.Unknown, tenantJSON)
	return encode(p)
}

func effectiveV3PIPType(p *PIP) string {
	if p.PipType == nil {
		return "GENERAL"
	}
	return *p.PipType
}

func withTenantID(unknown map[string]json.RawMessage, id json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(unknown)+1)
	for k, v := range unknown {
		out[k] = v
	}
	out[tenantKey] = id
	return out
}
