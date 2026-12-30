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
	"io"
	"maps"
	"slices"
	"strings"
)

const subjectPermissionsName = "subject.permissions"

// MergeMappingPIPs projects all MAPPING PIP declarations of one tenant into at
// most one subject.permissions declaration for the v3 pips export (ADR-0110
// R1). Non-MAPPING declarations keep their order; the projected declaration,
// when produced, is inserted in byte order of its name.
//
// When the tenant has a single MAPPING declaration named subject.permissions,
// it preserves its domain (when set), cacheable (defaulting to true when
// absent or null), and whichever of productMapping and customMapping it
// carries (preserving empty {} maps and emitting the entry even when both are
// absent).
//
// When the tenant has multiple MAPPING declarations or a single suffixed
// MAPPING declaration, they are merged into one subject.permissions with
// cacheable true, no domain, productMapping (as {} when no merged declaration
// has a non-empty productMapping), and customMapping (when any merged
// declaration has a non-null customMapping). Any declaration with malformed
// mapping JSON is ignored; when at least one valid MAPPING declaration remains,
// the merged subject.permissions entry is emitted even when both maps are empty
// or absent.
func MergeMappingPIPs(pips []PIP) []PIP {
	var nonMapping []PIP
	var mapping []PIP
	for _, p := range pips {
		if p.PipType != nil && *p.PipType == pipTypeMapping {
			mapping = append(mapping, p)
		} else {
			nonMapping = append(nonMapping, p)
		}
	}

	if len(mapping) == 0 {
		if nonMapping == nil {
			return []PIP{}
		}
		return nonMapping
	}

	pipType := pipTypeMapping
	returnType := pipReturnUUID
	var projected PIP

	if len(mapping) == 1 && mapping[0].Name == subjectPermissionsName {
		src := mapping[0]
		cacheable := json.RawMessage("true")
		if raw := bytes.TrimSpace(src.Cacheable); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
			cacheable = slices.Clone(raw)
		}
		var dom *string
		if src.Domain != nil && *src.Domain != "" {
			d := *src.Domain
			dom = &d
		}
		projected = PIP{
			Name:      subjectPermissionsName,
			PipType:   &pipType,
			Type:      &returnType,
			Domain:    dom,
			Cacheable: cacheable,
		}
		if m, ok := parsePermissionMapping(src.ProductMapping); ok {
			raw, _ := encode(sortPermissionMap(m))
			projected.ProductMapping = raw
		}
		if m, ok := parsePermissionMapping(src.CustomMapping); ok {
			raw, _ := encode(sortPermissionMap(m))
			projected.CustomMapping = raw
		}
	} else {
		product := map[string]map[string]map[string]struct{}{}
		custom := map[string]map[string]map[string]struct{}{}
		hasValid := false
		hasCustom := false

		for _, p := range mapping {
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
		}

		if !hasValid {
			if nonMapping == nil {
				return []PIP{}
			}
			return nonMapping
		}

		productRaw, _ := encode(sortPermissionMap(product))
		projected = PIP{
			Name:           subjectPermissionsName,
			PipType:        &pipType,
			Type:           &returnType,
			ProductMapping: productRaw,
			Cacheable:      json.RawMessage("true"),
		}
		if hasCustom {
			raw, _ := encode(sortPermissionMap(custom))
			projected.CustomMapping = raw
		}
	}

	out := make([]PIP, 0, len(nonMapping)+1)
	inserted := false
	for _, p := range nonMapping {
		if !inserted && strings.Compare(projected.Name, p.Name) < 0 {
			out = append(out, projected)
			inserted = true
		}
		out = append(out, p)
	}
	if !inserted {
		out = append(out, projected)
	}
	return out
}

func isAbsentOrNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func parsePermissionMapping(raw json.RawMessage) (map[string]map[string]map[string]struct{}, bool) {
	if len(raw) == 0 || !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := map[string]map[string]map[string]struct{}{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		attr, ok := keyTok.(string)
		if !ok {
			return nil, false
		}
		innerTok, err := dec.Token()
		if err != nil || innerTok != json.Delim('{') {
			return nil, false
		}
		inner := map[string]map[string]struct{}{}
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			val, ok := valTok.(string)
			if !ok {
				return nil, false
			}
			arrTok, err := dec.Token()
			if err != nil || arrTok != json.Delim('[') {
				return nil, false
			}
			perms := map[string]struct{}{}
			for dec.More() {
				itemTok, err := dec.Token()
				if err != nil {
					return nil, false
				}
				perm, ok := itemTok.(string)
				if !ok {
					return nil, false
				}
				perms[perm] = struct{}{}
			}
			if endArr, err := dec.Token(); err != nil || endArr != json.Delim(']') {
				return nil, false
			}
			inner[val] = perms
		}
		if endInner, err := dec.Token(); err != nil || endInner != json.Delim('}') {
			return nil, false
		}
		out[attr] = inner
	}
	if endOuter, err := dec.Token(); err != nil || endOuter != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return out, true
}

func mergePermissionMap(dst, src map[string]map[string]map[string]struct{}) {
	for attr, byVal := range src {
		target := dst[attr]
		if target == nil {
			target = make(map[string]map[string]struct{}, len(byVal))
			dst[attr] = target
		}
		for val, perms := range byVal {
			destSet := target[val]
			if destSet == nil {
				destSet = make(map[string]struct{}, len(perms))
				target[val] = destSet
			}
			maps.Copy(destSet, perms)
		}
	}
}

func sortPermissionMap(m map[string]map[string]map[string]struct{}) map[string]map[string][]string {
	out := make(map[string]map[string][]string, len(m))
	for attr, byVal := range m {
		inner := make(map[string][]string, len(byVal))
		for val, permSet := range byVal {
			perms := make([]string, 0, len(permSet))
			for p := range permSet {
				perms = append(perms, p)
			}
			slices.Sort(perms)
			inner[val] = perms
		}
		out[attr] = inner
	}
	return out
}
