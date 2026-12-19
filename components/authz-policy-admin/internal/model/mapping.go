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

// MergeMappingPIPs merges all MAPPING PIP declarations of one tenant into a
// single subject.permissions declaration for the v3 pips export. Non-MAPPING
// declarations keep their order; the merged declaration, when produced, is
// inserted in byte order of its name and carries pipType MAPPING, type UUID,
// cacheable true, no domain, and the merged productMapping and customMapping.
// MAPPING declarations with neither a non-empty productMapping nor a
// customMapping produce no entry.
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

	product := map[string]map[string]map[string]struct{}{}
	custom := map[string]map[string]map[string]struct{}{}
	hasProduct := false
	hasCustom := false

	for _, p := range mapping {
		if m, ok := parsePermissionMapping(p.ProductMapping); ok && len(m) > 0 {
			hasProduct = true
			mergePermissionMap(product, m)
		}
		if m, ok := parsePermissionMapping(p.CustomMapping); ok {
			hasCustom = true
			mergePermissionMap(custom, m)
		}
	}

	if !hasProduct && !hasCustom {
		if nonMapping == nil {
			return []PIP{}
		}
		return nonMapping
	}

	pipType := pipTypeMapping
	returnType := pipReturnUUID
	merged := PIP{
		Name:      subjectPermissionsName,
		PipType:   &pipType,
		Type:      &returnType,
		Cacheable: json.RawMessage("true"),
	}
	if hasProduct {
		raw, _ := encode(sortPermissionMap(product))
		merged.ProductMapping = raw
	}
	if hasCustom {
		raw, _ := encode(sortPermissionMap(custom))
		merged.CustomMapping = raw
	}

	out := make([]PIP, 0, len(nonMapping)+1)
	inserted := false
	for _, p := range nonMapping {
		if !inserted && strings.Compare(merged.Name, p.Name) < 0 {
			out = append(out, merged)
			inserted = true
		}
		out = append(out, p)
	}
	if !inserted {
		out = append(out, merged)
	}
	return out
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
