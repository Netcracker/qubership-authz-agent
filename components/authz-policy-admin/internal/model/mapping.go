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
	"encoding/json"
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

	product := map[string]map[string][]string{}
	custom := map[string]map[string][]string{}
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

func parsePermissionMapping(raw json.RawMessage) (map[string]map[string][]string, bool) {
	var decoded map[string]map[string][]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded == nil {
		return nil, false
	}
	out := make(map[string]map[string][]string, len(decoded))
	for attr, byVal := range decoded {
		if byVal == nil {
			return nil, false
		}
		inner := make(map[string][]string, len(byVal))
		for val, items := range byVal {
			if items == nil {
				return nil, false
			}
			perms := make([]string, len(items))
			for i, item := range items {
				if isNull(item) || json.Unmarshal(item, &perms[i]) != nil {
					return nil, false
				}
			}
			inner[val] = perms
		}
		out[attr] = inner
	}
	return out, true
}

func mergePermissionMap(dst, src map[string]map[string][]string) {
	for attr, byVal := range src {
		if dst[attr] == nil {
			dst[attr] = map[string][]string{}
		}
		for val, perms := range byVal {
			if dst[attr][val] == nil {
				dst[attr][val] = []string{}
			}
			dst[attr][val] = append(dst[attr][val], perms...)
		}
	}
}

func sortPermissionMap(m map[string]map[string][]string) map[string]map[string][]string {
	for _, byVal := range m {
		for val, perms := range byVal {
			slices.Sort(perms)
			byVal[val] = slices.Compact(perms)
		}
	}
	return m
}
