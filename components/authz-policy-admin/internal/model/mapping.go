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
	"io"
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
	out, _ := MergeMappingPIPsContext(context.Background(), pips)
	return out
}

// MergeMappingPIPsContext behaves like [MergeMappingPIPs], stopping with
// ctx.Err() when ctx ends while classifying, parsing, merging, sorting, or
// assembling the declarations.
func MergeMappingPIPsContext(ctx context.Context, pips []PIP) ([]PIP, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var nonMapping []PIP
	var mapping []PIP
	for _, p := range pips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p.PipType != nil && *p.PipType == pipTypeMapping {
			mapping = append(mapping, p)
		} else {
			nonMapping = append(nonMapping, p)
		}
	}

	if len(mapping) == 0 {
		if nonMapping == nil {
			return []PIP{}, nil
		}
		return nonMapping, nil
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
		m, ok, err := parsePermissionMappingContext(ctx, src.ProductMapping)
		if err != nil {
			return nil, err
		}
		if ok {
			sorted, err := sortPermissionMapContext(ctx, m)
			if err != nil {
				return nil, err
			}
			raw, _ := encode(sorted)
			projected.ProductMapping = raw
		}
		m, ok, err = parsePermissionMappingContext(ctx, src.CustomMapping)
		if err != nil {
			return nil, err
		}
		if ok {
			sorted, err := sortPermissionMapContext(ctx, m)
			if err != nil {
				return nil, err
			}
			raw, _ := encode(sorted)
			projected.CustomMapping = raw
		}
	} else {
		product := map[string]map[string]map[string]struct{}{}
		custom := map[string]map[string]map[string]struct{}{}
		hasValid := false
		hasCustom := false

		for _, p := range mapping {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			pAbsent := isAbsentOrNullJSON(p.ProductMapping)
			cAbsent := isAbsentOrNullJSON(p.CustomMapping)
			var pm map[string]map[string]map[string]struct{}
			pOK := pAbsent
			if !pAbsent {
				var err error
				pm, pOK, err = parsePermissionMappingContext(ctx, p.ProductMapping)
				if err != nil {
					return nil, err
				}
			}
			var cm map[string]map[string]map[string]struct{}
			cOK := cAbsent
			if !cAbsent {
				var err error
				cm, cOK, err = parsePermissionMappingContext(ctx, p.CustomMapping)
				if err != nil {
					return nil, err
				}
			}
			if !pOK || !cOK {
				continue
			}
			hasValid = true
			if err := mergePermissionMapContext(ctx, product, pm); err != nil {
				return nil, err
			}
			if !cAbsent {
				hasCustom = true
				if err := mergePermissionMapContext(ctx, custom, cm); err != nil {
					return nil, err
				}
			}
		}

		if !hasValid {
			if nonMapping == nil {
				return []PIP{}, nil
			}
			return nonMapping, nil
		}

		sortedProduct, err := sortPermissionMapContext(ctx, product)
		if err != nil {
			return nil, err
		}
		productRaw, _ := encode(sortedProduct)
		projected = PIP{
			Name:           subjectPermissionsName,
			PipType:        &pipType,
			Type:           &returnType,
			ProductMapping: productRaw,
			Cacheable:      json.RawMessage("true"),
		}
		if hasCustom {
			sortedCustom, err := sortPermissionMapContext(ctx, custom)
			if err != nil {
				return nil, err
			}
			raw, _ := encode(sortedCustom)
			projected.CustomMapping = raw
		}
	}

	out := make([]PIP, 0, len(nonMapping)+1)
	inserted := false
	for _, p := range nonMapping {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !inserted && strings.Compare(projected.Name, p.Name) < 0 {
			out = append(out, projected)
			inserted = true
		}
		out = append(out, p)
	}
	if !inserted {
		out = append(out, projected)
	}
	return out, nil
}

func isAbsentOrNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func parsePermissionMapping(raw json.RawMessage) (map[string]map[string]map[string]struct{}, bool) {
	m, ok, _ := parsePermissionMappingContext(context.Background(), raw)
	return m, ok
}

func parsePermissionMappingContext(ctx context.Context, raw json.RawMessage) (map[string]map[string]map[string]struct{}, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if len(raw) == 0 || !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
		return nil, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false, nil
	}
	out := map[string]map[string]map[string]struct{}{}
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false, nil
		}
		attr, ok := keyTok.(string)
		if !ok {
			return nil, false, nil
		}
		innerTok, err := dec.Token()
		if err != nil || innerTok != json.Delim('{') {
			return nil, false, nil
		}
		inner := map[string]map[string]struct{}{}
		for dec.More() {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			valTok, err := dec.Token()
			if err != nil {
				return nil, false, nil
			}
			val, ok := valTok.(string)
			if !ok {
				return nil, false, nil
			}
			arrTok, err := dec.Token()
			if err != nil || arrTok != json.Delim('[') {
				return nil, false, nil
			}
			perms := map[string]struct{}{}
			for dec.More() {
				if err := ctx.Err(); err != nil {
					return nil, false, err
				}
				itemTok, err := dec.Token()
				if err != nil {
					return nil, false, nil
				}
				perm, ok := itemTok.(string)
				if !ok {
					return nil, false, nil
				}
				perms[perm] = struct{}{}
			}
			if endArr, err := dec.Token(); err != nil || endArr != json.Delim(']') {
				return nil, false, nil
			}
			inner[val] = perms
		}
		if endInner, err := dec.Token(); err != nil || endInner != json.Delim('}') {
			return nil, false, nil
		}
		out[attr] = inner
	}
	if endOuter, err := dec.Token(); err != nil || endOuter != json.Delim('}') {
		return nil, false, nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, nil
	}
	return out, true, nil
}

func mergePermissionMap(dst, src map[string]map[string]map[string]struct{}) {
	_ = mergePermissionMapContext(context.Background(), dst, src)
}

func mergePermissionMapContext(ctx context.Context, dst, src map[string]map[string]map[string]struct{}) error {
	for attr, byVal := range src {
		if err := ctx.Err(); err != nil {
			return err
		}
		target := dst[attr]
		if target == nil {
			target = make(map[string]map[string]struct{}, len(byVal))
			dst[attr] = target
		}
		for val, perms := range byVal {
			if err := ctx.Err(); err != nil {
				return err
			}
			destSet := target[val]
			if destSet == nil {
				destSet = make(map[string]struct{}, len(perms))
				target[val] = destSet
			}
			for p := range perms {
				if err := ctx.Err(); err != nil {
					return err
				}
				destSet[p] = struct{}{}
			}
		}
	}
	return nil
}

func sortPermissionMap(m map[string]map[string]map[string]struct{}) map[string]map[string][]string {
	out, _ := sortPermissionMapContext(context.Background(), m)
	return out
}

func sortPermissionMapContext(ctx context.Context, m map[string]map[string]map[string]struct{}) (map[string]map[string][]string, error) {
	out := make(map[string]map[string][]string, len(m))
	for attr, byVal := range m {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		inner := make(map[string][]string, len(byVal))
		for val, permSet := range byVal {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			perms := make([]string, 0, len(permSet))
			for p := range permSet {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				perms = append(perms, p)
			}
			slices.Sort(perms)
			inner[val] = perms
		}
		out[attr] = inner
	}
	return out, nil
}
