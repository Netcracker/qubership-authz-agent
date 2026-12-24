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

package policyir

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	pipNameRE        = regexp.MustCompile(`^subject(\.[a-zA-Z_][a-zA-Z0-9_]*)+$`)
	resourceAttrRE   = regexp.MustCompile(`^resource(\.[a-zA-Z_][a-zA-Z0-9_]*(\[(?:[0-9]+|\*)\])*)+$`)
	placeholderKeyRE = regexp.MustCompile(`\$\{[^}]*\}`)
)

// PIPValidationError describes one schema or structural violation of a single
// [PIP] declaration reported by [ValidatePIP].
type PIPValidationError struct {
	// Field is the JSON field name of the offending PIP declaration member
	// (such as "name", "pipType", "type", "header", "claim", "url",
	// "resourceType", "httpMethod", "jsonPath", "requestAttributes",
	// "productMapping", or "customMapping"), or empty when the violation
	// applies to the declaration as a whole.
	Field string
	// Text is the diagnostic message describing the violation.
	Text string
}

// Error implements [error].
func (e PIPValidationError) Error() string {
	return e.Text
}

// ValidatePIP checks that a single [PIP] declaration p satisfies the strict
// write-time schema and structural rules and returns the sorted, deduplicated
// subject.* PIP references parsed from RequestAttributes placeholders and
// MAPPING outer keys together with every violation found in deterministic
// order. Both slices are nil when empty.
//
// Unlike [FromRegular], which keeps values as written so legacy exports load
// unchanged, ValidatePIP enforces single-declaration structure:
//   - p must be non-nil and must not be isolated;
//   - Type must be one of the declared [PIPType] values;
//   - Name must match subject.<identifier> (ASCII letters, digits, and
//     underscores, each segment starting with a letter or underscore);
//     subject.permissions and subject.permissions.* are required for and
//     reserved to [PIPMapping], and subject.permissionScope and
//     subject.permissionScope.* are required for and reserved to
//     [PIPPermissionScope];
//   - ReturnType must be empty (treated as UUID) or one of UUID, REGULAR, or
//     JSON; JSON is allowed only on [PIPGeneral] and requires a non-blank
//     JSONPath starting with "$";
//   - [PIPHeader] requires a non-blank Header;
//   - [PIPToken] requires a non-blank Claim;
//   - [PIPPermissionScope] requires a non-blank URL;
//   - [PIPGeneral] and [PIPFiltered] require a non-blank URL or a non-blank
//     BeanName; when URL is non-blank, [PIPFiltered] requires a non-blank
//     ResourceType, and [PIPGeneral] restricts a non-empty HTTPMethod to GET
//     or POST;
//   - on [PIPGeneral] and [PIPFiltered], neither top-level RequestAttributes
//     keys nor nested JSON object keys at any depth may contain ${...}
//     placeholders, each value must be a single valid UTF-8 JSON value, and
//     string values at any depth must not contain bare ${subject}, nested
//     ${...} inside subject or resource placeholders, invalid ${subject.*}
//     names, or invalid ${resource} or ${resource.*} attribute paths;
//   - on [PIPMapping], ProductMapping and CustomMapping (when non-empty) must
//     be JSON objects whose outer keys start with "subject." and match the PIP
//     name grammar.
//
// Returned refs include every syntactically valid subject.* name referenced by
// valid JSON entries in RequestAttributes and valid JSON objects in
// ProductMapping or CustomMapping, including built-in subject attributes;
// callers decide which references require a tenant declaration. Write-time
// policy rules outside single-declaration structure (prohibited header names,
// URL syntax and placeholder trust boundaries, jsonPath compilation,
// operational length limits, and cross-declaration PIP references) remain with
// the caller.
func ValidatePIP(p *PIP) (refs []string, errs []PIPValidationError) {
	if p == nil {
		return nil, []PIPValidationError{{Text: "PIP declaration is nil"}}
	}
	if p.Isolated != "" {
		return nil, []PIPValidationError{{Text: p.Isolated}}
	}

	add := func(field, format string, args ...any) {
		errs = append(errs, PIPValidationError{
			Field: field,
			Text:  fmt.Sprintf(format, args...),
		})
	}
	addRef := func(name string) {
		refs = append(refs, name)
	}

	typeValid := slices.Contains(pipTypes, p.Type)
	if !typeValid {
		add("pipType", "pipType %q must be one of GENERAL, FILTERED, HEADER, TOKEN, MAPPING, PERMISSION_SCOPE", p.Type)
	}

	if !pipNameRE.MatchString(p.Name) {
		add("name", "name %q must match subject.<identifier> with ASCII letters, digits, and underscores", p.Name)
	}
	if typeValid {
		isPermsName := inNamespace(p.Name, "subject.permissions")
		if isPermsName && p.Type != PIPMapping {
			add("name", "name %q is reserved for MAPPING PIP declarations", p.Name)
		} else if !isPermsName && p.Type == PIPMapping {
			add("name", "MAPPING PIP name %q must be subject.permissions or start with subject.permissions.", p.Name)
		}
		isScopeName := inNamespace(p.Name, "subject.permissionScope")
		if isScopeName && p.Type != PIPPermissionScope {
			add("name", "name %q is reserved for PERMISSION_SCOPE PIP declarations", p.Name)
		} else if !isScopeName && p.Type == PIPPermissionScope {
			add("name", "PERMISSION_SCOPE PIP name %q must be subject.permissionScope or start with subject.permissionScope.", p.Name)
		}
	}

	switch p.ReturnType {
	case "", "UUID", "REGULAR", "JSON":
	default:
		add("type", "type %q must be one of UUID, REGULAR, JSON", p.ReturnType)
	}

	if p.ReturnType == "JSON" && typeValid {
		validatePIPJSONPath(p, add)
	}

	switch p.Type {
	case PIPHeader:
		if strings.TrimSpace(p.Header) == "" {
			add("header", "HEADER PIP requires a non-blank header")
		}
	case PIPToken:
		if strings.TrimSpace(p.Claim) == "" {
			add("claim", "TOKEN PIP requires a non-blank claim")
		}
	case PIPPermissionScope:
		if strings.TrimSpace(p.URL) == "" {
			add("url", "PERMISSION_SCOPE PIP requires a non-blank url")
		}
	case PIPGeneral, PIPFiltered:
		validateGeneralOrFilteredPIP(p, add, addRef)
	case PIPMapping:
		validateMappingPIP(p, add, addRef)
	}

	slices.Sort(refs)
	refs = slices.Compact(refs)
	return refs, errs
}

func validatePIPJSONPath(p *PIP, add func(field, format string, args ...any)) {
	if p.Type != PIPGeneral {
		add("type", "JSON return type is not allowed for %s PIP", p.Type)
		return
	}
	if strings.TrimSpace(p.JSONPath) == "" {
		add("jsonPath", "jsonPath is required when type is JSON")
		return
	}
	if !strings.HasPrefix(p.JSONPath, "$") {
		add("jsonPath", "jsonPath %q must start with '$'", p.JSONPath)
	}
}

func validateGeneralOrFilteredPIP(p *PIP, add func(field, format string, args ...any), addRef func(string)) {
	hasURL := strings.TrimSpace(p.URL) != ""
	hasBean := strings.TrimSpace(p.BeanName) != ""
	if !hasURL && !hasBean {
		add("url", "%s PIP requires either url or beanName", p.Type)
	}
	if hasURL {
		if p.Type == PIPFiltered && strings.TrimSpace(p.ResourceType) == "" {
			add("resourceType", "FILTERED PIP requires a non-blank resourceType")
		}
		if p.Type == PIPGeneral && p.HTTPMethod != "" && p.HTTPMethod != "GET" && p.HTTPMethod != "POST" {
			add("httpMethod", "httpMethod %q must be GET or POST", p.HTTPMethod)
		}
	}
	validatePIPRequestAttributes(p.RequestAttributes, add, addRef)
}

func validatePIPRequestAttributes(attrs map[string]string, add func(field, format string, args ...any), addRef func(string)) {
	for _, k := range slices.Sorted(maps.Keys(attrs)) {
		if placeholderKeyRE.MatchString(k) {
			add("requestAttributes", "placeholder key %q is not allowed in requestAttributes", k)
		}
		var pending []string
		var pendingRefs []string
		addPending := func(format string, args ...any) {
			pending = append(pending, fmt.Sprintf(format, args...))
		}
		err := validateJSONValue(attrs[k], func(key string) {
			if placeholderKeyRE.MatchString(key) {
				addPending("placeholder key %q is not allowed in requestAttributes", key)
			}
		}, func(s string) {
			forEachPlaceholder(s, func(inner string, nested bool) {
				if nested {
					if inner == "subject" || strings.HasPrefix(inner, "subject.") ||
						inner == "resource" || strings.HasPrefix(inner, "resource.") {
						addPending("nested placeholder %q in requestAttributes is invalid", inner)
					}
					return
				}
				switch {
				case inner == "subject":
					addPending("bare ${subject} placeholder is invalid in requestAttributes")
				case strings.HasPrefix(inner, "subject."):
					if !pipNameRE.MatchString(inner) {
						addPending("subject attribute %q in requestAttributes is invalid", inner)
					} else {
						pendingRefs = append(pendingRefs, inner)
					}
				case inner == "resource" || strings.HasPrefix(inner, "resource."):
					if !resourceAttrRE.MatchString(inner) {
						addPending("resource attribute %q in requestAttributes is invalid", inner)
					}
				}
			})
		})
		if err != nil {
			add("requestAttributes", "requestAttributes %q is not valid JSON: %v", k, err)
			continue
		}
		for _, msg := range pending {
			add("requestAttributes", "%s", msg)
		}
		for _, ref := range pendingRefs {
			addRef(ref)
		}
	}
}

func inNamespace(name, root string) bool {
	return name == root || strings.HasPrefix(name, root+".")
}

// forEachPlaceholder visits each disjoint ${...} segment in s in linear time.
// When another "${" appears before the matching "}", fn receives the segment
// before the nested "${" with nested=true and scanning resumes at the nested
// "${". Trailing unclosed "${" with no later "}" is ignored.
func forEachPlaceholder(s string, fn func(inner string, nested bool)) {
	for _, afterOpen, ok := strings.Cut(s, "${"); ok; _, afterOpen, ok = strings.Cut(s, "${") {
		span, rest, ok := strings.Cut(afterOpen, "}")
		if !ok {
			return
		}
		for {
			part, next, hasNested := strings.Cut(span, "${")
			fn(part, hasNested)
			if !hasNested {
				break
			}
			span = next
		}
		s = rest
	}
}

func validateJSONValue(raw string, onKey, onString func(string)) error {
	if !utf8.ValidString(raw) {
		return fmt.Errorf("invalid UTF-8")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	// Avoid float64 overflow errors on valid RFC 8259 numbers such as 1e400.
	dec.UseNumber()
	var stack []byte
	seenRoot := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if !seenRoot || len(stack) > 0 {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		if err != nil {
			return err
		}
		if seenRoot && len(stack) == 0 {
			return fmt.Errorf("unexpected trailing data")
		}
		seenRoot = true
		if len(stack) > 0 {
			switch stack[len(stack)-1] {
			case '{':
				if tok == json.Delim('}') {
					stack = stack[:len(stack)-1]
					continue
				}
				// Once '}' is handled, json.Decoder.Token yields only string tokens in
				// object-key position because non-string keys return an error.
				onKey(tok.(string))
				stack[len(stack)-1] = ':'
				continue
			case ':':
				stack[len(stack)-1] = '{'
			}
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == ']' {
				stack = stack[:len(stack)-1]
			} else {
				stack = append(stack, byte(v))
			}
		case string:
			onString(v)
		}
	}
}

func validateMappingPIP(p *PIP, add func(field, format string, args ...any), addRef func(string)) {
	for _, field := range []struct {
		name string
		raw  string
	}{
		{"productMapping", p.ProductMapping},
		{"customMapping", p.CustomMapping},
	} {
		if field.raw == "" {
			continue
		}
		rawBytes := []byte(field.raw)
		trimmed := bytes.TrimLeft(rawBytes, " \t\r\n")
		var outer map[string]json.RawMessage
		if !utf8.Valid(rawBytes) || len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(rawBytes, &outer) != nil {
			add(field.name, "%s must be a JSON object", field.name)
			continue
		}
		for _, attrKey := range slices.Sorted(maps.Keys(outer)) {
			if !strings.HasPrefix(attrKey, "subject.") {
				add(field.name, "attribute %q in %s must start with subject.", attrKey, field.name)
				continue
			}
			if !pipNameRE.MatchString(attrKey) {
				add(field.name, "subject attribute %q in %s is invalid", attrKey, field.name)
				continue
			}
			addRef(attrKey)
		}
	}
}
