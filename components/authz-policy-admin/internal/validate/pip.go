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

package validate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/internal/jsonpath"
	"authz-agent/internal/policyir"
)

const (
	maxPIPJSONPathChars = 256
	maxPIPURLChars      = 2048
)

var (
	pipNameRE         = regexp.MustCompile(`^subject(\.[a-zA-Z_][a-zA-Z0-9_]*)+$`)
	permissionsNameRE = regexp.MustCompile(`^subject\.permissions(\.[a-zA-Z_][a-zA-Z0-9_]*)*$`)
	permScopeNameRE   = regexp.MustCompile(`^subject\.permissionScope(\.[a-zA-Z_][a-zA-Z0-9_]*)*$`)
	resourceAttrRE    = regexp.MustCompile(`^resource(\.[a-zA-Z_][a-zA-Z0-9_]*(\[(?:[0-9]+|\*)\])*)+$`)
	placeholderRE    = regexp.MustCompile(`\$\{([^}]+)\}`)
	placeholderKeyRE = regexp.MustCompile(`\$\{[^}]*\}`)
	// hostnameRE allows underscores in addition to RFC 1035 characters for
	// internal service names.
	hostnameRE = regexp.MustCompile(`^[a-zA-Z0-9_]([a-zA-Z0-9_-]*[a-zA-Z0-9_])?(\.[a-zA-Z0-9_]([a-zA-Z0-9_-]*[a-zA-Z0-9_])?)*\.?$`)
)

var emptySetsDoc = []byte(`{"policySets":[]}`)

// PIPs validates each written PIP declaration on its own using
// [policyir.FromRegular] and semantic PIP checks (ADR-0112 R1, R2, R15, R19,
// R20). allPIPs maps every PIP name in the post-write tenant configuration to
// its normalized pipType (absent pipType normalized to "GENERAL").
func PIPs(tenant string, written []model.PIP, allPIPs map[string]string) []model.Error {
	if len(written) == 0 {
		return nil
	}
	tenantJSON, err := encodeNoEscape(tenant)
	if err != nil {
		return []model.Error{{Code: model.ElementUnreadable, Record: -1, Text: err.Error()}}
	}
	var errs []model.Error
	for i := range written {
		errs = append(errs, validatePIP(tenant, tenantJSON, &written[i], allPIPs)...)
	}
	return errs
}

func validatePIP(tenant string, tenantJSON json.RawMessage, p *model.PIP, allPIPs map[string]string) []model.Error {
	// model.ReadPIPs defaults only nil PipType; reject explicit blank pipType
	// before FromRegular, which would otherwise map "" to GENERAL silently.
	pipType := "GENERAL"
	if p.PipType != nil {
		if strings.TrimSpace(*p.PipType) == "" {
			return []model.Error{{
				Code:    model.FormatInvalid,
				Element: p.Name,
				Record:  -1,
				Text:    "pipType must not be blank",
			}}
		}
		pipType = *p.PipType
	}

	wrapped := *p
	wrapped.Unknown = withKey(p.Unknown, "tenantId", tenantJSON)
	pipBytes, err := encodeNoEscape(wrapped)
	if err != nil {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: p.Name,
			Record:  -1,
			Text:    err.Error(),
		}}
	}
	pipsDoc := make([]byte, 0, len(pipBytes)+len(`{"pips":[]}`))
	pipsDoc = append(pipsDoc, `{"pips":[`...)
	pipsDoc = append(pipsDoc, pipBytes...)
	pipsDoc = append(pipsDoc, `]}`...)

	exp, err := policyir.FromRegular(emptySetsDoc, pipsDoc)
	if err != nil {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: p.Name,
			Record:  -1,
			Text:    err.Error(),
		}}
	}
	if failErr, failed := exp.Failed[tenant]; failed {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: p.Name,
			Record:  -1,
			Text:    failErr.Error(),
		}}
	}
	tree, ok := exp.Trees[tenant]
	if !ok || len(tree.PIPs) == 0 {
		reason := "PIP declaration did not produce a tree"
		if len(exp.Orphans) > 0 {
			reason = exp.Orphans[0].Error()
		}
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: p.Name,
			Record:  -1,
			Text:    reason,
		}}
	}

	if tree.PIPs[0].Isolated != "" {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: p.Name,
			Record:  -1,
			Text:    tree.PIPs[0].Isolated,
		}}
	}
	var errs []model.Error
	for _, f := range tree.Unsupported() {
		errs = append(errs, model.Error{
			Code:    model.FormNotExecutable,
			Element: p.Name,
			Record:  -1,
			Text:    fmt.Sprintf("%s: unsupported %s: %s", f.Where, f.Form, f.Text),
		})
	}

	validatePIPSemantics(p, pipType, allPIPs, &errs)
	return errs
}

// PIPDependencies checks tenant-wide PIP-to-PIP dependencies across a write
// (ADR-0112 R20, R17). When a write removes a HEADER or TOKEN PIP or changes
// its pipType to another type while another remaining PIP in afterPIPs still
// references it in requestAttributes, productMapping, or customMapping,
// PIPDependencies returns a PIP_NOT_DECLARED or FORMAT_INVALID error for each
// newly broken reference. References that were already invalid in beforePIPs
// are not reported. PIPs whose names are in skip were already validated by
// [PIPs] against the post-write tenant configuration and are skipped to avoid
// duplicate errors.
func PIPDependencies(beforePIPs, afterPIPs []model.PIP, skip map[string]struct{}) []model.Error {
	beforeTypes := make(map[string]string, len(beforePIPs))
	for i := range beforePIPs {
		beforeTypes[beforePIPs[i].Name] = normalizedPIPType(&beforePIPs[i])
	}
	afterTypes := make(map[string]string, len(afterPIPs))
	for i := range afterPIPs {
		afterTypes[afterPIPs[i].Name] = normalizedPIPType(&afterPIPs[i])
	}

	ordered := slices.Clone(afterPIPs)
	slices.SortFunc(ordered, func(a, b model.PIP) int {
		return strings.Compare(a.Name, b.Name)
	})

	var errs []model.Error
	for i := range ordered {
		p := &ordered[i]
		if _, alreadyChecked := skip[p.Name]; alreadyChecked {
			continue
		}
		pipType := normalizedPIPType(p)
		for _, ref := range pipSubjectRefs(p, pipType) {
			afterType, okAfter := afterTypes[ref.attr]
			if okAfter && (afterType == "HEADER" || afterType == "TOKEN") {
				continue
			}
			beforeType, okBefore := beforeTypes[ref.attr]
			if !okBefore || (beforeType != "HEADER" && beforeType != "TOKEN") {
				continue
			}
			if !okAfter {
				errs = append(errs, model.Error{
					Code:    model.PIPNotDeclared,
					Element: p.Name,
					Record:  -1,
					Text:    fmt.Sprintf("PIP %q referenced in %s is not declared", ref.attr, ref.where),
				})
			} else {
				errs = append(errs, model.Error{
					Code:    model.FormatInvalid,
					Element: p.Name,
					Record:  -1,
					Text:    fmt.Sprintf("PIP %q referenced in %s must have HEADER or TOKEN type, got %s", ref.attr, ref.where, afterType),
				})
			}
		}
	}
	return errs
}

func normalizedPIPType(p *model.PIP) string {
	if p.PipType == nil || strings.TrimSpace(*p.PipType) == "" {
		return "GENERAL"
	}
	return *p.PipType
}

type pipSubjectRef struct {
	attr  string
	where string
}

// pipSubjectRefs returns the deduplicated non-built-in subject.<ident> PIP
// references carried by p in deterministic order.
func pipSubjectRefs(p *model.PIP, pipType string) []pipSubjectRef {
	seen := map[pipSubjectRef]struct{}{}
	var out []pipSubjectRef
	add := func(attr, where string) {
		if isBuiltInPIPSubjectAttr(attr) || !pipNameRE.MatchString(attr) {
			return
		}
		ref := pipSubjectRef{attr: attr, where: where}
		if _, dup := seen[ref]; !dup {
			seen[ref] = struct{}{}
			out = append(out, ref)
		}
	}
	switch pipType {
	case "GENERAL", "FILTERED":
		if len(p.RequestAttributes) == 0 {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(p.RequestAttributes))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) != nil {
			return nil
		}
		var walk func(val any)
		walk = func(val any) {
			switch node := val.(type) {
			case map[string]any:
				for _, k := range slices.Sorted(maps.Keys(node)) {
					walk(node[k])
				}
			case []any:
				for _, item := range node {
					walk(item)
				}
			case string:
				for _, m := range placeholderRE.FindAllStringSubmatch(node, -1) {
					if strings.HasPrefix(m[1], "subject.") {
						add(m[1], "requestAttributes")
					}
				}
			}
		}
		walk(v)
	case "MAPPING":
		for _, field := range []struct {
			name string
			raw  json.RawMessage
		}{
			{"productMapping", p.ProductMapping},
			{"customMapping", p.CustomMapping},
		} {
			if len(field.raw) == 0 {
				continue
			}
			var outer map[string]json.RawMessage
			if json.Unmarshal(field.raw, &outer) != nil {
				continue
			}
			for _, attrKey := range slices.Sorted(maps.Keys(outer)) {
				if strings.HasPrefix(attrKey, "subject.") {
					add(attrKey, field.name)
				}
			}
		}
	}
	return out
}

func validatePIPSemantics(p *model.PIP, pipType string, allPIPs map[string]string, errs *[]model.Error) {
	addFmt := func(format string, args ...any) {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: p.Name,
			Record:  -1,
			Text:    fmt.Sprintf(format, args...),
		})
	}

	// Name syntax and reserved prefixes for MAPPING and PERMISSION_SCOPE.
	if !pipNameRE.MatchString(p.Name) {
		addFmt("name %q must match subject.<identifier> with ASCII letters, digits, and underscores", p.Name)
	}
	isPermsName := permissionsNameRE.MatchString(p.Name)
	if isPermsName && pipType != "MAPPING" {
		addFmt("name %q is reserved for MAPPING PIP declarations", p.Name)
	} else if !isPermsName && pipType == "MAPPING" {
		addFmt("MAPPING PIP name %q must start with subject.permissions", p.Name)
	}
	isScopeName := permScopeNameRE.MatchString(p.Name)
	if isScopeName && pipType != "PERMISSION_SCOPE" {
		addFmt("name %q is reserved for PERMISSION_SCOPE PIP declarations", p.Name)
	} else if !isScopeName && pipType == "PERMISSION_SCOPE" {
		addFmt("PERMISSION_SCOPE PIP name %q must start with subject.permissionScope", p.Name)
	}

	// Return type: model.ReadPIPs defaults nil to UUID, while explicit blank
	// stays "" and fails the enum check here.
	returnType := "UUID"
	if p.Type != nil {
		returnType = *p.Type
	}
	switch returnType {
	case "UUID", "REGULAR", "JSON":
	default:
		addFmt("type %q must be one of UUID, REGULAR, JSON", returnType)
	}

	if returnType == "JSON" {
		validatePIPJSONPath(p, pipType, errs)
	}

	switch pipType {
	case "HEADER":
		h := strings.TrimSpace(deref(p.Header))
		if h == "" {
			addFmt("HEADER PIP requires a non-blank header")
		} else if isProhibitedHeader(h) {
			addFmt("header %q is prohibited", h)
		}
	case "TOKEN":
		if strings.TrimSpace(deref(p.Claim)) == "" {
			addFmt("TOKEN PIP requires a non-blank claim")
		}
	case "PERMISSION_SCOPE":
		u := deref(p.URL)
		if strings.TrimSpace(u) == "" {
			addFmt("PERMISSION_SCOPE PIP requires a non-blank url")
		} else {
			validatePIPURL(p.Name, u, errs)
		}
	case "GENERAL", "FILTERED":
		validateGeneralOrFilteredPIP(p, pipType, allPIPs, errs)
	case "MAPPING":
		validateMappingPIP(p, allPIPs, errs)
	}
}

func validatePIPJSONPath(p *model.PIP, pipType string, errs *[]model.Error) {
	if pipType != "GENERAL" {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: p.Name,
			Record:  -1,
			Text:    fmt.Sprintf("JSON return type is not allowed for %s PIP", pipType),
		})
		return
	}
	jp := deref(p.JSONPath)
	if strings.TrimSpace(jp) == "" {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: p.Name,
			Record:  -1,
			Text:    "jsonPath is required when type is JSON",
		})
		return
	}
	if n := utf8.RuneCountInString(jp); n > maxPIPJSONPathChars {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: p.Name,
			Record:  -1,
			Text:    fmt.Sprintf("jsonPath is %d characters long, exceeding limit %d", n, maxPIPJSONPathChars),
		})
		return
	}
	if !strings.HasPrefix(jp, "$") {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: p.Name,
			Record:  -1,
			Text:    fmt.Sprintf("jsonPath %q must start with '$'", jp),
		})
		return
	}
	if _, err := jsonpath.Compile(strings.TrimPrefix(jp, "$")); err != nil {
		*errs = append(*errs, model.Error{
			Code:    model.FormNotExecutable,
			Element: p.Name,
			Record:  -1,
			Text:    fmt.Sprintf("jsonPath %q is not supported: %v", jp, err),
		})
	}
}

func validateGeneralOrFilteredPIP(p *model.PIP, pipType string, allPIPs map[string]string, errs *[]model.Error) {
	u := deref(p.URL)
	hasURL := strings.TrimSpace(u) != ""
	hasBean := strings.TrimSpace(deref(p.BeanName)) != ""
	if !hasURL && !hasBean {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: p.Name,
			Record:  -1,
			Text:    fmt.Sprintf("%s PIP requires either url or beanName", pipType),
		})
	}
	if hasURL {
		validatePIPURL(p.Name, u, errs)
		validatePIPHeaders(p, errs)
		if pipType == "FILTERED" && strings.TrimSpace(deref(p.ResourceType)) == "" {
			*errs = append(*errs, model.Error{
				Code:    model.FormatInvalid,
				Element: p.Name,
				Record:  -1,
				Text:    "FILTERED PIP requires a non-blank resourceType",
			})
		}
		// ReadPIPs drops httpMethod for every pipType other than GENERAL.
		if pipType == "GENERAL" && p.HTTPMethod != nil {
			if m := *p.HTTPMethod; m != "GET" && m != "POST" {
				*errs = append(*errs, model.Error{
					Code:    model.FormatInvalid,
					Element: p.Name,
					Record:  -1,
					Text:    fmt.Sprintf("httpMethod %q must be GET or POST", m),
				})
			}
		}
	}
	if len(p.RequestAttributes) > 0 {
		validateRequestAttributes(p.Name, p.RequestAttributes, allPIPs, errs)
	}
}

func validatePIPURL(pipName, u string, errs *[]model.Error) {
	addFmt := func(format string, args ...any) {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: pipName,
			Record:  -1,
			Text:    fmt.Sprintf(format, args...),
		})
	}
	if n := utf8.RuneCountInString(u); n > maxPIPURLChars {
		addFmt("url is %d characters long, exceeding limit %d", n, maxPIPURLChars)
		return
	}
	validatePIPURLSyntaxAndPlaceholders(u, addFmt)
}

// validatePIPURLSyntaxAndPlaceholders enforces ADR-0112 R20 URL syntax and
// placeholder rules, emitting at most one FORMAT_INVALID error.
//
// A valid URL uses the http or https scheme (case-insensitive), contains no
// userinfo, whitespace, or non-printable characters, and has a non-empty
// hostname with no percent-encoding in the authority. Unbracketed hostnames
// follow RFC 1035 label (<= 63) and length (<= 253, excluding an optional
// trailing dot) bounds; bracketed IPv6 literals are also accepted. An optional
// port must be in 1..65535 with no empty trailing ":".
//
// Path, query, and fragment accept RFC 3986 characters, valid %XX escapes, and
// unescaped non-ASCII UTF-8 printable characters. Well-formed non-empty
// ${...} placeholders are allowed only in path or query, and among ${subject}
// and ${subject.*} only ${subject.id} is allowed.
func validatePIPURLSyntaxAndPlaceholders(u string, addFmt func(string, ...any)) {
	if strings.ContainsFunc(u, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
		addFmt("url must not contain whitespace or non-printable characters")
		return
	}
	schemeRaw, rest, hasSep := strings.Cut(u, "://")
	if !hasSep {
		addFmt("url must use http or https scheme")
		return
	}
	authorityRaw := rest
	restAfterAuth := ""
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		authorityRaw = rest[:idx]
		restAfterAuth = rest[idx:]
	}
	if strings.Contains(schemeRaw, "${") || strings.Contains(authorityRaw, "${") {
		addFmt("url placeholders are allowed only in path or query, not in scheme or authority")
		return
	}
	parsed, err := url.Parse(u)
	if err != nil {
		addFmt("url is not a valid http or https URL: %v", err)
		return
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		addFmt("url scheme %q must be http or https", parsed.Scheme)
		return
	}
	if parsed.User != nil {
		addFmt("url must not contain userinfo")
		return
	}
	if strings.Contains(authorityRaw, "%") {
		addFmt("url authority must not contain percent-encoding")
		return
	}
	if strings.HasSuffix(authorityRaw, ":") {
		addFmt("url port must not be empty")
		return
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		addFmt("url must have a non-empty hostname")
		return
	}
	if !isValidHostname(authorityRaw, hostname) {
		addFmt("url hostname %q is invalid", hostname)
		return
	}
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			addFmt("url port %q must be between 1 and 65535", port)
			return
		}
	}

	beforeFrag, fragRaw, hasFrag := strings.Cut(restAfterAuth, "#")
	pathRaw, queryRaw, _ := strings.Cut(beforeFrag, "?")
	if validateURLComponent(pathRaw, true, "path", addFmt) {
		return
	}
	if validateURLComponent(queryRaw, true, "query", addFmt) {
		return
	}
	if hasFrag {
		validateURLComponent(fragRaw, false, "fragment", addFmt)
	}
}

func isValidHostname(authorityRaw, hostname string) bool {
	if strings.HasPrefix(authorityRaw, "[") {
		// url.Parse already validated the bracketed IPv6 literal, and
		// authorityRaw has no '%' zone ID.
		return true
	}
	if !hostnameRE.MatchString(hostname) {
		return false
	}
	trimmed := strings.TrimSuffix(hostname, ".")
	if len(trimmed) > 253 {
		return false
	}
	for label := range strings.SplitSeq(trimmed, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

func isASCIIHex(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

// validateURLComponent validates a raw path, query, or fragment component in a
// single pass, emitting at most one FORMAT_INVALID error and returning true
// when it does. When allowPlaceholders is true, well-formed ${...}
// placeholders are parsed and validated (allowing indexed expressions such as
// ${resource.items[0].id}) while literal text outside placeholders is checked
// for valid %XX escapes and ASCII bytes disallowed by RFC 3986 (including bare
// '{' and '}').
func validateURLComponent(seg string, allowPlaceholders bool, name string, addFmt func(string, ...any)) bool {
	for i := 0; i < len(seg); {
		b := seg[i]
		if b == '$' && i+1 < len(seg) && seg[i+1] == '{' {
			if !allowPlaceholders {
				addFmt("url placeholders are allowed only in path or query, not in %s", name)
				return true
			}
			endRel := strings.IndexByte(seg[i+2:], '}')
			if endRel < 0 {
				addFmt("url contains an unterminated placeholder")
				return true
			}
			end := i + 2 + endRel
			inner := seg[i+2 : end]
			if strings.Contains(inner, "${") {
				addFmt("url contains a nested placeholder")
				return true
			}
			if inner == "" {
				addFmt("empty placeholder ${} is not allowed in url")
				return true
			}
			if (inner == "subject" || strings.HasPrefix(inner, "subject.")) && inner != "subject.id" {
				addFmt("placeholder ${%s} is not allowed in url; only ${subject.id} is allowed", inner)
				return true
			}
			i = end + 1
			continue
		}
		if b == '%' {
			if i+2 >= len(seg) || !isASCIIHex(seg[i+1]) || !isASCIIHex(seg[i+2]) {
				addFmt("url %s contains an invalid percent-escape", name)
				return true
			}
			i++
			continue
		}
		switch b {
		case '<', '>', '"', '\\', '^', '`', '|', '[', ']', '{', '}', '#':
			addFmt("url %s contains an invalid character %q", name, b)
			return true
		}
		i++
	}
	return false
}

func validatePIPHeaders(p *model.PIP, errs *[]model.Error) {
	raw := bytes.TrimSpace(p.Headers)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return
	}
	var names []string
	switch raw[0] {
	case '"':
		var s string
		if json.Unmarshal(raw, &s) != nil || s == "" {
			return
		}
		names = strings.Split(s, ",")
	case '[':
		if json.Unmarshal(raw, &names) != nil {
			return
		}
	default:
		// Object headers are reported as FormPIPExtension by policyir.
		return
	}
	for _, rawName := range names {
		h := strings.TrimSpace(rawName)
		if h == "" {
			*errs = append(*errs, model.Error{
				Code:    model.FormatInvalid,
				Element: p.Name,
				Record:  -1,
				Text:    "headers must not contain a blank header name",
			})
		} else if isProhibitedHeader(h) {
			*errs = append(*errs, model.Error{
				Code:    model.FormatInvalid,
				Element: p.Name,
				Record:  -1,
				Text:    fmt.Sprintf("header %q is prohibited", h),
			})
		}
	}
}

func validateRequestAttributes(pipName string, raw json.RawMessage, allPIPs map[string]string, errs *[]model.Error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return
	}
	var walk func(val any)
	walk = func(val any) {
		switch node := val.(type) {
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(node)) {
				if placeholderKeyRE.MatchString(k) {
					*errs = append(*errs, model.Error{
						Code:    model.FormatInvalid,
						Element: pipName,
						Record:  -1,
						Text:    fmt.Sprintf("placeholder key %q is not allowed in requestAttributes", k),
					})
				}
				walk(node[k])
			}
		case []any:
			for _, item := range node {
				walk(item)
			}
		case string:
			for _, m := range placeholderRE.FindAllStringSubmatch(node, -1) {
				inner := m[1]
				switch {
				case inner == "subject":
					*errs = append(*errs, model.Error{
						Code:    model.FormatInvalid,
						Element: pipName,
						Record:  -1,
						Text:    "bare ${subject} placeholder is invalid in requestAttributes",
					})
				case strings.HasPrefix(inner, "subject."):
					validatePIPSubjectAttrRef(pipName, inner, "requestAttributes", allPIPs, errs)
				case inner == "resource" || strings.HasPrefix(inner, "resource."):
					if !resourceAttrRE.MatchString(inner) {
						*errs = append(*errs, model.Error{
							Code:    model.FormatInvalid,
							Element: pipName,
							Record:  -1,
							Text:    fmt.Sprintf("resource attribute %q in requestAttributes is invalid", inner),
						})
					}
				}
			}
		}
	}
	walk(v)
}

func validateMappingPIP(p *model.PIP, allPIPs map[string]string, errs *[]model.Error) {
	for _, field := range []struct {
		name string
		raw  json.RawMessage
	}{
		{"productMapping", p.ProductMapping},
		{"customMapping", p.CustomMapping},
	} {
		if len(field.raw) == 0 {
			continue
		}
		var outer map[string]json.RawMessage
		if json.Unmarshal(field.raw, &outer) != nil {
			continue
		}
		for _, attrKey := range slices.Sorted(maps.Keys(outer)) {
			if !strings.HasPrefix(attrKey, "subject.") || len(attrKey) == len("subject.") {
				*errs = append(*errs, model.Error{
					Code:    model.FormatInvalid,
					Element: p.Name,
					Record:  -1,
					Text:    fmt.Sprintf("attribute %q in %s must start with subject.", attrKey, field.name),
				})
				continue
			}
			validatePIPSubjectAttrRef(p.Name, attrKey, field.name, allPIPs, errs)
		}
	}
}

func validatePIPSubjectAttrRef(pipName, attr, where string, allPIPs map[string]string, errs *[]model.Error) {
	if isBuiltInPIPSubjectAttr(attr) {
		return
	}
	if !pipNameRE.MatchString(attr) {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: pipName,
			Record:  -1,
			Text:    fmt.Sprintf("subject attribute %q in %s is invalid", attr, where),
		})
		return
	}
	refType, ok := allPIPs[attr]
	if !ok {
		*errs = append(*errs, model.Error{
			Code:    model.PIPNotDeclared,
			Element: pipName,
			Record:  -1,
			Text:    fmt.Sprintf("PIP %q referenced in %s is not declared", attr, where),
		})
		return
	}
	if refType != "HEADER" && refType != "TOKEN" {
		*errs = append(*errs, model.Error{
			Code:    model.FormatInvalid,
			Element: pipName,
			Record:  -1,
			Text:    fmt.Sprintf("PIP %q referenced in %s must have HEADER or TOKEN type, got %s", attr, where, refType),
		})
	}
}

func isBuiltInPIPSubjectAttr(attr string) bool {
	key, ok := strings.CutPrefix(attr, "subject.")
	return ok && isBuiltInSubjectRef(key)
}

func isProhibitedHeader(name string) bool {
	return strings.EqualFold(name, "authorization") || strings.EqualFold(name, "tenant")
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
