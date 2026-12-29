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
	"errors"
	"fmt"
	"io"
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
	maxPIPJSONPathChars             = 256
	maxPIPURLChars                  = 2048
	maxPIPDiagnosticsPerDeclaration = 64
)

var (
	pipNameRE         = regexp.MustCompile(`^subject(\.[a-zA-Z_][a-zA-Z0-9_]*)+$`)
	permissionsNameRE = regexp.MustCompile(`^subject\.permissions(\.[a-zA-Z_][a-zA-Z0-9_]*)*$`)
	permScopeNameRE   = regexp.MustCompile(`^subject\.permissionScope(\.[a-zA-Z_][a-zA-Z0-9_]*)*$`)
	resourceAttrRE    = regexp.MustCompile(`^resource(\.[a-zA-Z_][a-zA-Z0-9_]*(\[(?:[0-9]+|\*)\])*)+$`)
	placeholderRE     = regexp.MustCompile(`\$\{([^}]+)\}`)
	placeholderKeyRE  = regexp.MustCompile(`\$\{[^}]*\}`)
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
	// Clear valid string/null JSON array headers before FromRegular so large
	// header arrays never allocate []string inside policyir, while non-string
	// arrays still fail FromRegular and object headers still trigger
	// FormPIPExtension.
	if trimmedHeaders := bytes.TrimSpace(p.Headers); len(trimmedHeaders) > 0 && trimmedHeaders[0] == '[' &&
		isStringOrNullJSONArray(trimmedHeaders) {
		wrapped.Headers = nil
	}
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
// (ADR-0112 R20, R17). It reports a PIP_NOT_DECLARED or FORMAT_INVALID error
// on every untouched remaining PIP in afterPIPs whose non-built-in subject.*
// reference in requestAttributes, productMapping, or customMapping is broken
// after the write, either because the write removed or re-typed a HEADER or
// TOKEN PIP or because the write added, updated, or re-typed the referenced
// PIP in afterPIPs. Removing an already-invalid referenced declaration whose
// prior pipType was neither HEADER nor TOKEN does not refuse an untouched
// referencing declaration whose reference was already broken before the write.
// PIPs whose names are in skip were already validated by [PIPs] against the
// post-write tenant configuration and are skipped to avoid duplicate errors.
func PIPDependencies(beforePIPs, afterPIPs []model.PIP, skip map[string]struct{}) []model.Error {
	beforeTypes := make(map[string]string, len(beforePIPs))
	beforeByName := make(map[string]*model.PIP, len(beforePIPs))
	for i := range beforePIPs {
		beforeTypes[beforePIPs[i].Name] = normalizedPIPType(&beforePIPs[i])
		beforeByName[beforePIPs[i].Name] = &beforePIPs[i]
	}
	afterTypes := make(map[string]string, len(afterPIPs))
	afterByName := make(map[string]*model.PIP, len(afterPIPs))
	for i := range afterPIPs {
		p := &afterPIPs[i]
		afterTypes[p.Name] = normalizedPIPType(p)
		afterByName[p.Name] = p
	}
	touchedCache := make(map[string]bool, len(skip))
	for name := range skip {
		touchedCache[name] = true
	}
	isTouchedAfter := func(name string) bool {
		if touched, known := touchedCache[name]; known {
			return touched
		}
		prev, existed := beforeByName[name]
		cur := afterByName[name]
		touched := !existed || !pipsEqual(prev, cur)
		touchedCache[name] = touched
		return touched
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
			wasValidBefore := okBefore && (beforeType == "HEADER" || beforeType == "TOKEN")
			if !wasValidBefore && (!okAfter || !isTouchedAfter(ref.attr)) {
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
					Text:    invalidPIPTypeRefText(ref.attr, ref.where, afterType),
				})
			}
		}
	}
	return errs
}

var pipKnownJSONFields = map[string]bool{
	"name":              true,
	"pipType":           true,
	"type":              true,
	"domain":            true,
	"url":               true,
	"httpMethod":        true,
	"header":            true,
	"claim":             true,
	"beanName":          true,
	"jsonPath":          true,
	"resourceType":      true,
	"description":       true,
	"deprecated":        true,
	"defaultValue":      true,
	"headers":           true,
	"requestAttributes": true,
	"productMapping":    true,
	"customMapping":     true,
	"cacheable":         true,
	"cachePeriod":       true,
	"query":             true,
	"body":              true,
	"timeoutSeconds":    true,
	"response":          true,
}

func pipsEqual(a, b *model.PIP) bool {
	if a.Name != b.Name ||
		!equalStringPtr(a.PipType, b.PipType) ||
		!equalStringPtr(a.Type, b.Type) ||
		!equalStringPtr(a.Domain, b.Domain) ||
		!equalStringPtr(a.URL, b.URL) ||
		!equalStringPtr(a.HTTPMethod, b.HTTPMethod) ||
		!equalStringPtr(a.Header, b.Header) ||
		!equalStringPtr(a.Claim, b.Claim) ||
		!equalStringPtr(a.BeanName, b.BeanName) ||
		!equalStringPtr(a.JSONPath, b.JSONPath) ||
		!equalStringPtr(a.ResourceType, b.ResourceType) ||
		!equalStringPtr(a.Description, b.Description) ||
		!equalBoolPtr(a.Deprecated, b.Deprecated) {
		return false
	}
	if !rawJSONEqual(a.DefaultValue, b.DefaultValue) ||
		!rawJSONEqual(a.Headers, b.Headers) ||
		!rawJSONEqual(a.RequestAttributes, b.RequestAttributes) ||
		!rawJSONEqual(a.ProductMapping, b.ProductMapping) ||
		!rawJSONEqual(a.CustomMapping, b.CustomMapping) ||
		!rawJSONEqual(a.Cacheable, b.Cacheable) ||
		!rawJSONEqual(a.CachePeriod, b.CachePeriod) ||
		!rawJSONEqual(a.Query, b.Query) ||
		!rawJSONEqual(a.Body, b.Body) ||
		!rawJSONEqual(a.TimeoutSeconds, b.TimeoutSeconds) ||
		!rawJSONEqual(a.Response, b.Response) {
		return false
	}
	return unknownJSONEqual(a.Unknown, b.Unknown)
}

func equalStringPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalBoolPtr(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func rawJSONEqual(a, b json.RawMessage) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if bytes.Equal(a, b) {
		return json.Valid(a)
	}
	ac, err := model.Canonical(a)
	if err != nil {
		return false
	}
	ok, err := model.CanonicalEquals(b, ac)
	return err == nil && ok
}

func unknownJSONEqual(a, b map[string]json.RawMessage) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	aCount := 0
	for k, va := range a {
		if pipKnownJSONFields[k] {
			continue
		}
		aCount++
		vb, ok := b[k]
		if !ok || !rawJSONEqual(va, vb) {
			return false
		}
	}
	bCount := 0
	for k := range b {
		if pipKnownJSONFields[k] {
			continue
		}
		bCount++
	}
	return aCount == bCount
}

func invalidPIPTypeRefText(attr, where, gotType string) string {
	if !isKnownPIPType(gotType) {
		return fmt.Sprintf("PIP %q referenced in %s must have HEADER or TOKEN type, got invalid pipType", attr, where)
	}
	return fmt.Sprintf("PIP %q referenced in %s must have HEADER or TOKEN type, got %s", attr, where, gotType)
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

func isStringOrNullJSONArray(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return false
	}
	for dec.More() {
		itemTok, err := dec.Token()
		if err != nil {
			return false
		}
		if itemTok == nil {
			continue
		}
		if _, ok := itemTok.(string); !ok {
			return false
		}
	}
	if endTok, err := dec.Token(); err != nil || endTok != json.Delim(']') {
		return false
	}
	_, err = dec.Token()
	return errors.Is(err, io.EOF)
}

// isJavaWhitespace matches java.lang.Character.isWhitespace: ASCII control
// whitespace U+0009..U+000D and U+001C..U+0020, Unicode Zs spaces other than
// non-breaking spaces (U+00A0, U+2007, U+202F), and Unicode Zl/Zp separators.
func isJavaWhitespace(r rune) bool {
	if (r >= 0x09 && r <= 0x0D) || (r >= 0x1C && r <= 0x1F) {
		return true
	}
	if r == 0x00A0 || r == 0x2007 || r == 0x202F {
		return false
	}
	return unicode.Is(unicode.Zs, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
}

func validatePIPHeaders(p *model.PIP, errs *[]model.Error) {
	raw := bytes.TrimSpace(p.Headers)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return
	}
	seenBlank := false
	seenProhibited := map[string]bool{}
	checkName := func(rawName string) {
		if strings.TrimFunc(rawName, isJavaWhitespace) == "" {
			if !seenBlank {
				seenBlank = true
				*errs = append(*errs, model.Error{
					Code:    model.FormatInvalid,
					Element: p.Name,
					Record:  -1,
					Text:    "headers must not contain a blank header name",
				})
			}
		}
		h := strings.TrimSpace(rawName)
		if isProhibitedHeader(h) {
			canon := strings.ToLower(h)
			if seenProhibited[canon] {
				return
			}
			seenProhibited[canon] = true
			*errs = append(*errs, model.Error{
				Code:    model.FormatInvalid,
				Element: p.Name,
				Record:  -1,
				Text:    fmt.Sprintf("header %q is prohibited", h),
			})
		}
	}

	switch raw[0] {
	case '"':
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return
		}
		s = strings.TrimRight(s, ",")
		if s == "" {
			return
		}
		rest := s
		for {
			idx := strings.IndexByte(rest, ',')
			if idx < 0 {
				checkName(rest)
				break
			}
			checkName(rest[:idx])
			rest = rest[idx+1:]
		}
	case '[':
		if !isStringOrNullJSONArray(raw) {
			return
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return
		}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return
			}
			if tok == nil {
				checkName("")
				continue
			}
			if s, ok := tok.(string); ok {
				checkName(s)
			}
		}
	default:
		// Object headers are reported as FormPIPExtension by policyir.
		return
	}
}

type pipDiagKey struct {
	code model.Code
	text string
}

type pipDiagLimiter struct {
	pipName string
	errs    *[]model.Error
	seen    map[pipDiagKey]struct{}
	count   int
}

func newPIPDiagLimiter(pipName string, errs *[]model.Error) *pipDiagLimiter {
	return &pipDiagLimiter{
		pipName: pipName,
		errs:    errs,
		seen:    map[pipDiagKey]struct{}{},
	}
}

func (l *pipDiagLimiter) full() bool {
	return l.count >= maxPIPDiagnosticsPerDeclaration
}

func (l *pipDiagLimiter) add(code model.Code, text string) bool {
	if l.count >= maxPIPDiagnosticsPerDeclaration {
		return false
	}
	k := pipDiagKey{code: code, text: text}
	if _, dup := l.seen[k]; dup {
		return true
	}
	l.seen[k] = struct{}{}
	l.count++
	*l.errs = append(*l.errs, model.Error{
		Code:    code,
		Element: l.pipName,
		Record:  -1,
		Text:    text,
	})
	return l.count < maxPIPDiagnosticsPerDeclaration
}

func validateRequestAttributes(pipName string, raw json.RawMessage, allPIPs map[string]string, errs *[]model.Error) {
	if !json.Valid(raw) {
		return
	}
	lim := newPIPDiagLimiter(pipName, errs)
	var walk func(val []byte)
	walk = func(val []byte) {
		if lim.full() {
			return
		}
		start := skipSpace(val, 0)
		if start >= len(val) {
			return
		}
		end := skipValue(val, start)
		v := val[start:end]
		switch v[0] {
		case '{':
			members, ok := scanObjectMembers(v)
			if !ok {
				return
			}
			slices.SortFunc(members, func(a, b jsonMember) int { return strings.Compare(a.key, b.key) })
			for _, m := range members {
				if lim.full() {
					return
				}
				if placeholderKeyRE.MatchString(m.key) {
					if !lim.add(model.FormatInvalid, fmt.Sprintf("placeholder key %q is not allowed in requestAttributes", m.key)) {
						return
					}
				}
				walk(v[m.valStart:m.valEnd])
			}
		case '[':
			scanArrayElements(v, func(elem []byte) bool {
				walk(elem)
				return !lim.full()
			})
		case '"':
			var s string
			if json.Unmarshal(v, &s) != nil {
				return
			}
			for pos := 0; pos < len(s) && !lim.full(); {
				loc := placeholderRE.FindStringSubmatchIndex(s[pos:])
				if loc == nil {
					break
				}
				inner := s[pos+loc[2] : pos+loc[3]]
				pos += loc[1]
				switch {
				case inner == "subject":
					lim.add(model.FormatInvalid, "bare ${subject} placeholder is invalid in requestAttributes")
				case strings.HasPrefix(inner, "subject."):
					validatePIPSubjectAttrRef(inner, "requestAttributes", allPIPs, lim)
				case inner == "resource" || strings.HasPrefix(inner, "resource."):
					if !resourceAttrRE.MatchString(inner) {
						lim.add(model.FormatInvalid, fmt.Sprintf("resource attribute %q in requestAttributes is invalid", inner))
					}
				}
			}
		}
	}
	walk(raw)
}

func validateMappingPIP(p *model.PIP, allPIPs map[string]string, errs *[]model.Error) {
	lim := newPIPDiagLimiter(p.Name, errs)
	for _, field := range []struct {
		name string
		raw  json.RawMessage
	}{
		{"productMapping", p.ProductMapping},
		{"customMapping", p.CustomMapping},
	} {
		if len(field.raw) == 0 || !json.Valid(field.raw) {
			continue
		}
		members, ok := scanObjectMembers(field.raw)
		if !ok {
			continue
		}
		slices.SortFunc(members, func(a, b jsonMember) int { return strings.Compare(a.key, b.key) })
		for _, m := range members {
			if lim.full() {
				return
			}
			attrKey := m.key
			if !strings.HasPrefix(attrKey, "subject.") || len(attrKey) == len("subject.") {
				lim.add(model.FormatInvalid, fmt.Sprintf("attribute %q in %s must start with subject.", attrKey, field.name))
				continue
			}
			validatePIPSubjectAttrRef(attrKey, field.name, allPIPs, lim)
		}
	}
}

func validatePIPSubjectAttrRef(attr, where string, allPIPs map[string]string, lim *pipDiagLimiter) {
	if isBuiltInPIPSubjectAttr(attr) {
		return
	}
	if !pipNameRE.MatchString(attr) {
		lim.add(model.FormatInvalid, fmt.Sprintf("subject attribute %q in %s is invalid", attr, where))
		return
	}
	refType, ok := allPIPs[attr]
	if !ok {
		lim.add(model.PIPNotDeclared, fmt.Sprintf("PIP %q referenced in %s is not declared", attr, where))
		return
	}
	if refType != "HEADER" && refType != "TOKEN" {
		lim.add(model.FormatInvalid, invalidPIPTypeRefText(attr, where, refType))
	}
}

func isKnownPIPType(t string) bool {
	switch t {
	case "GENERAL", "FILTERED", "HEADER", "TOKEN", "MAPPING", "PERMISSION_SCOPE":
		return true
	}
	return false
}

type jsonMember struct {
	key      string
	valStart int
	valEnd   int
}

func skipSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func skipString(b []byte, i int) int {
	i++
	for i < len(b) {
		switch b[i] {
		case '\\':
			i += 2
		case '"':
			return i + 1
		default:
			i++
		}
	}
	return i
}

func skipValue(b []byte, i int) int {
	i = skipSpace(b, i)
	if i >= len(b) {
		return i
	}
	switch b[i] {
	case '"':
		return skipString(b, i)
	case '[', '{':
		depth := 1
		i++
		for i < len(b) && depth > 0 {
			switch b[i] {
			case '"':
				i = skipString(b, i)
			case '[', '{':
				depth++
				i++
			case ']', '}':
				depth--
				i++
			default:
				i++
			}
		}
		return i
	default:
		for i < len(b) {
			switch b[i] {
			case ' ', '\t', '\r', '\n', ',', ']', '}':
				return i
			default:
				i++
			}
		}
		return i
	}
}

func scanObjectMembers(raw []byte) ([]jsonMember, bool) {
	i := skipSpace(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return nil, false
	}
	i = skipSpace(raw, i+1)
	if i < len(raw) && raw[i] == '}' {
		return nil, true
	}
	var members []jsonMember
	var dupIdx map[string]int
	for i < len(raw) {
		keyStart := i
		keyEnd := skipString(raw, keyStart)
		var key string
		if json.Unmarshal(raw[keyStart:keyEnd], &key) != nil {
			return nil, false
		}
		i = skipSpace(raw, keyEnd)
		if i >= len(raw) || raw[i] != ':' {
			return nil, false
		}
		valStart := skipSpace(raw, i+1)
		valEnd := skipValue(raw, valStart)
		if dupIdx == nil {
			if len(members) >= 8 {
				dupIdx = make(map[string]int, len(members)+1)
				for idx, m := range members {
					dupIdx[m.key] = idx
				}
			} else {
				found := false
				for idx := range members {
					if members[idx].key == key {
						members[idx].valStart = valStart
						members[idx].valEnd = valEnd
						found = true
						break
					}
				}
				if !found {
					members = append(members, jsonMember{key: key, valStart: valStart, valEnd: valEnd})
				}
			}
		}
		if dupIdx != nil {
			if idx, ok := dupIdx[key]; ok {
				members[idx].valStart = valStart
				members[idx].valEnd = valEnd
			} else {
				dupIdx[key] = len(members)
				members = append(members, jsonMember{key: key, valStart: valStart, valEnd: valEnd})
			}
		}
		i = skipSpace(raw, valEnd)
		if i < len(raw) && raw[i] == ',' {
			i = skipSpace(raw, i+1)
			continue
		}
		if i < len(raw) && raw[i] == '}' {
			return members, true
		}
		return nil, false
	}
	return nil, false
}

func scanArrayElements(raw []byte, visit func(elem []byte) bool) {
	i := skipSpace(raw, 0)
	if i >= len(raw) || raw[i] != '[' {
		return
	}
	i = skipSpace(raw, i+1)
	if i < len(raw) && raw[i] == ']' {
		return
	}
	for i < len(raw) {
		start := i
		end := skipValue(raw, start)
		if !visit(raw[start:end]) {
			return
		}
		i = skipSpace(raw, end)
		if i < len(raw) && raw[i] == ',' {
			i = skipSpace(raw, i+1)
			continue
		}
		return
	}
}

func isBuiltInPIPSubjectAttr(attr string) bool {
	key, ok := strings.CutPrefix(attr, "subject.")
	return ok && key != "permissions" && isBuiltInSubjectRef(key)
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
