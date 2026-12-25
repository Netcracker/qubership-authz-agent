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

package access

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"authz-agent/components/authz-policy-admin/internal/model"
)

// parseBearerHeader extracts the Bearer token from raw Authorization headers
// (ADR-0092 R1). It returns an empty reason when valid, [ReasonTokenMissing]
// when absent or blank, and [ReasonTokenSchemeInvalid] for multiple headers,
// non-Bearer schemes, empty credentials, or whitespace within credentials.
func parseBearerHeader(values [][]byte) (token, reason string) {
	if len(values) == 0 {
		return "", ReasonTokenMissing
	}
	if len(values) > 1 {
		return "", ReasonTokenSchemeInvalid
	}
	raw := trimHTTPOWS(values[0])
	if len(raw) == 0 {
		return "", ReasonTokenMissing
	}
	space := bytes.IndexByte(raw, ' ')
	if space < 0 {
		return "", ReasonTokenSchemeInvalid
	}
	scheme := string(raw[:space])
	if !strings.EqualFold(scheme, "Bearer") {
		return "", ReasonTokenSchemeInvalid
	}
	rest := raw[space+1:]
	for len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	if len(rest) == 0 || bytes.ContainsAny(rest, " \t\r\n") {
		return "", ReasonTokenSchemeInvalid
	}
	return string(rest), ""
}

// trimHTTPOWS trims optional ASCII horizontal whitespace (SP and HTAB) from
// both ends of b.
func trimHTTPOWS(b []byte) []byte {
	return bytes.Trim(b, " \t")
}

// tenantSyntaxProblem returns a description of the first OpenAPI tenant syntax
// rule s violates (ADR-0108 R10), or "" when s is valid.
func tenantSyntaxProblem(s string) string {
	switch {
	case len(s) > maxTenantBytes:
		return "is longer than 128 bytes"
	case !utf8.ValidString(s):
		return "is not valid UTF-8"
	case strings.ContainsFunc(s, unicode.IsControl):
		return "holds a control character"
	default:
		return ""
	}
}

// parseSelectorValues inspects repeated values of one tenant selector (query
// parameter or header), ignoring empty values. Conflicting non-empty values or
// a value violating the OpenAPI tenant syntax produce a [model.FormatInvalid]
// error naming source (ADR-0111 R3, R9).
func parseSelectorValues(values [][]byte, source string) (string, []model.Error) {
	var selected string
	hasSelected := false
	for _, raw := range values {
		if len(raw) == 0 {
			continue
		}
		v := string(raw)
		if !hasSelected {
			selected = v
			hasSelected = true
			continue
		}
		if v != selected {
			return "", []model.Error{{
				Code: model.FormatInvalid,
				Text: source + " has conflicting non-empty values",
			}}
		}
	}
	if !hasSelected {
		return "", nil
	}
	if problem := tenantSyntaxProblem(selected); problem != "" {
		return "", []model.Error{{
			Code: model.FormatInvalid,
			Text: source + " " + problem,
		}}
	}
	return selected, nil
}
