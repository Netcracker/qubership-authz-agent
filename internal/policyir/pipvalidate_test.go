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
	"slices"
	"strings"
	"testing"
)

func TestValidatePIP_AcceptsValidDeclarations(t *testing.T) {
	cases := []struct {
		name string
		pip  *PIP
	}{
		{
			name: "HEADER with header",
			pip:  &PIP{Name: "subject.hdr", Type: PIPHeader, Header: "X-Tenant-Id"},
		},
		{
			name: "HEADER with caller-owned prohibited header name is accepted structurally",
			pip:  &PIP{Name: "subject.hdr_auth", Type: PIPHeader, Header: "Authorization"},
		},
		{
			name: "TOKEN with claim and UUID return type",
			pip:  &PIP{Name: "subject.tok", Type: PIPToken, ReturnType: "UUID", Claim: "email"},
		},
		{
			name: "TOKEN with sibling name outside subject.permissions namespace",
			pip:  &PIP{Name: "subject.permissionsBackup", Type: PIPToken, Claim: "c"},
		},
		{
			name: "TOKEN with sibling name outside subject.permissionScope namespace",
			pip:  &PIP{Name: "subject.permissionScopeCustom", Type: PIPToken, Claim: "c"},
		},
		{
			name: "GENERAL with url, POST, headers, and requestAttributes",
			pip: &PIP{
				Name:       "subject.gen",
				Type:       PIPGeneral,
				ReturnType: "REGULAR",
				URL:        "https://pip.example/v1/${subject.id}",
				HTTPMethod: "POST",
				Headers:    "X-One, X-Two",
				RequestAttributes: map[string]string{
					"u":            `"${subject.id}"`,
					"n":            `"${subject.name}"`,
					"ty":           `"${subject.type}"`,
					"sa":           `"${subject.serviceAccount}"`,
					"r0":           `"${subject.roles}"`,
					"sc":           `"${subject.scopes}"`,
					"pm":           `"${subject.permissions}"`,
					"m2m":          `"${subject.isM2M}"`,
					"custom":       `"prefix-${subject.tok}"`,
					"res":          `"${resource.owner.id}"`,
					"resWild":      `"${resource.m[*]}"`,
					"resIdx":       `"${resource.items[0].id}"`,
					"other1":       `"${subject_id}"`,
					"other2":       `"${resource_id}"`,
					"literal":      `"$price"`,
					"braces":       `"a{b}"`,
					"closeOnly":    `"xsubject}"`,
					"emptyStr":     `""`,
					"unclosed":     `"${unclosed"`,
					"unclosedSubj": `"${subject"`,
					"outerOther":   `"${other-${subject.id}}"`,
					"nested":       `{"inner":["ok","${resource.a[12].b}"]}`,
					"numAndBool":   `{"n":42,"b":true}`,
					"utf8Text":     "\"caf\u00e9\"",
					"largeNum":     `1e400`,
					"hugeNum":      `1e9999`,
					"dupKeys":      `{"a":"${subject.id}","a":"ok"}`,
				},
			},
		},
		{
			name: "GENERAL with whitespace-only url and valid beanName ignores URL-only fields",
			pip: &PIP{
				Name:              "subject.gen_bean_ws_url",
				Type:              PIPGeneral,
				URL:               " \t",
				BeanName:          "customBean",
				HTTPMethod:        "DELETE",
				Headers:           " , ",
				RequestAttributes: map[string]string{"t": `"${subject.tok}"`},
			},
		},
		{
			name: "GENERAL with beanName only ignores headers and httpMethod",
			pip: &PIP{
				Name:              "subject.gen_bean",
				Type:              PIPGeneral,
				BeanName:          "customBean",
				HTTPMethod:        "DELETE",
				Headers:           " , ",
				RequestAttributes: map[string]string{"t": `"${subject.tok}"`},
			},
		},
		{
			name: "GENERAL with caller-owned non-HTTP url and prohibited headers is accepted structurally",
			pip: &PIP{
				Name:    "subject.gen_policy_boundary",
				Type:    PIPGeneral,
				URL:     "ftp://pip.example/path",
				Headers: "Authorization, tenant",
			},
		},
		{
			name: "GENERAL with JSON and caller-owned uncompilable dollar jsonPath is accepted structurally",
			pip: &PIP{
				Name:       "subject.gen_json_uncompilable",
				Type:       PIPGeneral,
				ReturnType: "JSON",
				URL:        "https://pip.example/json",
				JSONPath:   "$.items[",
			},
		},
		{
			name: "GENERAL with url and beanName",
			pip: &PIP{
				Name:       "subject.gen_both",
				Type:       PIPGeneral,
				URL:        "https://pip.example/gen",
				BeanName:   "customBean",
				HTTPMethod: "GET",
			},
		},
		{
			name: "GENERAL with JSON return type and root jsonPath",
			pip: &PIP{
				Name:       "subject.gen_json_root",
				Type:       PIPGeneral,
				ReturnType: "JSON",
				URL:        "https://pip.example/json",
				JSONPath:   "$",
			},
		},
		{
			name: "GENERAL with JSON return type and dotted jsonPath",
			pip: &PIP{
				Name:       "subject.gen_json",
				Type:       PIPGeneral,
				ReturnType: "JSON",
				URL:        "https://pip.example/json",
				JSONPath:   "$.items[0].id",
			},
		},
		{
			name: "FILTERED with url, resourceType, headers, and requestAttributes ignores httpMethod",
			pip: &PIP{
				Name:              "subject.filt",
				Type:              PIPFiltered,
				ReturnType:        "REGULAR",
				URL:               "https://pip.example/filt",
				HTTPMethod:        "DELETE",
				Headers:           "X-One, X-Two",
				ResourceType:      "Order",
				RequestAttributes: map[string]string{"k": `"${resource.items[0].id}"`},
			},
		},
		{
			name: "FILTERED with whitespace-only url and valid beanName ignores URL-only fields",
			pip: &PIP{
				Name:              "subject.filt_bean_ws_url",
				Type:              PIPFiltered,
				URL:               " \t",
				BeanName:          "filteredBean",
				Headers:           " , ",
				ResourceType:      " ",
				RequestAttributes: map[string]string{"k": `"${subject.id}"`},
			},
		},
		{
			name: "FILTERED with beanName only omits resourceType and ignores headers",
			pip: &PIP{
				Name:              "subject.filt_bean",
				Type:              PIPFiltered,
				BeanName:          "filteredBean",
				Headers:           " , ",
				RequestAttributes: map[string]string{"k": `"${subject.id}"`},
			},
		},
		{
			name: "FILTERED with url and beanName requires resourceType",
			pip: &PIP{
				Name:         "subject.filt_both",
				Type:         PIPFiltered,
				URL:          "https://pip.example/filt",
				BeanName:     "filteredBean",
				ResourceType: "Order",
			},
		},
		{
			name: "PERMISSION_SCOPE root name",
			pip: &PIP{
				Name: "subject.permissionScope",
				Type: PIPPermissionScope,
				URL:  "https://pip.example/scope",
			},
		},
		{
			name: "PERMISSION_SCOPE nested name",
			pip: &PIP{
				Name: "subject.permissionScope.custom",
				Type: PIPPermissionScope,
				URL:  "https://pip.example/scope",
			},
		},
		{
			name: "MAPPING root name with ASCII-whitespace-padded productMapping and customMapping",
			pip: &PIP{
				Name:           "subject.permissions",
				Type:           PIPMapping,
				ProductMapping: " \t{\"subject.roles\":{\"ADMIN\":[\"p1\"]},\"subject.tok\":{\"v\":[\"p2\"]}}\n",
				CustomMapping:  `{"subject.hdr":{"v":["p3"]}}`,
			},
		},
		{
			name: "MAPPING nested name without mappings",
			pip: &PIP{
				Name: "subject.permissions.a_1",
				Type: PIPMapping,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidatePIP(tc.pip); got != nil {
				t.Errorf("ValidatePIP(%+v) = %+v, want nil", tc.pip, got)
			}
		})
	}
}

func TestValidatePIP_RejectsInvalidDeclarations(t *testing.T) {
	cases := []struct {
		name      string
		pip       *PIP
		wantField string
		wantText  string
	}{
		{
			name:      "nil declaration",
			pip:       nil,
			wantField: "",
			wantText:  "PIP declaration is nil",
		},
		{
			name:      "isolated declaration",
			pip:       &PIP{Name: "subject.dup", Isolated: "duplicate PIP declaration"},
			wantField: "",
			wantText:  "duplicate PIP declaration",
		},
		{
			name:      "empty pipType",
			pip:       &PIP{Name: "subject.x", Type: ""},
			wantField: "pipType",
			wantText:  `pipType "" must be one of GENERAL, FILTERED, HEADER, TOKEN, MAPPING, PERMISSION_SCOPE`,
		},
		{
			name:      "unknown pipType",
			pip:       &PIP{Name: "subject.x", Type: PIPType("CUSTOM")},
			wantField: "pipType",
			wantText:  `pipType "CUSTOM" must be one of`,
		},
		{
			name:      "unknown pipType with JSON return type reports only pipType",
			pip:       &PIP{Name: "subject.x", Type: PIPType("CUSTOM"), ReturnType: "JSON"},
			wantField: "pipType",
			wantText:  `pipType "CUSTOM" must be one of`,
		},
		{
			name:      "unknown pipType with reserved permissions name reports only pipType",
			pip:       &PIP{Name: "subject.permissions", Type: PIPType("CUSTOM")},
			wantField: "pipType",
			wantText:  `pipType "CUSTOM" must be one of`,
		},
		{
			name:      "empty pipType with reserved permissionScope name reports only pipType",
			pip:       &PIP{Name: "subject.permissionScope", Type: ""},
			wantField: "pipType",
			wantText:  `pipType "" must be one of`,
		},
		{
			name:      "MAPPING with malformed descendant under subject.permissions reports only syntax",
			pip:       &PIP{Name: "subject.permissions.bad-key", Type: PIPMapping},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "PERMISSION_SCOPE with malformed descendant under subject.permissionScope reports only syntax",
			pip:       &PIP{Name: "subject.permissionScope.bad-key", Type: PIPPermissionScope, URL: "https://p"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "empty name",
			pip:       &PIP{Name: "", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "bare subject name without segment",
			pip:       &PIP{Name: "subject", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "subject dot name without identifier",
			pip:       &PIP{Name: "subject.", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "name missing subject prefix",
			pip:       &PIP{Name: "other.x", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "name with digit-starting segment",
			pip:       &PIP{Name: "subject.1bad", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "name with hyphen",
			pip:       &PIP{Name: "subject.a-b", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "subject.permissions reserved for MAPPING",
			pip:       &PIP{Name: "subject.permissions", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "reserved for MAPPING",
		},
		{
			name:      "subject.permissions.sub reserved for MAPPING",
			pip:       &PIP{Name: "subject.permissions.sub", Type: PIPGeneral, URL: "https://p"},
			wantField: "name",
			wantText:  "reserved for MAPPING",
		},
		{
			name:      "MAPPING requires subject.permissions namespace",
			pip:       &PIP{Name: "subject.other", Type: PIPMapping},
			wantField: "name",
			wantText:  "must be subject.permissions or start with subject.permissions.",
		},
		{
			name:      "MAPPING rejects non-dotted sibling subject.permissionsBackup",
			pip:       &PIP{Name: "subject.permissionsBackup", Type: PIPMapping},
			wantField: "name",
			wantText:  "must be subject.permissions or start with subject.permissions.",
		},
		{
			name:      "subject.permissionScope reserved for PERMISSION_SCOPE",
			pip:       &PIP{Name: "subject.permissionScope", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "reserved for PERMISSION_SCOPE",
		},
		{
			name:      "subject.permissionScope.sub reserved for PERMISSION_SCOPE",
			pip:       &PIP{Name: "subject.permissionScope.sub", Type: PIPGeneral, URL: "https://p"},
			wantField: "name",
			wantText:  "reserved for PERMISSION_SCOPE",
		},
		{
			name:      "PERMISSION_SCOPE requires subject.permissionScope namespace",
			pip:       &PIP{Name: "subject.scope", Type: PIPPermissionScope, URL: "https://p"},
			wantField: "name",
			wantText:  "must be subject.permissionScope or start with subject.permissionScope.",
		},
		{
			name:      "PERMISSION_SCOPE rejects non-dotted sibling subject.permissionScopeCustom",
			pip:       &PIP{Name: "subject.permissionScopeCustom", Type: PIPPermissionScope, URL: "https://p"},
			wantField: "name",
			wantText:  "must be subject.permissionScope or start with subject.permissionScope.",
		},
		{
			name:      "invalid return type",
			pip:       &PIP{Name: "subject.t", Type: PIPToken, Claim: "c", ReturnType: "TEXT"},
			wantField: "type",
			wantText:  `type "TEXT" must be one of UUID, REGULAR, JSON`,
		},
		{
			name:      "JSON return type disallowed on TOKEN",
			pip:       &PIP{Name: "subject.t", Type: PIPToken, Claim: "c", ReturnType: "JSON", JSONPath: "$.a"},
			wantField: "type",
			wantText:  "JSON return type is not allowed for TOKEN PIP",
		},
		{
			name:      "JSON return type disallowed on FILTERED",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, URL: "https://p", ResourceType: "Order", ReturnType: "JSON", JSONPath: "$.a"},
			wantField: "type",
			wantText:  "JSON return type is not allowed for FILTERED PIP",
		},
		{
			name:      "JSON return type requires non-blank jsonPath",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", ReturnType: "JSON", JSONPath: "   "},
			wantField: "jsonPath",
			wantText:  "jsonPath is required when type is JSON",
		},
		{
			name:      "JSON return type requires leading dollar",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", ReturnType: "JSON", JSONPath: "items.id"},
			wantField: "jsonPath",
			wantText:  "must start with '$'",
		},
		{
			name:      "HEADER requires non-blank header",
			pip:       &PIP{Name: "subject.h", Type: PIPHeader, Header: " \t "},
			wantField: "header",
			wantText:  "HEADER PIP requires a non-blank header",
		},
		{
			name:      "TOKEN requires non-blank claim",
			pip:       &PIP{Name: "subject.t", Type: PIPToken, Claim: "  "},
			wantField: "claim",
			wantText:  "TOKEN PIP requires a non-blank claim",
		},
		{
			name:      "PERMISSION_SCOPE requires non-blank url",
			pip:       &PIP{Name: "subject.permissionScope", Type: PIPPermissionScope, URL: " "},
			wantField: "url",
			wantText:  "PERMISSION_SCOPE PIP requires a non-blank url",
		},
		{
			name:      "GENERAL requires url or beanName",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral},
			wantField: "url",
			wantText:  "GENERAL PIP requires either url or beanName",
		},
		{
			name:      "GENERAL rejects whitespace-only url and beanName",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: " ", BeanName: "\t"},
			wantField: "url",
			wantText:  "GENERAL PIP requires either url or beanName",
		},
		{
			name:      "FILTERED requires url or beanName",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered},
			wantField: "url",
			wantText:  "FILTERED PIP requires either url or beanName",
		},
		{
			name:      "FILTERED rejects whitespace-only url and beanName",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, URL: " ", BeanName: "\t"},
			wantField: "url",
			wantText:  "FILTERED PIP requires either url or beanName",
		},
		{
			name:      "GENERAL rejects blank header entry",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", Headers: "X-A, ,X-B"},
			wantField: "headers",
			wantText:  "headers must not contain a blank header name",
		},
		{
			name:      "GENERAL bounds repeated blank header entries to one error",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", Headers: strings.Repeat(",", 1000)},
			wantField: "headers",
			wantText:  "headers must not contain a blank header name",
		},
		{
			name:      "GENERAL rejects whitespace-only headers",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", Headers: "   "},
			wantField: "headers",
			wantText:  "headers must not contain a blank header name",
		},
		{
			name:      "FILTERED with url requires non-blank resourceType",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, URL: "https://p", ResourceType: " "},
			wantField: "resourceType",
			wantText:  "FILTERED PIP requires a non-blank resourceType",
		},
		{
			name:      "GENERAL rejects DELETE httpMethod",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", HTTPMethod: "DELETE"},
			wantField: "httpMethod",
			wantText:  `httpMethod "DELETE" must be GET or POST`,
		},
		{
			name:      "GENERAL rejects whitespace-only httpMethod",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", HTTPMethod: "  "},
			wantField: "httpMethod",
			wantText:  `httpMethod "  " must be GET or POST`,
		},
		{
			name:      "FILTERED with url rejects blank header entry",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, URL: "https://p", ResourceType: "Order", Headers: "X-A, ,X-B"},
			wantField: "headers",
			wantText:  "headers must not contain a blank header name",
		},
		{
			name:      "GENERAL with url and beanName still rejects invalid httpMethod",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", BeanName: "customBean", HTTPMethod: "DELETE"},
			wantField: "httpMethod",
			wantText:  `httpMethod "DELETE" must be GET or POST`,
		},
		{
			name:      "GENERAL with url and beanName still rejects blank header entry",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", BeanName: "customBean", Headers: "X-A, ,X-B"},
			wantField: "headers",
			wantText:  "headers must not contain a blank header name",
		},
		{
			name:      "FILTERED with url and beanName still rejects missing resourceType",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, URL: "https://p", BeanName: "filteredBean"},
			wantField: "resourceType",
			wantText:  "FILTERED PIP requires a non-blank resourceType",
		},
		{
			name:      "FILTERED with url and beanName still rejects blank header entry",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, URL: "https://p", BeanName: "filteredBean", ResourceType: "Order", Headers: " , "},
			wantField: "headers",
			wantText:  "headers must not contain a blank header name",
		},
		{
			name:      "requestAttributes rejects top-level placeholder key",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"${subject.id}": `"v"`}},
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects nested placeholder key",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"nested": `{"key-${subject.id}":"v"}`}},
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes reports only placeholder key for bare subject key",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"nested": `{"${subject}":"v"}`}},
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects placeholder key inside array object",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"arr": `[{"k-${}":"v"}]`}},
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects invalid placeholder in later array element",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"arr": `["ok","${subject.bad-key}"]`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects shadowed bare subject in duplicate object key",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"obj": `{"a":"${subject}","a":"ok"}`}},
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects shadowed placeholder key in duplicate object key",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"obj": `{"a":{"${subject.id}":"v"},"a":"ok"}`}},
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects invalid second occurrence of duplicate object key",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"obj": `{"a":"ok","a":"${subject.bad-key}"}`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid member after nested object",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"obj": `{"a":{"x":"ok"},"b":"${subject.bad-key}"}`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid element after nested array",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"arr": `[["ok"],"${subject.bad-key}"]`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects trailing comma in JSON object",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `{"a":1,}`}},
			wantField: "requestAttributes",
			wantText:  "is not valid JSON",
		},
		{
			name:      "requestAttributes rejects malformed JSON object value",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `{"a":bad}`}},
			wantField: "requestAttributes",
			wantText:  "is not valid JSON",
		},
		{
			name:      "requestAttributes rejects malformed JSON array element",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `[bad]`}},
			wantField: "requestAttributes",
			wantText:  "is not valid JSON",
		},
		{
			name:      "requestAttributes rejects unclosed JSON object without leaking placeholder errors",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `{"a":"${subject}"`}},
			wantField: "requestAttributes",
			wantText:  "is not valid JSON",
		},
		{
			name:      "requestAttributes rejects empty JSON value",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": ""}},
			wantField: "requestAttributes",
			wantText:  "is not valid JSON",
		},
		{
			name:      "requestAttributes rejects invalid JSON value",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": "{bad"}},
			wantField: "requestAttributes",
			wantText:  "is not valid JSON",
		},
		{
			name:      "requestAttributes rejects invalid UTF-8 JSON value",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": "\"\xff\""}},
			wantField: "requestAttributes",
			wantText:  "invalid UTF-8",
		},
		{
			name:      "requestAttributes rejects trailing data after JSON value",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"v" 123`}},
			wantField: "requestAttributes",
			wantText:  "is not valid JSON",
		},
		{
			name:      "requestAttributes rejects bare subject placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject}"`}},
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects nested bare subject placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${other-${subject}}"`}},
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects immediately nested bare subject placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${${subject}}"`}},
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects one-char nested bare subject placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${a${subject}}"`}},
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects invalid subject after empty placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${}${subject.bad-key}"`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid subject in span after nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${a${b}}c${subject.bad-key}"`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects nested invalid subject attribute",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${other-${subject.bad-key}}"`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects nested invalid resource attribute",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${other-${resource.bad-key}}"`}},
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer bare subject interrupted by nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject${foo}}"`}},
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer bare resource interrupted by nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${resource${foo}}"`}},
			wantField: "requestAttributes",
			wantText:  `nested placeholder "resource" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer subject interrupted by nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject.${subject.id}}"`}},
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject." in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer valid subject name interrupted by nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject.id${foo}}"`}},
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject.id" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer malformed subject before nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject.bad-key${foo}}"`}},
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer resource interrupted by nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${resource.${subject.id}}"`}},
			wantField: "requestAttributes",
			wantText:  `nested placeholder "resource." in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer valid resource name interrupted by nested placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${resource.id${foo}}"`}},
			wantField: "requestAttributes",
			wantText:  `nested placeholder "resource.id" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid subject attribute",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject.bad-key}"`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid second placeholder in one string",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject.id}-${subject.bad-key}"`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects bare subject dot",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${subject.}"`}},
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject." in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects bare resource placeholder",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${resource}"`}},
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid resource attribute",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `"${resource.bad-key}"`}},
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes still validated on beanName-only GENERAL",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, BeanName: "b", RequestAttributes: map[string]string{"k": `"${resource.bad-key}"`}},
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects malformed non-numeric index on URL-backed FILTERED",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, URL: "https://p", ResourceType: "Order", RequestAttributes: map[string]string{"k": `"${resource.items[abc].id}"`}},
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.items[abc].id" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects empty index on beanName-only FILTERED",
			pip:       &PIP{Name: "subject.f", Type: PIPFiltered, BeanName: "b", RequestAttributes: map[string]string{"k": `"${resource.items[].id}"`}},
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.items[].id" in requestAttributes is invalid`,
		},
		{
			name:      "MAPPING rejects invalid UTF-8 in productMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: "{\"subject.roles\":\"\xff\"}"},
			wantField: "productMapping",
			wantText:  "productMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects invalid UTF-8 in customMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, CustomMapping: "{\"subject.hdr\":\"\xff\"}"},
			wantField: "customMapping",
			wantText:  "customMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects non-JSON leading NBSP whitespace around productMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: "\u00a0{\"subject.roles\":{}}"},
			wantField: "productMapping",
			wantText:  "productMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects non-JSON trailing NBSP whitespace around productMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: "{\"subject.roles\":{}}\u00a0"},
			wantField: "productMapping",
			wantText:  "productMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects form-feed whitespace around customMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, CustomMapping: "\f{\"subject.roles\":{}}"},
			wantField: "customMapping",
			wantText:  "customMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects whitespace-only productMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: "   "},
			wantField: "productMapping",
			wantText:  "productMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects non-object productMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: `[]`},
			wantField: "productMapping",
			wantText:  "productMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects literal null customMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, CustomMapping: `null`},
			wantField: "customMapping",
			wantText:  "customMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects invalid JSON customMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, CustomMapping: `{bad`},
			wantField: "customMapping",
			wantText:  "customMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects key without subject prefix",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: `{"roles":{"ADMIN":["p"]}}`},
			wantField: "productMapping",
			wantText:  `attribute "roles" in productMapping must start with subject.`,
		},
		{
			name:      "MAPPING rejects bare subject key without dot",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: `{"subject":{"ADMIN":["p"]}}`},
			wantField: "productMapping",
			wantText:  `attribute "subject" in productMapping must start with subject.`,
		},
		{
			name:      "MAPPING rejects bare subject dot key",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, ProductMapping: `{"subject.":{"ADMIN":["p"]}}`},
			wantField: "productMapping",
			wantText:  `subject attribute "subject." in productMapping is invalid`,
		},
		{
			name:      "MAPPING rejects bare subject dot key in customMapping",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, CustomMapping: `{"subject.":{"v":["p"]}}`},
			wantField: "customMapping",
			wantText:  `subject attribute "subject." in customMapping is invalid`,
		},
		{
			name:      "MAPPING rejects invalid subject identifier key",
			pip:       &PIP{Name: "subject.permissions.a", Type: PIPMapping, CustomMapping: `{"subject.bad-key":{"v":["p"]}}`},
			wantField: "customMapping",
			wantText:  `subject attribute "subject.bad-key" in customMapping is invalid`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ValidatePIP(tc.pip)
			if len(got) != 1 || got[0].Field != tc.wantField || !strings.Contains(got[0].Error(), tc.wantText) {
				t.Errorf("ValidatePIP(%+v) = %+v, want 1 error with Field=%q and Text containing %q",
					tc.pip, got, tc.wantField, tc.wantText)
			}
		})
	}
}

func TestValidatePIP_CollectsMultipleIndependentErrorsInOrder(t *testing.T) {
	t.Run("multiple independent field errors", func(t *testing.T) {
		p := &PIP{
			Name:       "subject.1bad",
			Type:       PIPHeader,
			ReturnType: "TEXT",
			Header:     " ",
		}
		got := ValidatePIP(p)
		wantFields := []string{"name", "type", "header"}
		var gotFields []string
		for _, e := range got {
			gotFields = append(gotFields, e.Field)
		}
		if !slices.Equal(gotFields, wantFields) {
			t.Errorf("ValidatePIP(%+v) fields = %v (errs=%+v), want %v", p, gotFields, got, wantFields)
		}
	})

	t.Run("sorted top-level requestAttributes and document-order nested object members", func(t *testing.T) {
		p := &PIP{
			Name: "subject.g",
			Type: PIPGeneral,
			URL:  "https://p",
			RequestAttributes: map[string]string{
				"z": `"${subject.bad-z}"`,
				"a": `{"z":"${resource.bad-z}","a":"${resource.bad-a}"}`,
			},
		}
		got := ValidatePIP(p)
		wantSubstrings := []string{"resource.bad-z", "resource.bad-a", "subject.bad-z"}
		if len(got) != len(wantSubstrings) {
			t.Fatalf("ValidatePIP(%+v) = %+v, want %d errors", p, got, len(wantSubstrings))
		}
		for i, want := range wantSubstrings {
			if !strings.Contains(got[i].Text, want) {
				t.Errorf("ValidatePIP(%+v)[%d].Text = %q, want substring %q", p, i, got[i].Text, want)
			}
		}
	})

	t.Run("duplicate JSON object keys both invalid in document order", func(t *testing.T) {
		p := &PIP{
			Name:              "subject.g",
			Type:              PIPGeneral,
			URL:               "https://p",
			RequestAttributes: map[string]string{"obj": `{"a":"${subject}","a":"${resource}"}`},
		}
		got := ValidatePIP(p)
		if len(got) != 2 ||
			!strings.Contains(got[0].Text, "bare ${subject}") ||
			!strings.Contains(got[1].Text, `resource attribute "resource"`) {
			t.Errorf("ValidatePIP(%+v) = %+v, want bare subject then resource error", p, got)
		}
	})

	t.Run("multiple invalid JSON array elements in element order", func(t *testing.T) {
		p := &PIP{
			Name:              "subject.g",
			Type:              PIPGeneral,
			URL:               "https://p",
			RequestAttributes: map[string]string{"arr": `["ok","${subject.bad-1}","${resource.bad-2}"]`},
		}
		got := ValidatePIP(p)
		if len(got) != 2 ||
			!strings.Contains(got[0].Text, `subject attribute "subject.bad-1"`) ||
			!strings.Contains(got[1].Text, `resource attribute "resource.bad-2"`) {
			t.Errorf("ValidatePIP(%+v) = %+v, want subject.bad-1 then resource.bad-2", p, got)
		}
	})

	t.Run("invalid JSON in one requestAttributes entry does not skip later keys", func(t *testing.T) {
		p := &PIP{
			Name: "subject.g",
			Type: PIPGeneral,
			URL:  "https://p",
			RequestAttributes: map[string]string{
				"a": "{bad",
				"b": `"${subject.bad-b}"`,
			},
		}
		got := ValidatePIP(p)
		if len(got) != 2 || !strings.Contains(got[0].Text, "is not valid JSON") ||
			!strings.Contains(got[1].Text, "subject.bad-b") {
			t.Errorf("ValidatePIP(%+v) = %+v, want 2 errors (invalid JSON then subject.bad-b)", p, got)
		}
	})

	t.Run("invalid productMapping does not skip customMapping", func(t *testing.T) {
		p := &PIP{
			Name:           "subject.permissions.a",
			Type:           PIPMapping,
			ProductMapping: `[]`,
			CustomMapping:  `[]`,
		}
		got := ValidatePIP(p)
		if len(got) != 2 || got[0].Field != "productMapping" || got[1].Field != "customMapping" {
			t.Errorf("ValidatePIP(%+v) = %+v, want productMapping and customMapping errors", p, got)
		}
	})

	t.Run("invalid mapping key does not skip later keys", func(t *testing.T) {
		p := &PIP{
			Name:           "subject.permissions.a",
			Type:           PIPMapping,
			ProductMapping: `{"roles":{},"subject.bad-key":{}}`,
		}
		got := ValidatePIP(p)
		if len(got) != 2 || !strings.Contains(got[0].Text, `"roles"`) ||
			!strings.Contains(got[1].Text, `"subject.bad-key"`) {
			t.Errorf("ValidatePIP(%+v) = %+v, want 2 errors (roles and subject.bad-key)", p, got)
		}
	})

	t.Run("malformed descendant under reserved namespace reports both syntax and reserved errors", func(t *testing.T) {
		p := &PIP{
			Name:  "subject.permissions.bad-key",
			Type:  PIPToken,
			Claim: "c",
		}
		got := ValidatePIP(p)
		if len(got) != 2 ||
			!strings.Contains(got[0].Text, "must match subject.<identifier>") ||
			!strings.Contains(got[1].Text, "reserved for MAPPING") {
			t.Errorf("ValidatePIP(%+v) = %+v, want syntax and reserved-namespace errors", p, got)
		}
	})

	t.Run("interrupted outer placeholder and invalid nested inner placeholder both report", func(t *testing.T) {
		p := &PIP{
			Name:              "subject.g",
			Type:              PIPGeneral,
			URL:               "https://p",
			RequestAttributes: map[string]string{"k": `"${subject.bad-key${resource.bad-key}}"`},
		}
		got := ValidatePIP(p)
		if len(got) != 2 ||
			!strings.Contains(got[0].Text, `nested placeholder "subject.bad-key"`) ||
			!strings.Contains(got[1].Text, `resource attribute "resource.bad-key"`) {
			t.Errorf("ValidatePIP(%+v) = %+v, want outer nested and inner resource errors", p, got)
		}
	})
}

// FromRegular stays tolerant for legacy exports while ValidatePIP rejects
// declarations that violate strict write-time structural rules (ADR-0090 rule 4).
func TestValidatePIP_FromRegularToleranceVsStrictValidation(t *testing.T) {
	sets := []byte(`{"policySets":[]}`)
	pips := []byte(`{"pips":[
		{"tenantId":"t1","name":"subject.bean","pipType":"GENERAL","beanName":"javaBean"},
		{"tenantId":"t1","name":"subject.missingClaim","pipType":"TOKEN"}
	]}`)

	exp, err := FromRegular(sets, pips)
	if err != nil {
		t.Fatalf("FromRegular() unexpected error: %v", err)
	}
	if len(exp.Failed) != 0 {
		t.Fatalf("FromRegular() failed tenants = %v, want none", exp.Failed)
	}
	tree := exp.Trees["t1"]
	if tree == nil {
		t.Fatalf("FromRegular() missing tree for tenant t1")
	}

	beanPIP, ok := tree.PIP("subject.bean")
	if !ok {
		t.Fatalf("tree.PIP(subject.bean) = false, want true")
	}
	if got := ValidatePIP(beanPIP); got != nil {
		t.Errorf("ValidatePIP(subject.bean) = %+v, want nil", got)
	}

	missingClaim, ok := tree.PIP("subject.missingClaim")
	if !ok {
		t.Fatalf("tree.PIP(subject.missingClaim) = false, want true")
	}
	got := ValidatePIP(missingClaim)
	if len(got) != 1 || got[0].Field != "claim" || !strings.Contains(got[0].Text, "TOKEN PIP requires a non-blank claim") {
		t.Errorf("ValidatePIP(subject.missingClaim) = %+v, want 1 claim error", got)
	}
}
