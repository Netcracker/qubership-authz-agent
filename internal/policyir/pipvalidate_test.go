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

// pipFromJSON decodes one PIP declaration JSON object through FromRegular and
// fails the test if the reader fails, drops, or isolates it.
func pipFromJSON(t *testing.T, declJSON string) *PIP {
	t.Helper()
	trimmed := strings.TrimSpace(declJSON)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		t.Fatalf("pipFromJSON(%q): expected a JSON object", declJSON)
	}
	body := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	withTenant := `{"tenantId":"t"}`
	if body != "" {
		withTenant = `{"tenantId":"t",` + body + `}`
	}
	exp, err := FromRegular([]byte(`{"policySets":[]}`), []byte(`{"pips":[`+withTenant+`]}`))
	if err != nil {
		t.Fatalf("FromRegular(%s) unexpected error: %v", declJSON, err)
	}
	if len(exp.Failed) != 0 {
		t.Fatalf("FromRegular(%s) failed tenants = %v, want none", declJSON, exp.Failed)
	}
	if len(exp.Orphans) != 0 {
		t.Fatalf("FromRegular(%s) orphans = %v, want none", declJSON, exp.Orphans)
	}
	if len(exp.Dropped) != 0 {
		t.Fatalf("FromRegular(%s) dropped = %v, want none", declJSON, exp.Dropped)
	}
	tree := exp.Trees["t"]
	if tree == nil || len(tree.PIPs) != 1 {
		t.Fatalf("FromRegular(%s) tree = %+v, want 1 PIP", declJSON, tree)
	}
	return tree.PIPs[0]
}

func TestValidatePIP_AcceptsValidDeclarations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		json     string
		wantRefs []string
	}{
		{
			name: "HEADER with header",
			json: `{"name":"subject.hdr","pipType":"HEADER","header":"X-Tenant-Id"}`,
		},
		{
			name: "HEADER with caller-owned prohibited header name is accepted structurally",
			json: `{"name":"subject.hdr_auth","pipType":"HEADER","header":"Authorization"}`,
		},
		{
			name: "TOKEN with claim and UUID return type",
			json: `{"name":"subject.tok","pipType":"TOKEN","type":"UUID","claim":"email"}`,
		},
		{
			name: "TOKEN with sibling name outside subject.permissions namespace",
			json: `{"name":"subject.permissionsBackup","pipType":"TOKEN","claim":"c"}`,
		},
		{
			name: "TOKEN with sibling name outside subject.permissionScope namespace",
			json: `{"name":"subject.permissionScopeCustom","pipType":"TOKEN","claim":"c"}`,
		},
		{
			name: "absent pipType reads as GENERAL and passes with url",
			json: `{"name":"subject.gen_default","url":"https://pip.example/gen"}`,
		},
		{
			name: "empty pipType reads as GENERAL and passes with url",
			json: `{"name":"subject.gen_empty_type","pipType":"","url":"https://pip.example/gen"}`,
		},
		{
			name: "null pipType reads as GENERAL and passes with url",
			json: `{"name":"subject.gen_null_type","pipType":null,"url":"https://pip.example/gen"}`,
		},
		{
			name: "GENERAL with null optional fields",
			json: `{"name":"subject.gen_nulls","pipType":"GENERAL","url":"https://pip.example/gen","defaultValue":null,"headers":null,"requestAttributes":null,"cacheable":null,"cachePeriod":null}`,
		},
		{
			name: "GENERAL with single empty headers array entry",
			json: `{"name":"subject.gen_hdr_empty1","pipType":"GENERAL","url":"https://pip.example/gen","headers":[""]}`,
		},
		{
			name: "GENERAL with repeated empty headers array entries",
			json: `{"name":"subject.gen_hdr_empty2","pipType":"GENERAL","url":"https://pip.example/gen","headers":["",""]}`,
		},
		{
			name: "GENERAL with whitespace headers array entry",
			json: `{"name":"subject.gen_hdr_ws","pipType":"GENERAL","url":"https://pip.example/gen","headers":[" "]}`,
		},
		{
			name: "GENERAL with trailing comma in headers string",
			json: `{"name":"subject.gen_hdr_comma","pipType":"GENERAL","url":"https://pip.example/gen","headers":"X-A,"}`,
		},
		{
			name: "GENERAL with url, POST, headers array, and requestAttributes",
			json: `{
				"name": "subject.gen",
				"pipType": "GENERAL",
				"type": "REGULAR",
				"url": "https://pip.example/v1/${subject.urlOnly}",
				"httpMethod": "POST",
				"headers": ["X-One", "X-Two"],
				"requestAttributes": {
					"u": "${subject.id}",
					"n": "${subject.name}",
					"ty": "${subject.type}",
					"sa": "${subject.serviceAccount}",
					"r0": "${subject.roles}",
					"sc": "${subject.scopes}",
					"pm": "${subject.permissions}",
					"m2m": "${subject.isM2M}",
					"custom": "prefix-${subject.tok}",
					"nestedCustom": "${a${subject.x}}",
					"res": "${resource.owner.id}",
					"resWild": "${resource.m[*]}",
					"resIdx": "${resource.items[0].id}",
					"other1": "${subject_id}",
					"other2": "${resource_id}",
					"literal": "$price",
					"braces": "a{b}",
					"closeOnly": "xsubject}",
					"emptyStr": "",
					"unclosed": "${unclosed",
					"unclosedSubj": "${subject",
					"unclosedSubjDot": "${subject.neverClosed",
					"outerOther": "${other-${subject.id}}",
					"nested": {"inner": ["ok", "${resource.a[12].b}", "${subject.arrRef}"]},
					"numAndBool": {"n": 42, "b": true, "z": null},
					"utf8Text": "caf\u00e9",
					"largeNum": 1e400,
					"hugeNum": 1e9999,
					"dupKeys": {"a": "${subject.dup1}", "a": "${subject.dup2}"}
				}
			}`,
			wantRefs: []string{
				"subject.arrRef",
				"subject.dup1",
				"subject.dup2",
				"subject.id",
				"subject.isM2M",
				"subject.name",
				"subject.permissions",
				"subject.roles",
				"subject.scopes",
				"subject.serviceAccount",
				"subject.tok",
				"subject.type",
				"subject.x",
			},
		},
		{
			name:     "GENERAL with whitespace-only url and valid beanName ignores URL-only fields",
			json:     `{"name":"subject.gen_bean_ws_url","pipType":"GENERAL","url":" \t","beanName":"customBean","httpMethod":"DELETE","headers":" , ","requestAttributes":{"t":"${subject.tok}"}}`,
			wantRefs: []string{"subject.tok"},
		},
		{
			name:     "GENERAL with beanName only ignores headers and httpMethod",
			json:     `{"name":"subject.gen_bean","pipType":"GENERAL","beanName":"customBean","httpMethod":"DELETE","headers":" , ","requestAttributes":{"t":"${subject.tok}"}}`,
			wantRefs: []string{"subject.tok"},
		},
		{
			name: "GENERAL with caller-owned non-HTTP url and prohibited headers is accepted structurally",
			json: `{"name":"subject.gen_policy_boundary","pipType":"GENERAL","url":"ftp://pip.example/path","headers":"Authorization, tenant"}`,
		},
		{
			name: "GENERAL with JSON and caller-owned uncompilable dollar jsonPath is accepted structurally",
			json: `{"name":"subject.gen_json_uncompilable","pipType":"GENERAL","type":"JSON","url":"https://pip.example/json","jsonPath":"$.items["}`,
		},
		{
			name: "GENERAL with url and beanName",
			json: `{"name":"subject.gen_both","pipType":"GENERAL","url":"https://pip.example/gen","beanName":"customBean","httpMethod":"GET"}`,
		},
		{
			name: "GENERAL with JSON return type and root jsonPath",
			json: `{"name":"subject.gen_json_root","pipType":"GENERAL","type":"JSON","url":"https://pip.example/json","jsonPath":"$"}`,
		},
		{
			name: "GENERAL with JSON return type and dotted jsonPath",
			json: `{"name":"subject.gen_json","pipType":"GENERAL","type":"JSON","url":"https://pip.example/json","jsonPath":"$.items[0].id"}`,
		},
		{
			name: "FILTERED with url, resourceType, headers, and requestAttributes ignores httpMethod",
			json: `{"name":"subject.filt","pipType":"FILTERED","type":"REGULAR","url":"https://pip.example/filt","httpMethod":"DELETE","headers":"X-One, X-Two","resourceType":"Order","requestAttributes":{"k":"${resource.items[0].id}"}}`,
		},
		{
			name: "FILTERED with url, resourceType, and repeated empty headers array entries",
			json: `{"name":"subject.filt_hdr_empty2","pipType":"FILTERED","url":"https://pip.example/filt","resourceType":"Order","headers":["",""]}`,
		},
		{
			name: "FILTERED with url, resourceType, and trailing comma in headers string",
			json: `{"name":"subject.filt_hdr_comma","pipType":"FILTERED","url":"https://pip.example/filt","resourceType":"Order","headers":"X-A,"}`,
		},
		{
			name:     "FILTERED with whitespace-only url and valid beanName ignores URL-only fields",
			json:     `{"name":"subject.filt_bean_ws_url","pipType":"FILTERED","url":" \t","beanName":"filteredBean","headers":" , ","resourceType":" ","requestAttributes":{"k":"${subject.id}"}}`,
			wantRefs: []string{"subject.id"},
		},
		{
			name:     "FILTERED with beanName only omits resourceType and ignores headers",
			json:     `{"name":"subject.filt_bean","pipType":"FILTERED","beanName":"filteredBean","headers":" , ","requestAttributes":{"k":"${subject.id}"}}`,
			wantRefs: []string{"subject.id"},
		},
		{
			name: "FILTERED with url and beanName requires resourceType",
			json: `{"name":"subject.filt_both","pipType":"FILTERED","url":"https://pip.example/filt","beanName":"filteredBean","resourceType":"Order"}`,
		},
		{
			name: "PERMISSION_SCOPE root name",
			json: `{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"https://pip.example/scope"}`,
		},
		{
			name: "PERMISSION_SCOPE nested name",
			json: `{"name":"subject.permissionScope.custom","pipType":"PERMISSION_SCOPE","url":"https://pip.example/scope"}`,
		},
		{
			name:     "MAPPING root name sorts and deduplicates refs across productMapping and customMapping",
			json:     `{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.tok":{"v":["p2"]},"subject.roles":{"ADMIN":["p1"]}},"customMapping":{"subject.hdr":{"v":["p3"]},"subject.tok":{"v":["p4"]}}}`,
			wantRefs: []string{"subject.hdr", "subject.roles", "subject.tok"},
		},
		{
			name: "MAPPING nested name without mappings",
			json: `{"name":"subject.permissions.a_1","pipType":"MAPPING","productMapping":null,"customMapping":null}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := pipFromJSON(t, tc.json)
			refs, errs := ValidatePIP(p)
			if errs != nil {
				t.Errorf("ValidatePIP(%s) errs = %+v, want nil", tc.json, errs)
			}
			if !slices.Equal(refs, tc.wantRefs) {
				t.Errorf("ValidatePIP(%s) refs = %v, want %v", tc.json, refs, tc.wantRefs)
			}
			if tc.wantRefs == nil && refs != nil {
				t.Errorf("ValidatePIP(%s) refs = %#v, want nil slice", tc.json, refs)
			}
		})
	}
}

func TestValidatePIP_RejectsInvalidDeclarations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		json      string
		wantField string
		wantText  string
		wantRefs  []string
	}{
		{
			name:      "absent pipType defaults to GENERAL and requires url or beanName",
			json:      `{"name":"subject.g"}`,
			wantField: "url",
			wantText:  "GENERAL PIP requires either url or beanName",
		},
		{
			name:      "empty pipType defaults to GENERAL and requires url or beanName",
			json:      `{"name":"subject.g","pipType":""}`,
			wantField: "url",
			wantText:  "GENERAL PIP requires either url or beanName",
		},
		{
			name:      "null pipType defaults to GENERAL and requires url or beanName",
			json:      `{"name":"subject.g","pipType":null}`,
			wantField: "url",
			wantText:  "GENERAL PIP requires either url or beanName",
		},
		{
			name:      "MAPPING with malformed descendant under subject.permissions reports only syntax",
			json:      `{"name":"subject.permissions.bad-key","pipType":"MAPPING"}`,
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "PERMISSION_SCOPE with malformed descendant under subject.permissionScope reports only syntax",
			json:      `{"name":"subject.permissionScope.bad-key","pipType":"PERMISSION_SCOPE","url":"https://p"}`,
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "subject dot name without identifier",
			json:      `{"name":"subject.","pipType":"TOKEN","claim":"c"}`,
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "name with digit-starting segment",
			json:      `{"name":"subject.1bad","pipType":"TOKEN","claim":"c"}`,
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "name with hyphen",
			json:      `{"name":"subject.a-b","pipType":"TOKEN","claim":"c"}`,
			wantField: "name",
			wantText:  "must match subject.<identifier>",
		},
		{
			name:      "subject.permissions reserved for MAPPING",
			json:      `{"name":"subject.permissions","pipType":"TOKEN","claim":"c"}`,
			wantField: "name",
			wantText:  "reserved for MAPPING",
		},
		{
			name:      "subject.permissions.sub reserved for MAPPING",
			json:      `{"name":"subject.permissions.sub","pipType":"GENERAL","url":"https://p"}`,
			wantField: "name",
			wantText:  "reserved for MAPPING",
		},
		{
			name:      "MAPPING requires subject.permissions namespace",
			json:      `{"name":"subject.other","pipType":"MAPPING"}`,
			wantField: "name",
			wantText:  "must be subject.permissions or start with subject.permissions.",
		},
		{
			name:      "MAPPING rejects non-dotted sibling subject.permissionsBackup",
			json:      `{"name":"subject.permissionsBackup","pipType":"MAPPING"}`,
			wantField: "name",
			wantText:  "must be subject.permissions or start with subject.permissions.",
		},
		{
			name:      "subject.permissionScope reserved for PERMISSION_SCOPE",
			json:      `{"name":"subject.permissionScope","pipType":"TOKEN","claim":"c"}`,
			wantField: "name",
			wantText:  "reserved for PERMISSION_SCOPE",
		},
		{
			name:      "subject.permissionScope.sub reserved for PERMISSION_SCOPE",
			json:      `{"name":"subject.permissionScope.sub","pipType":"GENERAL","url":"https://p"}`,
			wantField: "name",
			wantText:  "reserved for PERMISSION_SCOPE",
		},
		{
			name:      "PERMISSION_SCOPE requires subject.permissionScope namespace",
			json:      `{"name":"subject.scope","pipType":"PERMISSION_SCOPE","url":"https://p"}`,
			wantField: "name",
			wantText:  "must be subject.permissionScope or start with subject.permissionScope.",
		},
		{
			name:      "PERMISSION_SCOPE rejects non-dotted sibling subject.permissionScopeCustom",
			json:      `{"name":"subject.permissionScopeCustom","pipType":"PERMISSION_SCOPE","url":"https://p"}`,
			wantField: "name",
			wantText:  "must be subject.permissionScope or start with subject.permissionScope.",
		},
		{
			name:      "invalid return type",
			json:      `{"name":"subject.t","pipType":"TOKEN","claim":"c","type":"TEXT"}`,
			wantField: "type",
			wantText:  `type "TEXT" must be one of UUID, REGULAR, JSON`,
		},
		{
			name:      "JSON return type disallowed on TOKEN",
			json:      `{"name":"subject.t","pipType":"TOKEN","claim":"c","type":"JSON","jsonPath":"$.a"}`,
			wantField: "type",
			wantText:  "JSON return type is not allowed for TOKEN PIP",
		},
		{
			name:      "JSON return type disallowed on FILTERED",
			json:      `{"name":"subject.f","pipType":"FILTERED","url":"https://p","resourceType":"Order","type":"JSON","jsonPath":"$.a"}`,
			wantField: "type",
			wantText:  "JSON return type is not allowed for FILTERED PIP",
		},
		{
			name:      "JSON return type requires non-blank jsonPath",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","type":"JSON","jsonPath":"   "}`,
			wantField: "jsonPath",
			wantText:  "jsonPath is required when type is JSON",
		},
		{
			name:      "JSON return type requires leading dollar",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","type":"JSON","jsonPath":"items.id"}`,
			wantField: "jsonPath",
			wantText:  "must start with '$'",
		},
		{
			name:      "HEADER requires non-blank header",
			json:      `{"name":"subject.h","pipType":"HEADER","header":" \t "}`,
			wantField: "header",
			wantText:  "HEADER PIP requires a non-blank header",
		},
		{
			name:      "TOKEN requires non-blank claim",
			json:      `{"name":"subject.t","pipType":"TOKEN","claim":"  "}`,
			wantField: "claim",
			wantText:  "TOKEN PIP requires a non-blank claim",
		},
		{
			name:      "PERMISSION_SCOPE requires non-blank url",
			json:      `{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":" "}`,
			wantField: "url",
			wantText:  "PERMISSION_SCOPE PIP requires a non-blank url",
		},
		{
			name:      "GENERAL requires url or beanName",
			json:      `{"name":"subject.g","pipType":"GENERAL"}`,
			wantField: "url",
			wantText:  "GENERAL PIP requires either url or beanName",
		},
		{
			name:      "GENERAL rejects whitespace-only url and beanName",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":" ","beanName":"\t"}`,
			wantField: "url",
			wantText:  "GENERAL PIP requires either url or beanName",
		},
		{
			name:      "FILTERED requires url or beanName",
			json:      `{"name":"subject.f","pipType":"FILTERED"}`,
			wantField: "url",
			wantText:  "FILTERED PIP requires either url or beanName",
		},
		{
			name:      "FILTERED rejects whitespace-only url and beanName",
			json:      `{"name":"subject.f","pipType":"FILTERED","url":" ","beanName":"\t"}`,
			wantField: "url",
			wantText:  "FILTERED PIP requires either url or beanName",
		},
		{
			name:      "FILTERED with url requires non-blank resourceType",
			json:      `{"name":"subject.f","pipType":"FILTERED","url":"https://p","resourceType":" "}`,
			wantField: "resourceType",
			wantText:  "FILTERED PIP requires a non-blank resourceType",
		},
		{
			name:      "GENERAL rejects DELETE httpMethod",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","httpMethod":"DELETE"}`,
			wantField: "httpMethod",
			wantText:  `httpMethod "DELETE" must be GET or POST`,
		},
		{
			name:      "GENERAL rejects whitespace-only httpMethod",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","httpMethod":"  "}`,
			wantField: "httpMethod",
			wantText:  `httpMethod "  " must be GET or POST`,
		},
		{
			name:      "GENERAL with url and beanName still rejects invalid httpMethod",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","beanName":"customBean","httpMethod":"DELETE"}`,
			wantField: "httpMethod",
			wantText:  `httpMethod "DELETE" must be GET or POST`,
		},
		{
			name:      "FILTERED with url and beanName still rejects missing resourceType",
			json:      `{"name":"subject.f","pipType":"FILTERED","url":"https://p","beanName":"filteredBean"}`,
			wantField: "resourceType",
			wantText:  "FILTERED PIP requires a non-blank resourceType",
		},
		{
			name:      "requestAttributes rejects top-level placeholder key",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"${subject.id}":"v"}}`,
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects nested placeholder key",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"nested":{"key-${subject.id}":"v"}}}`,
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes reports only placeholder key for bare subject key",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"nested":{"${subject}":"v"}}}`,
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects placeholder key inside array object",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"arr":[{"k-${}":"v"}]}}`,
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects invalid placeholder in later array element",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"arr":["ok","${subject.bad-key}"]}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects shadowed bare subject in duplicate object key",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"obj":{"a":"${subject}","a":"ok"}}}`,
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects shadowed placeholder key in duplicate object key",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"obj":{"a":{"${subject.id}":"v"},"a":"ok"}}}`,
			wantField: "requestAttributes",
			wantText:  "placeholder key",
		},
		{
			name:      "requestAttributes rejects invalid second occurrence of duplicate object key",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"obj":{"a":"ok","a":"${subject.bad-key}"}}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid member after nested object",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"obj":{"a":{"x":"ok"},"b":"${subject.bad-key}"}}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid element after nested array",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"arr":[["ok"],"${subject.bad-key}"]}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects bare subject placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject}"}}`,
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects nested bare subject placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${other-${subject}}"}}`,
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects immediately nested bare subject placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${${subject}}"}}`,
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects one-char nested bare subject placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${a${subject}}"}}`,
			wantField: "requestAttributes",
			wantText:  "bare ${subject} placeholder is invalid",
		},
		{
			name:      "requestAttributes rejects invalid subject after empty placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${}${subject.bad-key}"}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid subject in span after nested placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${a${b}}c${subject.bad-key}"}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects nested invalid subject attribute",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${other-${subject.bad-key}}"}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects nested invalid resource attribute",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${other-${resource.bad-key}}"}}`,
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer bare subject interrupted by nested placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject${foo}}"}}`,
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer bare resource interrupted by nested placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${resource${foo}}"}}`,
			wantField: "requestAttributes",
			wantText:  `nested placeholder "resource" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer subject interrupted by nested placeholder and still returns inner valid ref",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject.${subject.id}}"}}`,
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject." in requestAttributes is invalid`,
			wantRefs:  []string{"subject.id"},
		},
		{
			name:      "requestAttributes rejects outer valid subject name interrupted by nested placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject.id${foo}}"}}`,
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject.id" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer malformed subject before nested placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject.bad-key${foo}}"}}`,
			wantField: "requestAttributes",
			wantText:  `nested placeholder "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects outer resource interrupted by nested placeholder and still returns inner valid ref",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${resource.${subject.id}}"}}`,
			wantField: "requestAttributes",
			wantText:  `nested placeholder "resource." in requestAttributes is invalid`,
			wantRefs:  []string{"subject.id"},
		},
		{
			name:      "requestAttributes rejects outer valid resource name interrupted by nested placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${resource.id${foo}}"}}`,
			wantField: "requestAttributes",
			wantText:  `nested placeholder "resource.id" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid subject attribute",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject.bad-key}"}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid second placeholder in one string while returning valid first ref",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject.id}-${subject.bad-key}"}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject.bad-key" in requestAttributes is invalid`,
			wantRefs:  []string{"subject.id"},
		},
		{
			name:      "requestAttributes rejects bare subject dot",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject.}"}}`,
			wantField: "requestAttributes",
			wantText:  `subject attribute "subject." in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects bare resource placeholder",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${resource}"}}`,
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects invalid resource attribute",
			json:      `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${resource.bad-key}"}}`,
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes still validated on beanName-only GENERAL",
			json:      `{"name":"subject.g","pipType":"GENERAL","beanName":"b","requestAttributes":{"k":"${resource.bad-key}"}}`,
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.bad-key" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects malformed non-numeric index on URL-backed FILTERED",
			json:      `{"name":"subject.f","pipType":"FILTERED","url":"https://p","resourceType":"Order","requestAttributes":{"k":"${resource.items[abc].id}"}}`,
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.items[abc].id" in requestAttributes is invalid`,
		},
		{
			name:      "requestAttributes rejects empty index on beanName-only FILTERED",
			json:      `{"name":"subject.f","pipType":"FILTERED","beanName":"b","requestAttributes":{"k":"${resource.items[].id}"}}`,
			wantField: "requestAttributes",
			wantText:  `resource attribute "resource.items[].id" in requestAttributes is invalid`,
		},
		{
			name:      "MAPPING rejects non-object productMapping",
			json:      `{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":[]}`,
			wantField: "productMapping",
			wantText:  "productMapping must be a JSON object",
		},
		{
			name:      "MAPPING rejects key without subject prefix",
			json:      `{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"roles":{"ADMIN":["p"]}}}`,
			wantField: "productMapping",
			wantText:  `attribute "roles" in productMapping must start with subject.`,
		},
		{
			name:      "MAPPING rejects bare subject key without dot",
			json:      `{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"subject":{"ADMIN":["p"]}}}`,
			wantField: "productMapping",
			wantText:  `attribute "subject" in productMapping must start with subject.`,
		},
		{
			name:      "MAPPING rejects bare subject dot key",
			json:      `{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"subject.":{"ADMIN":["p"]}}}`,
			wantField: "productMapping",
			wantText:  `subject attribute "subject." in productMapping is invalid`,
		},
		{
			name:      "MAPPING rejects bare subject dot key in customMapping",
			json:      `{"name":"subject.permissions.a","pipType":"MAPPING","customMapping":{"subject.":{"v":["p"]}}}`,
			wantField: "customMapping",
			wantText:  `subject attribute "subject." in customMapping is invalid`,
		},
		{
			name:      "MAPPING rejects invalid subject identifier key while returning valid sibling key ref",
			json:      `{"name":"subject.permissions.a","pipType":"MAPPING","customMapping":{"subject.bad-key":{"v":["p"]},"subject.tok":{"v":["p"]}}}`,
			wantField: "customMapping",
			wantText:  `subject attribute "subject.bad-key" in customMapping is invalid`,
			wantRefs:  []string{"subject.tok"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := pipFromJSON(t, tc.json)
			refs, errs := ValidatePIP(p)
			if len(errs) != 1 || errs[0].Field != tc.wantField || !strings.Contains(errs[0].Error(), tc.wantText) {
				t.Errorf("ValidatePIP(%s) errs = %+v, want 1 error with Field=%q and Text containing %q",
					tc.json, errs, tc.wantField, tc.wantText)
			}
			if !slices.Equal(refs, tc.wantRefs) {
				t.Errorf("ValidatePIP(%s) refs = %v, want %v", tc.json, refs, tc.wantRefs)
			}
			if tc.wantRefs == nil && refs != nil {
				t.Errorf("ValidatePIP(%s) refs = %#v, want nil slice", tc.json, refs)
			}
		})
	}
}

// TestValidatePIP_HandConstructedPIP exercises defensive checks on *PIP states
// that FromRegular rejects or normalizes before returning a Tree (nil pointers,
// empty or unknown pipType, names without the subject. prefix, uncompacted or
// malformed JSON, and invalid UTF-8 bytes).
func TestValidatePIP_HandConstructedPIP(t *testing.T) {
	t.Parallel()
	t.Run("accepts MAPPING with ASCII-whitespace-padded productMapping", func(t *testing.T) {
		p := &PIP{
			Name:           "subject.permissions",
			Type:           PIPMapping,
			ProductMapping: " \t{\"subject.roles\":{\"ADMIN\":[\"p1\"]},\"subject.tok\":{\"v\":[\"p2\"]}}\n",
		}
		refs, errs := ValidatePIP(p)
		if errs != nil {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want nil", p, errs)
		}
		wantRefs := []string{"subject.roles", "subject.tok"}
		if !slices.Equal(refs, wantRefs) {
			t.Errorf("ValidatePIP(%+v) refs = %v, want %v", p, refs, wantRefs)
		}
	})

	rejectCases := []struct {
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
			name:      "name missing subject prefix",
			pip:       &PIP{Name: "other.x", Type: PIPToken, Claim: "c"},
			wantField: "name",
			wantText:  "must match subject.<identifier>",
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
			name:      "requestAttributes rejects unclosed JSON object without leaking placeholder errors or refs",
			pip:       &PIP{Name: "subject.g", Type: PIPGeneral, URL: "https://p", RequestAttributes: map[string]string{"k": `{"a":"${subject.x}","b":"${subject}"`}},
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
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			refs, errs := ValidatePIP(tc.pip)
			if len(errs) != 1 || errs[0].Field != tc.wantField || !strings.Contains(errs[0].Error(), tc.wantText) {
				t.Errorf("ValidatePIP(%+v) errs = %+v, want 1 error with Field=%q and Text containing %q",
					tc.pip, errs, tc.wantField, tc.wantText)
			}
			if refs != nil {
				t.Errorf("ValidatePIP(%+v) refs = %v, want nil", tc.pip, refs)
			}
		})
	}

	t.Run("invalid JSON in one requestAttributes entry does not skip later keys or refs", func(t *testing.T) {
		p := &PIP{
			Name: "subject.g",
			Type: PIPGeneral,
			URL:  "https://p",
			RequestAttributes: map[string]string{
				"a": "{bad",
				"b": `"${subject.bad-b}"`,
				"c": `"${subject.ok}"`,
			},
		}
		refs, errs := ValidatePIP(p)
		if len(errs) != 2 || !strings.Contains(errs[0].Text, "is not valid JSON") ||
			!strings.Contains(errs[1].Text, "subject.bad-b") {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want 2 errors (invalid JSON then subject.bad-b)", p, errs)
		}
		wantRefs := []string{"subject.ok"}
		if !slices.Equal(refs, wantRefs) {
			t.Errorf("ValidatePIP(%+v) refs = %v, want %v", p, refs, wantRefs)
		}
	})
}

func TestValidatePIP_CollectsMultipleIndependentErrorsInOrder(t *testing.T) {
	t.Parallel()
	t.Run("multiple independent field errors", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.1bad","pipType":"HEADER","type":"TEXT","header":" "}`)
		refs, errs := ValidatePIP(p)
		wantFields := []string{"name", "type", "header"}
		var gotFields []string
		for _, e := range errs {
			gotFields = append(gotFields, e.Field)
		}
		if !slices.Equal(gotFields, wantFields) {
			t.Errorf("ValidatePIP(%+v) fields = %v (errs=%+v), want %v", p, gotFields, errs, wantFields)
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})

	t.Run("sorted top-level requestAttributes and document-order nested object members", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"z":"${subject.bad-z}","a":{"z":"${resource.bad-z}","a":"${resource.bad-a}"}}}`)
		refs, errs := ValidatePIP(p)
		wantSubstrings := []string{"resource.bad-z", "resource.bad-a", "subject.bad-z"}
		if len(errs) != len(wantSubstrings) {
			t.Fatalf("ValidatePIP(%+v) errs = %+v, want %d errors", p, errs, len(wantSubstrings))
		}
		for i, want := range wantSubstrings {
			if !strings.Contains(errs[i].Text, want) {
				t.Errorf("ValidatePIP(%+v)[%d].Text = %q, want substring %q", p, i, errs[i].Text, want)
			}
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})

	t.Run("duplicate JSON object keys both invalid in document order", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"obj":{"a":"${subject}","a":"${resource}"}}}`)
		refs, errs := ValidatePIP(p)
		if len(errs) != 2 ||
			!strings.Contains(errs[0].Text, "bare ${subject}") ||
			!strings.Contains(errs[1].Text, `resource attribute "resource"`) {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want bare subject then resource error", p, errs)
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})

	t.Run("multiple invalid JSON array elements in element order", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"arr":["ok","${subject.bad-1}","${resource.bad-2}"]}}`)
		refs, errs := ValidatePIP(p)
		if len(errs) != 2 ||
			!strings.Contains(errs[0].Text, `subject attribute "subject.bad-1"`) ||
			!strings.Contains(errs[1].Text, `resource attribute "resource.bad-2"`) {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want subject.bad-1 then resource.bad-2", p, errs)
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})

	t.Run("invalid productMapping does not skip customMapping", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":[],"customMapping":[]}`)
		refs, errs := ValidatePIP(p)
		if len(errs) != 2 || errs[0].Field != "productMapping" || errs[1].Field != "customMapping" {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want productMapping and customMapping errors", p, errs)
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})

	t.Run("invalid mapping key does not skip later keys", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"roles":{},"subject.bad-key":{}}}`)
		refs, errs := ValidatePIP(p)
		if len(errs) != 2 || !strings.Contains(errs[0].Text, `"roles"`) ||
			!strings.Contains(errs[1].Text, `"subject.bad-key"`) {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want 2 errors (roles and subject.bad-key)", p, errs)
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})

	t.Run("malformed descendant under reserved namespace reports both syntax and reserved errors", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.permissions.bad-key","pipType":"TOKEN","claim":"c"}`)
		refs, errs := ValidatePIP(p)
		if len(errs) != 2 ||
			!strings.Contains(errs[0].Text, "must match subject.<identifier>") ||
			!strings.Contains(errs[1].Text, "reserved for MAPPING") {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want syntax and reserved-namespace errors", p, errs)
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})

	t.Run("interrupted outer placeholder and invalid nested inner placeholder both report", func(t *testing.T) {
		p := pipFromJSON(t, `{"name":"subject.g","pipType":"GENERAL","url":"https://p","requestAttributes":{"k":"${subject.bad-key${resource.bad-key}}"}}`)
		refs, errs := ValidatePIP(p)
		if len(errs) != 2 ||
			!strings.Contains(errs[0].Text, `nested placeholder "subject.bad-key"`) ||
			!strings.Contains(errs[1].Text, `resource attribute "resource.bad-key"`) {
			t.Errorf("ValidatePIP(%+v) errs = %+v, want outer nested and inner resource errors", p, errs)
		}
		if refs != nil {
			t.Errorf("ValidatePIP(%+v) refs = %v, want nil", p, refs)
		}
	})
}

// FromRegular stays tolerant for legacy exports while ValidatePIP rejects
// declarations that violate strict write-time structural rules or were
// isolated by the reader.
func TestValidatePIP_FromRegularToleranceVsStrictValidation(t *testing.T) {
	t.Parallel()
	sets := []byte(`{"policySets":[]}`)
	pips := []byte(`{"pips":[
		{"tenantId":"t1","name":"subject.bean","pipType":"GENERAL","beanName":"javaBean"},
		{"tenantId":"t1","name":"subject.missingClaim","pipType":"TOKEN"},
		{"tenantId":"t1","name":"subject.dup","pipType":"TOKEN","claim":"c1"},
		{"tenantId":"t1","name":"subject.dup","pipType":"TOKEN","claim":"c2"}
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
	if refs, errs := ValidatePIP(beanPIP); refs != nil || errs != nil {
		t.Errorf("ValidatePIP(subject.bean) = (%v, %+v), want (nil, nil)", refs, errs)
	}

	missingClaim, ok := tree.PIP("subject.missingClaim")
	if !ok {
		t.Fatalf("tree.PIP(subject.missingClaim) = false, want true")
	}
	if refs, errs := ValidatePIP(missingClaim); refs != nil || len(errs) != 1 || errs[0].Field != "claim" || !strings.Contains(errs[0].Text, "TOKEN PIP requires a non-blank claim") {
		t.Errorf("ValidatePIP(subject.missingClaim) = (%v, %+v), want (nil, 1 claim error)", refs, errs)
	}

	dupPIP, ok := tree.PIP("subject.dup")
	if !ok {
		t.Fatalf("tree.PIP(subject.dup) = false, want true")
	}
	if refs, errs := ValidatePIP(dupPIP); refs != nil || len(errs) != 1 || errs[0].Field != "" || errs[0].Text != "declared 2 times" {
		t.Errorf("ValidatePIP(subject.dup) = (%v, %+v), want (nil, 1 declaration-level error with Text=%q)", refs, errs, "declared 2 times")
	}
}
