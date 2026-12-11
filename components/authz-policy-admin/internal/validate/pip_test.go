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
	"encoding/json"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
)

func TestPIPs_AcceptsValidDeclarations(t *testing.T) {
	all := map[string]string{
		"subject.hdr":             "HEADER",
		"subject.tok":             "TOKEN",
		"subject.gen":             "GENERAL",
		"subject.gen_bean":        "GENERAL",
		"subject.gen_json":        "GENERAL",
		"subject.gen_json_root":   "GENERAL",
		"subject.filt":            "FILTERED",
		"subject.filt_bean":       "FILTERED",
		"subject.permissionScope": "PERMISSION_SCOPE",
		"subject.permissions.a":   "MAPPING",
	}
	url2048 := "http://p/" + strings.Repeat("a", 2048-len("http://p/"))
	jp256 := "$." + strings.Repeat("a", 256-2)

	valid := []model.PIP{
		{Name: "subject.hdr", PipType: strPtr("HEADER"), Header: strPtr("X-Tenant-Id")},
		{Name: "subject.tok", PipType: strPtr("TOKEN"), Claim: strPtr("email")},
		// Nil PipType and nil Type default to GENERAL and UUID.
		{
			Name:       "subject.gen",
			URL:        strPtr(url2048),
			HTTPMethod: strPtr("POST"),
			Headers:    json.RawMessage(`"X-One, X-Two"`),
			RequestAttributes: json.RawMessage(
				`{"u":"${subject.id}","n":"${subject.name}","ty":"${subject.type}","sa":"${subject.serviceAccount}","r0":"${subject.roles}","sc":"${subject.scopes}","pm":"${subject.permissions}","m2m":"${subject.isM2M}","h":"${subject.hdr}","t":"prefix-${subject.tok}","r":"${resource.owner.id}","rArr":"${resource.m[*]}","rIdx":"${resource.items[0].id}","ok1":"${subject_id}","ok2":"${resource_id}","$price":"10","a{b}":"ok","${unclosed":"ok"}`,
			),
		},
		{
			Name:              "subject.gen_bean",
			PipType:           strPtr("GENERAL"),
			BeanName:          strPtr("customBean"),
			RequestAttributes: json.RawMessage(`{"t":"${subject.tok}"}`),
		},
		{
			Name:       "subject.gen_json",
			PipType:    strPtr("GENERAL"),
			Type:       strPtr("JSON"),
			URL:        strPtr("http://p/u?id=${subject.id}&x=${subject_id}"),
			HTTPMethod: strPtr("GET"),
			JSONPath:   strPtr(jp256),
			Headers:    json.RawMessage(`["X-A","X-B"]`),
		},
		{
			Name:     "subject.gen_json_root",
			PipType:  strPtr("GENERAL"),
			Type:     strPtr("JSON"),
			URL:      strPtr("http://p/root"),
			JSONPath: strPtr("$"),
			Headers:  json.RawMessage(`""`),
		},
		{
			Name:    "subject.gen_null_headers",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://p/nullhdr"),
			Headers: json.RawMessage(`null`),
		},
		{
			Name:         "subject.filt",
			PipType:      strPtr("FILTERED"),
			Type:         strPtr("REGULAR"),
			URL:          strPtr("http://p/filt"),
			ResourceType: strPtr("Order"),
			Headers:      json.RawMessage(`[]`),
		},
		{
			Name:     "subject.filt_bean",
			PipType:  strPtr("FILTERED"),
			BeanName: strPtr("filteredBean"),
			Headers:  json.RawMessage(`null`),
		},
		{
			Name:    "subject.permissionScope",
			PipType: strPtr("PERMISSION_SCOPE"),
			URL:     strPtr("http://p/scope?id=${subject.id}&x=${subject_id}&pad=" + strings.Repeat("\u00e9", 2048-len("http://p/scope?id=${subject.id}&x=${subject_id}&pad="))),
		},
		{
			Name:           "subject.permissions.a",
			PipType:        strPtr("MAPPING"),
			ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1"]},"subject.tok":{"v":["p2"]}}`),
			CustomMapping:  json.RawMessage(`{"subject.hdr":{"v":["p3"]}}`),
		},
	}

	if got := PIPs("t1", valid, all); len(got) != 0 {
		t.Errorf("PIPs(valid) = %+v, want none", got)
	}
}

func TestPIPs_RejectsUnreadableBlankAndUnsupportedExtensions(t *testing.T) {
	all := map[string]string{}
	cases := []struct {
		name     string
		pip      model.PIP
		wantCode model.Code
		wantText string
	}{
		{"unknown pipType fails FromRegular with ELEMENT_UNREADABLE",
			model.PIP{Name: "subject.x", PipType: strPtr("CUSTOM")},
			model.ElementUnreadable, "pipType"},
		{"name without subject prefix fails FromRegular with ELEMENT_UNREADABLE",
			model.PIP{Name: "nosubject", PipType: strPtr("TOKEN"), Claim: strPtr("c")},
			model.ElementUnreadable, "subject."},
		{"explicit empty pipType is FORMAT_INVALID and does not bypass GENERAL",
			model.PIP{Name: "subject.blank", PipType: strPtr("")},
			model.FormatInvalid, "pipType must not be blank"},
		{"explicit whitespace pipType is FORMAT_INVALID",
			model.PIP{Name: "subject.spaces", PipType: strPtr("   ")},
			model.FormatInvalid, "pipType must not be blank"},
		{"explicit empty type is FORMAT_INVALID",
			model.PIP{Name: "subject.blanktype", PipType: strPtr("TOKEN"), Claim: strPtr("c"), Type: strPtr("")},
			model.FormatInvalid, "must be one of UUID, REGULAR, JSON"},
		{"headers object is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.hobj", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Headers: json.RawMessage(`{"X-A":"1"}`)},
			model.FormNotExecutable, "pip-extension"},
		{"query extension is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.q", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Query: json.RawMessage(`{"a":"1"}`)},
			model.FormNotExecutable, "query"},
		{"body extension is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.b", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Body: json.RawMessage(`{"a":1}`)},
			model.FormNotExecutable, "body"},
		{"timeoutSeconds extension is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.to", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), TimeoutSeconds: json.RawMessage(`5`)},
			model.FormNotExecutable, "timeoutSeconds"},
		{"response extension is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.resp", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Response: json.RawMessage(`{"extract":"$.a"}`)},
			model.FormNotExecutable, "response"},
		{"uncompilable jsonPath syntax is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.jp1", PipType: strPtr("GENERAL"), Type: strPtr("JSON"), URL: strPtr("http://p"), JSONPath: strPtr("$.items[")},
			model.FormNotExecutable, "jsonPath"},
		{"unsupported jsonPath slice is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.jp2", PipType: strPtr("GENERAL"), Type: strPtr("JSON"), URL: strPtr("http://p"), JSONPath: strPtr("$.items[:]")},
			model.FormNotExecutable, "jsonPath"},
		{"unsupported jsonPath lookaround regex is FORM_NOT_EXECUTABLE",
			model.PIP{Name: "subject.jp3", PipType: strPtr("GENERAL"), Type: strPtr("JSON"), URL: strPtr("http://p"), JSONPath: strPtr("$.items[?(@.k =~ /(?=a)/)]")},
			model.FormNotExecutable, "jsonPath"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := PIPs("t1", []model.PIP{c.pip}, all)
			if len(got) != 1 || got[0].Code != c.wantCode || got[0].Element != c.pip.Name ||
				got[0].Record != -1 || !strings.Contains(got[0].Text, c.wantText) {
				t.Errorf("PIPs(%s) = %+v, want 1 error with Code=%s Element=%s Record=-1 Text containing %q",
					c.name, got, c.wantCode, c.pip.Name, c.wantText)
			}
		})
	}
}

func TestPIPs_RejectsSemanticViolations(t *testing.T) {
	all := map[string]string{
		"subject.hdr": "HEADER",
		"subject.tok": "TOKEN",
		"subject.gen": "GENERAL",
	}
	cases := []struct {
		name     string
		pip      model.PIP
		wantCode model.Code
	}{
		{"invalid identifier digit start", model.PIP{Name: "subject.1bad", PipType: strPtr("TOKEN"), Claim: strPtr("c")}, model.FormatInvalid},
		{"invalid identifier hyphen", model.PIP{Name: "subject.a-b", PipType: strPtr("TOKEN"), Claim: strPtr("c")}, model.FormatInvalid},
		{"subject.permissions reserved for MAPPING", model.PIP{Name: "subject.permissions", PipType: strPtr("TOKEN"), Claim: strPtr("c")}, model.FormatInvalid},
		{"subject.permissions.sub reserved for MAPPING", model.PIP{Name: "subject.permissions.sub", PipType: strPtr("GENERAL"), URL: strPtr("http://p")}, model.FormatInvalid},
		{"MAPPING requires subject.permissions prefix", model.PIP{Name: "subject.other", PipType: strPtr("MAPPING")}, model.FormatInvalid},
		{"subject.permissionScope reserved for PERMISSION_SCOPE", model.PIP{Name: "subject.permissionScope", PipType: strPtr("TOKEN"), Claim: strPtr("c")}, model.FormatInvalid},
		{"PERMISSION_SCOPE requires subject.permissionScope prefix", model.PIP{Name: "subject.scope", PipType: strPtr("PERMISSION_SCOPE"), URL: strPtr("http://p")}, model.FormatInvalid},
		{"invalid return type", model.PIP{Name: "subject.t", PipType: strPtr("TOKEN"), Claim: strPtr("c"), Type: strPtr("TEXT")}, model.FormatInvalid},
		{"JSON return type rejected for TOKEN", model.PIP{Name: "subject.t", PipType: strPtr("TOKEN"), Claim: strPtr("c"), Type: strPtr("JSON"), JSONPath: strPtr("$.a")}, model.FormatInvalid},
		{"JSON return type requires non-blank jsonPath", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Type: strPtr("JSON"), JSONPath: strPtr("   ")}, model.FormatInvalid},
		{"jsonPath 257 chars exceeds limit 256", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Type: strPtr("JSON"), JSONPath: strPtr("$." + strings.Repeat("a", 255))}, model.FormatInvalid},
		{"jsonPath without leading dollar", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Type: strPtr("JSON"), JSONPath: strPtr("items.id")}, model.FormatInvalid},
		{"HEADER requires header", model.PIP{Name: "subject.h", PipType: strPtr("HEADER")}, model.FormatInvalid},
		{"HEADER forbids Authorization", model.PIP{Name: "subject.h", PipType: strPtr("HEADER"), Header: strPtr("Authorization")}, model.FormatInvalid},
		{"HEADER forbids tenant", model.PIP{Name: "subject.h", PipType: strPtr("HEADER"), Header: strPtr("TENANT")}, model.FormatInvalid},
		{"TOKEN requires claim", model.PIP{Name: "subject.t", PipType: strPtr("TOKEN"), Claim: strPtr("  ")}, model.FormatInvalid},
		{"PERMISSION_SCOPE requires url", model.PIP{Name: "subject.permissionScope", PipType: strPtr("PERMISSION_SCOPE")}, model.FormatInvalid},
		{"PERMISSION_SCOPE url 2049 chars exceeds limit 2048", model.PIP{Name: "subject.permissionScope", PipType: strPtr("PERMISSION_SCOPE"), URL: strPtr("http://p/" + strings.Repeat("a", 2049-len("http://p/")))}, model.FormatInvalid},
		{"PERMISSION_SCOPE url forbids disallowed subject placeholder", model.PIP{Name: "subject.permissionScope", PipType: strPtr("PERMISSION_SCOPE"), URL: strPtr("http://p/${subject.roles}")}, model.FormatInvalid},
		{"PERMISSION_SCOPE url forbids bare subject placeholder", model.PIP{Name: "subject.permissionScope", PipType: strPtr("PERMISSION_SCOPE"), URL: strPtr("http://p/${subject}")}, model.FormatInvalid},
		{"PERMISSION_SCOPE url forbids disallowed placeholder after subject.id", model.PIP{Name: "subject.permissionScope", PipType: strPtr("PERMISSION_SCOPE"), URL: strPtr("http://p/${subject.id}/${subject.tok}")}, model.FormatInvalid},
		{"GENERAL requires url or beanName", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL")}, model.FormatInvalid},
		{"FILTERED requires url or beanName", model.PIP{Name: "subject.f", PipType: strPtr("FILTERED")}, model.FormatInvalid},
		{"url 2049 chars exceeds limit 2048", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p/" + strings.Repeat("a", 2049-len("http://p/")))}, model.FormatInvalid},
		{"url forbids subject placeholder other than subject.id after valid subject.id", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p/${subject.id}/${subject.tok}")}, model.FormatInvalid},
		{"url forbids bare subject placeholder", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p/${subject}")}, model.FormatInvalid},
		{"headers string forbids authorization", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Headers: json.RawMessage(`"X-Ok,Authorization"`)}, model.FormatInvalid},
		{"headers string forbids blank item", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Headers: json.RawMessage(`"X-Ok, ,X-Two"`)}, model.FormatInvalid},
		{"headers array forbids tenant", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Headers: json.RawMessage(`["X-Ok","tenant"]`)}, model.FormatInvalid},
		{"FILTERED with url requires resourceType", model.PIP{Name: "subject.f", PipType: strPtr("FILTERED"), URL: strPtr("http://p")}, model.FormatInvalid},
		{"GENERAL forbids DELETE httpMethod", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), HTTPMethod: strPtr("DELETE")}, model.FormatInvalid},
		{"GENERAL forbids empty httpMethod", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), HTTPMethod: strPtr("")}, model.FormatInvalid},
		{"requestAttributes forbids placeholder key", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"nested":{"${subject.id}":"v"}}`)}, model.FormatInvalid},
		{"requestAttributes forbids prefixed placeholder key", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"key-${subject.id}":"v"}`)}, model.FormatInvalid},
		{"requestAttributes forbids suffixed placeholder key", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"${subject.id}-key":"v"}`)}, model.FormatInvalid},
		{"requestAttributes forbids empty placeholder key", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"k-${}":"v"}`)}, model.FormatInvalid},
		{"requestAttributes forbids embedded placeholder key inside array", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"arr":[{"p-${subject.id}":"v"}]}`)}, model.FormatInvalid},
		{"requestAttributes bare subject is FORMAT_INVALID", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"k":"${subject}"}`)}, model.FormatInvalid},
		{"requestAttributes undeclared subject PIP as second placeholder", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"k":"${subject.id}-${subject.missing}"}`)}, model.PIPNotDeclared},
		{"requestAttributes nested array second item undeclared PIP", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"arr":["ok","${subject.missing}"]}`)}, model.PIPNotDeclared},
		{"requestAttributes invalid subject identifier", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"k":"${subject.bad-key}"}`)}, model.FormatInvalid},
		{"requestAttributes GENERAL PIP reference rejected", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"k":"${subject.gen}"}`)}, model.FormatInvalid},
		{"requestAttributes beanName PIP still checks requestAttributes", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), BeanName: strPtr("myBean"), RequestAttributes: json.RawMessage(`{"k":"${subject.missing}"}`)}, model.PIPNotDeclared},
		{"requestAttributes invalid resource attribute", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"k":"${resource.bad-key}"}`)}, model.FormatInvalid},
		{"requestAttributes bare resource is invalid", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), RequestAttributes: json.RawMessage(`{"k":"${resource}"}`)}, model.FormatInvalid},
		{"MAPPING key without subject prefix", model.PIP{Name: "subject.permissions.a", PipType: strPtr("MAPPING"), ProductMapping: json.RawMessage(`{"roles":{"ADMIN":["p"]}}`)}, model.FormatInvalid},
		{"MAPPING key bare subject dot", model.PIP{Name: "subject.permissions.a", PipType: strPtr("MAPPING"), ProductMapping: json.RawMessage(`{"subject.":{"ADMIN":["p"]}}`)}, model.FormatInvalid},
		{"MAPPING key invalid subject identifier", model.PIP{Name: "subject.permissions.a", PipType: strPtr("MAPPING"), CustomMapping: json.RawMessage(`{"subject.bad-key":{"v":["p"]}}`)}, model.FormatInvalid},
		{"MAPPING undeclared subject PIP", model.PIP{Name: "subject.permissions.a", PipType: strPtr("MAPPING"), CustomMapping: json.RawMessage(`{"subject.missing":{"v":["p"]}}`)}, model.PIPNotDeclared},
		{"MAPPING GENERAL PIP rejected", model.PIP{Name: "subject.permissions.a", PipType: strPtr("MAPPING"), ProductMapping: json.RawMessage(`{"subject.gen":{"v":["p"]}}`)}, model.FormatInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := PIPs("t1", []model.PIP{c.pip}, all)
			if len(got) != 1 || got[0].Code != c.wantCode || got[0].Element != c.pip.Name || got[0].Record != -1 || got[0].Text == "" {
				t.Errorf("PIPs(%s) = %+v, want 1 error with Code=%s Element=%s Record=-1 non-empty Text", c.name, got, c.wantCode, c.pip.Name)
			}
		})
	}
}

func TestPIPs_ReportsMapErrorsInDeterministicSortedOrder(t *testing.T) {
	t.Run("requestAttributes keys sorted", func(t *testing.T) {
		p := model.PIP{
			Name:    "subject.g",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://p"),
			RequestAttributes: json.RawMessage(
				`{"z":"${subject.zMiss}","a":"${subject.aMiss}","m":"${subject.mMiss}"}`,
			),
		}
		want := []string{`PIP "subject.aMiss"`, `PIP "subject.mMiss"`, `PIP "subject.zMiss"`}
		for range 10 {
			got := PIPs("t1", []model.PIP{p}, nil)
			if len(got) != len(want) {
				t.Fatalf("PIPs(multi-key) = %+v, want %d errors", got, len(want))
			}
			for i, substr := range want {
				if !strings.Contains(got[i].Text, substr) {
					t.Fatalf("error[%d].Text = %q, want substring %q (order must be deterministic)", i, got[i].Text, substr)
				}
			}
		}
	})

	t.Run("productMapping keys sorted", func(t *testing.T) {
		m := model.PIP{
			Name:           "subject.permissions.m",
			PipType:        strPtr("MAPPING"),
			ProductMapping: json.RawMessage(`{"subject.zMiss":{"v":["p"]},"subject.aMiss":{"v":["p"]}}`),
		}
		for range 10 {
			got := PIPs("t1", []model.PIP{m}, nil)
			if len(got) != 2 || !strings.Contains(got[0].Text, "subject.aMiss") || !strings.Contains(got[1].Text, "subject.zMiss") {
				t.Fatalf("PIPs(mapping multi-key) = %+v, want sorted aMiss then zMiss", got)
			}
		}
	})
}

func TestPIPs_ReportsSpecificMessagesAndOrphanShortCircuit(t *testing.T) {
	t.Run("blank jsonPath reports required message", func(t *testing.T) {
		blankJP := model.PIP{Name: "subject.jpblank", PipType: strPtr("GENERAL"), URL: strPtr("http://p"), Type: strPtr("JSON"), JSONPath: strPtr("   ")}
		if got := PIPs("t1", []model.PIP{blankJP}, nil); len(got) != 1 || got[0].Code != model.FormatInvalid || !strings.Contains(got[0].Text, "jsonPath is required") {
			t.Errorf("PIPs(blank jsonPath) = %+v, want FORMAT_INVALID mentioning 'jsonPath is required'", got)
		}
	})

	t.Run("MAPPING reports invalid keys alongside undeclared PIP", func(t *testing.T) {
		multiMap := model.PIP{
			Name:           "subject.permissions.m",
			PipType:        strPtr("MAPPING"),
			ProductMapping: json.RawMessage(`{"badKey":{"v":["p"]},"subject.":{"v":["p"]},"subject.missing":{"v":["p"]}}`),
		}
		got := PIPs("t1", []model.PIP{multiMap}, nil)
		if len(got) != 3 ||
			!strings.Contains(got[0].Text, "must start with subject.") ||
			!strings.Contains(got[1].Text, "must start with subject.") ||
			got[2].Code != model.PIPNotDeclared {
			t.Errorf("PIPs(multi-key MAPPING) = %+v, want 2 'must start with subject.' + 1 PIP_NOT_DECLARED", got)
		}
	})

	t.Run("invalid productMapping JSON still validates customMapping", func(t *testing.T) {
		badProdGoodCust := model.PIP{
			Name:           "subject.permissions.m2",
			PipType:        strPtr("MAPPING"),
			ProductMapping: json.RawMessage(`[]`),
			CustomMapping:  json.RawMessage(`{"subject.missing2":{"v":["p"]}}`),
		}
		got := PIPs("t1", []model.PIP{badProdGoodCust}, nil)
		if len(got) != 1 || got[0].Code != model.PIPNotDeclared {
			t.Errorf("PIPs(bad productMapping + customMapping) = %+v, want 1 PIP_NOT_DECLARED", got)
		}
	})

	t.Run("empty tenant produces FromRegular orphan and short-circuits semantic checks", func(t *testing.T) {
		// Also missing header so only R19 short-circuit yields a single ELEMENT_UNREADABLE.
		p := model.PIP{Name: "subject.orphan", PipType: strPtr("HEADER")}
		got := PIPs("", []model.PIP{p}, nil)
		if len(got) != 1 || got[0].Code != model.ElementUnreadable || got[0].Element != "subject.orphan" || got[0].Record != -1 || !strings.Contains(got[0].Text, "tenant") {
			t.Errorf("PIPs(empty tenant) = %+v, want 1 ELEMENT_UNREADABLE naming tenant orphan", got)
		}
	})
}
