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
	"reflect"
	"runtime"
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
				`{"u":"${subject.id}","n":"${subject.name}","ty":"${subject.type}","sa":"${subject.serviceAccount}","r0":"${subject.roles}","sc":"${subject.scopes}","m2m":"${subject.isM2M}","h":"${subject.hdr}","t":"prefix-${subject.tok}","r":"${resource.owner.id}","rArr":"${resource.m[*]}","rIdx":"${resource.items[0].id}","ok1":"${subject_id}","ok2":"${resource_id}","$price":"10","a{b}":"ok","${unclosed":"ok"}`,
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
			URL:     strPtr("https://[::1]:8443/nullhdr/${subject.id}?k=a%20b%2Fc&v=%3Cval%3E%7C#v1"),
			Headers: json.RawMessage(`null`),
		},
		{
			Name:    "subject.gen_upper_scheme",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("HTTPS://pip_stub.example.com.:65535/v1/$10/${resource.items[0].id}?id=${subject.id}&a=${resource.items[0].id}&b=${resource.items[*].id}&x=%09%af%AF#%24%7Bsubject.id%7D"),
		},
		{
			Name:    "subject.gen_min_port",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://127.0.0.1:1/v1/$"),
		},
		{
			Name:    "subject.gen_ipv6_no_port",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("https://[::1]/v1"),
		},
		{
			Name:     "subject.gen_url_and_bean",
			PipType:  strPtr("GENERAL"),
			URL:      strPtr("https://pip-stub/gen/${subject.id}"),
			BeanName: strPtr("generalBean"),
		},
		{
			Name:    "subject.gen_pathless_query",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("https://pip?id=${subject.id}"),
		},
		{
			Name:    "subject.gen_pathless_frag",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("https://pip#%24%7Bsubject.id%7D"),
		},
		{
			Name:    "subject.gen_max_dns_host",
			PipType: strPtr("GENERAL"),
			// 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 octets plus optional trailing dot.
			URL: strPtr("https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
				strings.Repeat("c", 63) + "." + strings.Repeat("d", 61) + "./v1"),
		},
		{
			Name:         "subject.filt_url_and_bean",
			PipType:      strPtr("FILTERED"),
			URL:          strPtr("https://pip-stub/filt/${subject.id}"),
			BeanName:     strPtr("filteredBean"),
			ResourceType: strPtr("Order"),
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

func TestPIPDependencies(t *testing.T) {
	hdr := model.PIP{Name: "subject.hdr", PipType: strPtr("HEADER"), Header: strPtr("X-Hdr")}
	tok := model.PIP{Name: "subject.tok", PipType: strPtr("TOKEN"), Claim: strPtr("c")}
	genRefHdr := model.PIP{
		Name:              "subject.gen",
		PipType:           strPtr("GENERAL"),
		URL:               strPtr("http://p/g"),
		RequestAttributes: json.RawMessage(`{"h":"${subject.hdr}"}`),
	}
	mapRefTok := model.PIP{
		Name:           "subject.permissions.billing",
		PipType:        strPtr("MAPPING"),
		ProductMapping: json.RawMessage(`{"subject.tok":{"v":["p1"]}}`),
	}
	hdrAsGeneral := model.PIP{Name: "subject.hdr", PipType: strPtr("GENERAL"), URL: strPtr("http://p/h")}
	hdrAsToken := model.PIP{Name: "subject.hdr", PipType: strPtr("TOKEN"), Claim: strPtr("c")}

	t.Run("removing referenced HEADER PIP refuses with PIP_NOT_DECLARED", func(t *testing.T) {
		got := PIPDependencies([]model.PIP{hdr, genRefHdr}, []model.PIP{genRefHdr}, nil)
		if len(got) != 1 || got[0].Code != model.PIPNotDeclared || got[0].Element != "subject.gen" {
			t.Errorf("PIPDependencies(remove hdr) = %+v, want 1 PIP_NOT_DECLARED for subject.gen", got)
		}
	})

	t.Run("removing referenced TOKEN PIP for MAPPING refuses with PIP_NOT_DECLARED", func(t *testing.T) {
		got := PIPDependencies([]model.PIP{tok, mapRefTok}, []model.PIP{mapRefTok}, nil)
		if len(got) != 1 || got[0].Code != model.PIPNotDeclared || got[0].Element != "subject.permissions.billing" {
			t.Errorf("PIPDependencies(remove tok) = %+v, want 1 PIP_NOT_DECLARED for subject.permissions.billing", got)
		}
	})

	t.Run("retyping referenced HEADER PIP to GENERAL refuses with FORMAT_INVALID", func(t *testing.T) {
		got := PIPDependencies([]model.PIP{hdr, genRefHdr}, []model.PIP{hdrAsGeneral, genRefHdr}, nil)
		if len(got) != 1 || got[0].Code != model.FormatInvalid || got[0].Element != "subject.gen" {
			t.Errorf("PIPDependencies(retype hdr->GENERAL) = %+v, want 1 FORMAT_INVALID for subject.gen", got)
		}
	})

	t.Run("retyping referenced HEADER PIP to TOKEN is accepted", func(t *testing.T) {
		if got := PIPDependencies([]model.PIP{hdr, genRefHdr}, []model.PIP{hdrAsToken, genRefHdr}, nil); len(got) != 0 {
			t.Errorf("PIPDependencies(retype hdr->TOKEN) = %+v, want none", got)
		}
	})

	t.Run("removing both referenced and referencing PIPs together is accepted", func(t *testing.T) {
		if got := PIPDependencies([]model.PIP{hdr, genRefHdr}, nil, nil); len(got) != 0 {
			t.Errorf("PIPDependencies(remove both) = %+v, want none", got)
		}
	})

	t.Run("already broken pre-existing reference is not refused", func(t *testing.T) {
		legacyBroken := model.PIP{
			Name:              "subject.legacy",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://p/l"),
			RequestAttributes: json.RawMessage(`{"m":"${subject.missing}","g":"${subject.alreadyGen}"}`),
		}
		alreadyGen := model.PIP{Name: "subject.alreadyGen", PipType: strPtr("GENERAL"), URL: strPtr("http://p/ag")}
		if got := PIPDependencies([]model.PIP{alreadyGen, legacyBroken}, []model.PIP{legacyBroken}, nil); len(got) != 0 {
			t.Errorf("PIPDependencies(pre-existing broken ref) = %+v, want none", got)
		}
	})

	t.Run("skip avoids duplicate errors for already-validated written PIPs", func(t *testing.T) {
		skip := map[string]struct{}{"subject.gen": {}}
		if got := PIPDependencies([]model.PIP{hdr, genRefHdr}, []model.PIP{genRefHdr}, skip); len(got) != 0 {
			t.Errorf("PIPDependencies(with skip) = %+v, want none", got)
		}
	})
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

func TestPIPs_RejectsInvalidURLs(t *testing.T) {
	all := map[string]string{}
	cases := []struct {
		name     string
		pip      model.PIP
		wantText string
	}{
		{"ftp scheme", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("ftp://p/path")}, "must be http or https"},
		{"file scheme", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("file:///etc/passwd")}, "must be http or https"},
		{"javascript scheme", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("javascript:alert(1)")}, "must use http or https"},
		{"scheme-relative URL", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("//p/path")}, "must use http or https"},
		{"relative path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("/api/v1/pip")}, "must use http or https"},
		{"bare host without scheme", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("pip-service:8080/api")}, "must use http or https"},
		{"opaque http URL without slashes", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http:pip-service/api")}, "must use http or https"},
		{"empty hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http:///api")}, "non-empty hostname"},
		{"empty hostname with path placeholder", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http:///api/${subject.id}")}, "non-empty hostname"},
		{"port-only authority", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://:8080/api")}, "non-empty hostname"},
		{"empty IPv6 brackets", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://[]:8080/api")}, "not a valid http or https URL"},
		{"trailing empty port on hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip:/api")}, "port must not be empty"},
		{"trailing empty port on IPv6", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://[::1]:/api")}, "port must not be empty"},
		{"stray closing bracket in hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip]/api")}, "hostname"},
		{"angle brackets in hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://<pip>/api")}, "hostname"},
		{"invalid IPv6 literal in brackets", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://[not-ip]/api")}, "not a valid http or https URL"},
		{"IPv4 inside IPv6 brackets", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://[127.0.0.1]/api")}, "not a valid http or https URL"},
		{"IPv6 zone ID in authority", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://[fe80::1%25eth0]/api")}, "percent-encoding"},
		{"percent-encoded hostname letter in authority", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://p%69p/api")}, "not a valid http or https URL"},
		{"percent-encoded IPv6 brackets in authority", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://%5b%3a%3a1%5d/api")}, "not a valid http or https URL"},
		{"percent-encoded port separator in authority", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip%3a80/api")}, "not a valid http or https URL"},
		{"consecutive dots in hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip..example.com/api")}, "hostname"},
		{"leading hyphen in hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://-pip/api")}, "hostname"},
		{"trailing hyphen in hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip-/api")}, "hostname"},
		{"DNS label 64 octets exceeds 63", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://" + strings.Repeat("a", 64) + ".example/api")}, "hostname"},
		{"DNS second label 64 octets exceeds 63", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://a." + strings.Repeat("b", 64) + "/api")}, "hostname"},
		{"hostname 254 octets exceeds 253", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62) + "/api")}, "hostname"},
		{"oversized url with malformed placeholders stops at length error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/" + strings.Repeat("${}", 700) + "${subject.roles}")}, "exceeding limit 2048"},
		{"in-limit url with repeated empty placeholders reports one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/" + strings.Repeat("${}", 600))}, "empty placeholder"},
		{"placeholder errors in path and query report one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${subject.roles}?q=${subject.tok}")}, "${subject.roles}"},
		{"unterminated placeholder in path followed by query error reports one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${bad?q=${subject.tok}")}, "unterminated placeholder"},
		{"nested placeholder in path followed by query error reports one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${a${b}}?q=${subject.tok}")}, "nested placeholder"},
		{"empty placeholder in path followed by query error reports one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${}?q=${subject.tok}")}, "empty placeholder"},
		{"placeholder errors in path and fragment report one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${}#${subject.id}")}, "empty placeholder"},
		{"placeholder errors in query and fragment report one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?q=${subject.roles}#${subject.id}")}, "${subject.roles}"},
		{"invalid percent escape in query followed by fragment error reports one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?q=%ZZ#${subject.id}")}, "invalid percent-escape"},
		{"invalid character in path followed by query error reports one error", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api/<foo>?q=${subject.roles}")}, "invalid character"},
		{"ASCII control byte SOH in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip/api#\x01")}, "whitespace or non-printable characters"},
		{"ASCII control byte DEL in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip/api#\x7f")}, "whitespace or non-printable characters"},
		{"non-ASCII C1 control in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip/api#\u009f")}, "whitespace or non-printable characters"},
		{"non-printable zero-width space in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api/\u200b")}, "whitespace or non-printable characters"},
		{"non-printable bidi override in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=\u202e")}, "whitespace or non-printable characters"},
		{"username in userinfo", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://user@pip/api")}, "userinfo"},
		{"username and password in userinfo", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://user:pass@pip/api")}, "userinfo"},
		{"empty userinfo with at-sign", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://@pip/api")}, "userinfo"},
		{"placeholder in scheme", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("${scheme}://pip/api")}, "scheme or authority"},
		{"placeholder in hostname", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://${subject.id}.pip/api")}, "scheme or authority"},
		{"placeholder as full authority without slash", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://${subject.id}")}, "scheme or authority"},
		{"unterminated placeholder in authority", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://${unterminated")}, "scheme or authority"},
		{"placeholder in port", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip:${port}/api")}, "scheme or authority"},
		{"placeholder in userinfo", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://${subject.id}@pip/api")}, "scheme or authority"},
		{"placeholder in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip/api#${subject.id}")}, "not in fragment"},
		{"unterminated placeholder in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip/api#${unterminated")}, "not in fragment"},
		{"unterminated placeholder in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${subject.id")}, "unterminated placeholder"},
		{"placeholder crossing query separator", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api/${foo?bar}")}, "unterminated placeholder"},
		{"placeholder crossing fragment separator", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api/${foo#bar}")}, "unterminated placeholder"},
		{"nested placeholder in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${outer${subject.roles}}")}, "nested placeholder"},
		{"empty placeholder in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/${}")}, "empty placeholder"},
		{"disallowed subject placeholder in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?a=${subject.id}&b=${subject.roles}")}, "${subject.roles}"},
		{"disallowed subject placeholder at start of query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?${subject.roles}")}, "${subject.roles}"},
		{"whitespace in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip/api v1")}, "whitespace"},
		{"invalid percent escape in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip/api%ZZ")}, "not a valid http or https URL"},
		{"invalid percent escape in query first nibble", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%Z2")}, "invalid percent-escape"},
		{"invalid percent escape in query second nibble above f", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%2g")}, "invalid percent-escape"},
		{"invalid percent escape in query below zero", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%2/")}, "invalid percent-escape"},
		{"invalid percent escape in query below A", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%2@")}, "invalid percent-escape"},
		{"invalid percent escape in query above 9", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%2:")}, "invalid percent-escape"},
		{"invalid percent escape in query above F", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%2G")}, "invalid percent-escape"},
		{"invalid percent escape in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api#%ZZ")}, "not a valid http or https URL"},
		{"trailing bare percent in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%")}, "invalid percent-escape"},
		{"truncated percent escape in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%2")}, "invalid percent-escape"},
		{"invalid percent escape after valid escape in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=%20%ZZ")}, "invalid percent-escape"},
		{"less-than in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=<value")}, "invalid character"},
		{"greater-than in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=value>")}, "invalid character"},
		{"double quote in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr(`https://pip/api?id="q"`)}, "invalid character"},
		{"backslash in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr(`https://pip/api?id=a\b`)}, "invalid character"},
		{"caret in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=a^b")}, "invalid character"},
		{"backtick in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=a`b")}, "invalid character"},
		{"pipe in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=ab|cd")}, "invalid character"},
		{"left bracket in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=a[0")}, "invalid character"},
		{"right bracket in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=a0]")}, "invalid character"},
		{"bare open brace in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id={broken")}, "invalid character"},
		{"bare close brace in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=}")}, "invalid character"},
		{"extra close brace after placeholder in query", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api?id=${subject.id}}")}, "invalid character"},
		{"less-than in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api/<foo>")}, "invalid character"},
		{"backslash in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr(`https://pip/api/a\b`)}, "invalid character"},
		{"bracket in path outside placeholder", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api/a[0]")}, "invalid character"},
		{"bare open brace in path", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api/{id}")}, "invalid character"},
		{"less-than in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api#<foo>")}, "invalid character"},
		{"extra hash in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api#a#b")}, "invalid character"},
		{"bare open brace in fragment", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("https://pip/api#{x}")}, "invalid character"},
		{"port zero", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip:0/api")}, "between 1 and 65535"},
		{"port above 65535", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip:65536/api")}, "between 1 and 65535"},
		{"non-numeric port", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip:abc/api")}, "not a valid http or https URL"},
		{"overflowing numeric port", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://pip:999999999999999999999/api")}, "between 1 and 65535"},
		{"PERMISSION_SCOPE url enforces http/https syntax", model.PIP{Name: "subject.permissionScope", PipType: strPtr("PERMISSION_SCOPE"), URL: strPtr("ftp://pip/scope")}, "must be http or https"},
		{"FILTERED url enforces http/https syntax", model.PIP{Name: "subject.f", PipType: strPtr("FILTERED"), URL: strPtr("http://:8080/filt"), ResourceType: strPtr("Order")}, "non-empty hostname"},
		{"GENERAL with both url and beanName still checks url syntax", model.PIP{Name: "subject.g", PipType: strPtr("GENERAL"), URL: strPtr("http://user:pass@pip/api"), BeanName: strPtr("myBean")}, "userinfo"},
		{"FILTERED with both url and beanName still checks url syntax", model.PIP{Name: "subject.f", PipType: strPtr("FILTERED"), URL: strPtr("http://:8080/filt"), BeanName: strPtr("filteredBean"), ResourceType: strPtr("Order")}, "non-empty hostname"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := PIPs("t1", []model.PIP{c.pip}, all)
			if len(got) != 1 || got[0].Code != model.FormatInvalid || got[0].Element != c.pip.Name ||
				got[0].Record != -1 || !strings.Contains(got[0].Text, c.wantText) {
				t.Errorf("PIPs(%q) = %+v, want 1 FORMAT_INVALID error with Element=%s Record=-1 Text containing %q",
					*c.pip.URL, got, c.pip.Name, c.wantText)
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

func TestPIPs_BoundedDiagnosticsAndStreamingHeaders(t *testing.T) {
	t.Run("long unknown pipType is not echoed verbatim in reference errors", func(t *testing.T) {
		longType := strings.Repeat("Z", 4096)
		p := model.PIP{
			Name:              "subject.caller",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(`{"a":"${subject.bad}","b":"${subject.bad}"}`),
		}
		got := PIPs("t1", []model.PIP{p}, map[string]string{"subject.bad": longType})
		if len(got) != 1 || !strings.Contains(got[0].Text, "got invalid pipType") || strings.Contains(got[0].Text, longType) {
			t.Errorf("PIPs(long invalid pipType ref) = %+v, want 1 deduplicated error with 'got invalid pipType'", got)
		}
	})

	t.Run("requestAttributes caps distinct undeclared refs, streams arrays, and handles deep objects", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString(`{"arr":[`)
		for i := range 200 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`"${subject.x`)
			sb.WriteString(itoa(i))
			sb.WriteString(`}"`)
		}
		sb.WriteString(`]}`)
		p := model.PIP{
			Name:              "subject.many",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(sb.String()),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != maxPIPDiagnosticsPerDeclaration {
			t.Errorf("PIPs(200 distinct refs) error count = %d, want %d", len(got), maxPIPDiagnosticsPerDeclaration)
		}

		// Deeply nested objects (59 levels) wrapping a large payload with repeated identical placeholder.
		deep := `"` + strings.Repeat("${subject} ", 200) + `"`
		for range 59 {
			deep = `{"k":` + deep + `}`
		}
		pDeep := model.PIP{
			Name:              "subject.deep",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(deep),
		}
		gotDeep := PIPs("t1", []model.PIP{pDeep}, nil)
		if len(gotDeep) != 1 || !strings.Contains(gotDeep[0].Text, "bare ${subject}") {
			t.Errorf("PIPs(deep repeated ${subject}) = %+v, want 1 deduplicated error", gotDeep)
		}
	})

	t.Run("headers streaming bounds blank and prohibited diagnostics and scopes to GENERAL/FILTERED with URL", func(t *testing.T) {
		pComma := model.PIP{
			Name:    "subject.h1",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://svc/p"),
			Headers: json.RawMessage(`"` + strings.Repeat(",", 10000) + `Authorization,authorization,Tenant,TENANT"`),
		}
		got := PIPs("t1", []model.PIP{pComma}, nil)
		if len(got) != 3 {
			t.Errorf("PIPs(comma headers) = %d errors (%+v), want 3 (1 blank + 1 auth + 1 tenant)", len(got), got)
		}

		// Large blank-segment comma string on GENERAL+URL via ReadAllDomains -> PIPs upload path.
		var rawStr strings.Builder
		rawStr.WriteString(`{"domainPIPs":[{"name":"subject.h2","pipType":"GENERAL","url":"http://svc/p","headers":"`)
		for i := range 5000 {
			if i > 0 {
				rawStr.WriteByte(',')
			}
			rawStr.WriteByte(' ')
		}
		rawStr.WriteString(`"}]}`)
		up, rErrs := model.ReadAllDomains([]byte(rawStr.String()))
		if len(rErrs) > 0 || len(up.DomainPIPs) != 1 {
			t.Fatalf("ReadAllDomains(5000 blank headers) = (%d, %+v)", len(up.DomainPIPs), rErrs)
		}
		gotArr := PIPs("t1", up.DomainPIPs, map[string]string{"subject.h2": "GENERAL"})
		if len(gotArr) != 1 || gotArr[0].Text != "headers must not contain a blank header name" {
			t.Errorf("PIPs(5000 blank headers) = %+v, want 1 blank-header error", gotArr)
		}

		// TOKEN and beanName-only PIPs with blank/prohibited header arrays remain accepted (openapi.yaml:1018-1022).
		pToken := model.PIP{
			Name:    "subject.tok",
			PipType: strPtr("TOKEN"),
			Claim:   strPtr("sub"),
			Headers: json.RawMessage(`["","Authorization","Tenant"]`),
		}
		pBean := model.PIP{
			Name:     "subject.bean",
			PipType:  strPtr("GENERAL"),
			BeanName: strPtr("myBean"),
			Headers:  json.RawMessage(`["","Authorization"]`),
		}
		if gotTok := PIPs("t1", []model.PIP{pToken, pBean}, nil); len(gotTok) != 0 {
			t.Errorf("PIPs(TOKEN/beanName with headers) = %+v, want none", gotTok)
		}

		// Non-string headers array fails FromRegular as ELEMENT_UNREADABLE; object headers report FormPIPExtension.
		pNumArr := model.PIP{Name: "subject.num", PipType: strPtr("TOKEN"), Claim: strPtr("sub"), Headers: json.RawMessage(`[123]`)}
		if gotNum := PIPs("t1", []model.PIP{pNumArr}, nil); len(gotNum) != 1 || gotNum[0].Code != model.ElementUnreadable {
			t.Errorf("PIPs([123] headers) = %+v, want ELEMENT_UNREADABLE", gotNum)
		}
		pObj := model.PIP{Name: "subject.obj", PipType: strPtr("TOKEN"), Claim: strPtr("sub"), Headers: json.RawMessage(`{"X-A":"1"}`)}
		if gotObj := PIPs("t1", []model.PIP{pObj}, nil); len(gotObj) != 1 || gotObj[0].Code != model.FormNotExecutable {
			t.Errorf("PIPs(object headers) = %+v, want FORM_NOT_EXECUTABLE", gotObj)
		}
	})
}

func TestPIPs_HeadersArraysAndMalformedJSON(t *testing.T) {
	t.Run("null element in GENERAL URL array reports blank header and continues to prohibited header", func(t *testing.T) {
		p := model.PIP{
			Name:    "subject.hnull",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://svc/p"),
			Headers: json.RawMessage(`[null,"Authorization"]`),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != 2 ||
			got[0].Code != model.FormatInvalid || got[0].Text != "headers must not contain a blank header name" ||
			got[1].Code != model.FormatInvalid || !strings.Contains(got[1].Text, `"Authorization" is prohibited`) {
			t.Errorf("PIPs([null,Authorization]) = %+v, want 2 FORMAT_INVALID errors (blank then Authorization)", got)
		}
	})

	t.Run("FILTERED URL array deduplicates null, blank, and prohibited headers to three errors", func(t *testing.T) {
		p := model.PIP{
			Name:         "subject.hfilt",
			PipType:      strPtr("FILTERED"),
			URL:          strPtr("http://svc/p"),
			ResourceType: strPtr("Order"),
			Headers:      json.RawMessage(`[null,"","Authorization","authorization","Tenant","TENANT",null]`),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != 3 ||
			got[0].Code != model.FormatInvalid || got[0].Text != "headers must not contain a blank header name" ||
			got[1].Code != model.FormatInvalid || !strings.Contains(got[1].Text, `"Authorization" is prohibited`) ||
			got[2].Code != model.FormatInvalid || !strings.Contains(got[2].Text, `"Tenant" is prohibited`) {
			t.Errorf("PIPs(FILTERED mixed headers) = %+v, want 3 deduplicated FORMAT_INVALID errors", got)
		}
	})

	t.Run("non-URL FILTERED and other pipTypes ignore blank and prohibited header arrays", func(t *testing.T) {
		badHeaders := json.RawMessage(`[null,"","Authorization","Tenant"]`)
		pips := []model.PIP{
			{Name: "subject.fbean", PipType: strPtr("FILTERED"), BeanName: strPtr("filtBean"), Headers: badHeaders},
			{Name: "subject.permissionScope", PipType: strPtr("PERMISSION_SCOPE"), URL: strPtr("http://svc/scope"), Headers: badHeaders},
			{Name: "subject.hdr", PipType: strPtr("HEADER"), Header: strPtr("X-Ok"), Headers: badHeaders},
			{Name: "subject.permissions.m", PipType: strPtr("MAPPING"), Headers: badHeaders},
		}
		if got := PIPs("t1", pips, nil); len(got) != 0 {
			t.Errorf("PIPs(non-URL/other pipTypes with header array) = %+v, want none", got)
		}
	})

	t.Run("non-string element after null in header array fails as ELEMENT_UNREADABLE", func(t *testing.T) {
		p := model.PIP{
			Name:    "subject.hnum",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://svc/p"),
			Headers: json.RawMessage(`[null,123]`),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != 1 || got[0].Code != model.ElementUnreadable || got[0].Element != p.Name || got[0].Record != -1 {
			t.Errorf("PIPs([null,123] headers) = %+v, want 1 ELEMENT_UNREADABLE error", got)
		}
	})

	malformed := []struct {
		name string
		pip  model.PIP
	}{
		{
			name: "truncated headers array",
			pip: model.PIP{
				Name:    "subject.htrunc",
				PipType: strPtr("GENERAL"),
				URL:     strPtr("http://svc/p"),
				Headers: json.RawMessage(`["X-A"`),
			},
		},
		{
			name: "trailing comma in headers array",
			pip: model.PIP{
				Name:    "subject.hcomma",
				PipType: strPtr("GENERAL"),
				URL:     strPtr("http://svc/p"),
				Headers: json.RawMessage(`["X-A",]`),
			},
		},
		{
			name: "malformed requestAttributes JSON",
			pip: model.PIP{
				Name:              "subject.badreq",
				PipType:           strPtr("GENERAL"),
				URL:               strPtr("http://svc/p"),
				RequestAttributes: json.RawMessage(`{bad`),
			},
		},
		{
			name: "malformed productMapping JSON",
			pip: model.PIP{
				Name:           "subject.permissions.badprod",
				PipType:        strPtr("MAPPING"),
				ProductMapping: json.RawMessage(`{bad`),
			},
		},
		{
			name: "malformed customMapping JSON",
			pip: model.PIP{
				Name:          "subject.permissions.badcust",
				PipType:       strPtr("MAPPING"),
				CustomMapping: json.RawMessage(`{bad`),
			},
		},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			got := PIPs("t1", []model.PIP{tc.pip}, nil)
			if len(got) != 1 || got[0].Code != model.ElementUnreadable || got[0].Element != tc.pip.Name || got[0].Record != -1 {
				t.Errorf("PIPs(%s) = %+v, want 1 ELEMENT_UNREADABLE error for %s", tc.name, got, tc.pip.Name)
			}
		})
	}
}

func TestPIPs_RequestAttributesScannerAndDiagnostics(t *testing.T) {
	t.Run("placeholder key also validates its value", func(t *testing.T) {
		p := model.PIP{
			Name:              "subject.pkval",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(`{"${k}":"${subject.missing}"}`),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != 2 ||
			got[0].Code != model.FormatInvalid || !strings.Contains(got[0].Text, `placeholder key "${k}"`) ||
			got[1].Code != model.PIPNotDeclared || !strings.Contains(got[1].Text, `"subject.missing"`) {
			t.Errorf("PIPs(placeholder key with missing PIP value) = %+v, want FormatInvalid then PIPNotDeclared", got)
		}
	})

	t.Run("duplicate placeholder key in another object still validates its value", func(t *testing.T) {
		p := model.PIP{
			Name:              "subject.duppk",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(`{"a":{"${k}":"ok"},"b":{"${k}":"${subject.missing}"}}`),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != 2 ||
			got[0].Code != model.FormatInvalid || !strings.Contains(got[0].Text, `placeholder key "${k}"`) ||
			got[1].Code != model.PIPNotDeclared || !strings.Contains(got[1].Text, `"subject.missing"`) {
			t.Errorf("PIPs(duplicate placeholder key) = %+v, want FormatInvalid then PIPNotDeclared", got)
		}
	})

	t.Run("whitespace, escaped strings, and primitive values do not hide later placeholders", func(t *testing.T) {
		p := model.PIP{
			Name:    "subject.scan",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(
				"{\n\t\"esc\" : \"say \\\"hi\\\\\\\"\" ,\r\n\t\"num\" : 123 ,\n\t\"flag\" : false ,\n\t\"nil\" : null ,\n\t\"arr\" : [ 1 , true , null , \"${subject.inArr}\" ] ,\n\t\"target\" : \"${subject.afterPrims}\"\n}",
			),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != 2 ||
			got[0].Code != model.PIPNotDeclared || !strings.Contains(got[0].Text, `"subject.inArr"`) ||
			got[1].Code != model.PIPNotDeclared || !strings.Contains(got[1].Text, `"subject.afterPrims"`) {
			t.Errorf("PIPs(formatted JSON with primitives and escapes) = %+v, want subject.inArr then subject.afterPrims", got)
		}
	})

	t.Run("null requestAttributes is accepted", func(t *testing.T) {
		p := model.PIP{
			Name:              "subject.nullreq",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(`null`),
		}
		if got := PIPs("t1", []model.PIP{p}, nil); len(got) != 0 {
			t.Errorf("PIPs(null requestAttributes) = %+v, want none", got)
		}
	})

	t.Run("duplicate keys in small object use the last value", func(t *testing.T) {
		// Repeating k1 three times ensures the second occurrence does not leave a stale entry behind.
		pCleared := model.PIP{
			Name:              "subject.dup3",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(`{"k0":"ok","k1":"${subject.v1}","k1":"${subject.v2}","k1":"ok"}`),
		}
		if got := PIPs("t1", []model.PIP{pCleared}, nil); len(got) != 0 {
			t.Errorf("PIPs(small object duplicate overwritten with ok) = %+v, want none", got)
		}

		pBroken := model.PIP{
			Name:              "subject.dupbad",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(`{"k0":"ok","k1":"ok","k1":"${subject.final}"}`),
		}
		got := PIPs("t1", []model.PIP{pBroken}, nil)
		if len(got) != 1 || got[0].Code != model.PIPNotDeclared || !strings.Contains(got[0].Text, `"subject.final"`) {
			t.Errorf("PIPs(small object duplicate overwritten with missing PIP) = %+v, want subject.final", got)
		}
	})

	t.Run("duplicate keys and additional entries in large object use last value and validate all keys", func(t *testing.T) {
		p := model.PIP{
			Name:    "subject.bigdup",
			PipType: strPtr("GENERAL"),
			URL:     strPtr("http://svc/p"),
			RequestAttributes: json.RawMessage(
				`{"k0":"ok","k1":"${subject.old1}","k2":"ok","k3":"ok","k4":"ok","k5":"ok","k6":"ok","k7":"ok","k8":"${subject.old8}","k1":"ok","k8":"${subject.new8}","k9":"${subject.e9}","${k10}":"ok"}`,
			),
		}
		got := PIPs("t1", []model.PIP{p}, nil)
		if len(got) != 3 ||
			got[0].Code != model.FormatInvalid || !strings.Contains(got[0].Text, `placeholder key "${k10}"`) ||
			got[1].Code != model.PIPNotDeclared || !strings.Contains(got[1].Text, `"subject.new8"`) ||
			got[2].Code != model.PIPNotDeclared || !strings.Contains(got[2].Text, `"subject.e9"`) {
			t.Errorf("PIPs(large object duplicates) = %+v, want ${k10}, subject.new8, subject.e9 in sorted order", got)
		}
	})
}

func TestPIPs_DisallowedReferencedPIPTypeReportsKnownTypeName(t *testing.T) {
	all := map[string]string{
		"subject.gen":             "GENERAL",
		"subject.filt":            "FILTERED",
		"subject.permissions.m":   "MAPPING",
		"subject.permissionScope": "PERMISSION_SCOPE",
	}
	cases := []struct {
		name     string
		ref      string
		wantType string
	}{
		{"GENERAL reference", "subject.gen", "GENERAL"},
		{"FILTERED reference", "subject.filt", "FILTERED"},
		{"MAPPING reference", "subject.permissions.m", "MAPPING"},
		{"PERMISSION_SCOPE reference", "subject.permissionScope", "PERMISSION_SCOPE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := model.PIP{
				Name:              "subject.caller",
				PipType:           strPtr("GENERAL"),
				URL:               strPtr("http://svc/p"),
				RequestAttributes: json.RawMessage(`{"k":"${` + tc.ref + `}"}`),
			}
			got := PIPs("t1", []model.PIP{p}, all)
			wantSubstr := "got " + tc.wantType
			if len(got) != 1 || got[0].Code != model.FormatInvalid || !strings.Contains(got[0].Text, wantSubstr) {
				t.Errorf("PIPs(ref %s) = %+v, want 1 FORMAT_INVALID containing %q", tc.ref, got, wantSubstr)
			}
		})
	}
}

func TestPIPs_MappingCapsDiagnosticsAtLimit(t *testing.T) {
	var prod, cust strings.Builder
	prod.WriteByte('{')
	for i := range 40 {
		if i > 0 {
			prod.WriteByte(',')
		}
		prod.WriteString(`"subject.p`)
		prod.WriteString(itoa(i))
		prod.WriteString(`":{"v":["p"]}`)
	}
	prod.WriteByte('}')

	cust.WriteByte('{')
	for i := range 40 {
		if i > 0 {
			cust.WriteByte(',')
		}
		cust.WriteString(`"subject.c`)
		cust.WriteString(itoa(i))
		cust.WriteString(`":{"v":["p"]}`)
	}
	cust.WriteByte('}')

	p := model.PIP{
		Name:           "subject.permissions.capped",
		PipType:        strPtr("MAPPING"),
		ProductMapping: json.RawMessage(prod.String()),
		CustomMapping:  json.RawMessage(cust.String()),
	}
	got := PIPs("t1", []model.PIP{p}, nil)
	if len(got) != maxPIPDiagnosticsPerDeclaration {
		t.Errorf("PIPs(80 missing mapping PIPs) error count = %d, want %d", len(got), maxPIPDiagnosticsPerDeclaration)
	}
}

func TestPIPs_SubjectPermissionsIsNotBuiltInForPIPReferences(t *testing.T) {
	pips := []model.PIP{
		{
			Name:              "subject.gen",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/g"),
			RequestAttributes: json.RawMessage(`{"p":"${subject.permissions}"}`),
		},
		{
			Name:              "subject.filt",
			PipType:           strPtr("FILTERED"),
			URL:               strPtr("http://svc/f"),
			ResourceType:      strPtr("Order"),
			RequestAttributes: json.RawMessage(`{"p":"${subject.permissions}"}`),
		},
		{
			Name:           "subject.permissions.m",
			PipType:        strPtr("MAPPING"),
			ProductMapping: json.RawMessage(`{"subject.permissions":{"v":["p1"]}}`),
		},
	}

	t.Run("undeclared subject.permissions returns PIP_NOT_DECLARED", func(t *testing.T) {
		for _, p := range pips {
			got := PIPs("t1", []model.PIP{p}, map[string]string{p.Name: *p.PipType})
			if len(got) != 1 || got[0].Code != model.PIPNotDeclared || !strings.Contains(got[0].Text, `"subject.permissions"`) {
				t.Errorf("PIPs(%s, undeclared) = %+v, want 1 PIP_NOT_DECLARED", p.Name, got)
			}
		}
	})

	t.Run("declared MAPPING subject.permissions returns FORMAT_INVALID", func(t *testing.T) {
		for _, p := range pips {
			all := map[string]string{p.Name: *p.PipType, "subject.permissions": "MAPPING"}
			got := PIPs("t1", []model.PIP{p}, all)
			if len(got) != 1 || got[0].Code != model.FormatInvalid || !strings.Contains(got[0].Text, "got MAPPING") {
				t.Errorf("PIPs(%s, MAPPING) = %+v, want 1 FORMAT_INVALID mentioning MAPPING", p.Name, got)
			}
		}
	})
}

func TestPIPDependencies_TouchedInvalidTargetsAndBoundedUnknownType(t *testing.T) {
	legacyRefPerms := model.PIP{
		Name:              "subject.legacy",
		PipType:           strPtr("GENERAL"),
		URL:               strPtr("http://svc/l"),
		RequestAttributes: json.RawMessage(`{"p":"${subject.permissions}"}`),
	}
	permsMapping := model.PIP{
		Name:    "subject.permissions",
		PipType: strPtr("MAPPING"),
	}
	permsUpdated := model.PIP{
		Name:           "subject.permissions",
		PipType:        strPtr("MAPPING"),
		ProductMapping: json.RawMessage(`{"subject.roles":{"R":["p1"]}}`),
	}

	t.Run("adding subject.permissions MAPPING catches untouched referencing GENERAL PIP", func(t *testing.T) {
		skip := map[string]struct{}{"subject.permissions": {}}
		got := PIPDependencies([]model.PIP{legacyRefPerms}, []model.PIP{legacyRefPerms, permsMapping}, skip)
		if len(got) != 1 || got[0].Code != model.FormatInvalid || got[0].Element != "subject.legacy" || !strings.Contains(got[0].Text, "got MAPPING") {
			t.Errorf("PIPDependencies(add subject.permissions) = %+v, want FORMAT_INVALID on subject.legacy", got)
		}
	})

	t.Run("updating existing subject.permissions MAPPING catches untouched referencing GENERAL PIP", func(t *testing.T) {
		skip := map[string]struct{}{"subject.permissions": {}}
		got := PIPDependencies([]model.PIP{legacyRefPerms, permsMapping}, []model.PIP{legacyRefPerms, permsUpdated}, skip)
		if len(got) != 1 || got[0].Code != model.FormatInvalid || got[0].Element != "subject.legacy" || !strings.Contains(got[0].Text, "got MAPPING") {
			t.Errorf("PIPDependencies(update subject.permissions) = %+v, want FORMAT_INVALID on subject.legacy", got)
		}
	})

	t.Run("mixed write removing already-invalid non-HEADER/TOKEN PIP while adding unrelated TOKEN stays allowed", func(t *testing.T) {
		alreadyGen := model.PIP{Name: "subject.alreadyGen", PipType: strPtr("GENERAL"), URL: strPtr("http://svc/ag")}
		legacyBroken := model.PIP{
			Name:              "subject.legacy",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/l"),
			RequestAttributes: json.RawMessage(`{"g":"${subject.alreadyGen}"}`),
		}
		unrelatedTok := model.PIP{Name: "subject.tok", PipType: strPtr("TOKEN"), Claim: strPtr("sub")}
		skip := map[string]struct{}{"subject.tok": {}}
		if got := PIPDependencies([]model.PIP{alreadyGen, legacyBroken}, []model.PIP{legacyBroken, unrelatedTok}, skip); len(got) != 0 {
			t.Errorf("PIPDependencies(mixed removal + unrelated add) = %+v, want none", got)
		}
	})

	t.Run("multiple referencing PIPs against one long unknown pipType stay bounded", func(t *testing.T) {
		longType := strings.Repeat("UNKNOWN_TYPE_", 500)
		badTarget := model.PIP{Name: "subject.bad", PipType: strPtr(longType)}
		ref1 := model.PIP{
			Name:              "subject.ref1",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/1"),
			RequestAttributes: json.RawMessage(`{"b":"${subject.bad}"}`),
		}
		ref2 := model.PIP{
			Name:              "subject.ref2",
			PipType:           strPtr("GENERAL"),
			URL:               strPtr("http://svc/2"),
			RequestAttributes: json.RawMessage(`{"b":"${subject.bad}"}`),
		}
		skip := map[string]struct{}{"subject.bad": {}}
		got := PIPDependencies([]model.PIP{ref1, ref2}, []model.PIP{ref1, ref2, badTarget}, skip)
		if len(got) != 2 {
			t.Fatalf("PIPDependencies(long unknown type) = %+v, want 2 errors", got)
		}
		for _, e := range got {
			if e.Code != model.FormatInvalid || !strings.Contains(e.Text, "got invalid pipType") || len(e.Text) > 256 {
				t.Errorf("unbounded or unexpected error = %+v", e)
			}
		}
	})
}

func TestPIPs_HeadersJavaWhitespaceAndProhibitedRules(t *testing.T) {
	accepted := []struct {
		name    string
		headers string
	}{
		{"empty string", `""`},
		{"single comma", `","`},
		{"multiple commas", `",,,"`},
		{"trailing comma", `"X-A,"`},
		{"backspace U+0008", `"\u0008"`},
		{"shift out U+000E", `"\u000e"`},
		{"escape U+001B", `"\u001b"`},
		{"non-breaking space U+00A0", `"\u00a0"`},
		{"NEL U+0085", `"\u0085"`},
		{"figure space U+2007", `"\u2007"`},
		{"narrow NBSP U+202F", `"\u202f"`},
	}
	for _, tc := range accepted {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			p := model.PIP{
				Name:    "subject.hdrtest",
				PipType: strPtr("GENERAL"),
				URL:     strPtr("http://svc/h"),
				Headers: json.RawMessage(tc.headers),
			}
			if got := PIPs("t1", []model.PIP{p}, map[string]string{p.Name: "GENERAL"}); len(got) != 0 {
				t.Errorf("PIPs(headers=%s) = %+v, want none", tc.headers, got)
			}
		})
	}

	rejected := []struct {
		name    string
		headers string
		wantSub string
	}{
		{"space", `" "`, "blank header name"},
		{"tab", `"\t"`, "blank header name"},
		{"cr", `"\r"`, "blank header name"},
		{"lf", `"\n"`, "blank header name"},
		{"ff", `"\f"`, "blank header name"},
		{"vt", `"\u000b"`, "blank header name"},
		{"file separator U+001C", `"\u001c"`, "blank header name"},
		{"unit separator U+001F", `"\u001f"`, "blank header name"},
		{"en quad U+2000 (Zs)", `"\u2000"`, "blank header name"},
		{"ideographic space U+3000 (Zs)", `"\u3000"`, "blank header name"},
		{"line separator U+2028 (Zl)", `"\u2028"`, "blank header name"},
		{"paragraph separator U+2029 (Zp)", `"\u2029"`, "blank header name"},
		{"empty middle segment", `"X-A, ,X-B"`, "blank header name"},
		{"NBSP-padded authorization", `"\u00a0authorization\u00a0"`, "prohibited"},
		{"figure-space-padded tenant", `"\u2007tenant\u2007"`, "prohibited"},
		{"narrow-NBSP-padded authorization", `"\u202fauthorization\u202f"`, "prohibited"},
	}
	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			p := model.PIP{
				Name:    "subject.hdrtest",
				PipType: strPtr("GENERAL"),
				URL:     strPtr("http://svc/h"),
				Headers: json.RawMessage(tc.headers),
			}
			got := PIPs("t1", []model.PIP{p}, map[string]string{p.Name: "GENERAL"})
			if len(got) != 1 || got[0].Code != model.FormatInvalid || !strings.Contains(got[0].Text, tc.wantSub) {
				t.Errorf("PIPs(headers=%s) = %+v, want 1 FORMAT_INVALID containing %q", tc.headers, got, tc.wantSub)
			}
		})
	}
}

func TestPIPs_EnumWhitespaceRefusalAndBeanScope(t *testing.T) {
	refused := []struct {
		name string
		pip  model.PIP
	}{
		{"space-padded pipType", model.PIP{Name: "subject.p1", PipType: strPtr(" TOKEN "), Claim: strPtr("c")}},
		{"tab-padded pipType", model.PIP{Name: "subject.p2", PipType: strPtr("\tGENERAL\t"), URL: strPtr("http://svc/p")}},
		{"NBSP-padded pipType", model.PIP{Name: "subject.p3", PipType: strPtr("\u00a0GENERAL\u00a0"), URL: strPtr("http://svc/p")}},
		{"NBSP-padded type", model.PIP{Name: "subject.t1", PipType: strPtr("HEADER"), Header: strPtr("X-A"), Type: strPtr("\u00a0UUID\u00a0")}},
		{"LSEP-padded type", model.PIP{Name: "subject.t2", PipType: strPtr("HEADER"), Header: strPtr("X-A"), Type: strPtr("\u2028UUID\u2028")}},
		{"space-padded httpMethod on URL-backed GENERAL", model.PIP{Name: "subject.m1", PipType: strPtr("GENERAL"), URL: strPtr("http://svc/p"), HTTPMethod: strPtr(" GET ")}},
		{"tab-padded httpMethod on URL-backed GENERAL", model.PIP{Name: "subject.m2", PipType: strPtr("GENERAL"), URL: strPtr("http://svc/p"), HTTPMethod: strPtr("\tGET\t")}},
		{"LSEP-padded httpMethod on URL-backed GENERAL", model.PIP{Name: "subject.m3", PipType: strPtr("GENERAL"), URL: strPtr("http://svc/p"), HTTPMethod: strPtr("\u2028GET\u2028")}},
	}
	for _, tc := range refused {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			if got := PIPs("t1", []model.PIP{tc.pip}, map[string]string{tc.pip.Name: "GENERAL"}); len(got) == 0 {
				t.Errorf("PIPs(%s) = none, want refusal", tc.name)
			}
		})
	}

	t.Run("bean-only GENERAL leaves padded httpMethod unvalidated", func(t *testing.T) {
		p := model.PIP{
			Name:       "subject.beanm",
			PipType:    strPtr("GENERAL"),
			BeanName:   strPtr("myBean"),
			HTTPMethod: strPtr(" GET "),
		}
		if got := PIPs("t1", []model.PIP{p}, map[string]string{p.Name: "GENERAL"}); len(got) != 0 {
			t.Errorf("PIPs(bean-only padded httpMethod) = %+v, want none", got)
		}
	})
}

func TestPIPDependencies_CanonicalKeyOrderTreatsUnchangedPIPAsUntouched(t *testing.T) {
	beforeMapping := model.PIP{
		Name:           "subject.permissions",
		PipType:        strPtr("MAPPING"),
		ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1"],"USER":["p2"]}}`),
	}
	legacyGeneral := model.PIP{
		Name:              "subject.legacy",
		PipType:           strPtr("GENERAL"),
		URL:               strPtr("http://svc/legacy"),
		RequestAttributes: json.RawMessage(`{"p":"${subject.permissions}"}`),
	}
	before := []model.PIP{beforeMapping, legacyGeneral}

	// Re-submitting subject.permissions with reordered nested keys is canonical no-op:
	// legacy GENERAL referencing ${subject.permissions} remains exempt under ADR-0112 R3.
	reorderedMapping := model.PIP{
		Name:           "subject.permissions",
		PipType:        strPtr("MAPPING"),
		ProductMapping: json.RawMessage(`{"subject.roles":{"USER":["p2"],"ADMIN":["p1"]}}`),
	}
	if errs := PIPDependencies(before, []model.PIP{reorderedMapping, legacyGeneral}, nil); len(errs) != 0 {
		t.Errorf("PIPDependencies(reordered keys no-op) = %+v, want no errors", errs)
	}

	// Re-submitting subject.permissions with identical bytes in skip marks it touched
	// via skip and refuses the legacy reference (exercises skip pre-seeding of touchedCache).
	skipTarget := map[string]struct{}{
		"subject.other":       {},
		"subject.permissions": {},
	}
	if errs := PIPDependencies(before, []model.PIP{beforeMapping, legacyGeneral}, skipTarget); len(errs) != 1 || errs[0].Code != model.FormatInvalid {
		t.Errorf("PIPDependencies(skip-touched identical mapping) = %+v, want 1 FORMAT_INVALID", errs)
	}

	// Actually modifying subject.permissions marks it touched and refuses the legacy reference.
	modifiedMapping := model.PIP{
		Name:           "subject.permissions",
		PipType:        strPtr("MAPPING"),
		ProductMapping: json.RawMessage(`{"subject.roles":{"USER":["p2"],"ADMIN":["p1","p3"]}}`),
	}
	if errs := PIPDependencies(before, []model.PIP{modifiedMapping, legacyGeneral}, nil); len(errs) != 1 || errs[0].Code != model.FormatInvalid {
		t.Errorf("PIPDependencies(modified mapping) = %+v, want 1 FORMAT_INVALID", errs)
	}
}

func TestPIPsEqual_MatchesCanonicalAndAvoidsReencodingLargeStrings(t *testing.T) {
	// Ensure pipKnownJSONFields covers every JSON-tagged exported field of model.PIP
	// so future fields cannot silently fall out of pipsEqual.
	rt := reflect.TypeOf(model.PIP{})
	jsonFieldCount := 0
	for i := range rt.NumField() {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		jsonFieldCount++
		if !pipKnownJSONFields[name] {
			t.Errorf("model.PIP JSON field %q is missing from pipKnownJSONFields", name)
		}
	}
	if len(pipKnownJSONFields) != jsonFieldCount {
		t.Errorf("pipKnownJSONFields has %d entries, want %d matching model.PIP JSON fields", len(pipKnownJSONFields), jsonFieldCount)
	}

	bTrue := true
	bFalse := false
	base := model.PIP{
		Name:              "subject.p",
		PipType:           strPtr("GENERAL"),
		Type:              strPtr("UUID"),
		Domain:            strPtr("d"),
		URL:               strPtr("http://svc/p"),
		HTTPMethod:        strPtr("GET"),
		Header:            strPtr("X-A"),
		Claim:             strPtr("c"),
		BeanName:          strPtr("b"),
		JSONPath:          strPtr("$.a"),
		ResourceType:      strPtr("R"),
		Description:       strPtr("desc"),
		Deprecated:        &bFalse,
		DefaultValue:      json.RawMessage(`"def"`),
		Headers:           json.RawMessage(`"X-A"`),
		RequestAttributes: json.RawMessage(`{"a":"1","b":"2"}`),
		ProductMapping:    json.RawMessage(`{"subject.roles":{"A":["p1"],"B":["p2"]}}`),
		CustomMapping:     json.RawMessage(`{"subject.roles":{"C":["p3"]}}`),
		Cacheable:         json.RawMessage(`true`),
		CachePeriod:       json.RawMessage(`60`),
		Query:             json.RawMessage(`{"x":1,"y":2}`),
		Body:              json.RawMessage(`{"k":"v"}`),
		TimeoutSeconds:    json.RawMessage(`5`),
		Response:          json.RawMessage(`{"r":1}`),
		Unknown: map[string]json.RawMessage{
			"extra":  json.RawMessage(`{"b":2,"a":1}`),
			"url":    json.RawMessage(`"shadowed-known-key"`),
			"name":   json.RawMessage(`"shadowed-1"`),
			"domain": json.RawMessage(`"shadowed-2"`),
			"claim":  json.RawMessage(`"shadowed-3"`),
			"header": json.RawMessage(`"shadowed-4"`),
		},
	}

	sameReordered := base
	sameReordered.RequestAttributes = json.RawMessage(`{ "b": "2", "a": "1" }`)
	sameReordered.ProductMapping = json.RawMessage(`{"subject.roles":{"B":["p2"],"A":["p1"]}}`)
	sameReordered.Unknown = map[string]json.RawMessage{
		"extra": json.RawMessage(`{"a":1,"b":2}`),
	}
	for range 16 {
		if !pipsEqual(&base, &sameReordered) {
			t.Fatalf("pipsEqual(reordered JSON + shadowed known keys) = false, want true")
		}
	}

	// Exercise every field of model.PIP so no field comparison can silently drop out of pipsEqual.
	mutate := func(fn func(*model.PIP)) *model.PIP {
		cp := base
		fn(&cp)
		return &cp
	}
	badRaw := mutate(func(p *model.PIP) { p.Body = json.RawMessage(`{bad`) })
	badRawCopy := mutate(func(p *model.PIP) { p.Body = json.RawMessage(`{bad`) })
	validVsInvalid := mutate(func(p *model.PIP) { p.Body = json.RawMessage(`{bad`) })
	invalidVsValidA := mutate(func(p *model.PIP) { p.Body = json.RawMessage(`{bad`) })
	nilUnknownA := mutate(func(p *model.PIP) { p.Unknown = nil })
	emptyUnknownB := mutate(func(p *model.PIP) { p.Unknown = map[string]json.RawMessage{} })
	if !pipsEqual(nilUnknownA, emptyUnknownB) {
		t.Errorf("pipsEqual(nil Unknown, empty Unknown) = false, want true")
	}
	shadowBoth := mutate(func(p *model.PIP) {
		p.Unknown = map[string]json.RawMessage{
			"extra": json.RawMessage(`{"a":1,"b":2}`),
			"claim": json.RawMessage(`"shadowed-known-key-in-b"`),
		}
	})
	if !pipsEqual(&base, shadowBoth) {
		t.Errorf("pipsEqual(shadowed known key in b) = false, want true")
	}
	nilStrBoth := mutate(func(p *model.PIP) { p.Domain = nil; p.Deprecated = nil; p.Query = nil })
	nilStrBothCopy := mutate(func(p *model.PIP) { p.Domain = nil; p.Deprecated = nil; p.Query = nil })
	if !pipsEqual(nilStrBoth, nilStrBothCopy) {
		t.Errorf("pipsEqual(both nil ptrs and raw) = false, want true")
	}

	for _, tc := range []struct {
		name string
		a, b *model.PIP
	}{
		{"name", &base, mutate(func(p *model.PIP) { p.Name = "subject.other" })},
		{"pipType", &base, mutate(func(p *model.PIP) { p.PipType = strPtr("TOKEN") })},
		{"type", &base, mutate(func(p *model.PIP) { p.Type = strPtr("JSON") })},
		{"domain", &base, mutate(func(p *model.PIP) { p.Domain = strPtr("other") })},
		{"domain nil in b", &base, mutate(func(p *model.PIP) { p.Domain = nil })},
		{"domain nil in a", mutate(func(p *model.PIP) { p.Domain = nil }), &base},
		{"url", &base, mutate(func(p *model.PIP) { p.URL = strPtr("http://svc/other") })},
		{"httpMethod", &base, mutate(func(p *model.PIP) { p.HTTPMethod = strPtr("POST") })},
		{"header", &base, mutate(func(p *model.PIP) { p.Header = strPtr("X-B") })},
		{"claim", &base, mutate(func(p *model.PIP) { p.Claim = strPtr("other") })},
		{"beanName", &base, mutate(func(p *model.PIP) { p.BeanName = strPtr("other") })},
		{"jsonPath", &base, mutate(func(p *model.PIP) { p.JSONPath = strPtr("$.b") })},
		{"resourceType", &base, mutate(func(p *model.PIP) { p.ResourceType = strPtr("OTHER") })},
		{"description", &base, mutate(func(p *model.PIP) { p.Description = strPtr("other") })},
		{"deprecated", &base, mutate(func(p *model.PIP) { p.Deprecated = &bTrue })},
		{"deprecated nil in b", &base, mutate(func(p *model.PIP) { p.Deprecated = nil })},
		{"deprecated nil in a", mutate(func(p *model.PIP) { p.Deprecated = nil }), &base},
		{"defaultValue", &base, mutate(func(p *model.PIP) { p.DefaultValue = json.RawMessage(`"other"`) })},
		{"headers", &base, mutate(func(p *model.PIP) { p.Headers = json.RawMessage(`"X-B"`) })},
		{"requestAttributes", &base, mutate(func(p *model.PIP) { p.RequestAttributes = json.RawMessage(`{"a":"2"}`) })},
		{"productMapping", &base, mutate(func(p *model.PIP) { p.ProductMapping = json.RawMessage(`{}`) })},
		{"customMapping", &base, mutate(func(p *model.PIP) { p.CustomMapping = json.RawMessage(`{}`) })},
		{"cacheable", &base, mutate(func(p *model.PIP) { p.Cacheable = json.RawMessage(`false`) })},
		{"cachePeriod", &base, mutate(func(p *model.PIP) { p.CachePeriod = json.RawMessage(`30`) })},
		{"query", &base, mutate(func(p *model.PIP) { p.Query = json.RawMessage(`{"x":9}`) })},
		{"query nil in b", &base, mutate(func(p *model.PIP) { p.Query = nil })},
		{"query nil in a", mutate(func(p *model.PIP) { p.Query = nil }), &base},
		{"body", &base, mutate(func(p *model.PIP) { p.Body = json.RawMessage(`{"k":"other"}`) })},
		{"timeoutSeconds", &base, mutate(func(p *model.PIP) { p.TimeoutSeconds = json.RawMessage(`10`) })},
		{"response", &base, mutate(func(p *model.PIP) { p.Response = json.RawMessage(`{"r":2}`) })},
		{"unknown value", &base, mutate(func(p *model.PIP) { p.Unknown = map[string]json.RawMessage{"extra": json.RawMessage(`{"a":1,"b":9}`)} })},
		{"unknown missing in b", &base, nilUnknownA},
		{"unknown missing in a", nilUnknownA, &base},
		{"unknown extra key in b", &base, mutate(func(p *model.PIP) {
			p.Unknown = map[string]json.RawMessage{"extra": json.RawMessage(`{"a":1,"b":2}`), "more": json.RawMessage(`1`)}
		})},
		{"invalid raw JSON even when identical bytes", badRaw, badRawCopy},
		{"valid vs invalid raw JSON", &base, validVsInvalid},
		{"invalid vs valid raw JSON", invalidVsValidA, &base},
	} {
		if pipsEqual(tc.a, tc.b) {
			t.Errorf("pipsEqual(%s) = true, want false", tc.name)
		}
	}

	// Large '<'-filled Description (2 MiB) + Body must NOT allocate multi-MiB HTML-escaped JSON copies
	// when unchanged or when only a small sibling field has reordered keys.
	bigAngles := strings.Repeat("<", 2<<20)
	bigBody := json.RawMessage(`"` + bigAngles + `"`)
	bigA := model.PIP{
		Name:           "subject.big",
		PipType:        strPtr("MAPPING"),
		Description:    &bigAngles,
		Body:           bigBody,
		ProductMapping: json.RawMessage(`{"subject.roles":{"A":["p1"],"B":["p2"]}}`),
	}
	bigB := bigA
	bigB.ProductMapping = json.RawMessage(`{"subject.roles":{"B":["p2"],"A":["p1"]}}`)

	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)
	if !pipsEqual(&bigA, &bigA) {
		t.Fatalf("pipsEqual(identical big PIP) = false, want true")
	}
	if !pipsEqual(&bigA, &bigB) {
		t.Fatalf("pipsEqual(big PIP with reordered small productMapping) = false, want true")
	}
	runtime.ReadMemStats(&mAfter)
	allocated := mAfter.TotalAlloc - mBefore.TotalAlloc
	if allocated > 1<<20 {
		t.Errorf("pipsEqual allocated %d bytes on 2 MiB '<'-filled PIP, want < 1 MiB (must not JSON-marshal/HTML-escape unchanged fields)", allocated)
	}
}

func TestPIPDependencies_LazyUnchangedComparison(t *testing.T) {
	bigAngles := strings.Repeat("<", 2<<20)
	bigUnrelated := model.PIP{
		Name:        "subject.big_unrelated",
		PipType:     strPtr("GENERAL"),
		URL:         strPtr("http://svc/big"),
		Description: &bigAngles,
	}
	bigInvalidTarget := model.PIP{
		Name:        "subject.big_target",
		PipType:     strPtr("GENERAL"),
		URL:         strPtr("http://svc/target"),
		Description: &bigAngles,
	}
	legacyRefBig := model.PIP{
		Name:              "subject.legacy_ref",
		PipType:           strPtr("GENERAL"),
		URL:               strPtr("http://svc/legacy"),
		RequestAttributes: json.RawMessage(`{"x":"${subject.big_target}"}`),
	}
	deleted := model.PIP{
		Name:    "subject.deleted",
		PipType: strPtr("HEADER"),
		Header:  strPtr("X-Del"),
	}

	before := []model.PIP{bigUnrelated, bigInvalidTarget, legacyRefBig, deleted}
	after := []model.PIP{bigUnrelated, bigInvalidTarget, legacyRefBig}

	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)
	errs := PIPDependencies(before, after, nil)
	runtime.ReadMemStats(&mAfter)
	if len(errs) != 0 {
		t.Fatalf("PIPDependencies(DELETE unrelated with untouched legacy ref) = %+v, want none", errs)
	}
	if allocated := mAfter.TotalAlloc - mBefore.TotalAlloc; allocated > 1<<20 {
		t.Errorf("PIPDependencies allocated %d bytes on DELETE with 2 MiB '<'-filled untouched PIPs, want < 1 MiB", allocated)
	}
}
