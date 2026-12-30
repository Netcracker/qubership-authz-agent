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

package snapshot

import (
	"net/http"
	"strings"
	"testing"

	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

func TestAFilterThatDeniesOverAnUnknownValueNamesItsSource(t *testing.T) {
	failing, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	answers, _ := pipServer(t, http.StatusOK, `["v"]`)
	nullElement, _ := pipServer(t, http.StatusOK, `[null]`)
	const (
		overG  = "subject.g == 'x'"
		failed = `PIP resolution failed: subject.g; PIP "subject.g" answered 500; only 200 is read`
		// the call of subject.p sends an attribute of the resource
		sendsResource = `{"tenantId": "a", "name": "subject.p", "pipType": "GENERAL", "url": "http://p",
			"requestAttributes": {"id": "${resource.id}"}}`
		scopePIP = `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": `
	)
	// target is a set whose ALLOW rule has the target text.
	target := func(text string) string {
		return strings.Replace(set("a", "true"), "operation == 'read'", text, 1)
	}
	isolated := strings.Replace(set("a", "true"), `"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT"`,
		`"policyId": "p", "target": "true", "combiningAlgorithm": ""`, 1)
	for _, tc := range []struct{ name, pips, set, result, reason string }{
		{"a condition over a PIP that answers 500", generalPIP(failing.URL, ""), set("a", overG), regogen.FilterDeny, failed},
		{"a condition that reads one value from the answer [null]", generalPIP(nullElement.URL, ""), set("a", overG),
			regogen.FilterDeny, "PIP resolution failed"},
		{"a condition over a PIP that sends the resource", sendsResource, set("a", "subject.p == 'x'"),
			regogen.FilterDeny, "PIP resolution failed: subject.p"},
		{"a condition over entitlements that answer 500", "", set("a", entitled), regogen.FilterDeny,
			`PIP resolution failed: subject.entitledResources; PIP "subject.entitledResources" answered 500; only 200 is read`},
		{"a target over a PIP that answers 500", generalPIP(failing.URL, ""), target(overG), regogen.FilterDeny, failed},
		{"a target over the resource and a PIP that answers 500", generalPIP(failing.URL, ""),
			target("resource.a == 'y' AND " + overG), regogen.FilterDeny, failed},
		{"a target over the resource and a PIP that sends it", sendsResource,
			target("resource.a == 'y' AND subject.p == 'x'"), regogen.FilterDeny, "PIP resolution failed: subject.p"},
		{"a target over the resource and a PIP that is not declared", "", target("subject.missing == 'x' OR resource.a == 'y'"),
			regogen.FilterDeny, "PIP resolution failed: subject.missing"},
		{"an iterate over a scope that answers 500", scopePIP + quote(failing.URL) + `}`, scopeSet("a"), regogen.FilterDeny,
			`PIP resolution failed: subject.permissionScope; PIP "subject.permissionScope" answered 500; only 200 is read`},
		{"an iterate without a PERMISSION_SCOPE PIP", "", scopeSet("a"), regogen.FilterDeny,
			"PIP resolution failed: subject.permissionScope"},
		{"a policy without an algorithm", "", isolated, regogen.FilterDeny, "PIP resolution failed: policy p"},
		{"a condition over the resource and the decision of a policy without an algorithm", "",
			strings.Replace(set("a", "subject allowed 'write' on resource AND resource.a == 'y'"), `"policies": [`,
				`"policies": [{"policyId": "pw", "target": "operation == 'write'", "combiningAlgorithm": "", "tenantId": "a",
					"rules": [{"ruleId": "w", "target": "true", "condition": "true", "effect": "ALLOW", "tenantId": "a"}]}, `, 1),
			regogen.FilterDeny, "PIP resolution failed: policy pw"},
		{"a condition false over an answer", generalPIP(answers.URL, ""), set("a", overG), regogen.FilterDeny, ""},
		{"a condition false without the PIP that answers 500", generalPIP(failing.URL, ""),
			set("a", overG+" AND operation == 'write'"), regogen.FilterDeny, ""},
		{"a condition that is false under a target over a PIP that answers 500", generalPIP(failing.URL, ""),
			strings.Replace(target(overG), `"condition": "true"`, `"condition": "operation == 'write'"`, 1), regogen.FilterDeny, ""},
		{"a target over the resource alone", "", target("resource.a == 'y'"), regogen.FilterDeny, ""},
		{"a target over the resource and an answer", generalPIP(answers.URL, ""),
			target("resource.a == 'y' AND subject.g == 'v'"), regogen.FilterDeny, ""},
		{"rows allowed beside a target over a PIP that answers 500", generalPIP(failing.URL, ""),
			target(overG) + ", " + strings.Replace(set("a", "true"), "s-a", "s-b", 1), regogen.FilterAllow, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{Entitlements: failing.URL, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}},
				tab(t), quiet{})
			sets, pips := documents(tc.pips, tc.set)
			if err := r.LoadSnapshots(t.Context(), sets, pips); err != nil {
				t.Fatalf("LoadSnapshots: %v", err)
			}
			op := "read"
			got, err := r.Filter(t.Context(), FilterRequest{Subject: readDoc(t, "a", "", 0).Subject, ResourceType: "doc", Operation: &op})
			if err != nil {
				t.Fatalf("Filter(doc, read): %v", err)
			}
			if got.Result != tc.result || got.Reason != tc.reason {
				t.Errorf("Filter(doc, read) = %s with the reason %q, want %s with %q", got.Result, got.Reason, tc.result, tc.reason)
			}
		})
	}
}

func TestAFilterWhosePredicateReadsTheNameOfASubjectWithoutOneIsDENY(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	load(t, r, "", strings.Replace(set("a", "true"), `"effect": "ALLOW"`,
		`"effect": "ALLOW", "rsqlPredicate": "owner==${subject.name}"`, 1))
	for _, tc := range []struct{ name, claims, result, reason string }{
		{"a name", `{"sub": "u1", "preferred_username": "alice"}`, regogen.FilterCondition, ""},
		{"no claim", `{"sub": "u1"}`, regogen.FilterDeny, "PIP resolution failed: subject.name"},
		{"null", `{"sub": "u1", "preferred_username": null}`, regogen.FilterDeny, "PIP resolution failed: subject.name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := "read"
			got, err := r.Filter(t.Context(), FilterRequest{Subject: subjectOfClaims(t, tc.claims), ResourceType: "doc", Operation: &op})
			if err != nil {
				t.Fatalf("Filter(doc, read): %v", err)
			}
			if got.Result != tc.result || got.Reason != tc.reason {
				t.Errorf("Filter(doc, read) = %s with the reason %q, want %s with %q", got.Result, got.Reason, tc.result, tc.reason)
			}
		})
	}
}
