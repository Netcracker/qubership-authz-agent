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

package regogen

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// sourceTree is a tenant t1 with one DENY_UNLESS_PERMIT set s1, policy p1,
// and an ALLOW rule r1 over every operation, whose other fields are rule, a
// comma-separated list of JSON members such as a condition or a predicate,
// and whose PIP declarations are pips, written as [tenantWithSetAndPIPs]
// takes them. A tenant the export reader fails gives its error.
func sourceTree(t *testing.T, rule, pips string) (*policyir.Tree, error) {
	t.Helper()
	return sourceTreeOf(t, "", rule, pips)
}

// sourceTreeOf is [sourceTree] with set, a comma-terminated list of JSON
// members such as an iterate, added to the set s1.
func sourceTreeOf(t *testing.T, set, rule, pips string) (*policyir.Tree, error) {
	t.Helper()
	sets := `{"policySets": [{` + set + `"policySetId": "s1", "name": "s1", "status": "ACTIVE",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "rules": [{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1", ` +
		rule + `}]}]}]}`
	pips = strings.ReplaceAll(pips, `{"name"`, `{"tenantId": "t1", "name"`)
	exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": [`+pips+`]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	if err, ok := exp.Failed["t1"]; ok {
		return nil, err
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; dropped %v", exp.Dropped)
	}
	return tree, nil
}

// loadNames says how the load of a tenant whose rule reads the source named
// source treats that source: "" where the load refuses the tenant with a
// rejection that names it, or the check module lists it among
// [Module.Failures] under the set s1, and otherwise what the load did.
func loadNames(t *testing.T, rule, pips, source string) string {
	t.Helper()
	tree, err := sourceTree(t, rule, pips)
	if err != nil {
		if namesOutsideRule(t, err.Error(), rule, source) {
			return ""
		}
		return fmt.Sprintf("the export reader fails the tenant with %v, which does not name %s", err, source)
	}
	m, err := Generate(tree, table(t), DefaultOptions())
	var rej *RejectedError
	switch {
	case errors.As(err, &rej) && namesOutsideRule(t, rej.Error(), rule, source):
		return ""
	case err != nil:
		return fmt.Sprintf("Generate: %v, which does not name %s", err, source)
	}
	for _, f := range m.Failures {
		if f.PIP == source && f.Set == "s1" {
			return ""
		}
	}
	return fmt.Sprintf("Generate accepts the tenant with failures %+v, none of which names %s in set s1",
		m.Failures, source)
}

// namesOutsideRule reports whether msg names source other than by quoting a
// text of rule, a JSON object body such as `"condition": "..."`: an error that
// only quotes the condition or predicate it failed on does not name the
// source that cannot give a value.
func namesOutsideRule(t *testing.T, msg, rule, source string) bool {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte("{"+rule+"}"), &fields); err != nil {
		t.Fatalf("rule %s: %v", rule, err)
	}
	for _, v := range fields {
		if text, ok := v.(string); ok && strings.Contains(text, source) {
			msg = strings.ReplaceAll(msg, text, "")
		}
	}
	return strings.Contains(msg, source)
}

// A source that cannot give a value on any request, because its declaration
// or the place that reads it is unfit whatever the request holds, is named at
// load: the check module lists it among the failures that /health reports, or
// the load refuses the tenant with a rejection that names it. The places are
// the operand of a condition, a placeholder of requestAttributes, a
// placeholder of a filter predicate, a parameter of a customPredicate, and
// the claim of a TOKEN PIP; the unfitness is a jsonPath outside the subset the
// agent reads, a blank claim, an undeclared name, subject.permissions without
// a MAPPING PIP, and a url with a resource placeholder, a placeholder in the
// host or in a url without a scheme, or a text a url refuses.
func TestASourceThatCannotGiveAValueIsNamedAtLoad(t *testing.T) {
	const (
		outside    = "groups[?(!@.off)].n" // a filter the jsonPath subset does not read
		resOutside = "${resource.items[?(!@.done)]}"
	)
	general := func(fields string) string {
		return `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"` + fields + `}`
	}
	known := loadKnownFailures(t, "c21")
	for _, tc := range []struct {
		name, rule, pips, source string
	}{
		{"a condition over a GENERAL PIP whose jsonPath is outside the subset",
			`"condition": "subject.g == 'x'"`, general(`, "type": "JSON", "jsonPath": "` + outside + `"`), "subject.g"},
		{"a condition over an undeclared PIP", `"condition": "subject.nosuch == 'x'"`, ``, "subject.nosuch"},
		{"a condition over a TOKEN PIP whose claim is outside the subset", `"condition": "subject.t == 'x'"`,
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "` + outside + `"}`, "subject.t"},
		{"a condition over a TOKEN PIP whose claim does not parse", `"condition": "subject.t == 'x'"`,
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "dept["}`, "subject.t"},
		{"a condition over a TOKEN PIP whose claim is blank", `"condition": "subject.t == 'x'"`,
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "  "}`, "subject.t"},
		{"a condition over a GENERAL PIP whose url has a resource placeholder", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${resource.id}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url has a placeholder in the host", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://${subject.h}/x"},
			{"name": "subject.h", "pipType": "HEADER", "header": "X-H"}`, "subject.g"},
		{"a condition over a FILTERED PIP whose url has a resource placeholder", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "FILTERED", "url": "http://g/${resource.id}"}`, "subject.g"},
		{"a condition over a FILTERED PIP whose url has a placeholder in the host", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "FILTERED", "url": "http://${subject.h}/x"},
			{"name": "subject.h", "pipType": "HEADER", "header": "X-H"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url keeps the placeholder of another source",
			`"condition": "subject.g == 'x'"`, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${foo}"}`,
			"subject.g"},
		{"a condition over a GENERAL PIP whose url has no scheme and a placeholder",
			`"condition": "subject.g == 'x'"`, `{"name": "subject.g", "pipType": "GENERAL", "url": "/u/${subject.id}"}`,
			"subject.g"},
		{"a predicate over the permissions of a tenant with no MAPPING PIP",
			`"rsqlPredicate": "c=in=(${subject.permissions})"`, ``, "subject.permissions"},
		{"a predicate over the permissions of a tenant whose only MAPPING PIP is isolated, declared twice differently",
			`"rsqlPredicate": "c=in=(${subject.permissions})"`,
			`{"name": "subject.permissions", "pipType": "MAPPING", "subjectKey": "subject.roles", "customMapping": {"a": {}}},
			{"name": "subject.permissions", "pipType": "MAPPING", "subjectKey": "subject.roles", "customMapping": {}}`,
			"subject.permissions"},
		{"a condition over a GENERAL PIP whose url puts in the resource type",
			`"condition": "subject.g == 'x'"`, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${resourceType}"}`,
			"subject.g"},
		{"a condition over a GENERAL PIP whose requestAttributes read a resource path outside the subset",
			`"condition": "subject.g == 'x'"`,
			general(`, "httpMethod": "POST", "requestAttributes": {"open": "` + resOutside + `"}`), "subject.g"},
		{"a condition over a GENERAL PIP whose requestAttributes read a TOKEN PIP with a claim outside the subset",
			`"condition": "subject.g == 'x'"`,
			general(`, "httpMethod": "POST", "requestAttributes": {"t": "${subject.t}"}`) +
				`, {"name": "subject.t", "pipType": "TOKEN", "claim": "` + outside + `"}`, "subject.t"},
		{"a predicate over a GENERAL PIP whose jsonPath is outside the subset", `"rsqlPredicate": "c==${subject.g}"`,
			general(`, "type": "JSON", "jsonPath": "` + outside + `"`), "subject.g"},
		{"a predicate over an undeclared PIP", `"rsqlPredicate": "owner=in=(${subject.nosuch})"`, ``, "subject.nosuch"},
		{"a predicate over the resource", `"rsqlPredicate": "owner==${resource.owner}"`, ``, "resource.owner"},
		{"a predicate over a permission scope key outside an iterate",
			`"rsqlPredicate": "c==${subject.permissionScope.k}"`, ``, "subject.permissionScope.k"},
		{"a predicate over a TOKEN PIP whose claim is outside the subset", `"rsqlPredicate": "c==${subject.t}"`,
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "` + outside + `"}`, "subject.t"},
		{"a predicate over a TOKEN PIP whose claim is blank", `"rsqlPredicate": "c==${subject.t}"`,
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "  "}`, "subject.t"},
		{"a predicate over a GENERAL PIP whose url has a resource placeholder", `"rsqlPredicate": "c==${subject.g}"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${resource.id}"}`, "subject.g"},
		{"a customPredicate parameter over a GENERAL PIP whose jsonPath is outside the subset",
			`"customPredicate": {"predicate": "owner", "params": {"x": "subject.g"}}`,
			general(`, "type": "JSON", "jsonPath": "` + outside + `"`), "subject.g"},
		{"a customPredicate parameter over an undeclared PIP",
			`"customPredicate": {"predicate": "owner", "params": {"x": "subject.nosuch"}}`, ``, "subject.nosuch"},
		{"a customPredicate parameter over a TOKEN PIP whose claim is outside the subset",
			`"customPredicate": {"predicate": "owner", "params": {"x": "subject.t"}}`,
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "` + outside + `"}`, "subject.t"},
	} {
		key := t.Name() + "/" + tc.name
		t.Run(tc.name, func(t *testing.T) {
			known.report(t, key, loadNames(t, tc.rule, tc.pips, tc.source))
		})
	}
	known.checkListed(t, t.Name()+"/")
}

// A source that can give a value loads with no failure and no rejection:
// the inputs of [TestASourceThatCannotGiveAValueIsNamedAtLoad] with the unfit
// part made fit.
func TestASourceThatCanGiveAValueLoadsWithoutAFailure(t *testing.T) {
	const inside = "groups[*].n"
	for _, tc := range []struct {
		name, rule, pips string
	}{
		{"a condition over a GENERAL PIP whose jsonPath is inside the subset", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "type": "JSON", "jsonPath": "` + inside + `"}`},
		{"a condition over a TOKEN PIP whose claim is inside the subset", `"condition": "subject.t == 'x'"`,
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "` + inside + `"}`},
		{"a condition over a GENERAL PIP whose url path reads a declared PIP", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.b}"},
			{"name": "subject.b", "pipType": "GENERAL", "url": "http://b"}`},
		{"a condition over a GENERAL PIP whose requestAttributes read a resource path inside the subset",
			`"condition": "subject.g == 'x'"`, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
			"httpMethod": "POST", "requestAttributes": {"ids": "${resource.items[*].id}"}}`},
		{"a predicate over a declared GENERAL PIP", `"rsqlPredicate": "c==${subject.g}"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`},
		{"a predicate over the subject id", `"rsqlPredicate": "c==${subject.id}"`, ``},
		{"a customPredicate parameter over a declared GENERAL PIP",
			`"customPredicate": {"predicate": "owner", "params": {"x": "subject.g"}}`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`},
		{"a condition over a GENERAL PIP whose url puts the subject id just past the host",
			`"condition": "subject.g == 'x'"`, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${subject.id}"}`},
		{"a predicate over resourceType", `"rsqlPredicate": "t==${resourceType}"`, ``},
		{"a predicate over a GENERAL PIP whose requestAttributes read a resource path outside the subset, " +
			"which a filter request without a resource sends as null", `"rsqlPredicate": "c==${subject.g}"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
			"requestAttributes": {"open": "${resource.items[?(!@.done)]}"}}`},
		{"a predicate over the permissions of a tenant with a MAPPING PIP",
			`"rsqlPredicate": "c=in=(${subject.permissions})"`,
			`{"name": "subject.permissions", "pipType": "MAPPING", "subjectKey": "subject.roles", "customMapping": {}}`},
		{"a customPredicate parameter that names the resource, which it reads as text",
			`"customPredicate": {"predicate": "owner", "params": {"x": "resource.owner"}}`, ``},
		{"a predicate over a permission scope key inside an iterate",
			`"rsqlPredicate": "c==${subject.permissionScope.k}"`, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := ""
			if strings.Contains(tc.name, "inside an iterate") {
				set = `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, `
			}
			tree, err := sourceTreeOf(t, set, tc.rule, tc.pips)
			if err != nil {
				t.Fatalf("the export reader fails the tenant: %v", err)
			}
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if len(m.Failures) != 0 {
				t.Errorf("Generate: failures %+v, want none", m.Failures)
			}
		})
	}
}

// Each predicate is checked under its own set and iterate: of two sets whose
// predicates read a permission scope key and a PIP named after the set that
// no tenant declares, only the one outside an iterate fails on the key, and
// each failure names the set of its predicate.
func TestAPredicateIsCheckedUnderItsOwnSet(t *testing.T) {
	set := func(id, iterate string) string {
		return `{` + iterate + `"policySetId": "` + id + `", "name": "` + id + `", "status": "ACTIVE",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"policies": [{"policyId": "p-` + id + `", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "r-` + id + `", "target": "true", "effect": "ALLOW",
				"tenantId": "t1", "rsqlPredicate": "c==${subject.permissionScope.k};d==${subject.no` + id + `}"}]}]}`
	}
	iterate := `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, `
	for _, tc := range []struct {
		name, sets, failing string
	}{
		{"the iterate first", set("s1", iterate) + ", " + set("s2", ""), "s2"},
		{"the iterate last", set("s1", "") + ", " + set("s2", iterate), "s1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+tc.sets+`]}`), []byte(`{"pips": []}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			tree, ok := exp.Trees["t1"]
			if !ok {
				t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
			}
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			want := []Failure{{Set: "s1", PIP: "subject.nos1", Reason: "not declared"},
				{Set: "s2", PIP: "subject.nos2", Reason: "not declared"},
				{Set: tc.failing, PIP: "subject.permissionScope.k",
					Reason: "a permission scope key gives a value only inside an iterate"}}
			got := slices.SortedFunc(slices.Values(m.Failures), func(a, b Failure) int {
				return strings.Compare(a.PIP, b.PIP)
			})
			if !slices.Equal(got, want) {
				t.Errorf("Generate: failures %+v, want %+v", m.Failures, want)
			}
		})
	}
}
