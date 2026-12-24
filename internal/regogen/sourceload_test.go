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
	return sourceTreeOfSets(t, sourceSets("", set, rule), pips)
}

// sourceSets is the export of the policy set s1 of the tenant t1. level says
// what rule is: the members of the rule (""), the target of the set ("set") or
// of its policy ("policy"), or the members of the rule of a simplified policy
// ("simplified").
func sourceSets(level, set, rule string) string {
	setTarget, policyTarget, ruleTarget := `"target": "resourceType == 'doc'"`, `"target": "true"`, `"target": "true",`
	kind := ""
	switch level {
	case "set":
		setTarget, rule = rule, `"condition": "true"`
	case "policy":
		policyTarget, rule = rule, `"condition": "true"`
	case "simplified":
		kind = `"type": "SIMPLIFIED", `
		ruleTarget = `"target": "subject.roles CONTAINS ANY 'admin'",`
	}
	if strings.Contains(rule, `"target"`) {
		ruleTarget = ""
	}
	return `{"policySets": [{` + set + kind + `"policySetId": "s1", "name": "s1", "status": "ACTIVE",
		` + setTarget + `, "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"policies": [{"policyId": "p1", ` + policyTarget + `, "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "rules": [{"ruleId": "r1", ` + ruleTarget + ` "effect": "ALLOW", "tenantId": "t1", ` +
		rule + `}]}]}]}`
}

// sourceTreeOfSets is the tree of the tenant t1 of the export sets with the
// PIPs pips, or the error that fails the tenant.
func sourceTreeOfSets(t *testing.T, sets, pips string) (*policyir.Tree, error) {
	t.Helper()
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
		if f.PIP.String() == source && f.Set.String() == "s1" {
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
// a MAPPING PIP, and a url with a placeholder other than ${subject.id}, a
// placeholder in the host or in a url without a scheme, ${subject.id} right
// after a % or a % and a hex digit, where the value would complete the escape,
// or a text that a url
// refuses, that package net/url does not parse whatever value goes in, whose
// scheme is not http or https, or that names no host.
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
		{"a condition over a GENERAL PIP whose url path reads a GENERAL PIP", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.b}"},
			{"name": "subject.b", "pipType": "GENERAL", "url": "http://b"}`, "subject.g"},
		{"a condition over a FILTERED PIP whose url path reads a GENERAL PIP", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "FILTERED", "url": "http://g/u/${subject.b}"},
			{"name": "subject.b", "pipType": "GENERAL", "url": "http://b"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url path reads an undeclared PIP", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.nosuch}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url path reads the permissions of a tenant with no MAPPING PIP",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.permissions}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url does not parse", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/a%zz/${subject.id}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url path reads subject.serviceAccount", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.serviceAccount}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url path reads a permission scope key", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.permissionScope.k}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url path reads a HEADER PIP", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.b}"},
			{"name": "subject.b", "pipType": "HEADER", "header": "X-B"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url path reads a TOKEN PIP with a claim outside the subset",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.b}"},
			{"name": "subject.b", "pipType": "TOKEN", "claim": "` + outside + `"}`, "subject.g"},
		{"a condition over a FILTERED PIP whose url path reads a TOKEN PIP", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "FILTERED", "url": "http://g/u/${subject.b}"},
			{"name": "subject.b", "pipType": "TOKEN", "claim": "dept"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url path reads the permissions of a tenant with a MAPPING PIP",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.permissions}"},
			{"name": "subject.permissions", "pipType": "MAPPING", "subjectKey": "subject.roles", "customMapping": {}}`,
			"subject.g"},
		{"a condition over a GENERAL PIP whose url path reads the subject's name beside its id",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${subject.id}/${subject.name}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url has the subject's id in the host", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://${subject.id}/x"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url has the subject's id in the fragment",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/x#${subject.id}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url puts the subject id after a percent sign in the path",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/%${subject.id}/roles"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url puts the subject id after a percent sign and a hex digit",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/%2${subject.id}"}`, "subject.g"},
		{"a condition over a FILTERED PIP whose url puts the subject id after a percent sign in the query",
			`"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "FILTERED", "url": "http://g/u?id=%${subject.id}"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url has the scheme ftp", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "ftp://g/x"}`, "subject.g"},
		{"a condition over a GENERAL PIP whose url names no host", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http:///x"}`, "subject.g"},
		{"a condition over a FILTERED PIP whose url has the scheme ftp", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "FILTERED", "url": "ftp://g/x"}`, "subject.g"},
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
		{"a condition over a FILTERED PIP whose url has the scheme https", `"condition": "subject.g == 'x'"`,
			`{"name": "subject.g", "pipType": "FILTERED", "url": "https://g/x/${subject.id}"}`},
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
			set, pips := "", tc.pips
			if strings.Contains(tc.name, "inside an iterate") {
				set = `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, `
				pips = `{"name": "subject.scope", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}`
			}
			tree, err := sourceTreeOf(t, set, tc.rule, pips)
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
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+tc.sets+`]}`), []byte(`{"pips": [{"tenantId": "t1",
				"name": "subject.scope", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}]}`))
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
			want := []Failure{{Set: policyir.Textf("s1"), PIP: policyir.Textf("subject.nos1"), Reason: policyir.Textf("not declared"), Filter: true},
				{Set: policyir.Textf("s2"), PIP: policyir.Textf("subject.nos2"), Reason: policyir.Textf("not declared"), Filter: true},
				{Set: policyir.Clip(tc.failing), PIP: policyir.Textf("subject.permissionScope.k"),
					Reason: policyir.Textf("a permission scope key gives a value only inside an iterate"), Filter: true}}
			got := slices.SortedFunc(slices.Values(m.Failures), func(a, b Failure) int {
				return strings.Compare(a.PIP.String(), b.PIP.String())
			})
			if !slices.Equal(got, want) {
				t.Errorf("Generate: failures %+v, want %+v", m.Failures, want)
			}
		})
	}
}

// A customPredicate parameter that fails the filter wherever its rule is
// reached is a failure of its policy, which names the rule and the
// parameter: a list, an object, and text whose first word is empty. A
// parameter that names a source, names none, or is a scalar fails nothing.
func TestACustomPredicateParameterThatFailsTheFilterFailsItsPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, param, why string
	}{
		{"a list", `["subject.id"]`, "is a list"},
		{"an object", `{"a": "subject.id"}`, "is an object"},
		{"text that starts with a space", `" subject.id"`, "has an empty first word, which names no source"},
		{"empty text", `""`, "has an empty first word, which names no source"},
		// controls: a parameter the filter renders
		{"a source", `"subject.id"`, ""},
		{"a source and more text", `"subject.id and more"`, ""},
		{"text that names no source", `"plain"`, ""},
		{"a number", `7`, ""},
		{"a boolean", `true`, ""},
		{"null", `null`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := sourceTreeOf(t, "", `"customPredicate": {"predicate": "owner", "params": {"x": `+tc.param+`}}`, ``)
			if err != nil {
				t.Fatalf("the export reader fails the tenant: %v", err)
			}
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			var want []Failure
			if tc.why != "" {
				want = []Failure{{Set: policyir.Textf("s1"), Policy: policyir.Textf("p1"), Filter: true,
					Reason: policyir.Textf("the customPredicate parameter x of rule r1 %s", tc.why)}}
			}
			if !slices.Equal(m.Failures, want) {
				t.Errorf("Generate: failures %+v, want %+v", m.Failures, want)
			}
		})
	}
}

// A failure that only a filter predicate reaches is marked Filter, and one
// that a condition reaches is not: an undeclared PIP that both a condition
// and a predicate read fails once, unmarked, so check/resource still names it
// among the causes of a denial, in either order of the condition and the
// predicate in the rule. So does a declared PIP whose url reads the resource,
// which no call puts in.
func TestAFailureOfAPredicateIsMarkedAsTheFilters(t *testing.T) {
	const resourceURL = `{"tenantId": "t1", "name": "subject.nos", "pipType": "GENERAL", "url": "http://h/${resource.a}"}`
	rule := func(fields string) string {
		return `{"policySetId": "s1", "name": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p1",
			"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r1",
			"target": "true", "effect": "ALLOW", "tenantId": "t1", ` + fields + `}]}]}`
	}
	for _, tc := range []struct {
		name, fields string
		// check and filter count the failures not marked Filter and
		// those marked
		check, filter int
		// pips declares subject.nos, which is undeclared where empty
		pips string
	}{
		{"a predicate", `"rsqlPredicate": "c==${subject.nos}"`, 0, 1, ""},
		{"a condition", `"condition": "subject.nos == 'x'"`, 1, 0, ""},
		{"a condition and a predicate", `"condition": "subject.nos == 'x'", "rsqlPredicate": "c==${subject.nos}"`,
			1, 0, ""},
		{"a predicate and a condition", `"rsqlPredicate": "c==${subject.nos}", "condition": "subject.nos == 'x'"`,
			1, 0, ""},
		{"a predicate and a condition in two rules", `"rsqlPredicate": "c==${subject.nos}"}, {"ruleId": "r2",
			"target": "true", "effect": "ALLOW", "tenantId": "t1", "condition": "subject.nos == 'x'"`, 1, 0, ""},
		{"a predicate over a url that reads the resource", `"rsqlPredicate": "c==${subject.nos}"`, 0, 1, resourceURL},
		{"a condition over a url that reads the resource", `"condition": "subject.nos == 'x'"`, 1, 0, resourceURL},
		{"a condition and a predicate over a url that reads the resource",
			`"condition": "subject.nos == 'x'", "rsqlPredicate": "c==${subject.nos}"`, 1, 0, resourceURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+rule(tc.fields)+`]}`),
				[]byte(`{"pips": [`+tc.pips+`]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := Generate(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			check, filter := 0, 0
			for _, f := range m.Failures {
				if f.PIP.String() != "subject.nos" {
					t.Errorf("Generate: failure %+v, want one of subject.nos", f)
				}
				if f.Filter {
					filter++
				} else {
					check++
				}
			}
			if check != tc.check || filter != tc.filter {
				t.Errorf("Generate: failures %+v, want %d without Filter and %d with it", m.Failures, tc.check,
					tc.filter)
			}
		})
	}
}

// A resource path outside the subset in the requestAttributes of a PIP rejects
// the tenant where a condition reads the PIP, whose call carries the
// resource, and not where only a filter predicate does, in either order of
// the two fields of the rule.
func TestAResourcePathOfRequestAttributesIsRefusedWhereAConditionReadsItsPIP(t *testing.T) {
	const pip = `{"tenantId": "t1", "name": "subject.nos", "pipType": "GENERAL", "url": "http://h",
		"requestAttributes": {"r": "${resource.a[(@.length-1)]}"}}`
	for _, tc := range []struct {
		name, fields string
		rejected     bool
	}{
		{"a predicate", `"rsqlPredicate": "c==${subject.nos}"`, false},
		{"a condition", `"condition": "subject.nos == 'x'"`, true},
		{"a condition and a predicate", `"condition": "subject.nos == 'x'", "rsqlPredicate": "c==${subject.nos}"`,
			true},
		{"a predicate and a condition", `"rsqlPredicate": "c==${subject.nos}", "condition": "subject.nos == 'x'"`,
			true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(`{"policySets": [{"policySetId": "s1", "name": "s1",
				"status": "ACTIVE", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "policies": [{"policyId": "p1", "target": "true",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r1",
				"target": "true", "effect": "ALLOW", "tenantId": "t1", `+tc.fields+`}]}]}]}`),
				[]byte(`{"pips": [`+pip+`]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			_, err = Generate(exp.Trees["t1"], table(t), DefaultOptions())
			var rej *RejectedError
			if errors.As(err, &rej) != tc.rejected {
				t.Errorf("Generate error = %v, want a *RejectedError: %t", err, tc.rejected)
			}
		})
	}
}
