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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// loadClean says how the load of the tenant of [sourceTreeOfSets] goes: "" where
// it loads with no failure and no rejection, and otherwise what it did.
func loadClean(t *testing.T, sets, pips string) string {
	t.Helper()
	tree, err := sourceTreeOfSets(t, sets, pips)
	if err != nil {
		return fmt.Sprintf("the export reader fails the tenant: %v", err)
	}
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		return fmt.Sprintf("Generate: %v", err)
	}
	if len(m.Failures) != 0 {
		return fmt.Sprintf("Generate: failures %+v, want none", m.Failures)
	}
	return ""
}

// loadOutcome is how the load of a tenant treats a source: it refuses the tenant
// with a rejection that names the source, lists a failure of the source
// under the set s1, or loads clean where source is "".
type loadOutcome struct {
	source  string
	refuses bool
}

func refused(source string) loadOutcome { return loadOutcome{source: source, refuses: true} }
func failed(source string) loadOutcome  { return loadOutcome{source: source} }

var clean loadOutcome

// loadGives says how the load of the tenant of [sourceTreeOfSets] with sets
// differs from want: "" where it gives want. For clean that is no failure and
// no rejection; for a source, a rejection or a failure that names it, beside
// any others. rule holds the texts of sets that a message may quote
// ([namesOutsideRule]).
func loadGives(t *testing.T, sets, rule, pips string, want loadOutcome) string {
	t.Helper()
	if want == clean {
		return loadClean(t, sets, pips)
	}
	tree, err := sourceTreeOfSets(t, sets, pips)
	if err != nil {
		return fmt.Sprintf("the export reader fails the tenant: %v, want %+v", err, want)
	}
	m, err := Generate(tree, table(t), DefaultOptions())
	var rej *RejectedError
	if want.refuses {
		if !errors.As(err, &rej) {
			return fmt.Sprintf("Generate: %v, want a *RejectedError naming %s", err, want.source)
		}
		for _, r := range rej.Rejections {
			if namesOutsideRule(t, r.Text.String(), rule, want.source) {
				return ""
			}
		}
		return fmt.Sprintf("Generate rejects the tenant with %+v, none of which names %s", rej.Rejections, want.source)
	}
	if err != nil {
		return fmt.Sprintf("Generate: %v, want a failure of %s", err, want.source)
	}
	for _, f := range m.Failures {
		if f.PIP.String() == want.source && f.Set.String() == "s1" {
			return ""
		}
	}
	return fmt.Sprintf("Generate accepts the tenant with failures %+v, none of which names %s in set s1",
		m.Failures, want.source)
}

// Every place a tenant reads a source by its name meets each fault the
// declarations alone give that source, a fault that fails the source or
// leaves it unreadable whatever the request holds, and the load names the
// fault there wherever the request fails on it: it refuses the tenant with a
// rejection that names the source, where legacy reads a value the agent
// cannot (a claim or jsonPath outside the subset), or lists a failure of the
// source under the set that reads it. Of a tenant the load accepts, one
// request fails no source the load does not name, and each source the load
// names fails on it ([requestFails]): a source the request reads is in state
// ERROR or named as failed, and of a source the module decides without
// reading it, such as an undeclared PIP, the request
// has an unknown decision.
//
// Besides a faulty PIP, a place may read a HEADER PIP, a
// MAPPING PIP by its name, a permission scope key outside an iterate, and
// the type of the resource, whose declarations decide nothing about a value
// or decide one the place reads as failed.
//
// The places are the operand of a condition, the target of a set, a policy,
// and a rule, a condition and a predicate of a simplified policy, a
// placeholder of a filter predicate, a parameter of a customPredicate, a placeholder of the
// requestAttributes of a PIP read by a condition or a predicate, the key of a
// MAPPING PIP's table read by a
// condition, by a predicate, and by the requestAttributes of a PIP, and the
// permission scope of an iterate. A place names the fault of the source it
// reads, which can differ from the source it names:
//
//   - requestAttributes read the value of a TOKEN or a HEADER PIP. A value a
//     placeholder lacks, a blank claim's included, goes in as null, so the
//     call is made and no source fails. For an isolated PIP, and for a PIP of
//     any other type, the call is not made: the PIP of the call fails, and the
//     load names the isolated one, or the PIP of the call where the type is at
//     fault. An isolated PIP named like a built-in attribute counts unless
//     every declaration of it is a TOKEN PIP;
//   - a mapping key fails subject.permissions where its value is an error
//     (mapping_key_error=ERR), which a GENERAL or FILTERED PIP, a
//     PERMISSION_SCOPE PIP, an isolated PIP, and a blank claim give whatever
//     the request holds, and grants nothing where the tenant declares no PIP
//     under it (mapping_key_nonvalue=EMPTY). Read by requestAttributes, the
//     error of a blank claim and of a PERMISSION_SCOPE PIP goes in as null,
//     and for any other the call is not made, so only that one is named there,
//     as a claim outside the subset is, for a condition's PIP and a filter
//     predicate's alike;
//   - an iterate reads the scope service through the url of the tenant's
//     PERMISSION_SCOPE PIP, and fails its scope where there is none, it has
//     no url, or the url built from it is refused whatever the subject's id.
func TestEveryPlaceThatReadsASourceNamesItsFaultAtLoad(t *testing.T) {
	const outside = "groups[?(!@.off)].n" // a filter the jsonPath subset does not read
	type fault struct {
		name, pips string
		// expr is what the place reads, subject.x where it is empty
		expr string
	}
	general := func(fields string) string {
		return `{"name": "subject.x", "pipType": "GENERAL", "url": "http://g/x"` + fields + `}`
	}
	var (
		fit         = fault{name: "a TOKEN PIP whose claim is inside the subset", pips: `{"name": "subject.x", "pipType": "TOKEN", "claim": "a"}`}
		claimOut    = fault{name: "a TOKEN PIP whose claim is outside the subset", pips: `{"name": "subject.x", "pipType": "TOKEN", "claim": "` + outside + `"}`}
		claimBlank  = fault{name: "a TOKEN PIP whose claim is blank", pips: `{"name": "subject.x", "pipType": "TOKEN", "claim": "  "}`}
		isolated    = fault{name: "a TOKEN PIP declared twice differently", pips: `{"name": "subject.x", "pipType": "TOKEN", "claim": "a"}, {"name": "subject.x", "pipType": "TOKEN", "claim": "b"}`}
		undeclared  = fault{name: "an undeclared PIP", pips: ``}
		ftp         = fault{name: "a GENERAL PIP whose url has the scheme ftp", pips: `{"name": "subject.x", "pipType": "GENERAL", "url": "ftp://g/x"}`}
		resURL      = fault{name: "a GENERAL PIP whose url reads the resource", pips: `{"name": "subject.x", "pipType": "GENERAL", "url": "http://g/${resource.id}"}`}
		method      = fault{name: "a GENERAL PIP whose httpMethod is not a token", pips: general(`, "httpMethod": "GE T"`)}
		methodLF    = fault{name: "a FILTERED PIP whose httpMethod ends in a line feed", pips: `{"name": "subject.x", "pipType": "FILTERED", "url": "http://g/x", "httpMethod": "POST\n"}`}
		pathOut     = fault{name: "a GENERAL PIP whose jsonPath is outside the subset", pips: general(`, "type": "JSON", "jsonPath": "` + outside + `"`)}
		fitGeneral  = fault{name: "a GENERAL PIP whose httpMethod is a token in lower case", pips: general(`, "httpMethod": "get"`)}
		scopeByName = fault{name: "a PERMISSION_SCOPE PIP", pips: `{"name": "subject.x", "pipType": "PERMISSION_SCOPE", "url": "http://s"}`}
		header      = fault{name: "a HEADER PIP", pips: `{"name": "subject.x", "pipType": "HEADER", "header": "X-H"}`}
		mapByName   = fault{name: "a MAPPING PIP read by its name", pips: `{"name": "subject.x", "pipType": "MAPPING",
			"customMapping": {"subject.roles": {"admin": ["p"]}}}`}
		scopeKey = fault{name: "a permission scope key outside an iterate", expr: "subject.permissionScope.k",
			pips: `{"name": "subject.s", "pipType": "PERMISSION_SCOPE", "url": "http://s"}`}
		resType    = fault{name: "the type of the resource", expr: "resourceType"}
		bigDefault = fault{name: "a TOKEN PIP whose defaultValue a limit refuses", pips: `{"name": "subject.x", "pipType": "TOKEN",
			"claim": "z", "defaultValue": "` + strings.Repeat("d", maxTextBytes+1) + `"}`}
		highPort = fault{name: "a GENERAL PIP whose url has a port above 65535", pips: `{"name": "subject.x", "pipType": "GENERAL", "url": "http://g:65536/x"}`}
	)
	type site struct {
		name, rule, pips string
		// level is what rule is, as [sourceSets] reads it
		level string
		// body is set where only the requestAttributes of subject.g read the
		// source
		body bool
	}
	var (
		condition = site{name: "the operand of a condition", rule: `"condition": "subject.x == 'x'"`}
		predicate = site{name: "a placeholder of a predicate", rule: `"rsqlPredicate": "c==${subject.x}"`}
		param     = site{name: "a parameter of a customPredicate",
			rule: `"customPredicate": {"predicate": "owner", "params": {"p": "subject.x"}}`}
		attrs = site{name: "a placeholder of requestAttributes", rule: `"condition": "subject.g == 'x'"`, body: true,
			pips: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
				"requestAttributes": {"a": "${subject.x}"}}`}
		mapping = `{"name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.x": {"a": ["p"]}}}`
		keyCond = site{name: "a mapping key read by a condition",
			rule: `"condition": "subject.permissions CONTAINS 'p'"`, pips: mapping}
		keyPred = site{name: "a mapping key read by a predicate",
			rule: `"rsqlPredicate": "c=in=(${subject.permissions})"`, pips: mapping}
		keyBody = site{name: "a mapping key read by requestAttributes", rule: `"condition": "subject.g == 'x'"`, body: true,
			pips: mapping + `, {"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
				"requestAttributes": {"a": "${subject.permissions}"}}`}
		keyBodyPred = site{name: "a mapping key read by requestAttributes for a predicate",
			rule: `"rsqlPredicate": "c==${subject.g}"`, pips: keyBody.pips, body: true}
		attrsPred = site{name: "a placeholder of requestAttributes for a predicate", rule: `"rsqlPredicate": "c==${subject.g}"`,
			body: true, pips: attrs.pips}
		setTarget    = site{name: "the target of a set", level: "set", rule: `"target": "subject.x == 'x'"`}
		policyTarget = site{name: "the target of a policy", level: "policy", rule: `"target": "subject.x == 'x'"`}
		ruleTarget   = site{name: "the target of a rule", rule: `"target": "subject.x == 'x'"`}
		simplified   = site{name: "the condition of a simplified policy", level: "simplified", rule: condition.rule}
		simplePred   = site{name: "a predicate of a simplified policy", level: "simplified", rule: predicate.rule}
	)
	for _, tc := range []struct {
		fault fault
		site  site
		want  loadOutcome
	}{
		{fit, condition, clean},
		{fit, predicate, clean},
		{fit, param, clean},
		{fit, attrs, clean},
		{fit, keyCond, clean},
		{fit, keyPred, clean},
		{fit, keyBody, clean},
		{fitGeneral, condition, clean},
		{fitGeneral, predicate, clean},
		{fitGeneral, attrs, failed("subject.g")},

		{claimOut, condition, refused("subject.x")},
		{claimOut, predicate, refused("subject.x")},
		{claimOut, param, refused("subject.x")},
		{claimOut, attrs, refused("subject.x")},
		{claimOut, keyCond, refused("subject.x")},
		{claimOut, keyPred, refused("subject.x")},
		{claimOut, keyBody, refused("subject.x")},
		{claimOut, keyBodyPred, refused("subject.x")},

		{claimBlank, condition, failed("subject.x")},
		{claimBlank, predicate, failed("subject.x")},
		{claimBlank, param, failed("subject.x")},
		{claimBlank, attrs, clean},
		{claimBlank, keyCond, failed("subject.permissions")},
		{claimBlank, keyPred, failed("subject.permissions")},
		{claimBlank, keyBody, clean},

		{isolated, condition, failed("subject.x")},
		{isolated, predicate, failed("subject.x")},
		{isolated, param, failed("subject.x")},
		{isolated, attrs, failed("subject.x")},
		{isolated, attrsPred, failed("subject.x")},
		{isolated, keyCond, failed("subject.permissions")},
		{isolated, keyPred, failed("subject.permissions")},
		{isolated, keyBody, failed("subject.permissions")},
		{isolated, keyBodyPred, failed("subject.permissions")},

		{undeclared, condition, failed("subject.x")},
		{undeclared, predicate, failed("subject.x")},
		{undeclared, param, failed("subject.x")},
		{undeclared, attrs, clean},
		{undeclared, keyCond, clean},
		{undeclared, keyPred, clean},

		{ftp, condition, failed("subject.x")},
		{ftp, predicate, failed("subject.x")},
		{ftp, param, failed("subject.x")},
		{ftp, attrs, failed("subject.g")},
		{ftp, keyCond, failed("subject.permissions")},
		{ftp, keyPred, failed("subject.permissions")},
		{ftp, keyBody, failed("subject.permissions")},

		{resURL, condition, failed("subject.x")},
		{resURL, predicate, failed("subject.x")},
		{resURL, param, failed("subject.x")},

		{method, condition, failed("subject.x")},
		{method, predicate, failed("subject.x")},
		{method, param, failed("subject.x")},
		{method, attrs, failed("subject.g")},
		{methodLF, condition, failed("subject.x")},
		{methodLF, predicate, failed("subject.x")},

		{pathOut, condition, refused("subject.x")},
		{pathOut, predicate, refused("subject.x")},
		{pathOut, param, refused("subject.x")},
		{pathOut, keyCond, failed("subject.permissions")},

		{scopeByName, condition, failed("subject.x")},
		{scopeByName, predicate, failed("subject.x")},
		{scopeByName, param, failed("subject.x")},
		{scopeByName, attrs, failed("subject.g")},
		{scopeByName, attrsPred, failed("subject.g")},
		{scopeByName, keyCond, failed("subject.permissions")},
		{scopeByName, keyPred, failed("subject.permissions")},
		{scopeByName, keyBody, clean},

		{header, condition, clean},
		{header, predicate, clean},
		{header, param, clean},
		{header, attrs, clean},
		{header, keyCond, clean},
		{header, keyPred, clean},
		{header, keyBody, clean},

		{mapByName, condition, clean},
		{mapByName, predicate, failed("subject.x")},
		{mapByName, param, failed("subject.x")},
		{mapByName, attrs, failed("subject.g")},
		{mapByName, keyCond, clean},
		{mapByName, keyPred, clean},
		{mapByName, keyBody, clean},

		{scopeKey, condition, failed("subject.permissionScope.k")},
		{scopeKey, site{name: "the right operand", rule: `"condition": "'x' == subject.x"`}, failed("subject.permissionScope.k")},
		{scopeKey, predicate, failed("subject.permissionScope.k")},
		{scopeKey, param, failed("subject.permissionScope.k")},
		{scopeKey, attrs, clean},
		{scopeKey, keyCond, failed("subject.permissions")},
		{scopeKey, keyPred, failed("subject.permissions")},
		{scopeKey, keyBody, clean},

		{resType, condition, clean},
		{resType, predicate, clean},
		{resType, param, clean},
		{resType, attrs, clean},
		{resType, keyCond, clean},
		{resType, keyPred, clean},
		{resType, keyBody, clean},

		{fit, attrsPred, clean},
		{fit, setTarget, clean},
		{fit, policyTarget, clean},
		{fit, ruleTarget, clean},
		{fit, simplified, clean},
		{fit, simplePred, clean},

		{claimOut, attrsPred, refused("subject.x")},
		{claimOut, setTarget, refused("subject.x")},
		{claimOut, policyTarget, refused("subject.x")},
		{claimOut, ruleTarget, refused("subject.x")},
		{claimOut, simplified, refused("subject.x")},
		{claimOut, simplePred, refused("subject.x")},

		{ftp, setTarget, failed("subject.x")},
		{ftp, policyTarget, failed("subject.x")},
		{ftp, ruleTarget, failed("subject.x")},
		{ftp, simplified, failed("subject.x")},
		{ftp, simplePred, failed("subject.x")},

		{undeclared, attrsPred, clean},
		{undeclared, simplePred, failed("subject.x")},

		{bigDefault, condition, failed("subject.x")},
		{bigDefault, predicate, failed("subject.x")},
		{bigDefault, param, failed("subject.x")},
		{bigDefault, setTarget, failed("subject.x")},
		{bigDefault, simplified, failed("subject.x")},
		{bigDefault, keyCond, failed("subject.permissions")},
		{bigDefault, keyPred, failed("subject.permissions")},

		{highPort, condition, failed("subject.x")},
		{highPort, predicate, failed("subject.x")},
		{highPort, param, failed("subject.x")},
		{highPort, attrs, failed("subject.g")},
		{highPort, setTarget, failed("subject.x")},
		{highPort, keyCond, failed("subject.permissions")},
	} {
		t.Run(tc.fault.name+" read by "+tc.site.name, func(t *testing.T) {
			rule, sitePIPs := tc.site.rule, tc.site.pips
			if tc.fault.expr != "" {
				rule = strings.ReplaceAll(rule, "subject.x", tc.fault.expr)
				sitePIPs = strings.ReplaceAll(sitePIPs, "subject.x", tc.fault.expr)
			}
			pips := tc.fault.pips
			if sitePIPs != "" {
				pips = strings.TrimPrefix(pips+", "+sitePIPs, ", ")
			}
			sets := sourceSets(tc.site.level, "", rule)
			if got := loadGives(t, sets, rule, pips, tc.want); got != "" {
				t.Error(got)
			}
			request, load, read, failedDecision, refused := requestFails(t, sets, rule, pips, tc.site.body)

			if refused {
				return
			}
			if tc.site.body {
				if got, want := slices.Contains(request, "subject.g"), len(load) > 0; got != want {
					t.Errorf("a request fails subject.g = %t, want %t: the load names %q for its requestAttributes",
						got, want, load)
				}
				request = slices.DeleteFunc(request, func(n string) bool { return n == "subject.g" && !slices.Contains(load, n) })
			}
			for _, n := range request {
				if !slices.Contains(load, n) {
					t.Errorf("a request fails %s, which the load does not name (the load names %q)", n, load)
				}
			}
			for _, n := range load {
				switch {
				case slices.Contains(request, n):
				case slices.Contains(read, n):
					t.Errorf("a request reads %s and does not fail it, though the load names it (the request "+
						"fails %q)", n, request)
				case !failedDecision:
					t.Errorf("the load names %s, which the module decides without reading it, and a request "+
						"does not report an unknown decision or deny the filter", n)
				}
			}
		})
	}
}

// The requestAttributes of a GENERAL PIP are read only where a call sends
// them: a POST to a url the agent takes. A source they read that legacy
// reads and the agent cannot refuses the tenant there, and nowhere else: not
// under GET, which sends no body, not without a url, where the agent makes no
// call, and not under a url the agent refuses, where the PIP fails instead.
func TestARequestAttributeIsCheckedOnlyWhereTheCallSendsIt(t *testing.T) {
	const outside = "groups[?(!@.off)].n" // a filter the jsonPath subset does not read
	const claim = `{"name": "subject.x", "pipType": "TOKEN", "claim": "` + outside + `"}`
	const mapping = `{"name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.x": {"a": ["p"]}}}`
	const rule = `"condition": "subject.g == 'x'"`
	general := func(call, attr string) string {
		return `{"name": "subject.g", "pipType": "GENERAL"` + call + `, "requestAttributes": {"a": "` + attr + `"}}`
	}
	for _, tc := range []struct {
		name, pips string
		want       loadOutcome
	}{
		{"a claim read by a POST", claim + ", " + general(`, "url": "http://g"`, "${subject.x}"), refused("subject.x")},
		{"a claim read by a GET", claim + ", " + general(`, "url": "http://g", "httpMethod": "GET"`, "${subject.x}"), clean},
		{"a claim read by a get", claim + ", " + general(`, "url": "http://g", "httpMethod": "get"`, "${subject.x}"), clean},
		{"a claim read without a url", claim + ", " + general(``, "${subject.x}"), clean},
		{"a claim read by a POST to a refused url", claim + ", " + general(`, "url": "ftp://g"`, "${subject.x}"),
			failed("subject.g")},
		{"a mapping key read by a POST", claim + ", " + mapping + ", " + general(`, "url": "http://g"`,
			"${subject.permissions}"), refused("subject.x")},
		{"a mapping key read by a GET", claim + ", " + mapping + ", " + general(`, "url": "http://g", "httpMethod": "GET"`,
			"${subject.permissions}"), clean},
		{"a mapping key read without a url", claim + ", " + mapping + ", " + general(``, "${subject.permissions}"), clean},
		{"a resource path read by a POST", general(`, "url": "http://g"`, "${resource.a[(@.length-1)]}"),
			refused("subject.g")},
		{"a resource path read by a GET", general(`, "url": "http://g", "httpMethod": "GET"`,
			"${resource.a[(@.length-1)]}"), clean},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := loadGives(t, sourceSets("", "", rule), rule, tc.pips, tc.want); got != "" {
				t.Error(got)
			}
		})
	}
}

// A mapping key that names a permission scope key has no value outside an
// iterate's pass (scope_outside_iterate=SCOPE_OUTSIDE), so it fails
// subject.permissions on every request, and the load names it.
func TestAMappingKeyOverAPermissionScopeKeyIsNamedAtLoad(t *testing.T) {
	pips := `{"name": "subject.permissions", "pipType": "MAPPING",
		"customMapping": {"subject.permissionScope.k": {"a": ["p"]}}}`
	for _, rule := range []string{
		`"condition": "subject.permissions CONTAINS 'p'"`,
		`"rsqlPredicate": "c=in=(${subject.permissions})"`,
	} {
		t.Run(rule, func(t *testing.T) {
			if got := loadGives(t, sourceSets("", "", rule), rule, pips, failed("subject.permissions")); got != "" {
				t.Error(got)
			}
		})
	}
}

// A key of a productMapping is read only where no MAPPING PIP of the tenant
// has a customMapping, so a key the agent cannot read fails the load there
// and is ignored beside a customMapping.
func TestAProductMappingKeyIsCheckedOnlyWhereNoCustomMappingIsRead(t *testing.T) {
	const rule = `"condition": "subject.permissions CONTAINS 'p'"`
	const product = `{"name": "subject.permissions", "pipType": "MAPPING",
		"productMapping": {"subject.permissionScope.k": {"a": ["p"]}}}`
	for _, tc := range []struct {
		name, pips string
		want       loadOutcome
	}{
		{"no customMapping", product, failed("subject.permissions")},
		{"a customMapping of another PIP", product + `, {"name": "subject.other", "pipType": "MAPPING",
			"customMapping": {"subject.roles": {"a": ["p"]}}}`, clean},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := loadGives(t, sourceSets("", "", rule), rule, tc.pips, tc.want); got != "" {
				t.Error(got)
			}
		})
	}
}

// An iterate fails its scope on every request where the tenant declares no
// PERMISSION_SCOPE PIP, one of the declarations of an isolated PIP is a
// PERMISSION_SCOPE PIP, the first usable PERMISSION_SCOPE PIP has no url, or the url the agent
// builds from it is refused whatever the subject's id; the load names
// subject.permissionScope under the set of the iterate. A url that a call can
// reach loads clean.
func TestAnIterateWhoseScopeCannotBeReadIsNamedAtLoad(t *testing.T) {
	const iterate = `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, `
	const rule = `"condition": "subject.permissionScope.k CONTAINS 'x'"`
	const other = `{"name": "subject.other", "pipType": "PERMISSION_SCOPE", "url": "http://other"}`
	const token = `{"name": "subject.scope", "pipType": "TOKEN", "claim": "a"}`
	scope := func(url string) string {
		return `{"name": "subject.scope", "pipType": "PERMISSION_SCOPE"` + url + `}`
	}
	for _, tc := range []struct {
		name, pips string
		want       loadOutcome
	}{
		{"no PERMISSION_SCOPE PIP", ``, failed(ScopePIP)},
		{"a PERMISSION_SCOPE PIP without a url", scope(``), failed(ScopePIP)},
		{"a PERMISSION_SCOPE PIP whose url has the scheme ftp", scope(`, "url": "ftp://scope"`), failed(ScopePIP)},
		{"a PERMISSION_SCOPE PIP whose url names no host", scope(`, "url": "http:///x"`), failed(ScopePIP)},
		{"a PERMISSION_SCOPE PIP whose url a call reaches", scope(`, "url": "http://scope"`), clean},
		{"a PERMISSION_SCOPE PIP declared twice differently before another", scope(`, "url": "http://one"`) + `, ` +
			scope(`, "url": "http://two"`) + `, ` + other, failed(ScopePIP)},
		{"a PERMISSION_SCOPE PIP declared twice differently after another", other + `, ` + scope(`, "url": "http://one"`) +
			`, ` + scope(`, "url": "http://two"`), failed(ScopePIP)},
		{"a TOKEN PIP declared twice differently before a PERMISSION_SCOPE PIP",
			`{"name": "subject.t", "pipType": "TOKEN", "claim": "a"}, {"name": "subject.t", "pipType": "TOKEN", "claim": "b"}, ` +
				other, clean},
		{"a name declared as TOKEN before a usable PERMISSION_SCOPE PIP and as PERMISSION_SCOPE after it",
			token + `, ` + other + `, ` + scope(`, "url": "http://one"`), failed(ScopePIP)},
		{"a name declared as TOKEN and as PERMISSION_SCOPE after a usable PERMISSION_SCOPE PIP",
			other + `, ` + token + `, ` + scope(`, "url": "http://one"`), failed(ScopePIP)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := loadGives(t, sourceSets("", iterate, rule), rule, tc.pips, tc.want); got != "" {
				t.Error(got)
			}
		})
	}
}

// The faults of the keys of the mapping tables are listed once, under the
// first set that reads subject.permissions; every other set that reads it
// adds one failure that names their count and that set. So the failures grow
// with the sets plus the keys, however many MAPPING PIPs hold the keys.
func TestMappingKeyFaultsAreListedOnceAndNamedByEachOtherSet(t *testing.T) {
	const keys = 50
	generalKeys := func(owner int) string {
		var out []string
		for k := range keys {
			if owner < 0 || k == owner {
				out = append(out, fmt.Sprintf(`"subject.g%d": {"a": ["p"]}`, k))
			}
		}
		return strings.Join(out, ", ")
	}
	var generals []string
	for k := range keys {
		generals = append(generals, fmt.Sprintf(`{"tenantId": "t1", "name": "subject.g%d", "pipType": "GENERAL", "url": "http://g"}`, k))
	}
	for _, tc := range []struct {
		name     string
		mappings []string
	}{
		{"one MAPPING PIP holds every key", []string{
			`{"tenantId": "t1", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {` + generalKeys(-1) + `}}`}},
		{"each key in a MAPPING PIP of its own", func() []string {
			var out []string
			for k := range keys {
				out = append(out, fmt.Sprintf(`{"tenantId": "t1", "name": "subject.m%d", "pipType": "MAPPING", "customMapping": {%s}}`,
					k, generalKeys(k)))
			}
			return out
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sets []string
			for i := range 3 {
				sets = append(sets, fmt.Sprintf(`{"policySetId": "s%[1]d", "name": "s%[1]d", "status": "ACTIVE",
					"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
					"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
						"rules": [{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1",
							"condition": "subject.permissions CONTAINS 'p'"}]}]}`, i))
			}
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",")+`]}`),
				[]byte(`{"pips": [`+strings.Join(append(generals, tc.mappings...), ",")+`]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := Generate(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			bySet := map[string]int{}
			var named []string
			for _, f := range m.Failures {
				bySet[f.Set.String()]++
				if f.Set.String() != "s0" {
					named = append(named, f.Reason.String())
				}
			}
			want := map[string]int{"s0": keys, "s1": 1, "s2": 1}
			if !maps.Equal(bySet, want) {
				t.Errorf("failures by set = %v, want %v", bySet, want)
			}
			for _, r := range named {
				if !strings.Contains(r, `50 faults`) || !strings.Contains(r, `"s0"`) {
					t.Errorf("failure of another set: %s, want the count 50 and the set \"s0\"", r)
				}
			}
		})
	}
}

// A module resolves subject.permissions, and keeps the index of the mapping
// tables, only where its requests read it: check/resource for a condition,
// check/filter for a condition or a filter predicate, either through a call
// body. A tenant that declares a MAPPING PIP and reads it nowhere keeps no
// index in either module.
func TestAModuleIndexesTheMappingTablesOnlyWhereItsRequestsReadThem(t *testing.T) {
	const mapping = `{"tenantId": "t1", "name": "subject.permissions", "pipType": "MAPPING",
		"customMapping": {"subject.roles": {"R": ["PARITY_PERM"]}}}`
	const post = `{"tenantId": "t1", "name": "subject.f", "pipType": "GENERAL", "url": "http://f",
		"requestAttributes": {"perms": "${subject.permissions}"}}`
	for _, tc := range []struct {
		name, rule            string
		check, filter         bool
		checkBody, filterBody bool
	}{
		{"a condition", `"condition": "subject.permissions CONTAINS 'p'"`, true, true, false, false},
		{"a predicate", `"rsqlPredicate": "c=in=(${subject.permissions})"`, false, true, false, false},
		{"the body of a PIP a condition reads", `"condition": "subject.f == 'x'"`, true, true, true, true},
		{"the body of a PIP only a predicate reads", `"rsqlPredicate": "c==${subject.f}"`, false, true, false, true},
		{"a parameter of a customPredicate", `"customPredicate": {"predicate": "owner", "params": {"x": "subject.permissions"}}`, false, true, false, false},
		{"nothing", `"condition": "subject.roles CONTAINS 'R'"`, false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := sourceTreeOf(t, "", tc.rule, mapping+", "+post)
			if err != nil {
				t.Fatalf("sourceTreeOf: %v", err)
			}
			for _, g := range []struct {
				name          string
				generate      func(*policyir.Tree, *spectables.Table, Options) (*Module, error)
				index, inBody bool
			}{
				{"Generate", Generate, tc.check, tc.checkBody},
				{"GenerateFilter", GenerateFilter, tc.filter, tc.filterBody},
			} {
				m, err := g.generate(tree, table(t), DefaultOptions())
				if err != nil {
					t.Fatalf("%s: %v", g.name, err)
				}
				if got := m.mapIx != nil; got != g.index {
					t.Errorf("%s: an index of the mapping tables %t, want %t", g.name, got, g.index)
				}
				if got := slices.Contains(m.placeholders, keySubjPermissions); got != g.inBody {
					t.Errorf("%s: placeholders %q, want subject.permissions among them %t", g.name, m.placeholders, g.inBody)
				}
			}
		})
	}
}

func TestAMappingKeyWithARefusedDefaultNamesTheSetThatReadsIt(t *testing.T) {
	const predicate = `"rsqlPredicate": "c=in=(${subject.permissions})"`
	const condition = `"condition": "subject.permissions CONTAINS 'p'"`
	const owner = `{"name":"subject.grants","pipType":"MAPPING","customMapping":{"subject.x":{"a":["p"]}}}`
	for _, tc := range []struct {
		name, decl, rule string
		filter           bool
	}{
		{"a predicate", `"pipType":"HEADER","header":"X-H"`, predicate, true},
		{"a predicate and a condition", `"pipType":"TOKEN","claim":"x"`, predicate + "," + condition, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pip := fmt.Sprintf(`{"name":"subject.x",%s,"defaultValue":%q}`, tc.decl, strings.Repeat("x", maxTextBytes+1))
			tree, err := sourceTree(t, tc.rule, pip+","+owner)
			if err != nil {
				t.Fatal(err)
			}
			m, err := GenerateFilter(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Failures) != 1 {
				t.Fatalf("failures = %+v, want one mapping key fault", m.Failures)
			}
			f := m.Failures[0]
			if f.Set.String() != "s1" || f.PIP.String() != "subject.grants" || f.Filter != tc.filter ||
				!strings.Contains(f.Reason.String(), "subject.x") || !strings.Contains(f.Reason.String(), "defaultValue") {
				t.Errorf("failure = %+v, want subject.grants key subject.x defaultValue in s1 with Filter %t", f, tc.filter)
			}
			if got := m.permissions(&Request{}); got.State != spectables.StateError {
				t.Errorf("missing value gives %+v, want ERROR", got)
			}
			req := &Request{Headers: map[string]string{"x-h": "a"}, Claims: mustDecode(t, `{"x":"a"}`).(*jsonvalue.Object)}
			got := m.permissions(req)
			if grants, ok := got.Value.([]jsonvalue.Value); !ok || got.State != spectables.StateValue || len(grants) != 1 || grants[0] != "p" {
				t.Errorf("explicit value gives %+v, want permission p", got)
			}
		})
	}
}

func TestOnlyARequiredLookupCanRefuseTheIndexOfADefault(t *testing.T) {
	const mapping = `{"name":"subject.grants","pipType":"MAPPING","customMapping":{"subject.x":{"0e0":["p"]}}}`
	const call = `{"name":"subject.g","pipType":"GENERAL","url":"http://g","requestAttributes":{"x":"${subject.x}"}}`
	spellings := make([]string, maxLookup+1)
	for i := range spellings {
		spellings[i] = fmt.Sprintf("0e%d", i)
	}
	pip := fmt.Sprintf(`{"name":"subject.x","pipType":"HEADER","header":"X-H","defaultValue":%q}`, strings.Join(spellings, ","))
	for _, tc := range []struct{ rule, reader string }{
		{`"rsqlPredicate": "c=in=(${subject.permissions})"`, mapping},
		{`"condition": "subject.g == 'x'"`, call},
	} {
		if got := loadClean(t, sourceSets("", "", tc.rule), pip+","+tc.reader); got != "" {
			t.Errorf("%s: %s", tc.rule, got)
		}
	}
}

// A fault of a mapping key that a filter predicate reads first is a failure
// of check/resource once a condition of the same set reads
// subject.permissions too, and is listed once.
func TestAMappingKeyFaultAFilterReadsFirstIsReadByTheConditionOfItsSet(t *testing.T) {
	tree, err := sourceTreeOf(t, "", `"condition": "subject.permissions CONTAINS 'p'",
		"rsqlPredicate": "c=in=(${subject.permissions})"`,
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
		{"name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.g": {"a": ["p"]}}}`)
	if err != nil {
		t.Fatalf("sourceTreeOf: %v", err)
	}
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var keyFaults []Failure
	for _, f := range m.Failures {
		if f.PIP.String() == "subject.permissions" && strings.Contains(f.Reason.String(), "subject.g") {
			keyFaults = append(keyFaults, f)
		}
	}
	if len(keyFaults) != 1 || keyFaults[0].Filter || keyFaults[0].Set.String() != "s1" {
		t.Errorf("failures of the key subject.g = %+v, want one under set s1 that check/resource reads (Filter false)", keyFaults)
	}
}

// A fault of a mapping key is a failure of every MAPPING PIP whose table holds
// the key, so mending one table leaves the other named. Another set that
// reads subject.permissions counts the faults, one per table and key.
func TestAMappingKeyTwoTablesShareNamesBothOfThem(t *testing.T) {
	sets := func(n int) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(`{"policySetId": "s%[1]d", "name": "s%[1]d", "status": "ACTIVE",
				"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
				"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
					"rules": [{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1",
						"condition": "subject.permissions CONTAINS 'p'"}]}]}`, i))
		}
		return `{"policySets": [` + strings.Join(out, ",") + `]}`
	}
	for _, tc := range []struct {
		secondKey string
		named     []string
		summary   string
	}{
		{"subject.g", []string{"subject.m1", "subject.m2"}, `2 faults of its MAPPING PIPs, listed under set "s0"`},
		{"subject.roles", []string{"subject.m1"}, `1 fault of its MAPPING PIPs, listed under set "s0"`},
	} {
		t.Run(tc.secondKey, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(sets(2)), []byte(`{"pips": [
		{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
		{"tenantId": "t1", "name": "subject.m1", "pipType": "MAPPING", "customMapping": {"subject.g": {"a": ["p"]}}},
		{"tenantId": "t1", "name": "subject.m2", "pipType": "MAPPING", "customMapping": {"`+tc.secondKey+`": {"b": ["q"]}}},
		{"tenantId": "t1", "name": "subject.m3", "pipType": "MAPPING", "customMapping": {"subject.roles": {"R": ["r"]}}}]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := Generate(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			var named, summary []string
			for _, f := range m.Failures {
				switch {
				case f.Set.String() == "s0":
					named = append(named, f.PIP.String())
					if want := "the key subject.g of its table: a key of a mapping table reads no GENERAL PIP"; f.Reason.String() != want {
						t.Errorf("failure of %s under s0: %q, want %q", f.PIP, f.Reason, want)
					}
				case f.Set.String() == "s1":
					summary = append(summary, f.Reason.String())
				}
			}
			if !slices.Equal(named, tc.named) {
				t.Errorf("failures under s0 name %q, want %q", named, tc.named)
			}
			if !slices.Equal(summary, []string{tc.summary}) {
				t.Errorf("failures under s1: %q, want only %q", summary, tc.summary)
			}
		})
	}
}

// Where the faults of mapping keys are listed does not decide who reads them:
// a set whose filter predicate lists them first leaves them failures of
// check/resource where another set's condition reads subject.permissions, in
// either order of the sets, so a denial names the faulty MAPPING PIP. Where
// only a filter predicate reads it, they stay failures of check/filter.
func TestAMappingKeyFaultIsVisibleToCheckResourceWhereverItIsListed(t *testing.T) {
	set := func(id, rule string) string {
		return fmt.Sprintf(`{"policySetId": %q, "name": %[1]q, "status": "ACTIVE",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
				"rules": [{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1", %s}]}]}`, id, rule)
	}
	const pred = `"rsqlPredicate": "c=in=(${subject.permissions})"`
	const cond = `"condition": "subject.permissions CONTAINS 'p'"`
	for _, tc := range []struct {
		name   string
		sets   []string
		filter bool
	}{
		{"filter set first", []string{set("a", pred), set("b", cond)}, false},
		{"condition set first", []string{set("b", cond), set("a", pred)}, false},
		{"only a filter reads it", []string{set("a", pred)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(tc.sets, ",")+`]}`), []byte(`{"pips": [
				{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
				{"tenantId": "t1", "name": "subject.m", "pipType": "MAPPING", "customMapping": {"subject.g": {"a": ["p"]}}}]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := Generate(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			var got []Failure
			for _, f := range m.Failures {
				if f.PIP.String() == "subject.m" {
					got = append(got, f)
				}
			}
			if len(got) != 1 || got[0].Filter != tc.filter {
				t.Errorf("failures of subject.m = %+v, want one with Filter %t", got, tc.filter)
			}
		})
	}
}

// A fault of a mapping key is one failure per MAPPING PIP and key, however
// long the key and the name: where the cut of the text would make two of them
// equal, a hash of the whole key or name keeps their failures apart, a longer
// one where the first 8 hex digits are equal, and another set that reads the
// tables counts each.
func TestMappingKeyFaultsWithALongCommonPrefixAreTwoDetails(t *testing.T) {
	long := strings.Repeat("a", 70)
	for _, tc := range []struct {
		name, pips string
		want       int
	}{
		{"two keys of one table", `
			{"tenantId": "t1", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://s"},
			{"tenantId": "t1", "name": "subject.m", "pipType": "MAPPING", "customMapping": {
				"subject.permissionScope.` + long + `x": {"a": ["p"]}, "subject.permissionScope.` + long + `y": {"a": ["p"]}}}`, 2},
		// the SHA-256 of the two keys share their first 8 hex digits, df6e92a4
		{"two keys of one table whose hashes share a prefix", `
			{"tenantId": "t1", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://s"},
			{"tenantId": "t1", "name": "subject.m", "pipType": "MAPPING", "customMapping": {
				"subject.permissionScope.` + strings.Repeat("a", 40) + `98017": {"a": ["p"]},
				"subject.permissionScope.` + strings.Repeat("a", 40) + `154940": {"a": ["p"]}}}`, 2},
		// the SHA-256 of the two names share their first 8 hex digits, 7d722d86
		{"one key of two tables whose names' hashes share a prefix", `
			{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
			{"tenantId": "t1", "name": "subject.` + strings.Repeat("b", 60) + `21368", "pipType": "MAPPING", "customMapping": {"subject.g": {"a": ["p"]}}},
			{"tenantId": "t1", "name": "subject.` + strings.Repeat("b", 60) + `67068", "pipType": "MAPPING", "customMapping": {"subject.g": {"b": ["q"]}}}`, 2},
		{"one key of two tables", `
			{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
			{"tenantId": "t1", "name": "subject.` + long + `x", "pipType": "MAPPING", "customMapping": {"subject.g": {"a": ["p"]}}},
			{"tenantId": "t1", "name": "subject.` + long + `y", "pipType": "MAPPING", "customMapping": {"subject.g": {"b": ["q"]}}}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sets []string
			for i := range 2 {
				sets = append(sets, fmt.Sprintf(`{"policySetId": "s%[1]d", "name": "s%[1]d", "status": "ACTIVE",
					"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
					"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
						"rules": [{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1",
							"condition": "subject.permissions CONTAINS 'p'"}]}]}`, i))
			}
			exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",")+`]}`),
				[]byte(`{"pips": [`+tc.pips+`]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := Generate(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			var details []string
			var summary []string
			for _, f := range m.Failures {
				switch f.Set.String() {
				case "s0":
					details = append(details, f.PIP.String()+": "+f.Reason.String())
				case "s1":
					summary = append(summary, f.Reason.String())
				}
			}
			if len(details) != tc.want {
				t.Errorf("failures under s0: %q, want %d", details, tc.want)
			}
			want := fmt.Sprintf("%d faults", tc.want)
			if len(summary) != 1 || !strings.Contains(summary[0], want) {
				t.Errorf("failures under s1: %q, want one that counts %s", summary, want)
			}
		})
	}
}

// requestFails returns the names of the sources that one request of the
// tenant of [sourceTreeOf] reads as failed, sorted, and the names of the
// sources the load of the same module lists as failures under the set s1. A
// rule with a filter predicate is answered by check/filter, and any other by
// check. The subject u1 has the claim a, the header X-H, and the role admin,
// and every PIP the module calls answers "x". With body, a value of the
// subject counts as failed only where the agent could not read it
// ([Resolved.refusedBy]): any other goes into requestAttributes as null. It
// returns refused for a tenant the load refuses, where no request is answered.
func requestFails(t *testing.T, sets, rule, pips string, body bool) (request, load, read []string, failedDecision, refused bool) {
	t.Helper()
	tree, err := sourceTreeOfSets(t, sets, pips)
	if err != nil {
		return nil, nil, nil, false, true
	}
	filter := strings.Contains(rule, "Predicate")
	gen := Generate
	if filter {
		gen = GenerateFilter
	}
	opt := DefaultOptions()
	opt.Decision = !filter
	m, err := gen(tree, table(t), opt)
	var rej *RejectedError
	if errors.As(err, &rej) {
		return nil, nil, nil, false, true
	}
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, f := range m.Failures {
		if f.Set.String() == "s1" && !slices.Contains(load, f.PIP.String()) {
			load = append(load, f.PIP.String())
		}
	}
	claims := mustDecode(t, `{"sub": "u1", "a": "x", "realm_access": {"roles": ["admin"]}}`).(*jsonvalue.Object)
	req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Claims: claims,
		Headers: map[string]string{"x-h": "x"}}
	SubjectOf(claims, false, DefaultSubjectRules).Apply(&req)
	m.ResolveSubject(&req)
	status, answer, err := pipAnswer(resolved(t, "VALUE", `"x"`), "")
	if err != nil {
		t.Fatalf("pipAnswer: %v", err)
	}
	h := &regobuiltins.HTTP{Transport: fixedAnswer{status, answer}, Token: own, Log: regobuiltins.NewPIPLog(nil)}
	ctx := regobuiltins.WithCalls(h.Context(context.Background()))
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if filter {
		rs, err := prepareFilter(t, m).Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		st, err := ReadStatuses(rs[0].Expressions[0].Value)
		if err != nil {
			t.Fatalf("ReadStatuses: %v", err)
		}
		fa, err := m.Filter(ctx, st, &req)
		if err != nil {
			t.Fatalf("Filter: %v", err)
		}
		failedDecision = fa.Result == FilterDeny
	} else {
		query := fmt.Sprintf("data.%s_decision.decision", opt.Package)
		rs, err := rego.New(append(Builtins(), rego.Query(query), rego.Module("gen.rego", m.DecisionText),
			rego.ParsedInput(in.Value()))...).Eval(in.Context(ctx))
		if err != nil || len(rs) != 1 {
			t.Fatalf("Eval(%s) = %v, %v", query, rs, err)
		}
		decision := rs[0].Expressions[0].Value
		failedDecision = decision == "unknown"
		if failedDecision && len(load) == 0 {
			t.Errorf("decision for %s = unknown with no load failure, want permit or deny with these known source answers", rule)
		}
	}
	for _, n := range append(regobuiltins.FailedPIPs(ctx), in.FailedSources()...) {
		if !slices.Contains(request, n) {
			request = append(request, n)
		}
	}
	for k, v := range req.Values {
		var key []string
		if err := json.Unmarshal([]byte(k), &key); err != nil || len(key) != 2 || key[0] != "subj" {
			continue
		}
		if n := "subject." + key[1]; v.State == spectables.StateError && (!body || v.refusedBy.kind != "") && !slices.Contains(request, n) {
			request = append(request, n)
			read = append(read, n)
		} else if v.State != "" {
			read = append(read, n)
		}
	}
	for _, r := range m.Refs {
		read = append(read, r.ID)
	}
	slices.Sort(request)
	slices.Sort(load)
	return request, load, read, failedDecision, false
}
