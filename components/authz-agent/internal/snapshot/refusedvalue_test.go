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
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/refusalcases"
)

// bodies is a transport that keeps the body of each call and answers ["y"].
type bodies struct{ got []string }

func (b *bodies) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	b.got = append(b.got, string(raw))
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`["y"]`)), Request: r}, nil
}

const (
	tokenK   = `{"tenantId": "t", "name": "subject.k", "pipType": "TOKEN", "claim": %q, "defaultValue": %q}`
	headerH  = `{"tenantId": "t", "name": "subject.h", "pipType": "HEADER", "header": "x-h", "defaultValue": %q}`
	mappingK = `, {"tenantId": "t", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.k": {"r": ["p1"]}}}`
	mappingH = `, {"tenantId": "t", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.h": {"r": ["p1"]}}}`
)

// A call whose requestAttributes read a value that a limit refuses is not
// made, for check, bulk, and filter, and /health lists a defaultValue over a
// limit wherever it is read.
func TestACallThatReadsARefusedValueIsNotMade(t *testing.T) {
	for _, lim := range refusalcases.Limits {
		for _, place := range refusalcases.Places {
			if !refusalcases.Reads(lim, place) {
				continue
			}
			t.Run(lim.Name+" read by "+place.Name, func(t *testing.T) {
				checkRefused(t, lim, place)
			})
		}
	}
}

func checkRefused(t *testing.T, lim refusalcases.Limit, place refusalcases.Place) {
	t.Helper()
	claim, claims, resource := "k", `{"sub": "u1"}`, `{"a": "x"}`
	if lim.Default == "" {
		claim, claims, resource = refusalcases.ClaimPath, refusalcases.Claims, refusalcases.Resource
	}
	tr := &bodies{}
	r := refusedRegistry(t, tr)
	load(t, r, refusedPIPs(place, claim, lim.Default), set("t", "subject.g CONTAINS 'y'"))
	for _, bulk := range []bool{false, true} {
		req := readDoc(t, "t", "x", 1)
		req.Claims = mustObject(t, claims).(*jsonvalue.Object)
		req.Entries = append(req.Entries[:0], readEntry(t, resource))
		if bulk {
			req.Entries = append(req.Entries, readEntry(t, resource))
			req.Bulk = true
		}
		for _, got := range decide(t, r, req) {
			if got.Allowed || !strings.Contains(got.Reason, "PIP resolution failed: subject.g") {
				t.Errorf("bulk=%t: allowed = %t, reason = %q, want a denial that names subject.g", bulk, got.Allowed, got.Reason)
			}
		}
	}
	filterRefused(t, lim, place, claim, claims, tr)
	var faults []string
	th, _ := tenantHealth(r, "t")
	for _, f := range th.Failures {
		if strings.Contains(f.Reason, "defaultValue holds ") {
			faults = append(faults, f.PIP)
		}
	}
	var want []string
	switch {
	case lim.Default == "":
	case place.Mapping:
		want = []string{"subject.permissions"}
	case place.Source == "TOKEN":
		want = []string{"subject.k"}
	default:
		want = []string{"subject.h"}
	}
	if !slices.Equal(faults, want) {
		t.Errorf("PIPs of the refused defaults in /health = %q, want %q", faults, want)
	}
	if len(tr.got) != 0 {
		t.Errorf("calls of subject.g = %d with bodies %.200q, want none", len(tr.got), tr.got)
	}
}

// A call whose requestAttributes read a value the agent could not read is not
// made, for check, bulk, and filter: a DENY rule over the PIP denies the
// resource, which it would allow over the answer ["y"], and /health lists what
// the agent could not read. A value the agent does not have goes in as null or
// [], and the call is made.
func TestACallThatReadsAnIsolatedSourceIsNotMade(t *testing.T) {
	const (
		x             = `{"tenantId": "a", "name": "subject.x", "pipType": "TOKEN", "claim": "sub"}`
		otherX        = `{"tenantId": "a", "name": "subject.x", "pipType": "TOKEN", "claim": "other"}`
		grants        = `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.x": {"u1": ["p1"]}}}`
		noGrants      = `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {}}`
		idHeader      = `{"tenantId": "a", "name": "subject.id", "pipType": "HEADER", "header": "X-A"}`
		otherIDHeader = `{"tenantId": "a", "name": "subject.id", "pipType": "HEADER", "header": "X-B"}`
		idToken       = `{"tenantId": "a", "name": "subject.id", "pipType": "TOKEN", "claim": "a"}`
		otherIDToken  = `{"tenantId": "a", "name": "subject.id", "pipType": "TOKEN", "claim": "b"}`
		undefined     = "the tenant declares no MAPPING PIP to give the permissions"
	)
	numbered := func(n int) string {
		list, err := json.Marshal(refusalcases.Numbered(n))
		if err != nil {
			t.Fatal(err)
		}
		return string(list)
	}
	pip := func(name, pipType string) string {
		return fmt.Sprintf(`{"tenantId": "a", "name": %q, "pipType": %q, "url": "http://i"}`, name, pipType)
	}
	grantsOf := func(list string) string {
		return `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.x": {"u1": ` + list + `}}}`
	}
	for _, tc := range []struct {
		name, attribute string
		pips            []string
		// body is the body of the call, "" for no call.
		body string
		// reason is the reason of the denial, "" where the resource is allowed.
		reason string
		// listed is the failure under failures of /health, "" for none.
		listed string
	}{
		{name: "an isolated PIP", attribute: `"${subject.x}"`, pips: []string{x, otherX},
			reason: "PIP resolution failed: subject.g, subject.x", listed: "PIP subject.x: isolated: declared 2 times"},
		{name: "an isolated PIP in a nested object", attribute: `{"o": "${subject.x}"}`, pips: []string{x, otherX},
			reason: "PIP resolution failed: subject.g, subject.x", listed: "PIP subject.x: isolated: declared 2 times"},
		{name: "the permissions of a tenant without a MAPPING PIP", attribute: `"${subject.permissions}"`,
			reason: "PIP resolution failed: subject.g, subject.permissions", listed: "PIP subject.permissions: " + undefined},
		{name: "the permissions of an isolated MAPPING PIP", attribute: `"${subject.permissions}"`,
			pips:   []string{grants, noGrants, x},
			reason: "PIP resolution failed: subject.g, subject.permissions", listed: "PIP subject.permissions: isolated: declared 2 times"},
		{name: "an isolated PIP as the key of a mapping table", attribute: `"${subject.permissions}"`,
			pips:   []string{grants, x, otherX},
			reason: "PIP resolution failed: subject.g, subject.permissions",
			listed: "PIP subject.permissions: the key subject.x of its table: isolated: declared 2 times"},
		{name: "permissions over a value limit", attribute: `"${subject.permissions}"`, pips: []string{grantsOf(numbered(10001)), x},
			reason: "PIP resolution failed: subject.g"},
		{name: "as many permissions as the value limit allows", attribute: `"${subject.permissions}"`,
			pips: []string{grantsOf(numbered(10000)), x}, body: `{"requestAttributes":{"p":` + numbered(10000) + `}}`},
		{name: "an isolated HEADER PIP named like a built-in attribute", attribute: `"${subject.id}"`,
			pips:   []string{idHeader, otherIDHeader},
			reason: "PIP resolution failed: subject.g, subject.id", listed: "PIP subject.id: isolated: declared 2 times"},
		{name: "an isolated PIP named like a built-in attribute, declared as TOKEN and as HEADER", attribute: `"${subject.id}"`,
			pips:   []string{idToken, idHeader},
			reason: "PIP resolution failed: subject.g, subject.id", listed: "PIP subject.id: isolated: declared 2 times"},
		{name: "an isolated TOKEN PIP named like a built-in attribute", attribute: `"${subject.id}"`,
			pips: []string{idToken, otherIDToken}, body: `{"requestAttributes":{"p":"u1"}}`},
		{name: "a PIP declared once", attribute: `"${subject.x}"`, pips: []string{x}, body: `{"requestAttributes":{"p":"u1"}}`},
		{name: "a claim the token lacks", attribute: `"${subject.x}"`, pips: []string{otherX}, body: `{"requestAttributes":{"p":null}}`},
		{name: "a PIP the tenant does not declare", attribute: `"${subject.x}"`, body: `{"requestAttributes":{"p":null}}`},
		{name: "an isolated PIP inside a longer text", attribute: `"to ${subject.x}"`, pips: []string{x, otherX},
			body: `{"requestAttributes":{"p":"to ${subject.x}"}}`},
		{name: "an undeclared PIP as the key of a mapping table", attribute: `"${subject.permissions}"`, pips: []string{grants},
			body: `{"requestAttributes":{"p":[]}}`},
		{name: "a GENERAL PIP", attribute: `"${subject.i}"`, pips: []string{pip("subject.i", "GENERAL")},
			reason: "PIP resolution failed: subject.g", listed: "PIP subject.g: ${subject.i} in requestAttributes: it names a GENERAL PIP, and a call carries only the value of a HEADER or TOKEN PIP"},
		{name: "a PIP without a type", attribute: `"${subject.i}"`, pips: []string{`{"tenantId": "a", "name": "subject.i", "url": "http://i"}`},
			reason: "PIP resolution failed: subject.g", listed: "PIP subject.g: ${subject.i} in requestAttributes: it names a GENERAL PIP, and a call carries only the value of a HEADER or TOKEN PIP"},
		{name: "a FILTERED PIP", attribute: `"${subject.i.filtered}"`, pips: []string{pip("subject.i.filtered", "FILTERED")},
			reason: "PIP resolution failed: subject.g", listed: "PIP subject.g: ${subject.i.filtered} in requestAttributes: it names a FILTERED PIP, and a call carries only the value of a HEADER or TOKEN PIP"},
		{name: "a MAPPING PIP by a name of its own", attribute: `"${subject.i}"`, pips: []string{pip("subject.i", "MAPPING")},
			reason: "PIP resolution failed: subject.g", listed: "PIP subject.g: ${subject.i} in requestAttributes: it names a MAPPING PIP, and a call carries only the value of a HEADER or TOKEN PIP"},
		{name: "a PERMISSION_SCOPE PIP", attribute: `"${subject.permissionScope}"`, pips: []string{pip("subject.permissionScope", "PERMISSION_SCOPE")},
			reason: "PIP resolution failed: subject.g", listed: "PIP subject.g: ${subject.permissionScope} in requestAttributes: it names a PERMISSION_SCOPE PIP, and a call carries only the value of a HEADER or TOKEN PIP"},
		{name: "a GENERAL PIP in a nested object", attribute: `{"o": "${subject.i}"}`, pips: []string{pip("subject.i", "GENERAL")},
			reason: "PIP resolution failed: subject.g", listed: "PIP subject.g: ${subject.i} in requestAttributes: it names a GENERAL PIP, and a call carries only the value of a HEADER or TOKEN PIP"},
		{name: "a GENERAL PIP named like a built-in attribute", attribute: `"${subject.id}"`, pips: []string{pip("subject.id", "GENERAL")},
			reason: "PIP resolution failed: subject.g", listed: "PIP subject.g: ${subject.id} in requestAttributes: it names a GENERAL PIP, and a call carries only the value of a HEADER or TOKEN PIP"},
		{name: "a GENERAL PIP inside a longer text", attribute: `"to ${subject.i}"`, pips: []string{pip("subject.i", "GENERAL")},
			body: `{"requestAttributes":{"p":"to ${subject.i}"}}`},
		{name: "the permissions that a MAPPING PIP of that name grants", attribute: `"${subject.permissions}"`, pips: []string{grants, x},
			body: `{"requestAttributes":{"p":["p1"]}}`},
		{name: "a GENERAL PIP as the key of a mapping table", attribute: `"${subject.permissions}"`, pips: []string{grants, pip("subject.x", "GENERAL")},
			reason: "PIP resolution failed: subject.g, subject.permissions", listed: "PIP subject.permissions: the key subject.x of its table: a key of a mapping table reads no GENERAL PIP"},
		{name: "a FILTERED PIP as the key of a mapping table", attribute: `"${subject.permissions}"`, pips: []string{grants, pip("subject.x", "FILTERED")},
			reason: "PIP resolution failed: subject.g, subject.permissions", listed: "PIP subject.permissions: the key subject.x of its table: a key of a mapping table reads no FILTERED PIP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &bodies{}
			r := refusedRegistry(t, tr)
			g := `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
				"requestAttributes": {"p": ` + tc.attribute + `}}`
			loadUnchecked(t, r, strings.Join(append([]string{g}, tc.pips...), ", "),
				denyBesideAllow("PERMIT_OVERRIDES", "subject.g CONTAINS 'z'"))
			want, wantFilter, wantCalls := Result{Allowed: true}, allow, []string{tc.body, tc.body, tc.body}
			if tc.body == "" {
				want, wantFilter, wantCalls = Result{Reason: tc.reason}, deny, nil
			}

			check := decide(t, r, readDoc(t, "a", "v", 1))
			bulk := decide(t, r, readDoc(t, "a", "v", 2))
			filter := filterOfClaims(t, r, readDoc(t, "a", "v", 1).Claims, "a", "read")

			if !slices.Equal(check, []Result{want}) {
				t.Errorf("Decide of one item = %+v, want %+v", check, want)
			}
			if !slices.Equal(bulk, []Result{want, want}) {
				t.Errorf("Decide of two items = %+v, want %+v twice", bulk, want)
			}
			if filter != wantFilter {
				t.Errorf("Filter = %s, want %s", filter, wantFilter)
			}
			if !slices.Equal(tr.got, wantCalls) {
				t.Errorf("bodies of the calls of subject.g = %q, want %q", tr.got, wantCalls)
			}
			var wantListed []string
			if tc.listed != "" {
				wantListed = []string{"policy set s: " + tc.listed}
			}
			th, _ := tenantHealth(r, "a")
			var listed []string
			for _, f := range th.Failures {
				listed = append(listed, fmt.Sprint(f))
			}
			if !slices.Equal(listed, wantListed) {
				t.Errorf("failures of /health = %q, want %q", listed, wantListed)
			}
		})
	}
}

func TestAGETPIPIsCalledWhateverPIPItsRequestAttributesName(t *testing.T) {
	const general = `{"tenantId": "a", "name": "subject.i", "pipType": "GENERAL", "url": "http://i"}`
	for _, tc := range []struct{ name, attribute, pips string }{
		{"a GENERAL PIP", "${subject.i}", general},
		{"a mapping table with a GENERAL PIP as its key", "${subject.permissions}", general +
			`, {"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.i": {"u1": ["p1"]}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &bulkSources{answer: func(string, string) (int, string) { return http.StatusOK, `["y"]` }}
			r := bulkRegistry(t, src, 1, `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://pip/g",
				"httpMethod": "GET", "requestAttributes": {"p": "`+tc.attribute+`"}}, `+tc.pips,
				denyBesideAllow("PERMIT_OVERRIDES", "subject.g CONTAINS 'z'"))

			check := decide(t, r, readDoc(t, "a", "v", 1))
			filter := filterOfClaims(t, r, readDoc(t, "a", "v", 1).Claims, "a", "read")

			if want := []Result{{Allowed: true}}; !slices.Equal(check, want) {
				t.Errorf("Decide = %+v, want %+v", check, want)
			}
			if filter != allow {
				t.Errorf("Filter = %s, want %s", filter, allow)
			}
			if len(src.calls) != 1 || slices.Collect(maps.Values(src.calls))[0] != 2 {
				t.Errorf("calls = %v, want one of subject.g for each of the two requests", src.calls)
			}
			if th, _ := tenantHealth(r, "a"); len(th.Failures) != 0 {
				t.Errorf("failures of /health = %v, want none", th.Failures)
			}
		})
	}
}

// /health lists each fault of a mapping table that a condition reads, also
// where requestAttributes, which list only the values the agent cannot
// read, read it too.
func TestAMappingReadByRequestAttributesAndAConditionListsEveryFault(t *testing.T) {
	pips := fmt.Sprintf(tokenK, "k", listOf(refusalcases.Numbered(10001))) +
		`, {"tenantId": "t", "name": "subject.b", "pipType": "TOKEN"},
		{"tenantId": "t", "name": "subject.permissions", "pipType": "MAPPING",
			"customMapping": {"subject.b": {"r": ["p1"]}, "subject.k": {"r": ["p1"]}}},
		{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
			"requestAttributes": {"p": "${subject.permissions}"}}`
	for _, condition := range []string{
		"subject.g CONTAINS 'y' OR subject.permissions CONTAINS 'p1'",
		"subject.permissions CONTAINS 'p1' OR subject.g CONTAINS 'y'",
	} {
		t.Run(condition, func(t *testing.T) {
			r := refusedRegistry(t, &bodies{})
			load(t, r, pips, set("t", condition))

			th, _ := tenantHealth(r, "t")

			listed := fmt.Sprint(th.Failures)
			for _, want := range []string{"the claim is blank", "defaultValue holds more than 10000 elements"} {
				if !strings.Contains(listed, want) {
					t.Errorf("/health lists %s, want a fault with %q", listed, want)
				}
			}
		})
	}
}

// A call that a refused value cancels counts once under the outcome
// request_attributes, and its warning names the placeholder and the limit
// and carries nothing of the claims.
func TestARefusedValueOfRequestAttributesIsCountedAndWarned(t *testing.T) {
	var log lockedWarnings
	pipLog := regobuiltins.NewPIPLog(&log)
	h := &regobuiltins.HTTP{Transport: &bodies{}, Token: func() (string, error) { return "own", nil }, Log: pipLog}
	r := New(Config{HTTP: h}, tab(t), quiet{})
	load(t, r, `{"tenantId": "t", "name": "subject.k", "pipType": "TOKEN", "claim": "$..secret"},
		{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
			"requestAttributes": {"p": "${subject.k}"}}`, set("t", "subject.g CONTAINS 'y'"))
	req := readDoc(t, "t", "x", 1)
	req.Claims = mustObject(t, `{"sub": "u1", "secret": `+strings.Replace(refusalcases.Nested(200), `"x"`, `"claim-value"`, 1)+`}`).(*jsonvalue.Object)

	decide(t, r, req)

	got := calls(t, pipLog)
	if wantCalls := []string{"request_attributes subject.g 1"}; !slices.Equal(got, wantCalls) {
		t.Errorf("calls = %q, want %q", got, wantCalls)
	}
	warnings := log.all()
	wantWarning := `PIP "subject.g" of tenant "t": call not made (${subject.k} in requestAttributes: ` +
		`its jsonPath selection stopped at the work limit), so the PIP fails`
	if !slices.Equal(warnings, []string{wantWarning}) {
		t.Errorf("warnings = %q, want %q", warnings, wantWarning)
	}
}

// calls returns "outcome pip count" for each counter of calls of l.
func calls(t *testing.T, l *regobuiltins.PIPLog) []string {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(l)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range families {
		if f.GetName() != "authz_agent_pip_calls_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			out = append(out, fmt.Sprintf("%s %s %g", labels["outcome"], labels["pip"], m.GetCounter().GetValue()))
		}
	}
	return out
}

// filterRefused checks that a filter over the PIPs of place denies without a
// call, both where a condition reads subject.g and where a predicate does. A
// resource path is not read by a filter, which carries no resource.
func filterRefused(t *testing.T, lim refusalcases.Limit, place refusalcases.Place, claim, claims string, tr *bodies) {
	t.Helper()
	if place.Source == "" {
		return
	}
	for name, sets := range map[string]string{
		"a condition": set("t", "subject.g CONTAINS 'y'"),
		"a predicate": allowSet(`"sqlPredicate": "owner IN (${subject.g})"`),
	} {
		r := refusedRegistry(t, tr)
		load(t, r, refusedPIPs(place, claim, lim.Default), sets)
		if got := filterOfClaims(t, r, mustObject(t, claims).(*jsonvalue.Object), "t", "read"); got != deny {
			t.Errorf("filter of %s = %.200s, want DENY", name, got)
		}
	}
}

func refusedRegistry(t *testing.T, tr *bodies) *Registry {
	t.Helper()
	return New(Config{HTTP: &regobuiltins.HTTP{Transport: tr, Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
}

// refusedPIPs declares the source of place and the GENERAL PIP subject.g that
// sends place.Attribute.
func refusedPIPs(place refusalcases.Place, claim, dflt string) string {
	g := `{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
		"requestAttributes": {"p": ` + place.Attribute + `}}`
	var source, mapping string
	switch place.Source {
	case "":
		return g
	case "TOKEN":
		source, mapping = fmt.Sprintf(tokenK, claim, dflt), mappingK
	default:
		source, mapping = fmt.Sprintf(headerH, dflt), mappingH
	}
	if !place.Mapping {
		mapping = ""
	}
	return source + mapping + ", " + g
}

// A call is made, with the value or with null, where no limit refuses what
// its requestAttributes read: the explicit claim or header beside a default
// over a limit, a value the agent does not have, and a default that is only
// too crowded to look up in.
func TestACallThatReadsNoRefusedValueIsMade(t *testing.T) {
	long := listOf(refusalcases.Numbered(10001))
	// 17 ways to write one number, more than a lookup steps through
	crowded := "1"
	for i := 1; i < 17; i++ {
		crowded += ",1." + strings.Repeat("0", i)
	}
	token := func(claim, dflt string) string { return fmt.Sprintf(tokenK, claim, dflt) }
	for _, tc := range []struct {
		name, source, attribute, claims, resource, header, body string
		// fault is set where /health lists the defaultValue although the
		// call is made
		fault bool
		// noFault is set where /health lists nothing
		noFault bool
	}{
		{name: "the claim beside a default over a limit", source: token("k", long), claims: `"k": "v"`,
			attribute: `"${subject.k}"`, body: `"v"`},
		{name: "the claim behind a mapping key beside a default over a limit", source: token("k", long) + mappingK,
			claims: `"k": "r"`, attribute: `"${subject.permissions}"`, body: `["p1"]`},
		{name: "the header beside a default over a limit", source: fmt.Sprintf(headerH, long), header: "v",
			attribute: `"${subject.h}"`, body: `"v"`},
		{name: "a claim of an empty string", source: token("k", ""), claims: `"k": ""`, attribute: `"${subject.k}"`, body: `""`},
		{name: "a claim the PIP leaves blank", source: token("", ""), attribute: `"${subject.k}"`, body: `null`},
		{name: "a mapping key over a claim the PIP leaves blank", source: token("", "") + mappingK,
			attribute: `"${subject.permissions}"`, body: `null`, noFault: true},
		{name: "a claim the token lacks", source: token("k", ""), attribute: `"${subject.k}"`, body: `null`},
		{name: "a shallow path of the resource", attribute: `"${resource..secret}"`,
			resource: `{"a": "x", "secret": "x"}`, body: `["x"]`},
		{name: "a path the resource lacks", attribute: `"${resource.nosuch}"`, body: `null`},
		{name: "a default that only a lookup refuses", source: token("k", crowded), attribute: `"${subject.k}"`,
			resource: `{"a": "x", "l": ["1", "2"]}`, body: listOf(strings.Split(crowded, ",")), fault: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &bodies{}
			r := refusedRegistry(t, tr)
			pips := `{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
				"requestAttributes": {"p": ` + tc.attribute + `}}`
			if tc.source != "" {
				pips = tc.source + ", " + pips
			}
			condition := "subject.g CONTAINS 'y'"
			if tc.fault {
				// a comparison that needs the lookup, so that the load finds
				// the default too crowded
				condition += " OR subject.k IS SUBSET resource.l"
			}
			load(t, r, pips, set("t", condition))
			claims := `{"sub": "u1"}`
			if tc.claims != "" {
				claims = `{"sub": "u1", ` + tc.claims + `}`
			}
			resource := tc.resource
			if resource == "" {
				resource = `{"a": "x"}`
			}
			req := readDoc(t, "t", "x", 1)
			req.Claims = mustObject(t, claims).(*jsonvalue.Object)
			if tc.header != "" {
				req.Headers["x-h"] = tc.header
			}
			req.Entries = append(req.Entries[:0], readEntry(t, resource))
			got := decide(t, r, req)
			if !got[0].Allowed {
				t.Errorf("allowed = false (%s), want true", got[0].Reason)
			}
			if len(tr.got) != 1 {
				t.Fatalf("calls of subject.g = %d, want 1", len(tr.got))
			}
			if th, _ := tenantHealth(r, "t"); tc.fault && len(th.Failures) == 0 {
				t.Errorf("/health lists no failure, want the default that a lookup refuses")
			}
			if th, _ := tenantHealth(r, "t"); tc.noFault && len(th.Failures) != 0 {
				t.Errorf("/health lists %v, want nothing", th.Failures)
			}
			want := `{"requestAttributes":{"p":` + tc.body + `}}`
			if body := mustObject(t, tr.got[0]); string(jsonvalue.Encode(body)) != string(jsonvalue.Encode(mustObject(t, want))) {
				t.Errorf("body = %.200s, want %.200s", tr.got[0], want)
			}
		})
	}
}

func listOf(texts []string) string { return `["` + strings.Join(texts, `","`) + `"]` }
