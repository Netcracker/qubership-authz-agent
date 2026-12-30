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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
)

// carried is a request over sources that take a value of the request, and
// that no condition compares.
type carried struct {
	name string
	// pips declares the sources, and policySet reads them.
	pips, policySet string
	claims          string
	headers         map[string]string
	incomingToken   string
	anonymous       bool
	// resource is the resource of the check, and of the last item of the bulk
	// request, whose first item has {"b": "x"}.
	resource string
}

// answers is what the three check routes give for a request: the message of a
// 400, or "decided".
type answers struct{ check, bulk, filter string }

const (
	sends    = `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {"p": %s}}`
	claimT   = `, {"tenantId": "a", "name": "subject.t", "pipType": "TOKEN", "claim": "t"}`
	headerXH = `, {"tenantId": "a", "name": "subject.h", "pipType": "HEADER", "header": "X-H"}`
	grantT   = `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.t": {"r": ["p1"]}}}` + claimT
	overText = " holds a string, a member key, or a number of more than 65536 bytes"
)

// ask sends the request of c to check, to a bulk request of two items, and to
// check/filter, and returns the answers and the calls made.
func (c carried) ask(t *testing.T) (answers, []string) {
	t.Helper()
	tr := &bodies{}
	r := New(Config{Entitlements: "http://ent", HTTP: &regobuiltins.HTTP{Transport: tr,
		Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	policySet := c.policySet
	if policySet == "" {
		policySet = set("a", "subject.g CONTAINS 'y'")
	}
	load(t, r, c.pips, policySet)
	claims, resource := c.claims, c.resource
	if claims == "" {
		claims = `{"sub": "u1"}`
	}
	if resource == "" {
		resource = `{"b": "x"}`
	}
	sub := Subject{Tenant: "a", Claims: mustObject(t, claims).(*jsonvalue.Object), Headers: c.headers,
		IncomingToken: c.incomingToken, Anonymous: c.anonymous}
	answer := func(route string, err error) string {
		var bad *badrequest.Error
		switch {
		case errors.As(err, &bad):
			message, _, _ := strings.Cut(bad.Message, ";")
			return message
		case err != nil:
			t.Errorf("%s: %v", route, err)
		}
		return "decided"
	}
	var got answers
	req := readDoc(t, "a", "x", 1)
	req.Subject = sub
	req.Entries = append(req.Entries[:0], readEntry(t, resource))
	_, err := r.Decide(context.Background(), req)
	got.check = answer("Decide of one item", err)
	req.Bulk = true
	req.Entries = append(req.Entries[:0], readEntry(t, `{"b": "x"}`), readEntry(t, resource))
	_, err = r.Decide(context.Background(), req)
	got.bulk = answer("Decide of two items", err)
	op := "read"
	_, err = r.Filter(context.Background(), FilterRequest{Subject: sub, ResourceType: "doc", Operation: &op})
	got.filter = answer("Filter", err)
	return got, tr.got
}

func TestARequestWhoseCallWouldSendAValueOverALimitIsRefusedWithoutACall(t *testing.T) {
	long := strings.Repeat("x", 65537)
	for _, tc := range []struct {
		carried
		want answers
	}{
		{carried{name: "a claim of a TOKEN PIP", pips: fmt.Sprintf(sends, `"${subject.t}"`) + claimT,
			claims: `{"sub": "u1", "t": "` + long + `"}`}, everywhere("the value of subject.t" + overText)},
		{carried{name: "a claim of too many elements", pips: fmt.Sprintf(sends, `{"in": "${subject.t}"}`) + claimT,
			claims: `{"sub": "u1", "t": {"k": [` + strings.Repeat("{},", 9999) + `"x"]}}`},
			everywhere("the value of subject.t holds more than 10000 elements, counting the elements of nested lists and the members of objects")},
		{carried{name: "a header of a HEADER PIP", pips: fmt.Sprintf(sends, `"${subject.h}"`) + headerXH,
			headers: map[string]string{"x-h": long}}, everywhere("the value of subject.h" + overText)},
		{carried{name: "the roles", pips: fmt.Sprintf(sends, `"${subject.roles}"`),
			claims: `{"sub": "u1", "realm_access": {"roles": ["` + long + `"]}}`}, everywhere("the value of subject.roles" + overText)},
		{carried{name: "a claim beside an attribute of the resource",
			pips:   fmt.Sprintf(sends, `{"t": "${subject.t}", "b": "${resource.b}"}`) + claimT,
			claims: `{"sub": "u1", "t": "` + long + `"}`},
			answers{"the value of subject.t" + overText, "the value of subject.t" + overText, "decided"}},
		{carried{name: "an attribute of the resource", pips: fmt.Sprintf(sends, `"${resource.b}"`), resource: `{"b": "` + long + `"}`},
			answers{"the value of resource.b" + overText, "bulk item 1: the value of resource.b" + overText, "decided"}},
		{carried{name: "a header that the declaration forwards",
			pips:    `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "headers": "X-H"}`,
			headers: map[string]string{"x-h": long}}, everywhere("the value of the header x-h" + overText)},
		{carried{name: "the Incoming-Token that the declaration forwards",
			pips:          `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "headers": "Incoming-Token"}`,
			incomingToken: long}, everywhere("the value of the header incoming-token" + overText)},
		{carried{name: "the id in the url of a GET",
			pips:   `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://g/${subject.id}", "httpMethod": "GET"}`,
			claims: `{"sub": "` + long + `"}`}, everywhere("the value of subject.id" + overText)},
		{carried{name: "the id in the call of the entitlements service", policySet: set("a", entitledDocs+" CONTAINS 'x'"),
			claims: `{"sub": "` + long + `"}`}, everywhere("the value of subject.id" + overText)},
		{carried{name: "the id in the call of the permission scope service", policySet: scopeSet("a"),
			pips:   `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}`,
			claims: `{"sub": "` + long + `"}`}, everywhere("the value of subject.id" + overText)},
		{carried{name: "a claim that a key of the mapping tables names", pips: grantT, policySet: set("a", "subject.permissions CONTAINS 'p1'"),
			claims: `{"sub": "u1", "t": "` + long + `"}`}, everywhere("the value of subject.t" + overText)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, calls := tc.ask(t)
			if got != tc.want {
				t.Errorf("answers = %+v, want %+v", got, tc.want)
			}
			// check/filter leaves out a call that sends the resource
			if len(calls) != 0 {
				t.Errorf("calls = %d with bodies %.200q, want none", len(calls), calls)
			}
		})
	}
}

func everywhere(message string) answers { return answers{message, message, message} }

func TestARequestIsDecidedWhereNoCallSendsItsValueOverALimit(t *testing.T) {
	long := strings.Repeat("x", 65537)
	longT := `{"sub": "u1", "t": "` + long + `"}`
	for _, tc := range []struct {
		carried
		// calls are the bodies of the calls of the three requests.
		calls []string
	}{
		{carried{name: "an anonymous subject", pips: fmt.Sprintf(sends, `"${subject.t}"`) + claimT, claims: longT, anonymous: true}, nil},
		{carried{name: "a subject of the level external", pips: fmt.Sprintf(sends, `"${subject.t}"`) + claimT,
			claims: `{"sub": "u1", "level": "external", "t": "` + long + `"}`}, nil},
		{carried{name: "a call that another placeholder rules out",
			pips: fmt.Sprintf(sends, `{"t": "${subject.t}", "x": "${subject.undeclared}"}`) + claimT, claims: longT}, nil},
		{carried{name: "a url that the agent refuses", claims: longT,
			pips: `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "ftp://g", "requestAttributes": {"p": "${subject.t}"}}` + claimT}, nil},
		{carried{name: "a policy for another resource type", pips: fmt.Sprintf(sends, `"${subject.t}"`) + claimT, claims: longT,
			policySet: strings.Replace(set("a", "subject.g CONTAINS 'y'"), "'doc'", "'other'", 1)}, nil},
		{carried{name: "a PIP that only a predicate reads", pips: fmt.Sprintf(sends, `"${subject.t}"`) + claimT, claims: longT,
			policySet: strings.Replace(set("a", "true"), `"effect": "ALLOW"`, `"effect": "ALLOW", "rsqlPredicate": "a=in=(${subject.g})"`, 1)}, nil},
		{carried{name: "a placeholder inside a longer text", pips: fmt.Sprintf(sends, `"to ${subject.t}"`) + claimT, claims: longT},
			slices.Repeat([]string{`{"requestAttributes":{"p":"to ${subject.t}"}}`}, 3)},
		{carried{name: "a resource that goes in as null", pips: fmt.Sprintf(sends, `"${resource}"`), resource: `{"b": "` + long + `"}`},
			slices.Repeat([]string{`{"requestAttributes":{"p":null}}`}, 2)},
		{carried{name: "a claim of 65536 bytes", pips: fmt.Sprintf(sends, `"${subject.t}"`) + claimT, claims: `{"sub": "u1", "t": "` + long[1:] + `"}`},
			slices.Repeat([]string{`{"requestAttributes":{"p":"` + long[1:] + `"}}`}, 3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, calls := tc.ask(t)
			if want := everywhere("decided"); got != want {
				t.Errorf("answers = %+v, want %+v", got, want)
			}
			if !slices.Equal(calls, tc.calls) {
				t.Errorf("calls = %d with bodies %.200q, want %d with %.200q", len(calls), calls, len(tc.calls), tc.calls)
			}
		})
	}
}

// A predicate is neither a condition nor a target, so a value over a limit that
// it takes, itself or through the call of its PIP, fails the filter and not the
// request.
func TestAFilterDeniesOverAValueOverALimitThatAPredicateTakes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
		bytes  int
		want   string
		calls  int
	}{
		{"a claim of 65536 bytes sent to a PIP", "subject.g", 65536, condition("rsqlFilterCondition", `a=in=("y")`), 1},
		{"a claim of 65537 bytes sent to a PIP", "subject.g", 65537, deny, 0},
		{"a claim of 65536 bytes", "subject.t", 65536, condition("rsqlFilterCondition", `a=in=("`+strings.Repeat("x", 65536)+`")`), 0},
		{"a claim of 65537 bytes", "subject.t", 65537, deny, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &bodies{}
			r := refusedRegistry(t, tr)
			load(t, r, fmt.Sprintf(sends, `"${subject.t}"`)+claimT,
				strings.Replace(set("a", "true"), `"effect": "ALLOW"`, `"effect": "ALLOW", "rsqlPredicate": "a=in=(${`+tc.source+`})"`, 1))
			claims := mustObject(t, `{"sub": "u1", "t": "`+strings.Repeat("x", tc.bytes)+`"}`).(*jsonvalue.Object)

			if got := filterOfClaims(t, r, claims, "a", "read"); got != tc.want {
				t.Errorf("Filter = %s, want %s", got, tc.want)
			}
			if len(tr.got) != tc.calls {
				t.Errorf("calls of subject.g = %d, want %d", len(tr.got), tc.calls)
			}
		})
	}
}
