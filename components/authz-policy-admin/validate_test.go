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

package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"authz-agent/internal/policyir"
)

// uploadCase is one upload and, for a refused one, the text its error has to
// contain.
type uploadCase struct {
	name, body, wantError string
}

// assertRefused fails unless the upload of tc to path answers 400 with a JSON
// error that contains tc.wantError, and the domain still reads empty.
func assertRefused(t *testing.T, path string, tc uploadCase) {
	t.Helper()
	assertRefusedOn(t, newTestServer(t, t.TempDir()), path, tc, http.StatusBadRequest)
}

// assertRefusedOn fails unless the upload of tc to path on mux answers status
// with a JSON error that contains tc.wantError, and path reads the same after
// it as before.
func assertRefusedOn(t *testing.T, mux *http.ServeMux, path string, tc uploadCase, status int) {
	t.Helper()
	before := do(t, mux, http.MethodGet, path, "", http.StatusOK).String()
	body := do(t, mux, http.MethodPut, path, tc.body, status)
	var resp struct{ Error string }
	decode(t, body.Bytes(), &resp)
	if !strings.Contains(resp.Error, tc.wantError) {
		t.Errorf("PUT %s %s: error %q, want it to contain %q", path, tc.body, resp.Error, tc.wantError)
	}
	if after := do(t, mux, http.MethodGet, path, "", http.StatusOK).String(); after != before {
		t.Errorf("after the refused PUT %s %s the domain reads %s, want %s", path, tc.body, after, before)
	}
}

// assertAccepted fails unless the upload of tc to path answers 200.
func assertAccepted(t *testing.T, path string, tc uploadCase) {
	t.Helper()
	assertAcceptedOn(t, newTestServer(t, t.TempDir()), path, tc)
}

// assertAcceptedOn fails unless the upload of tc to path on mux answers 200.
func assertAcceptedOn(t *testing.T, mux *http.ServeMux, path string, tc uploadCase) {
	t.Helper()
	do(t, mux, http.MethodPut, path, tc.body, http.StatusOK)
}

// policyWith returns a policy upload of one policy whose condition is the
// JSON value condition.
func policyWith(condition string) string {
	return `[{"component":"BILLING","resourceType":"INVOICE","operation":"READ","roles":["R"],"condition":` +
		condition + `}]`
}

// A PIP name is subject. followed by dot-separated attributes of letters,
// digits, and underscores, none starting with a digit.
func TestPIPNameIsRefusedUnlessItIsASubjectAttribute(t *testing.T) {
	for _, tc := range []uploadCase{
		{"without the subject prefix", `[{"name":"department","pipType":"TOKEN","claim":"dept"}]`, `"department"`},
		{"absent", `[{"pipType":"TOKEN","claim":"dept"}]`, "name is absent or blank"},
		{"U+001C", `[{"name":"\u001c","pipType":"TOKEN","claim":"dept"}]`, "name is absent or blank"},
		{"U+001D", `[{"name":"\u001d","pipType":"TOKEN","claim":"dept"}]`, "name is absent or blank"},
		{"U+001E", `[{"name":"\u001e","pipType":"TOKEN","claim":"dept"}]`, "name is absent or blank"},
		{"U+001F", `[{"name":"\u001f","pipType":"TOKEN","claim":"dept"}]`, "name is absent or blank"},
		{"a figure space", `[{"name":"\u2007","pipType":"TOKEN","claim":"dept"}]`, "name is absent or blank"},
		{"an attribute starting with a digit", `[{"name":"subject.1dept","pipType":"TOKEN","claim":"dept"}]`, `"subject.1dept"`},
		{"a dash", `[{"name":"subject.my-dept","pipType":"TOKEN","claim":"dept"}]`, `"subject.my-dept"`},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"one attribute", `[{"name":"subject.dept","pipType":"TOKEN","claim":"dept"}]`, ""},
		{"a path starting with an underscore", `[{"name":"subject._org.dept_2","pipType":"TOKEN","claim":"dept"}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// headers is one text of comma-separated header names, a mapping field is a
// JSON object, a flag field is a boolean, a number, or the text of a boolean,
// and an integer field is a number or a text of digits with an optional sign
// that fits 64 bits; a text blank up to U+0020 binds to a flag or an integer
// as null.
func TestPIPFieldOfTheWrongJSONShapeIsRefused(t *testing.T) {
	const url = `"url":"http://pip/allowed"`
	for _, tc := range []uploadCase{
		{"headers as an object", `[{"name":"subject.ids",` + url + `,"headers":{"X-Trace":"1"}}]`, "field headers"},
		{"headers as an array", `[{"name":"subject.ids",` + url + `,"headers":["X-Trace","X-Org"]}]`, "field headers"},
		{"defaultValue as an array", `[{"name":"subject.ids",` + url + `,"defaultValue":["none"]}]`, "field defaultValue"},
		{"customMapping as a text", `[{"name":"subject.permissions","pipType":"MAPPING","customMapping":"r"}]`, "field customMapping"},
		{"cacheable as a word", `[{"name":"subject.ids",` + url + `,"cacheable":"yes"}]`,
			"field cacheable is yes, want a boolean"},
		{"deprecated as an object", `[{"name":"subject.ids",` + url + `,"deprecated":{}}]`,
			"field deprecated is {}, want a boolean"},
		{"cachePeriod as an array", `[{"name":"subject.ids",` + url + `,"cachePeriod":[1]}]`,
			"field cachePeriod is [1], want an integer"},
		{"cachePeriod as a word", `[{"name":"subject.ids",` + url + `,"cachePeriod":"abc"}]`,
			"field cachePeriod is abc, want an integer"},
		{"cachePeriod beyond 64 bits", `[{"name":"subject.ids",` + url + `,"cachePeriod":"9223372036854775808"}]`,
			"field cachePeriod is 9223372036854775808, want an integer"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"headers as a text", `[{"name":"subject.ids",` + url + `,"headers":"X-Trace, X-Org"}]`, ""},
		{"defaultValue as a number", `[{"name":"subject.ids",` + url + `,"defaultValue":5}]`, ""},
		{"customMapping as an object", `[{"name":"subject.permissions","pipType":"MAPPING","customMapping":{}}]`, ""},
		{"cacheable as TRUE padded with spaces", `[{"name":"subject.ids",` + url + `,"cacheable":" TRUE "}]`, ""},
		{"cacheable as False", `[{"name":"subject.ids",` + url + `,"cacheable":"False"}]`, ""},
		{"deprecated as false", `[{"name":"subject.ids",` + url + `,"deprecated":"false"}]`, ""},
		{"cacheable blank", `[{"name":"subject.ids",` + url + `,"cacheable":" "}]`, ""},
		{"cachePeriod as digits", `[{"name":"subject.ids",` + url + `,"cachePeriod":"60"}]`, ""},
		{"cachePeriod at the 64-bit maximum", `[{"name":"subject.ids",` + url + `,"cachePeriod":"9223372036854775807"}]`, ""},
		{"cachePeriod blank", `[{"name":"subject.ids",` + url + `,"cachePeriod":" "}]`, ""},
		{"cacheable as a number", `[{"name":"subject.ids",` + url + `,"cacheable":1}]`, ""},
		{"cachePeriod as digits with a plus sign", `[{"name":"subject.ids",` + url + `,"cachePeriod":"+5"}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// query, body, timeoutSeconds, and response are fields the agent refuses a PIP
// for, and a null one binds as absent.
func TestPIPFieldTheAgentRefusesIsRefused(t *testing.T) {
	const url = `"name":"subject.ids","url":"http://pip/allowed"`
	for _, tc := range []uploadCase{
		{"query", `[{` + url + `,"query":{"q":"1"}}]`, "field query is not supported"},
		{"body", `[{` + url + `,"body":{"id":"${subject.id}"}}]`, "field body is not supported"},
		{"timeoutSeconds", `[{` + url + `,"timeoutSeconds":3}]`, "field timeoutSeconds is not supported"},
		{"response", `[{` + url + `,"response":{"extract":"$.x"}}]`, "field response is not supported"},
		{"Query", `[{` + url + `,"Query":{"q":"1"}}]`, "field Query is not supported"},
		{"BODY", `[{` + url + `,"BODY":{"id":"${subject.id}"}}]`, "field BODY is not supported"},
		{"TimeoutSeconds", `[{` + url + `,"TimeoutSeconds":3}]`, "field TimeoutSeconds is not supported"},
		{"Response", `[{` + url + `,"Response":{"extract":"$.x"}}]`, "field Response is not supported"},
		{"TimeoutSeconds beside a null timeoutSeconds", `[{` + url + `,"timeoutSeconds":null,"TimeoutSeconds":3}]`,
			"field TimeoutSeconds is not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	t.Run("requestAttributes, jsonPath, and the four fields as null", func(t *testing.T) {
		assertAccepted(t, pipsPath+"billing", uploadCase{body: `[{` + url + `,"type":"JSON","jsonPath":"$.ids",` +
			`"requestAttributes":{"id":"${subject.id}"},"query":null,"body":null,"timeoutSeconds":null,"response":null}]`})
	})
	t.Run("a refused field in another letter case as null", func(t *testing.T) {
		assertAccepted(t, pipsPath+"billing", uploadCase{body: `[{` + url + `,"Query":null,"TimeoutSeconds":null}]`})
	})
	t.Run("a key that only begins like a refused field", func(t *testing.T) {
		assertAccepted(t, pipsPath+"billing", uploadCase{body: `[{` + url + `,"queryString":"q=1","timeout":3}]`})
	})
}

// A simplified policy's condition is a text the condition parser accepts, a
// boolean, or absent.
func TestPolicyConditionIsRefusedUnlessItParses(t *testing.T) {
	for _, tc := range []uploadCase{
		{"MATCH with a number", policyWith(`"subject.x MATCH 5 OR resource.a == 'y'"`), "number as a MATCH pattern"},
		{"empty", policyWith(`""`), "condition is empty"},
		{"blank", policyWith(`"   "`), "condition is blank"},
		{"a tab", policyWith(`"\t"`), "condition is blank"},
		{"a line break", policyWith(`"\n "`), "condition is blank"},
		{"a no-break space", policyWith(`"\u00a0"`), "does not parse"},
		{"a boolean in a list", policyWith(`"resource.a IN ('x', true)"`),
			`condition "resource.a IN ('x', true)": does not parse: operand: ('x', true)`},
		{"a number", policyWith(`5`), "want a text"},
		{"an array", policyWith(`["resource.a == 'y'"]`), "want a text"},
		{"an object", policyWith(`{"text":"resource.a == 'y'"}`), "want a text"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, policiesPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"MATCH with a pattern", policyWith(`"subject.x MATCH abc OR resource.a == 'y'"`), ""},
		{"padded with a form feed", policyWith(`"\fresource.a == 'y'"`), ""},
		{"true", policyWith(`true`), ""},
		{"false", policyWith(`false`), ""},
		{"null", policyWith(`null`), ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, policiesPath+"billing", tc) })
	}
}

// pipType and type name a kind access-control knows, and type JSON is a
// GENERAL PIP's.
func TestPIPTypeIsRefusedUnlessAccessControlKnowsIt(t *testing.T) {
	const general = `"name":"subject.ids","url":"http://pip/ids"`
	for _, tc := range []uploadCase{
		{"an unknown pipType", `[{"name":"subject.dept","pipType":"LDAP","claim":"dept"}]`, `pipType "LDAP"`},
		{"an unknown type", `[{` + general + `,"type":"XML"}]`, `type "XML"`},
		{"type JSON on a TOKEN PIP", `[{"name":"subject.dept","pipType":"TOKEN","claim":"dept","type":"JSON","jsonPath":"$.a"}]`,
			"type JSON is allowed only for a GENERAL PIP"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"a pipType padded with spaces", `[{"name":"subject.dept","pipType":" TOKEN ","claim":"dept"}]`, ""},
		{"type JSON on a GENERAL PIP", `[{` + general + `,"type":"JSON","jsonPath":"$.ids"}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// Each pipType has the fields it reads: a url, a resourceType, a claim, a
// jsonPath for type JSON.
func TestPIPIsRefusedWithoutTheFieldsItsTypeReads(t *testing.T) {
	for _, tc := range []uploadCase{
		{"GENERAL without url or beanName", `[{"name":"subject.ids"}]`, "url is absent or empty"},
		{"FILTERED without url", `[{"name":"subject.ids","pipType":"FILTERED","resourceType":"Customer"}]`,
			"url is absent or empty"},
		{"FILTERED without resourceType", `[{"name":"subject.ids","pipType":"FILTERED","url":"http://pip/ids"}]`,
			"a FILTERED PIP needs a resourceType"},
		{"TOKEN with an empty claim", `[{"name":"subject.dept","pipType":"TOKEN","claim":""}]`, "a TOKEN PIP needs a claim"},
		{"type JSON without jsonPath", `[{"name":"subject.ids","url":"http://pip/ids","type":"JSON"}]`,
			"type JSON needs a jsonPath"},
		{"a blank jsonPath", `[{"name":"subject.ids","url":"http://pip/ids","jsonPath":" "}]`, "jsonPath is blank"},
		{"PERMISSION_SCOPE without url", `[{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE"}]`,
			"url is absent or empty"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"GENERAL with a beanName and no url", `[{"name":"subject.ids","beanName":"idsProvider"}]`, ""},
		{"FILTERED with url and resourceType",
			`[{"name":"subject.ids","pipType":"FILTERED","url":"http://pip/ids","resourceType":"Customer"}]`, ""},
		{"TOKEN with a claim", `[{"name":"subject.dept","pipType":"TOKEN","claim":"dept"}]`, ""},
		{"an empty jsonPath", `[{"name":"subject.ids","url":"http://pip/ids","jsonPath":""}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// A PERMISSION_SCOPE PIP is subject.permissionScope, and a MAPPING PIP is
// subject.permissions or a name under it.
func TestPIPNameIsRefusedUnlessItsTypeAllowsIt(t *testing.T) {
	for _, tc := range []uploadCase{
		{"PERMISSION_SCOPE under another name", `[{"name":"subject.scope","pipType":"PERMISSION_SCOPE","url":"http://pip/s"}]`,
			"a PERMISSION_SCOPE PIP is named subject.permissionScope"},
		{"MAPPING under another name", `[{"name":"subject.roleMap","pipType":"MAPPING","customMapping":{}}]`,
			"a MAPPING PIP is named subject.permissions"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"PERMISSION_SCOPE as subject.permissionScope",
			`[{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"http://pip/s"}]`, ""},
		{"MAPPING under subject.permissions.",
			`[{"name":"subject.permissions.billing","pipType":"MAPPING","customMapping":{}}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// A GENERAL PIP calls with GET or POST, no PIP forwards or reads the
// Authorization or Tenant header, and a header name is not blank.
func TestPIPHTTPMethodAndHeadersAreRefusedUnlessAllowed(t *testing.T) {
	const general = `"name":"subject.ids","url":"http://pip/ids"`
	for _, tc := range []uploadCase{
		{"httpMethod PUT", `[{` + general + `,"httpMethod":"PUT"}]`, `httpMethod "PUT" is not GET or POST`},
		{"httpMethod in lower case", `[{` + general + `,"httpMethod":"get"}]`, `httpMethod "get" is not GET or POST`},
		{"headers forwarding Authorization", `[{` + general + `,"headers":"X-Trace,Authorization"}]`,
			`headers forwards "Authorization", which is reserved`},
		{"httpMethod empty", `[{` + general + `,"httpMethod":""}]`, `httpMethod "" is not GET or POST`},
		{"FILTERED headers forwarding Authorization",
			`[{"name":"subject.ids","pipType":"FILTERED","url":"http://pip/ids","resourceType":"C","headers":"X-Trace,Authorization"}]`,
			`headers forwards "Authorization", which is reserved`},
		{"headers with an empty name", `[{` + general + `,"headers":"X-Trace,,X-Org"}]`, "holds a blank name"},
		{"headers with a name of spaces", `[{` + general + `,"headers":"X-Trace, ,X-Org"}]`, "holds a blank name"},
		{"headers with a name of U+001C", `[{` + general + `,"headers":"X-Trace,\u001c"}]`, "holds a blank name"},
		{"headers with a name of U+001D", `[{` + general + `,"headers":"X-Trace,\u001d"}]`, "holds a blank name"},
		{"headers with a name of U+001E", `[{` + general + `,"headers":"X-Trace,\u001e"}]`, "holds a blank name"},
		{"headers with a name of U+001F", `[{` + general + `,"headers":"X-Trace,\u001f"}]`, "holds a blank name"},
		{"a HEADER PIP reading Authorization", `[{"name":"subject.org","pipType":"HEADER","header":"Authorization"}]`,
			`header "Authorization" is reserved`},
		{"a HEADER PIP reading Tenant", `[{"name":"subject.tenant","pipType":"HEADER","header":"tenant"}]`,
			`header "tenant" is reserved`},
		{"a HEADER PIP without header", `[{"name":"subject.org","pipType":"HEADER"}]`, "header is absent or blank"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"httpMethod POST", `[{` + general + `,"httpMethod":"POST"}]`, ""},
		{"headers of two names", `[{` + general + `,"headers":"X-Trace,X-Org"}]`, ""},
		{"headers of separators only", `[{` + general + `,"headers":",,"}]`, ""},
		{"headers with a separator at the end", `[{` + general + `,"headers":"X-Trace,"}]`, ""},
		{"a HEADER PIP reading X-Org", `[{"name":"subject.org","pipType":"HEADER","header":"X-Org"}]`, ""},
		{"an empty httpMethod on a TOKEN PIP", `[{"name":"subject.dept","pipType":"TOKEN","claim":"dept","httpMethod":""}]`, ""},
		{"headers with a name of a figure space", `[{` + general + `,"headers":"X-Trace,\u2007"}]`, ""},
		{"headers with a name of a narrow no-break space", `[{` + general + `,"headers":"X-Trace,\u202f"}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// A GENERAL url references only ${subject.id}, and a request attribute that
// is a whole ${subject.<name>} names a built-in subject attribute or a TOKEN
// or HEADER PIP.
func TestPIPSubjectReferenceIsRefusedUnlessResolvable(t *testing.T) {
	const token = `{"name":"subject.dept","pipType":"TOKEN","claim":"dept"}`
	const header = `{"name":"subject.org","pipType":"HEADER","header":"X-Org"}`
	attrs := func(value string) string {
		return `{"name":"subject.ids","url":"http://pip/ids","requestAttributes":{"org":` + value + `}}`
	}
	for _, tc := range []uploadCase{
		{"a url referencing subject.name", `[{"name":"subject.ids","url":"http://pip/${subject.name}"}]`,
			"url references ${subject.name}"},
		{"an undeclared attribute", `[` + attrs(`"${subject.dept}"`) + `]`,
			"request attribute org references ${subject.dept}, which is neither a PIP of the tenant"},
		{"a GENERAL PIP", `[` + attrs(`"${subject.ids}"`) + `]`, "references ${subject.ids}, a GENERAL PIP"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"a url referencing subject.id", `[{"name":"subject.ids","url":"http://pip/${subject.id}"}]`, ""},
		{"a built-in attribute", `[` + attrs(`"${subject.name}"`) + `]`, ""},
		{"a TOKEN PIP of the upload", `[` + token + `,` + attrs(`"${subject.dept}"`) + `]`, ""},
		{"a HEADER PIP of the upload", `[` + header + `,` + attrs(`"${subject.org}"`) + `]`, ""},
		{"a reference inside a longer text", `[` + attrs(`"org-${subject.dept}"`) + `]`, ""},
		{"a list", `[` + attrs(`["a","b"]`) + `]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// Each table of a MAPPING PIP is a JSON object keyed by subject.roles, a
// built-in subject attribute, or a TOKEN or HEADER PIP.
func TestMappingTableIsRefusedUnlessKeyedByASubjectAttribute(t *testing.T) {
	const token = `{"name":"subject.dept","pipType":"TOKEN","claim":"dept"}`
	const general = `{"name":"subject.dept","url":"http://pip/dept"}`
	const header = `{"name":"subject.org","pipType":"HEADER","header":"X-Org"}`
	mapping := func(tables string) string {
		return `{"name":"subject.permissions","pipType":"MAPPING","customMapping":` + tables + `}`
	}
	for _, tc := range []uploadCase{
		{"a table that is a text", `[` + mapping(`{"subject.roles":"R"}`) + `]`,
			"customMapping subject.roles is R, want a JSON object"},
		{"a key without subject.", `[` + mapping(`{"roles":{}}`) + `]`, "which does not start with subject."},
		{"an undeclared key", `[` + mapping(`{"subject.dept":{}}`) + `]`, "which no PIP of the tenant declares"},
		{"a GENERAL PIP as the key", `[` + general + `,` + mapping(`{"subject.dept":{}}`) + `]`,
			"customMapping is keyed by subject.dept, GENERAL"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, pipsPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"subject.roles", `[` + mapping(`{"subject.roles":{"R":["read"]}}`) + `]`, ""},
		{"a built-in attribute", `[` + mapping(`{"subject.id":{}}`) + `]`, ""},
		{"a TOKEN PIP of the upload", `[` + token + `,` + mapping(`{"subject.dept":{}}`) + `]`, ""},
		{"a HEADER PIP of the upload", `[` + header + `,` + mapping(`{"subject.org":{}}`) + `]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, pipsPath+"billing", tc) })
	}
}

// pipType and type are stored trimmed, so a later upload reads a padded
// TOKEN PIP as a TOKEN PIP.
func TestPaddedPIPTypeIsStoredTrimmed(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	assertAcceptedOn(t, mux, pipsPath+"billing",
		uploadCase{body: `[{"name":"subject.dept","pipType":" TOKEN ","claim":"dept"}]`})
	assertAcceptedOn(t, mux, pipsPath+"orders", uploadCase{
		body: `[{"name":"subject.ids","url":"http://pip/ids","requestAttributes":{"org":"${subject.dept}"}}]`,
	})
}

// A number or a boolean in a text field is stored as its text, the way
// access-control binds it, so the agent reads it as that text.
func TestAScalarInATextFieldIsStoredAsItsText(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	assertAcceptedOn(t, mux, pipsPath+"PARITY", uploadCase{
		body: `[{"name":"subject.parity_a","pipType":"TOKEN","claim":true},` +
			`{"name":"subject.parity_b","pipType":"TOKEN","claim":5}]`,
	})
	var items []map[string]any
	decode(t, do(t, mux, http.MethodGet, pipsPath+"PARITY", "", http.StatusOK).Bytes(), &items)
	var got []any
	for _, p := range items {
		got = append(got, p["claim"])
	}
	if want := []any{"true", "5"}; !slices.Equal(got, want) {
		t.Errorf("claims read back = %#v, want %#v", got, want)
	}
}

// A number or a boolean among the roles is stored as its text, a number with
// its digits as written, so the export grants the role the upload names, also
// after a restart that reloads the data file.
func TestAScalarAmongTheRolesIsStoredAsItsText(t *testing.T) {
	dir := t.TempDir()
	mux := newTestServer(t, dir)
	assertAcceptedOn(t, mux, policiesPath+"PARITY", uploadCase{
		body: `[{"component":"C","resourceType":"Doc","operation":"READ","roles":[1.0,12345678901234567890,true]}]`,
	})
	// An earlier build stored the upload as sent, with the roles as JSON
	// scalars; a restart binds them the way an upload is bound.
	oldDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(oldDir, scopeFileName(policiesFilePrefix, defaultTenant, "PARITY")),
		[]byte(`[{"component":"C","resourceType":"Doc","operation":"READ","roles":[1.0,12345678901234567890,true]}]`),
		0o600); err != nil {
		t.Fatal(err)
	}
	const want = `subject.roles CONTAINS ANY '1.0','12345678901234567890','true'`
	for _, run := range []struct {
		name string
		mux  *http.ServeMux
	}{
		{"after the upload", mux}, {"after a restart", newTestServer(t, dir)},
		{"after a restart over a file of an earlier build", newTestServer(t, oldDir)},
	} {
		var exp v3PolicySetsResponse
		decode(t, do(t, run.mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &exp)
		if len(exp.PolicySets) != 1 {
			t.Fatalf("%s the export holds %d sets, want 1", run.name, len(exp.PolicySets))
		}
		if got := exp.PolicySets[0].Policies[0].Rules[0].Target; got != want {
			t.Errorf("%s the rule target = %q, want %q", run.name, got, want)
		}
	}
}

// An upload is one JSON value: data after it is refused, whether or not the
// stub rewrites a field of the items before it stores them.
func TestDataAfterTheUploadedValueIsRefused(t *testing.T) {
	const after = "after top-level value"
	for _, tc := range []struct {
		path string
		uploadCase
	}{
		{policiesPath, uploadCase{"policies with text roles",
			`[{"component":"C","resourceType":"Doc","operation":"READ","roles":["R"]}] []`, after}},
		{policiesPath, uploadCase{"policies with a number among the roles",
			`[{"component":"C","resourceType":"Doc","operation":"READ","roles":[1]}] []`, after}},
		{policiesPath, uploadCase{"policies with a number among the roles and a text after them",
			`[{"component":"C","resourceType":"Doc","operation":"READ","roles":[1]}] "x"`, after}},
		{pipsPath, uploadCase{"PIPs with a padded pipType",
			`[{"name":"subject.dept","pipType":" TOKEN ","claim":"dept"}] []`, after}},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, tc.path+"PARITY", tc.uploadCase) })
	}
	t.Run("white space after the value", func(t *testing.T) {
		assertAcceptedOn(t, newTestServer(t, t.TempDir()), policiesPath+"PARITY", uploadCase{
			body: "[{\"component\":\"C\",\"resourceType\":\"Doc\",\"operation\":\"READ\",\"roles\":[1]}] \n",
		})
	})
}

// A key repeated in an item counts once, with its last value, for the checks
// and for what the store keeps, after the upload and after a restart.
func TestARepeatedKeyIsStoredAsTheChecksReadIt(t *testing.T) {
	dir := t.TempDir()
	mux := newTestServer(t, dir)
	assertAcceptedOn(t, mux, policiesPath+"PARITY", uploadCase{body: `[{"component":"ALL","resourceType":"ALL",` +
		`"operation":"ALL","roles":["R"],"rsqlPredicate":"a==1","rsqlPredicate":null}]`})
	assertAcceptedOn(t, mux, pipsPath+"PARITY", uploadCase{body: `[{"name":"subject.dept","pipType":"TOKEN",` +
		`"claim":"dept","jsonPath":" ","jsonPath":null}]`})
	for name, run := range map[string]*http.ServeMux{"after the upload": mux, "after a restart": newTestServer(t, dir)} {
		var exp v3PolicySetsResponse
		decode(t, do(t, run, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &exp)
		if len(exp.PolicySets) != 1 {
			t.Errorf("%s the export holds %d sets, want the global policy's one", name, len(exp.PolicySets))
		}
		if pips := do(t, run, http.MethodGet, pipsPath+"PARITY", "", http.StatusOK).String(); !strings.Contains(pips, `"name":"subject.dept"`) {
			t.Errorf("%s the PIPs %s lack subject.dept", name, pips)
		}
		if export := do(t, run, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).String(); strings.Contains(export, "a==1") {
			t.Errorf("%s the export carries the predicate a==1 the checks never saw: %s", name, export)
		}
		if pips := do(t, run, http.MethodGet, pipsPath+"PARITY", "", http.StatusOK).String(); strings.Contains(pips, "jsonPath") {
			t.Errorf("%s the PIPs carry the blank jsonPath the checks never saw: %s", name, pips)
		}
	}
}

// A file that holds a key differing from a field only in case, which an
// earlier build could store, is skipped at a restart like an upload that
// holds one is refused.
func TestAFileWithACaseVariantKeyIsSkippedAtARestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, scopeFileName(policiesFilePrefix, defaultTenant, "PARITY")),
		[]byte(`[{"component":"C","resourceType":"Doc","operation":"READ","roles":["R"],"condition":true,"Condition":false}]`),
		0o600); err != nil {
		t.Fatal(err)
	}
	var exp v3PolicySetsResponse
	decode(t, do(t, newTestServer(t, dir), http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &exp)
	if len(exp.PolicySets) != 0 {
		t.Errorf("the export holds %+v, want nothing from a file with both condition and Condition", exp.PolicySets)
	}
}

// A file that holds a PIP with a field the agent refuses, which an earlier
// build could store, is skipped at a restart like an upload of it is refused.
func TestAFileWithAPIPFieldTheAgentRefusesIsSkippedAtARestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, scopeFileName(pipsFilePrefix, defaultTenant, "PARITY")),
		[]byte(`[{"name":"subject.ids","url":"http://pip/allowed","timeoutSeconds":3}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	var exp v3PIPsResponse
	decode(t, do(t, newTestServer(t, dir), http.MethodGet, "/access/v3/config/pips", "", http.StatusOK).Bytes(), &exp)
	if len(exp.PIPs) != 0 {
		t.Errorf("the export holds %+v, want nothing from a file with timeoutSeconds", exp.PIPs)
	}
}

// The agent's refusal of a policy of resourceType ALL reaches the uploader
// without the rule id the stub gives the policy in the export.
func TestAgentReasonDropsTheRuleIDOfAGlobalPolicy(t *testing.T) {
	err := errors.New(`isolated: simplified policy "rule-0-0" has resourceType ALL and is not a global policy: it has a condition`)
	const want = "the policy has resourceType ALL and is not a global policy: it has a condition"
	if got := agentReason(err); got != want {
		t.Errorf("agentReason(%q) = %q, want %q", err, got, want)
	}
}

// A null PIP is an empty object, so the name it lacks is what the admin
// refuses.
func TestANullPIPIsRefusedAsAnEmptyObject(t *testing.T) {
	assertRefused(t, pipsPath+"PARITY", uploadCase{"a null item", `[null]`, "name is absent or blank"})
}

// A PIP name is declared once per tenant: twice in one upload, or in another
// domain of the same tenant, is a conflict.
func TestPIPNameDeclaredTwiceInATenantIsAConflict(t *testing.T) {
	const token = `{"name":"subject.dept","pipType":"TOKEN","claim":"dept"}`
	const general = `{"name":"subject.ids","url":"http://pip/ids"}`
	withBilling := func(t *testing.T) *http.ServeMux {
		t.Helper()
		mux := newTestServer(t, t.TempDir())
		assertAcceptedOn(t, mux, pipsPath+"billing", uploadCase{body: `[` + token + `,` + general + `]`})
		return mux
	}
	t.Run("twice in the upload", func(t *testing.T) {
		assertRefusedOn(t, newTestServer(t, t.TempDir()), pipsPath+"billing",
			uploadCase{body: `[` + token + `,` + token + `]`, wantError: "declared more than once in the upload"},
			http.StatusConflict)
	})
	for _, tc := range []uploadCase{
		{"a TOKEN PIP in another domain", `[` + token + `]`, `declared in domain "billing" of the same tenant`},
		{"a GENERAL PIP in another domain", `[` + general + `]`, `declared in domain "billing" of the same tenant`},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefusedOn(t, withBilling(t), pipsPath+"orders", tc, http.StatusConflict) })
	}
	t.Run("uploads racing for one name", func(t *testing.T) {
		// Each upload checks the tenant's PIPs and stores its own under one
		// lock, so of two uploads of one name to two domains one sees the other.
		for range 20 {
			mux := newTestServer(t, "")
			codes := make(chan int, 2)
			var wg sync.WaitGroup
			for _, domain := range []string{"billing", "orders"} {
				wg.Go(func() { codes <- serve(mux, http.MethodPut, pipsPath+domain, `[`+token+`]`, "").Code })
			}
			wg.Wait()
			close(codes)
			got := []int{<-codes, <-codes}
			slices.Sort(got)
			if !slices.Equal(got, []int{http.StatusOK, http.StatusConflict}) {
				t.Fatalf("two concurrent uploads of %s answered %v, want [200 409]", token, got)
			}
		}
	})
	t.Run("the same domain again", func(t *testing.T) {
		assertAcceptedOn(t, withBilling(t), pipsPath+"billing", uploadCase{body: `[` + token + `]`})
	})
	t.Run("another tenant", func(t *testing.T) {
		mux := withBilling(t)
		doWithTenantHeader(t, mux, http.MethodPut, pipsPath+"orders", `[`+token+`]`, "t2", http.StatusOK)
	})
}

// A policy has component, resourceType, operation, and roles; predicates
// carries a mongodbPredicate; an id is a UUID; and a policy of resourceType
// ALL is the global one, with no condition or predicates.
func TestPolicyIsRefusedUnlessItsFieldsAreComplete(t *testing.T) {
	policy := func(fields string) string {
		return `[{"component":"BILLING","resourceType":"INVOICE","operation":"READ","roles":["R"]` + fields + `}]`
	}
	for _, tc := range []uploadCase{
		{"operation absent", `[{"component":"BILLING","resourceType":"INVOICE","roles":["R"]}]`, "operation is absent"},
		{"roles empty", `[{"component":"BILLING","resourceType":"INVOICE","operation":"READ","roles":[]}]`,
			"roles is absent or empty"},
		{"predicates an empty object", policy(`,"predicates":{}`), "predicates is an empty object"},
		{"predicates without mongodbPredicate", policy(`,"predicates":{"sqlPredicate":"a = 1"}`),
			"predicates has no mongodbPredicate"},
		{"predicates a blank text", policy(`,"predicates":" "`), "predicates is a blank text"},
		{"a mongodbPredicate list", policy(`,"predicates":{"mongodbPredicate":[1]}`),
			"predicates: field mongodbPredicate is a JSON array or object, want a text"},
		{"a mongodbPredicate object", policy(`,"predicates":{"mongodbPredicate":{"a":1}}`),
			"predicates: field mongodbPredicate is a JSON array or object, want a text"},
		{"an id that is no UUID", policy(`,"id":"42"`), `id "42" is not a UUID`},
		{"resourceType ALL with an rsqlPredicate",
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"],"rsqlPredicate":"a==1"}]`,
			"a policy of resourceType ALL has component and operation ALL"},
		{"resourceType ALL with a condition of false",
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"],"condition":false}]`,
			"a policy of resourceType ALL has component and operation ALL"},
		{"resourceType ALL with a condition of 0",
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"],"condition":0}]`,
			"a policy of resourceType ALL has component and operation ALL"},
		{"resourceType ALL with an rsqlPredicate of 0",
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"],"rsqlPredicate":0}]`,
			"a policy of resourceType ALL has component and operation ALL"},
		{"resourceType ALL with an rsqlPredicate of false",
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"],"rsqlPredicate":false}]`,
			"a policy of resourceType ALL has component and operation ALL"},
		{"resourceType ALL with an empty condition",
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"],"condition":""}]`,
			"condition is empty"},
		{"resourceType ALL in one component",
			`[{"component":"BILLING","resourceType":"ALL","operation":"ALL","roles":["R"]}]`,
			"a policy of resourceType ALL has component and operation ALL"},
		{"roles as a text", policy(`,"roles":"R"`), "field roles"},
		{"applicableForFrontend as a word", policy(`,"applicableForFrontend":"yes"`),
			"field applicableForFrontend is yes, want a boolean"},
		{"a null item", `[null]`, "component is absent"},
		{"a role that is null", policy(`,"roles":[null]`), "role 0 is null, want a text, a number, or a boolean"},
		{"a role that is an object", policy(`,"roles":["R",{"a":1}]`), `role 1 is {"a":1}, want a text, a number, or a boolean`},
		{"a role that is a list", policy(`,"roles":[["R"]]`), `role 0 is ["R"], want a text, a number, or a boolean`},
		{"a role with a single quote", policy(`,"roles":["O'Brien"]`),
			`roles ["O'Brien"]: a ' in a role ends the quoted text of the target subject.roles CONTAINS ANY 'O'Brien', ` +
				`so the agent cannot read the value back from it; write a role without '`},
		{"a role with a quoted comma", policy(`,"roles":["R','S"]`),
			`roles ["R','S"]: a ' in a role ends the quoted text of the target subject.roles CONTAINS ANY 'R','S', ` +
				`so the agent cannot read the value back from it; write a role without '`},
		{"a resourceType with a single quote", policy(`,"resourceType":"D'x"`),
			`resourceType "D'x": a ' in the resourceType ends the quoted text of the target resourceType == 'D'x', ` +
				`so the agent cannot read the value back from it; write the resourceType without '`},
		{"an operation with a single quote", policy(`,"operation":"RE'AD"`),
			`operation "RE'AD": a ' in the operation ends the quoted text of the target operation == 'RE'AD', ` +
				`so the agent cannot read the value back from it; write the operation without '`},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, policiesPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"predicates a text", policy(`,"predicates":"{\"a\": 1}"`), ""},
		{"predicates with mongodbPredicate", policy(`,"predicates":{"mongodbPredicate":"{}"}`), ""},
		{"a number mongodbPredicate", policy(`,"predicates":{"mongodbPredicate":5}`), ""},
		{"a top-level mongodbPredicate", policy(`,"mongodbPredicate":5`), ""},
		{"a UUID id", policy(`,"id":"0b5e6f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"`), ""},
		{"the global policy", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"]}]`, ""},
		{"the global policy with an empty rsqlPredicate",
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["R"],"rsqlPredicate":""}]`, ""},
		{"resourceType all in one component", `[{"component":"BILLING","resourceType":"all","operation":"READ","roles":["R"]}]`, ""},
		{"resourceType * in one component", `[{"component":"BILLING","resourceType":"*","operation":"READ","roles":["R"]}]`, ""},
		{"applicableForFrontend as TRUE", policy(`,"applicableForFrontend":"TRUE"`), ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, policiesPath+"billing", tc) })
	}
}

// A refusal of the operands of an operator writes the operator as a condition
// does, never as the name the agent's parser gives it.
func TestAnOperandRefusalSpellsTheOperatorAsAConditionDoes(t *testing.T) {
	spellings := map[policyir.Operator]string{
		policyir.OpEQ: "==", policyir.OpNE: "!=", policyir.OpLT: "<", policyir.OpLE: "<=", policyir.OpGT: ">",
		policyir.OpGE: ">=", policyir.OpIsNull: "IS NULL", policyir.OpIsNotNull: "IS NOT NULL",
		policyir.OpIsEmpty: "IS EMPTY", policyir.OpIsNotEmpty: "IS NOT EMPTY", policyir.OpIn: "IN",
		policyir.OpNotIn: "NOT IN", policyir.OpContains: "CONTAINS", policyir.OpNotContains: "NOT CONTAINS",
		policyir.OpContainsAny: "CONTAINS ANY", policyir.OpNotContainsAny: "NOT CONTAINS ANY",
		policyir.OpIsSubset: "IS SUBSET", policyir.OpIsNotSubset: "IS NOT SUBSET", policyir.OpMatch: "MATCH",
		policyir.OpNotMatch: "NOT MATCH",
	}
	for _, op := range policyir.Operators() {
		spelling, ok := spellings[op]
		if !ok {
			t.Errorf("operator %s has no spelling in this test; add the one a condition writes", op)
			continue
		}
		condition := "subject.isM2M " + spelling
		switch {
		case op == policyir.OpMatch || op == policyir.OpNotMatch:
			condition += " x"
		case !op.Unary():
			condition += " 'x'"
		}
		t.Run(spelling, func(t *testing.T) {
			assertRefused(t, policiesPath+"billing", uploadCase{
				body:      policyWith(strconv.Quote(condition)),
				wantError: fmt.Sprintf("condition %q: %s does not take subject.isM2M", condition, spelling),
			})
		})
	}
}

// Each operator takes the operands access-control pairs with it, a boolean
// stands in a list only under IN, TRUE and FALSE stand alone, and a
// multi-word operator is written with spaces.
func TestPolicyConditionIsRefusedForAFormAccessControlDoesNotStore(t *testing.T) {
	for _, tc := range []uploadCase{
		{"a list attribute compared with ==", policyWith(`"subject.roles == 'R'"`), "== does not take subject.roles"},
		{"a single attribute under CONTAINS", policyWith(`"subject.id CONTAINS 'a'"`), "CONTAINS does not take subject.id"},
		{"a list attribute under IS NULL", policyWith(`"subject.roles IS NULL"`), "IS NULL does not take subject.roles"},
		{"a boolean under NOT IN", policyWith(`"resource.a NOT IN true"`), "NOT IN does not take a boolean in its list"},
		{"a boolean under CONTAINS ANY", policyWith(`"subject.roles CONTAINS ANY true"`),
			"CONTAINS ANY does not take a boolean in its list"},
		{"TRUE beside AND", policyWith(`"TRUE AND resource.a == 'y'"`), "true or false stands only as the whole condition"},
		{"True in mixed case", policyWith(`"True"`), "a whole-condition boolean is written"},
		{"a tab inside IS NULL", policyWith(`"resource.a IS \tNULL"`), "holds a tab or a line break between its words"},
		{"a line feed after a list comma", policyWith(`"resource.a IN 'x', \n'y'"`), "a list holds a tab or a line break"},
		{"the operation", policyWith(`"operation == 'READ'"`), "a simplified policy does not read the operation"},
		{"subject.isM2M as an operand", policyWith(`"subject.isM2M == true"`), "== does not take subject.isM2M"},
		{"an index of the roles", policyWith(`"subject.roles[0] == 'admin'"`),
			`condition "subject.roles[0] == 'admin'": operand subject.roles[0] names no subject attribute`},
		{"a MATCH pattern that is no regular expression", policyWith(`"resource.x MATCH a)"`),
			`condition "resource.x MATCH a)": MATCH pattern "a)" is not a valid regular expression`},
		{"a resource path written after subject.", policyWith(`"resource.a == subject.x-y"`),
			"operand subject.x-y names no subject attribute"},
		{"a permission under subject.permissions.", policyWith(`"subject.permissions.billing CONTAINS 'read'"`),
			"reads subject.permissions only as a whole"},
		{"a list attribute under <", policyWith(`"subject.roles < 5"`),
			"< does not take subject.roles on the left and a number on the right"},
		{"a list attribute under >=", policyWith(`"subject.roles >= 5"`),
			">= does not take subject.roles on the left and a number on the right"},
		{"a list attribute under <=", policyWith(`"subject.roles <= 5"`),
			"<= does not take subject.roles on the left and a number on the right"},
		{"a list attribute under >", policyWith(`"subject.roles > 5"`),
			"> does not take subject.roles on the left and a number on the right"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, policiesPath+"billing", tc) })
	}
	for _, tc := range []uploadCase{
		{"a literal IN a list attribute", policyWith(`"'R' IN subject.roles"`), ""},
		{"a literal compared with an attribute", policyWith(`"'x' == resource.a"`), ""},
		{"a single subject attribute under <", policyWith(`"subject.id < 'x'"`), ""},
		{"a list attribute CONTAINS ANY a list attribute", policyWith(`"subject.roles CONTAINS ANY subject.scopes"`), ""},
		{"an attribute MATCH an attribute", policyWith(`"resource.a MATCH resource.b"`), ""},
		{"an operator spelling inside a quoted string", policyWith(`"resource.a == 'IS\tNULL'"`), ""},
		{"a list attribute under CONTAINS", policyWith(`"subject.roles CONTAINS 'R'"`), ""},
		{"an attribute under IS NULL", policyWith(`"resource.a IS NULL"`), ""},
		{"one boolean under IN", policyWith(`"resource.a IN true"`), ""},
		{"TRUE alone", policyWith(`"TRUE"`), ""},
		{"a tab beside a space between tokens", policyWith(`"resource.a \t== 'y'"`), ""},
		{"subject.isM2M alone", policyWith(`"subject.isM2M"`), ""},
		{"subject.permissions", policyWith(`"subject.permissions CONTAINS 'read'"`), ""},
		{"an attribute under <", policyWith(`"resource.a < 5"`), ""},
		{"an attribute under >=", policyWith(`"resource.a >= 5"`), ""},
		{"an attribute under <=", policyWith(`"resource.a <= 5"`), ""},
		{"an attribute under >", policyWith(`"resource.a > 5"`), ""},
		{"a string list under NOT IN", policyWith(`"resource.a NOT IN 'x', 'y'"`), ""},
		{"a string list under CONTAINS ANY", policyWith(`"subject.roles CONTAINS ANY 'x', 'y'"`), ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assertAccepted(t, policiesPath+"billing", tc) })
	}
}

// With requireDeclaredPIPs set, a condition reads only the PIPs the tenant
// declared in some domain, and the permission scope only where it declared
// subject.permissionScope. Unset, the policies may come before their PIPs.
func TestPolicyConditionReadingAnUndeclaredPIPIsRefusedWhenRequired(t *testing.T) {
	requiring := func(t *testing.T) *http.ServeMux {
		t.Helper()
		st, err := newStore("", defaultTenant)
		if err != nil {
			t.Fatalf("newStore: %v", err)
		}
		mux := http.NewServeMux()
		(&server{st: st, requireDeclaredPIPs: true}).routes(mux)
		return mux
	}
	const pips = `[{"name":"subject.dept","pipType":"TOKEN","claim":"dept"},` +
		`{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"http://pip/s"},` +
		`{"name":"subject.permissionScope.filtered","pipType":"FILTERED","url":"http://pip/f","resourceType":"INVOICE"}]`
	reads := []uploadCase{
		{"an undeclared PIP", policyWith(`"subject.dept == 'x'"`), "subject.dept is not a PIP of the tenant"},
		{"an undeclared permission scope under FILTERED", policyWith(`"resource.x IN subject.permissionScope FILTERED 'READ'"`),
			"subject.permissionScope.filtered is not a PIP of the tenant"},
		{"the permission scope", policyWith(`"subject.permissionScope IS NOT EMPTY"`),
			"subject.permissionScope needs a PIP of that name declared in the tenant"},
		{"a key of the permission scope", policyWith(`"subject.permissionScope.region IS NOT NULL"`),
			"subject.permissionScope needs a PIP of that name declared in the tenant"},
	}
	for _, tc := range reads {
		t.Run(tc.name, func(t *testing.T) {
			assertRefusedOn(t, requiring(t), policiesPath+"billing", tc, http.StatusBadRequest)
		})
		t.Run(tc.name+" declared in another domain", func(t *testing.T) {
			mux := requiring(t)
			assertAcceptedOn(t, mux, pipsPath+"orders", uploadCase{body: pips})
			assertAcceptedOn(t, mux, policiesPath+"billing", tc)
		})
		t.Run(tc.name+" not required", func(t *testing.T) { assertAccepted(t, policiesPath+"billing", tc) })
	}
}

// A key of a policy or a PIP upload that matches one of its fields only when
// case is ignored is refused. No recorded answer of access-control covers
// such a key, so the stub refuses it rather than store an item without the
// field the caller meant to write.
func TestAnUploadKeyThatDiffersFromAFieldOnlyInCaseIsRefused(t *testing.T) {
	for _, kind := range []struct {
		name, path, item string
		fields           reflect.Type
	}{
		{"policy", policiesPath, `"component":"BILLING","resourceType":"INVOICE","operation":"READ","roles":["R"]`, reflect.TypeFor[simplifiedPolicy]()},
		{"PIP", pipsPath, `"name":"subject.ids","url":"http://h/x"`, reflect.TypeFor[simplifiedPIP]()},
	} {
		t.Run(kind.name+" with every field written exactly", func(t *testing.T) {
			do(t, newTestServer(t, t.TempDir()), http.MethodPut, kind.path+"billing", "[{"+kind.item+"}]", http.StatusOK)
		})
		for f := range kind.fields.Fields() {
			field, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if field == "" || field == "-" {
				continue
			}
			variant := strings.ToUpper(field[:1]) + field[1:]
			t.Run(kind.name+" key "+variant, func(t *testing.T) {
				mux := newTestServer(t, t.TempDir())
				var refused map[string]string
				decode(t, do(t, mux, http.MethodPut, kind.path+"billing", "[{"+kind.item+`,"`+variant+`":"x"}]`, http.StatusBadRequest).Bytes(), &refused)
				if want := fmt.Sprintf("the key %q differs from the field %q only in case", variant, field); !strings.Contains(refused["error"], want) {
					t.Errorf("error = %q, want it to contain %s", refused["error"], want)
				}
				if stored := do(t, mux, http.MethodGet, kind.path+"billing", "", http.StatusOK).String(); strings.TrimSpace(stored) != "[]" {
					t.Errorf("stored after the refusal = %s, want []", stored)
				}
			})
		}
	}
}
