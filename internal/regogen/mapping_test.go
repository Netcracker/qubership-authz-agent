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
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

const keyPermissions = `["subj","permissions"]`

// permissionsOf generates the module of a set whose condition reads
// subject.permissions, with the PIPs pips declared, and returns the value
// ResolveSubject gives it for a subject with claims and headers.
func permissionsOf(t *testing.T, pips, claims string, headers map[string]string) Resolved {
	t.Helper()
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissions CONTAINS 'p1'", pips),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	req := Request{Headers: headers, Claims: mustDecode(t, claims).(*jsonvalue.Object)}
	SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
	if unread := m.ResolveSubject(&req); len(unread) != 0 {
		t.Errorf("ResolveSubject left %v unread, want none", unread)
	}
	return req.Values[keyPermissions]
}

func mapping(custom, product string) string {
	return `{"name": "subject.permissions", "pipType": "MAPPING", "customMapping": ` + custom +
		`, "productMapping": ` + product + `}`
}

func roles(list string) string { return `{"realm_access": {"roles": ` + list + `}}` }

func TestResolveSubject_ComputesPermissionsFromTheMappingTables(t *testing.T) {
	for _, tc := range []struct {
		name, pips, claims string
		headers            map[string]string
		want               Resolved
	}{
		{"a role grants its permissions, compared ignoring case",
			mapping(`{"subject.roles": {"admin": ["p1", "p2"], "viewer": ["p3"]}}`, `null`), roles(`["ADMIN"]`), nil,
			resolved(t, "VALUE", `["p1", "p2"]`)},
		{"a permission granted twice is listed once, in the order of the tables",
			mapping(`{"subject.roles": {"a": ["p1", "p2"], "b": ["p2", "p3"]}}`, `null`), roles(`["b", "a"]`), nil,
			resolved(t, "VALUE", `["p1", "p2", "p3"]`)},
		{"permissions that Python's == finds equal are listed once",
			mapping(`{"subject.roles": {"a": [1, 1.0, true, {"x": 1, "y": [2]}], "b": [{"y": [2.0], "x": true}, "1"]}}`, `null`),
			roles(`["a", "b"]`), nil, resolved(t, "VALUE", `[1, {"x": 1, "y": [2]}, "1"]`)},
		{"a HEADER PIP key",
			`{"name": "subject.region", "pipType": "HEADER", "header": "X-Region"}, ` +
				mapping(`{"subject.region": {"eu": ["p-eu"]}}`, `null`),
			roles(`["r"]`), map[string]string{"x-region": "eu"}, resolved(t, "VALUE", `["p-eu"]`)},
		{"a TOKEN PIP key",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"d1": ["p-d1"]}}`, `null`),
			`{"dept": "d1"}`, nil, resolved(t, "VALUE", `["p-d1"]`)},
		{"a TOKEN PIP key named under a built-in attribute",
			`{"name": "subject.name.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.name.dept": {"d1": ["p-d1"]}}`, `null`),
			`{"dept": "d1"}`, nil, resolved(t, "VALUE", `["p-d1"]`)},
		{"a HEADER PIP key named under a built-in attribute",
			`{"name": "subject.id.region", "pipType": "HEADER", "header": "X-Region"}, ` +
				mapping(`{"subject.id.region": {"eu": ["p-eu"]}}`, `null`),
			roles(`["r"]`), map[string]string{"x-region": "eu"}, resolved(t, "VALUE", `["p-eu"]`)},
		{"a key on a built-in attribute reads the token",
			`{"name": "subject.name.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.id": {"u1": ["p-u1"]}}`, `null`),
			`{"sub": "u1", "dept": "d1"}`, nil, resolved(t, "VALUE", `["p-u1"]`)},
		{"a key on subject.isM2M reads whether the token is M2M",
			mapping(`{"subject.isM2M": {"true": ["p-m2m"]}}`, `null`), `{"level": "m2m"}`, nil,
			resolved(t, "VALUE", `["p-m2m"]`)},
		{"a key on subject.permissionScope without a PIP of that name grants nothing and fails nothing",
			mapping(`{"subject.permissionScope": {"d": ["p-d"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, resolved(t, "VALUE", `["p1"]`)},
		{"a key on a PERMISSION_SCOPE PIP fails the whole value",
			`{"name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}, ` +
				mapping(`{"subject.permissionScope": {"d": ["p-d"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, Resolved{State: "ERROR"}},
		{"a key on a TOKEN PIP whose claim is missing and whose default is false grants nothing",
			`{"name": "subject.flag", "pipType": "TOKEN", "claim": "flag", "defaultValue": false}, ` +
				mapping(`{"subject.flag": {"False": ["p-f"]}}`, `null`),
			`{}`, nil, Resolved{State: "EMPTY_COLL"}},
		{"a key on a TOKEN PIP whose claim is missing takes its default",
			`{"name": "subject.flag", "pipType": "TOKEN", "claim": "flag", "defaultValue": "on"}, ` +
				mapping(`{"subject.flag": {"on": ["p-on"]}}`, `null`),
			`{}`, nil, resolved(t, "VALUE", `["p-on"]`)},
		{"productMapping counts without a customMapping",
			mapping(`null`, `{"subject.roles": {"r": ["p-product"]}}`), roles(`["r"]`), nil,
			resolved(t, "VALUE", `["p-product"]`)},
		{"productMapping does not count beside an empty customMapping",
			mapping(`{}`, `{"subject.roles": {"r": ["p-product"]}}`), roles(`["r"]`), nil,
			Resolved{State: "EMPTY_COLL"}},
		{"a list key value matches by the text == compares it by",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"[0.000010]": ["p-n"], "{k=[\"v\"]}": ["p-o"]}}`, `null`),
			`{"dept": [[1e-5], {"k": ["v"]}]}`, nil, resolved(t, "VALUE", `["p-n", "p-o"]`)},
		{"a list key value does not match its Double.toString or nested Java text",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"[1.0E-5]": ["p-n"], "{k=[v]}": ["p-o"]}}`, `null`),
			`{"dept": [[1e-5], {"k": ["v"]}]}`, nil, Resolved{State: "EMPTY_COLL"}},
		{"an integer matches a key of its text",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"5": ["p5"], "5.0": ["p50"]}}`, `null`),
			`{"dept": [5]}`, nil, resolved(t, "VALUE", `["p5"]`)},
		{"a fraction matches a key of its text and not a key of an equal integer",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"5": ["p5"], "5.0": ["p50"]}}`, `null`),
			`{"dept": [5.0]}`, nil, resolved(t, "VALUE", `["p50"]`)},
		{"a number in exponent form matches a key of its Double.toString text",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"10": ["p10"], "10.0": ["p100"]}}`, `null`),
			`{"dept": [1e1]}`, nil, resolved(t, "VALUE", `["p100"]`)},
		{"a number beyond the range of a double matches the key Infinity",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"Infinity": ["p-inf"]}}`, `null`),
			`{"dept": [1e400]}`, nil, resolved(t, "VALUE", `["p-inf"]`)},
		{"a numeric string matches a key of another text only by its text",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"5": ["p5"], "5.0": ["p50"]}}`, `null`),
			`{"dept": ["5.0"]}`, nil, resolved(t, "VALUE", `["p50"]`)},
		{"a boolean matches a key of its text ignoring case",
			`{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.dept": {"TRUE": ["p-t"], "1": ["p1"]}}`, `null`),
			`{"dept": [true]}`, nil, resolved(t, "VALUE", `["p-t"]`)},
		{"a key naming an undeclared PIP grants nothing and fails nothing",
			mapping(`{"subject.nope": {"x": ["p-nope"]}, "subject.roles": {"r": ["p1"]}}`, `null`), roles(`["r"]`), nil,
			resolved(t, "VALUE", `["p1"]`)},
		{"no role the table names", mapping(`{"subject.roles": {"admin": ["p1"]}}`, `null`), roles(`["other"]`), nil,
			Resolved{State: "EMPTY_COLL"}},
		{"an empty role list grants nothing", mapping(`{"subject.roles": {"admin": ["p1"]}}`, `null`), roles(`[]`), nil,
			Resolved{State: "EMPTY_COLL"}},
		{"a role claim that is a string fails the whole value",
			mapping(`{"subject.roles": {"admin": ["p1"]}}`, `null`), roles(`"admin"`), nil, Resolved{State: "ERROR"}},
		{"productMapping does not count beside another PIP's customMapping",
			mapping(`{"subject.roles": {"r": ["p1"]}}`, `null`) + `, {"name": "subject.other", "pipType": "MAPPING", ` +
				`"customMapping": null, "productMapping": {"subject.roles": {"r": ["p-product"]}}}`,
			roles(`["r"]`), nil, resolved(t, "VALUE", `["p1"]`)},
		{"a customMapping that is a non-empty list grants nothing and turns productMapping off",
			mapping(`["x"]`, `{"subject.roles": {"r": ["p-product"]}}`), roles(`["r"]`), nil, Resolved{State: "EMPTY_COLL"}},
		{"a key naming a GENERAL PIP fails the whole value",
			`{"name": "subject.remote", "pipType": "GENERAL", "url": "http://pip"}, ` +
				mapping(`{"subject.remote": {"x": ["p-x"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, Resolved{State: "ERROR", refusedBy: readRefusal{kind: refusedDeclaration,
				words: "a key of a mapping table reads no GENERAL PIP", key: "subject.remote"}}},
		{"a key naming a GENERAL PIP below subject.permissions fails the whole value",
			`{"name": "subject.permissions.remote", "pipType": "GENERAL", "url": "http://pip"}, ` +
				mapping(`{"subject.permissions.remote": {"x": ["p-x"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, Resolved{State: "ERROR", refusedBy: readRefusal{kind: refusedDeclaration,
				words: "a key of a mapping table reads no GENERAL PIP", key: "subject.permissions.remote"}}},
		{"a key naming a TOKEN PIP below subject.permissions matches its value",
			`{"name": "subject.permissions.dept", "pipType": "TOKEN", "claim": "dept"}, ` +
				mapping(`{"subject.permissions.dept": {"hr": ["p-hr"]}}`, `null`),
			`{"dept": "hr"}`, nil, resolved(t, "VALUE", `["p-hr"]`)},
		{"a key naming a HEADER PIP below subject.permissions matches its value",
			`{"name": "subject.permissions.dept", "pipType": "HEADER", "header": "X-Dept"}, ` +
				mapping(`{"subject.permissions.dept": {"hr": ["p-hr"]}}`, `null`),
			`{}`, map[string]string{"x-dept": "hr"}, resolved(t, "VALUE", `["p-hr"]`)},
		{"a key naming a MAPPING PIP below subject.permissions grants nothing",
			`{"name": "subject.permissions.other", "pipType": "MAPPING"}, ` +
				mapping(`{"subject.permissions.other": {"p1": ["p-x"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, resolved(t, "VALUE", `["p1"]`)},
		{"a key on the permission scope fails the whole value",
			mapping(`{"subject.permissionScope.domain": {"d": ["p-d"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, Resolved{State: "ERROR"}},
		{"a key naming an isolated PIP fails the whole value",
			`{"name": "subject.x", "pipType": "TOKEN", "claim": "a"}, {"name": "subject.x", "pipType": "TOKEN", "claim": "b"}, ` +
				mapping(`{"subject.x": {"v": ["p-x"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, Resolved{State: "ERROR", refusedBy: readRefusal{kind: refusedDeclaration,
				words: "isolated: declared 2 times", key: "subject.x"}}},
		{"a key naming another MAPPING PIP grants nothing and fails nothing",
			mapping(`{"subject.grants": {"v": ["p-g"]}, "subject.roles": {"r": ["p1"]}}`, `null`) +
				`, {"name": "subject.grants", "pipType": "MAPPING", "customMapping": null, "productMapping": null}`,
			roles(`["r"]`), nil, resolved(t, "VALUE", `["p1"]`)},
		{"a key over subject.permissions itself grants nothing and fails nothing",
			mapping(`{"subject.permissions": {"p1": ["p-self"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, resolved(t, "VALUE", `["p1"]`)},
		{"a key under subject.permissions grants nothing and fails nothing",
			mapping(`{"subject.permissions.x": {"p1": ["p-self"]}, "subject.roles": {"r": ["p1"]}}`, `null`),
			roles(`["r"]`), nil, resolved(t, "VALUE", `["p1"]`)},
		{"no MAPPING PIP", ``, roles(`["admin"]`), nil, Resolved{State: "ERROR", refusedBy: readRefusal{
			kind: refusedDeclaration, words: "the tenant declares no MAPPING PIP to give the permissions"}}},
		{"a MAPPING PIP declared twice differently beside another",
			mapping(`{"subject.roles": {"r": ["p1"]}}`, `null`) + `, ` + mapping(`{"subject.roles": {"r": ["p2"]}}`, `null`) +
				`, {"name": "subject.grants", "pipType": "MAPPING", "customMapping": {"subject.roles": {"r": ["p3"]}}}`,
			roles(`["r"]`), nil, Resolved{State: "ERROR", refusedBy: readRefusal{kind: refusedDeclaration,
				words: "isolated: declared 2 times"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := permissionsOf(t, tc.pips, tc.claims, tc.headers); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("subject.permissions = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The index of a mapping table finds the values of the table whose text
// equals the text of the subject's value ignoring case, over values of every
// kind a subject attribute holds: texts that differ in case, numbers and
// numeric strings written in different ways, booleans, null, lists, and
// objects.
func TestTheIndexOfAMappingTableMatchesByText(t *testing.T) {
	keys := []string{"admin", "ADMIN", "ǅ", "ǆ", "5", "5.0", "05", "5.50", "1e1", "10", "10.0", "true", "TRUE",
		"null", "[1]", "[1.0]", `{k=v}`, "", " 5", "Infinity", "x"}
	fields := make([]string, len(keys))
	for i, k := range keys {
		fields[i] = fmt.Sprintf("%q: [%q]", k, k)
	}
	decl := &policyir.PIP{Name: "subject.permissions", Type: policyir.PIPMapping,
		CustomMapping: `{"subject.roles": {` + strings.Join(fields, ", ") + `}}`}
	ix := newMappingIndex([]*policyir.PIP{decl})
	for _, tc := range []struct {
		val  string
		want []string
	}{
		{`"Admin"`, []string{"admin", "ADMIN"}},
		{`"ǆ"`, []string{"ǅ", "ǆ"}},
		{`5`, []string{"5"}},
		{`5.0`, []string{"5.0"}},
		{`"5"`, []string{"5"}},
		{`"5.0"`, []string{"5.0"}},
		{`5.5`, nil},
		{`10`, []string{"10"}},
		{`1e1`, []string{"10.0"}},
		{`true`, []string{"true", "TRUE"}},
		{`false`, nil},
		{`null`, nil},
		{`[1]`, []string{"[1]"}},
		{`{"k": "v"}`, []string{`{k=v}`}},
		{`""`, []string{""}},
		{`1e400`, []string{"Infinity"}},
		{`"X"`, []string{"x"}},
		{`0`, nil},
	} {
		hits := ix.match("subject.roles", []jsonvalue.Value{mustDecode(t, tc.val)})
		slices.SortFunc(hits, compareHits)
		var got []string
		for _, h := range hits {
			got = append(got, keys[h.pos])
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("match(%s) = %q, want %q", tc.val, got, tc.want)
		}
	}
}

// A PIP request that reads ${subject.permissions} carries the permissions
// the mapping tables grant whether or not a condition of the tenant reads
// subject.permissions: in requestAttributes and inside a nested object.
// Without a MAPPING PIP, or with an isolated one, the call is not made.
func TestAPIPRequestCarriesThePermissionsWhetherOrNotAConditionReadsThem(t *testing.T) {
	const grants = `{"name": "subject.permissions", "pipType": "MAPPING",
		"customMapping": {"subject.roles": {"admin": ["p1"]}}, "productMapping": null}`
	general := func(fields string) string {
		return `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g` + fields + `}`
	}
	for _, tc := range []struct {
		name, pips, want string
	}{
		{"requestAttributes", general(`", "requestAttributes": {"p": "${subject.permissions}"}`) + ", " + grants,
			`"body": {"requestAttributes": {"p": ["p1"]}}`},
		{"a nested object", general(`", "requestAttributes": {"o": {"p": "${subject.permissions}"}}`) + ", " + grants,
			`"body": {"requestAttributes": {"o": {"p": ["p1"]}}}`},
		{"no MAPPING PIP", general(`", "requestAttributes": {"p": "${subject.permissions}"}`),
			`"pip": "subject.g", "state": "ERROR", ` +
				`"why": "${subject.permissions} in requestAttributes: the tenant declares no MAPPING PIP to give the permissions"`},
		{"a MAPPING PIP declared twice differently", general(`", "requestAttributes": {"p": "${subject.permissions}"}`) + ", " +
			grants + ", " + strings.Replace(grants, "p1", "p2", 1), `"pip": "subject.g", "state": "ERROR", ` +
			`"why": "${subject.permissions} in requestAttributes: isolated: declared 2 times"`},
	} {
		for _, cond := range []string{"subject.g == 'x'", "subject.g == 'x' OR subject.permissions CONTAINS 'zz'"} {
			t.Run(tc.name+"/"+cond, func(t *testing.T) {
				m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, tc.pips), table(t),
					DefaultOptions())
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				req := Request{Claims: mustDecode(t, `{"sub": "u1", "realm_access": {"roles": ["admin"]}}`).(*jsonvalue.Object)}
				SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
				m.ResolveSubject(&req)
				req.Body = Body{Operation: "read", ResourceType: "doc", HasResource: true, Resource: jsonvalue.NewObject()}
				in, err := Project(m, req)
				if err != nil {
					t.Fatalf("Project: %v", err)
				}
				if got := in.calls.String(); !strings.Contains(got, tc.want) {
					t.Errorf("the request of subject.g is %s, want it to hold %s", got, tc.want)
				}
			})
		}
	}
}
