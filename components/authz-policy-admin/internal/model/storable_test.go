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

package model

import (
	"reflect"
	"strings"
	"testing"
)

func TestCheckStorableRefusesAValue(t *testing.T) {
	cases := []struct {
		name string
		kind BodyKind
		body string
		want []Error
	}{
		{"two members of one name in a member the reader drops", PolicyBody, `[{` + viewer + `,"x":{"a":1,"a":2}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: x.a: the object has two members of this name"}}},
		{"two members whose names differ only in escapes", PolicyBody, `[{` + viewer + `,"x":{"a":1,"\u0061":2}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: x.a: the object has two members of this name"}}},
		{"a string with the escape of U+0000", PolicyBody, `[{` + viewer + `,"condition":"a\u0000"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: condition: the string holds the escape \u0000`}}},
		{"a member name with the escape of U+0000", PolicyBody, `[{` + viewer + `,"a\u0000":1}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: a\x00: the member name holds the escape \\u0000"}}},
		{"a high surrogate alone", PolicyBody, `[{` + viewer + `,"condition":"\ud800"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: condition: the string holds a \u escape of a surrogate that is not part of a pair`}}},
		{"a low surrogate alone", PolicyBody, `[{` + viewer + `,"condition":"x\udc00"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: condition: the string holds a \u escape of a surrogate that is not part of a pair`}}},
		{"two high surrogates", PolicyBody, `[{` + viewer + `,"condition":"\ud800\ud800"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: condition: the string holds a \u escape of a surrogate that is not part of a pair`}}},
		{"a high surrogate before a plain character", PolicyBody, `[{` + viewer + `,"condition":"\ud83dx"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: condition: the string holds a \u escape of a surrogate that is not part of a pair`}}},
		{"a number one character over the limit in a stored PIP field", PIPBody, `[{"name":"subject.p","defaultValue":1` + strings.Repeat("0", 64) + `}]`,
			[]Error{{FormatInvalid, "subject.p", 0, "defaultValue: the number takes 65 characters in the form the database stores, more than 64"}}},
		{"a short number with a long form in a stored PIP array", PIPBody, `[{"name":"subject.p","requestAttributes":{"arr":[1e131071]}}]`,
			[]Error{{FormatInvalid, "subject.p", 0, "requestAttributes.arr[0]: the number takes 131072 characters in the form the database stores, more than 64"}}},
		{"more integer digits than numeric holds in a stored PIP field", PIPBody, `[{"name":"subject.p","defaultValue":1e131072}]`,
			[]Error{{FormatInvalid, "subject.p", 0, "defaultValue: the number is outside the range of the PostgreSQL type numeric"}}},
		{"more fraction digits than numeric holds in a stored PIP field", PIPBody, `[{"name":"subject.p","defaultValue":1e-16384}]`,
			[]Error{{FormatInvalid, "subject.p", 0, "defaultValue: the number is outside the range of the PostgreSQL type numeric"}}},
		{"a zero with an exponent over the bound in a stored PIP field", PIPBody, `[{"name":"subject.p","defaultValue":0e2000000000}]`,
			[]Error{{FormatInvalid, "subject.p", 0, "defaultValue: the number is outside the range of the PostgreSQL type numeric"}}},
		{"an exponent longer than any integer in a stored PIP field", PIPBody, `[{"name":"subject.p","defaultValue":0e99999999999999999999}]`,
			[]Error{{FormatInvalid, "subject.p", 0, "defaultValue: the number is outside the range of the PostgreSQL type numeric"}}},
		{"a record with a UUID id", PolicyBody, `[{` + viewer + `,"id":"AAAAAAAA-0000-0000-0000-000000000001","x":"\u0000"}]`,
			[]Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, `x: the string holds the escape \u0000`}}},
		{"a record with an id of 64 characters", PolicyBody, `[{` + viewer + `,"id":"` + strings.Repeat("i", 64) + `","x":"\u0000"}]`,
			[]Error{{FormatInvalid, strings.Repeat("i", 64), 0, `x: the string holds the escape \u0000`}}},
		{"a record with an id of 65 characters", PolicyBody, `[{` + viewer + `,"id":"` + strings.Repeat("i", 65) + `","x":"\u0000"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: x: the string holds the escape \u0000`}}},
		{"a PIP declaration with a name", PIPBody, `[{"name":"n","url":"\u0000"}]`,
			[]Error{{FormatInvalid, "n", 0, `url: the string holds the escape \u0000`}}},
		{"a PIP declaration whose name is too long", PIPBody, `[{"name":"` + strings.Repeat("n", 257) + `","url":"\u0000"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: url: the string holds the escape \u0000`}}},
		{"a policy set with a UUID policySetId", PolicySetBody, `[{"policySetId":"AAAAAAAA-0000-0000-0000-000000000001","name":"\u0000"}]`,
			[]Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, `name: the string holds the escape \u0000`}}},
		{"a policy set with no policySetId and oversized stored customPredicate number", PolicySetBody, `[{"name":"n","policies":[{"rules":[{"customPredicate":{"params":{"x":1e131072}}}]}]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: policies[0].rules[0].customPredicate.params.x: the number is outside the range of the PostgreSQL type numeric"}}},
		{"a policy set with a non-UUID policySetId over 64 characters", PolicySetBody, `[{"policySetId":"` + strings.Repeat("s", 65) + `","name":"\u0000"}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: name: the string holds the escape \u0000`}}},
		{"two values one record refuses", PolicyBody, `[{` + viewer + `,"x":"\u0000","y":1e131072}]`,
			[]Error{{FormatInvalid, "", 0, `record 0: x: the string holds the escape \u0000`}}},
		{"values of two records", PolicyBody, `[{"x":"\u0000"},{` + viewer + `},{"y":{"a":1,"a":1}}]`,
			[]Error{
				{FormatInvalid, "", 0, `record 0: x: the string holds the escape \u0000`},
				{FormatInvalid, "", 2, "record 2: y.a: the object has two members of this name"},
			}},
		{"an object body", PolicyBody, `{"a":{"b":"\u0000"},"c":"\u0000"}`,
			[]Error{{FormatInvalid, "", -1, `a.b: the string holds the escape \u0000`}}},
		{"a path longer than 200 characters", PolicyBody, `[{"` + strings.Repeat("p", 250) + `":{"a":1,"a":1}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: " + strings.Repeat("p", 200) + "...: the object has two members of this name"}}},
		{"a value nested 9000 levels deep", PolicyBody, strings.Repeat("[", 9000) + `"\u0000"` + strings.Repeat("]", 9000),
			[]Error{{FormatInvalid, "", 0, "record 0: " + strings.Repeat("[0]", 66) + "[0...: the string holds the escape \\u0000"}}},
		{"an oversized number in retained PolicySet description field", PolicySetBody, `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","description":1e131072}]`,
			[]Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, "description: the number is outside the range of the PostgreSQL type numeric"}}},
		{"an oversized number in retained SinglePolicySetBody externalId field", SinglePolicySetBody, `{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","externalId":1e131072}`,
			[]Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", -1, "externalId: the number is outside the range of the PostgreSQL type numeric"}}},
		{"an oversized number in retained nested PolicySetBody description field", PolicySetBody, `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","policySets":[{"policySetId":"bbbbbbbb-0000-0000-0000-000000000002","description":1e131072}]}]`,
			[]Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, "policySets[0].description: the number is outside the range of the PostgreSQL type numeric"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CheckStorable([]byte(c.body), c.kind, 64)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("CheckStorable(%.80q) =\n%+v\nwant\n%+v", c.body, got, c.want)
			}
		})
	}
}

func TestCheckStorableAcceptsAValue(t *testing.T) {
	cases := []struct {
		name string
		kind BodyKind
		body string
	}{
		{"members of one name in two objects", PolicyBody, `[{` + viewer + `,"x":{"a":1},"y":{"a":1}}]`},
		{"a surrogate pair", PolicyBody, `[{` + viewer + `,"condition":"\ud83d\ude00"}]`},
		{"the character U+FFFD written as it is", PolicyBody, "[{" + viewer + `,"condition":"` + "\uFFFD" + `"}]`},
		{"an escape of U+0001", PolicyBody, `[{` + viewer + `,"condition":"\u0001"}]`},
		{"a number exactly at the limit in a stored PIP field", PIPBody, `[{"name":"subject.p","defaultValue":1` + strings.Repeat("0", 63) + `}]`},
		{"a zero with an exponent at the bound in a stored PIP field", PIPBody, `[{"name":"subject.p","defaultValue":0e1073741823}]`},
		{"an oversized number in an unknown dropped policy field (ADR-0112 R6, R18)", PolicyBody, `[{` + viewer + `,"x":1e131072,"y":[1` + strings.Repeat("0", 100) + `]}]`},
		{"an oversized number in dropped top-level predicate fields (ADR-0112 R6, R18)", PolicyBody, `[{` + viewer + `,"predicate":1e131072,"sqlPredicate":1e131072,"mongodbPredicate":1e131072}]`},
		{"an oversized number in an unknown dropped PIP field (ADR-0112 R6, R18)", PIPBody, `[{"name":"subject.p","x":1e131072,"tenantId":1` + strings.Repeat("0", 100) + `}]`},
		{"an oversized number in dropped PolicySetBody externalId field", PolicySetBody, `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","externalId":1e131072}]`},
		{"an oversized number in dropped nested PolicySetBody externalId field", PolicySetBody, `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","policySets":[{"policySetId":"bbbbbbbb-0000-0000-0000-000000000002","externalId":1e131072}]}]`},
		{"an object body without a refused value", PolicyBody, `{"a":1}`},
		{"a body that is not JSON", PolicyBody, `[{"a":"\u0000"`},
		{"a body that is not UTF-8", PolicyBody, "[{\"a\":\"\xff\",\"b\":\"\\u0000\"}]"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CheckStorable([]byte(c.body), c.kind, 64); got != nil {
				t.Errorf("CheckStorable(%.80q) = %+v, want no error", c.body, got)
			}
		})
	}
}

// The expected forms are what PostgreSQL 17 printed for '<number>'::jsonb::text;
// the server tests compare the two again against the database.
func TestNumericText(t *testing.T) {
	cases := []struct{ number, want string }{
		{"0", "0"},
		{"-0", "0"},
		{"-0.0", "0.0"},
		{"0.000", "0.000"},
		{"-0e5", "0"},
		{"0.000e5", "0"},
		{"1.50", "1.50"},
		{"1.50e1", "15.0"},
		{"1.5e1", "15"},
		{"1E+2", "100"},
		{"100e-2", "1.00"},
		{"1e-7", "0.0000001"},
		{"-0.5e-1", "-0.05"},
		{"123.456e-2", "1.23456"},
		{"9007199254740993", "9007199254740993"},
		{"-12", "-12"},
		{"1e00000000005", "100000"},
	}
	for _, c := range cases {
		got := NumericText(c.number)
		if got != c.want {
			t.Errorf("NumericText(%q) = %q, want %q", c.number, got, c.want)
		}
		if n, ok := numericLength(c.number); !ok || n != len(c.want) {
			t.Errorf("numericLength(%q) = %d, %t, want %d, true", c.number, n, ok, len(c.want))
		}
	}
}

func TestNumericNumbersRewritesOnlyNumbers(t *testing.T) {
	in := `{"a":1e2,"b":"1e2 \"3e1\"","c":[1.50e1,-0,true,null],"1e2":{"d":-1E-1}}`
	want := `{"a":100,"b":"1e2 \"3e1\"","c":[15.0,0,true,null],"1e2":{"d":-0.1}}`
	if got := string(NumericNumbers([]byte(in))); got != want {
		t.Errorf("NumericNumbers(%s) = %s, want %s", in, got, want)
	}
}

func TestCheckStorable_SinglePolicySetObjectAndAllDomainsBody(t *testing.T) {
	cases := []struct {
		name string
		kind BodyKind
		body string
		want []Error
	}{
		{
			name: "SinglePolicySetBody attributes policySetId with Record -1",
			kind: SinglePolicySetBody,
			body: `{"policySetId":"AAAAAAAA-0000-0000-0000-000000000001","name":"\u0000"}`,
			want: []Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", -1, `name: the string holds the escape \u0000`}},
		},
		{
			name: "SinglePolicySetBody duplicate key without policySetId has no record prefix",
			kind: SinglePolicySetBody,
			body: `{"a":1,"a":2}`,
			want: []Error{{FormatInvalid, "", -1, "a: the object has two members of this name"}},
		},
		{
			name: "SinglePolicySetBody top-level array does not split records",
			kind: SinglePolicySetBody,
			body: `[{"a":1,"a":2},{"b":1,"b":2}]`,
			want: []Error{{FormatInvalid, "", -1, "[0].a: the object has two members of this name"}},
		},
		{
			name: "SinglePolicySetBody lone surrogate and oversize numeric",
			kind: SinglePolicySetBody,
			body: `{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","x":"\ud800"}`,
			want: []Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", -1, `x: the string holds a \u escape of a surrogate that is not part of a pair`}},
		},
		{
			name: "ObjectBody single object returns Record -1 with empty Element",
			kind: ObjectBody,
			body: `{"target":"x\u0000"}`,
			want: []Error{{FormatInvalid, "", -1, `target: the string holds the escape \u0000`}},
		},
		{
			name: "ObjectBody top-level array does not split",
			kind: ObjectBody,
			body: `[{"a":1,"a":2},{"b":1,"b":2}]`,
			want: []Error{{FormatInvalid, "", -1, "[0].a: the object has two members of this name"}},
		},
		{
			name: "AllDomainsBody reports errors across domainPolicies and domainPIPs with prefixes and elements",
			kind: AllDomainsBody,
			body: `{"domainPolicies":[{"id":"AAAAAAAA-0000-0000-0000-000000000001","reason":"\u0000"},{"x":1,"x":2}],"domainPIPs":[{"name":"subject.a","url":"\u0000"},{"y":1,"y":2}]}`,
			want: []Error{
				{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, `reason: the string holds the escape \u0000`},
				{FormatInvalid, "", 1, "domainPolicies[1]: x: the object has two members of this name"},
				{FormatInvalid, "subject.a", 0, `url: the string holds the escape \u0000`},
				{FormatInvalid, "", 1, "domainPIPs[1]: y: the object has two members of this name"},
			},
		},
		{
			name: "AllDomainsBody preserves top-level member name on extra object and non-array domainPolicies",
			kind: AllDomainsBody,
			body: `{"extra":{"a":"\u0000"}}`,
			want: []Error{{FormatInvalid, "", -1, `extra.a: the string holds the escape \u0000`}},
		},
		{
			name: "AllDomainsBody non-array domainPolicies preserves member name",
			kind: AllDomainsBody,
			body: `{"domainPolicies":"\u0000"}`,
			want: []Error{{FormatInvalid, "", -1, `domainPolicies: the string holds the escape \u0000`}},
		},
		{
			name: "AllDomainsBody top-level duplicate key reported once",
			kind: AllDomainsBody,
			body: `{"domainPolicies":[],"domainPolicies":[]}`,
			want: []Error{{FormatInvalid, "", -1, "domainPolicies: the object has two members of this name"}},
		},
		{
			name: "AllDomainsBody non-object array falls back to single anonymous Record -1 error",
			kind: AllDomainsBody,
			body: `[{"a":1,"a":2},{"b":1,"b":2}]`,
			want: []Error{{FormatInvalid, "", -1, "[0].a: the object has two members of this name"}},
		},
		{
			name: "AllDomainsBody non-object NUL scalar falls back to single anonymous Record -1 error",
			kind: AllDomainsBody,
			body: `"\u0000"`,
			want: []Error{{FormatInvalid, "", -1, `the string holds the escape \u0000`}},
		},
		{
			name: "AllDomainsBody valid non-object has no storable errors",
			kind: AllDomainsBody,
			body: `[1,2,3]`,
			want: nil,
		},
		{
			name: "SinglePolicySetBody valid object returns nil",
			kind: SinglePolicySetBody,
			body: `{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","name":"ok"}`,
			want: nil,
		},
		{
			name: "SinglePolicySetBody skips oversized number in unknown dropped field (ADR-0112 R6, R18)",
			kind: SinglePolicySetBody,
			body: `{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","name":"ok","unknownNum":1e131072}`,
			want: nil,
		},
		{
			name: "AllDomainsBody skips oversized number in unknown dropped policy and PIP fields (ADR-0112 R6, R18)",
			kind: AllDomainsBody,
			body: `{"domainPolicies":[{"domain":"d","x":1e131072}],"domainPIPs":[{"domain":"d","name":"subject.a","x":1e131072}]}`,
			want: nil,
		},
		{
			name: "AllDomainsBody empty object with spaces returns nil",
			kind: AllDomainsBody,
			body: ` {   } `,
			want: nil,
		},
		{
			name: "AllDomainsBody valid extra top-level scalar returns nil",
			kind: AllDomainsBody,
			body: `{"extra": 1}`,
			want: nil,
		},
		{
			name: "AllDomainsBody whitespace around colons and commas scans both arrays",
			kind: AllDomainsBody,
			body: `{ "domainPolicies" : [ { "a" : 1 , "a" : 2 } ] , "domainPIPs" : [ { "b" : 1 , "b" : 2 } ] }`,
			want: []Error{
				{FormatInvalid, "", 0, "domainPolicies[0]: a: the object has two members of this name"},
				{FormatInvalid, "", 0, "domainPIPs[0]: b: the object has two members of this name"},
			},
		},
		{
			name: "AllDomainsBody reports at most one top-level error across multiple invalid top-level members",
			kind: AllDomainsBody,
			body: `{"a":"\u0000","b":1,"b":2}`,
			want: []Error{{FormatInvalid, "", -1, `a: the string holds the escape \u0000`}},
		},
		{
			name: "AllDomainsBody reports NUL escape in top-level member name",
			kind: AllDomainsBody,
			body: `{"a\u0000":1}`,
			want: []Error{{FormatInvalid, "", -1, "a\x00: the member name holds the escape \\u0000"}},
		},
		{
			name: "AllDomainsBody duplicate domainPolicies key does not scan second array",
			kind: AllDomainsBody,
			body: `{"domainPolicies":[],"domainPolicies":[{"a":1,"a":2}]}`,
			want: []Error{{FormatInvalid, "", -1, "domainPolicies: the object has two members of this name"}},
		},
		{
			name: "AllDomainsBody extra top-level array is checked as an anonymous top-level member",
			kind: AllDomainsBody,
			body: `{"extra":[{"a":1,"a":2}]}`,
			want: []Error{{FormatInvalid, "", -1, "extra[0].a: the object has two members of this name"}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CheckStorable([]byte(c.body), c.kind, 64)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("CheckStorable(%s, %d) =\n%+v\nwant\n%+v", c.body, c.kind, got, c.want)
			}
		})
	}

	t.Run("AllDomainsBody checks exact entry cap boundary and stops before later members when exceeded", func(t *testing.T) {
		var exact strings.Builder
		exact.WriteString(`{"domainPolicies":[`)
		for i := range maxAllDomainsUploadEntries - 1 {
			if i > 0 {
				exact.WriteByte(',')
			}
			exact.WriteString(`{}`)
		}
		exact.WriteString(`,{"a":1,"a":2}]}`)
		wantExact := []Error{{
			Code:   FormatInvalid,
			Record: maxAllDomainsUploadEntries - 1,
			Text:   "domainPolicies[49999]: a: the object has two members of this name",
		}}
		if got := CheckStorable([]byte(exact.String()), AllDomainsBody, 64); !reflect.DeepEqual(got, wantExact) {
			t.Errorf("CheckStorable(defect at entry %d) = %+v, want %+v", maxAllDomainsUploadEntries, got, wantExact)
		}

		// Defect at entry 0 is kept, entry 50001 stops scanning with LimitExceeded, and later top-level defect is not visited.
		var over strings.Builder
		over.WriteString(`{"domainPolicies":[{"a":1,"a":2}`)
		for range maxAllDomainsUploadEntries {
			over.WriteString(`,{}`)
		}
		over.WriteString(`],"extra":"\u0000"}`)
		wantOver := []Error{
			{
				Code:   FormatInvalid,
				Record: 0,
				Text:   "domainPolicies[0]: a: the object has two members of this name",
			},
			{
				Code:   LimitExceeded,
				Record: -1,
				Text:   "simplified configuration holds more than 50000 entries",
			},
		}
		if got := CheckStorable([]byte(over.String()), AllDomainsBody, 64); !reflect.DeepEqual(got, wantOver) {
			t.Errorf("CheckStorable(over entry cap with earlier defect and trailing extra) = %+v, want %+v", got, wantOver)
		}
	})
}

func TestCheckStorable_OversizedDuplicateAllDomainsRefused(t *testing.T) {
	wantLimit := []Error{{
		Code:   LimitExceeded,
		Record: -1,
		Text:   "simplified configuration holds more than 50000 entries",
	}}

	// Duplicate domainPolicies: first holds 50,001 empty objects, second holds 1 valid policy.
	var dupPol strings.Builder
	dupPol.WriteString(`{"domainPolicies":[`)
	for i := range maxAllDomainsUploadEntries + 1 {
		if i > 0 {
			dupPol.WriteByte(',')
		}
		dupPol.WriteString(`{}`)
	}
	dupPol.WriteString(`],"domainPolicies":[{"domain":"d1","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`)
	if got := CheckStorable([]byte(dupPol.String()), AllDomainsBody, 64); !reflect.DeepEqual(got, wantLimit) {
		t.Errorf("CheckStorable(oversized then valid duplicate domainPolicies) = %+v, want %+v", got, wantLimit)
	}

	// Combined domainPolicies (25,001) + domainPIPs (25,000) followed by duplicate domainPIPs (1 valid).
	var combined strings.Builder
	combined.WriteString(`{"domainPolicies":[`)
	for i := range 25001 {
		if i > 0 {
			combined.WriteByte(',')
		}
		combined.WriteString(`{}`)
	}
	combined.WriteString(`],"domainPIPs":[`)
	for i := range 25000 {
		if i > 0 {
			combined.WriteByte(',')
		}
		combined.WriteString(`{}`)
	}
	combined.WriteString(`],"domainPIPs":[{"domain":"d1","name":"subject.ok","pipType":"TOKEN","claim":"c"}]}`)
	if got := CheckStorable([]byte(combined.String()), AllDomainsBody, 64); !reflect.DeepEqual(got, wantLimit) {
		t.Errorf("CheckStorable(combined oversized + duplicate domainPIPs) = %+v, want %+v", got, wantLimit)
	}

	// Positive control: exactly 50,000 valid entries produces no LimitExceeded.
	var okCap strings.Builder
	okCap.WriteString(`{"domainPolicies":[`)
	for i := range maxAllDomainsUploadEntries {
		if i > 0 {
			okCap.WriteByte(',')
		}
		okCap.WriteString(`{}`)
	}
	okCap.WriteString(`]}`)
	if got := CheckStorable([]byte(okCap.String()), AllDomainsBody, 64); len(got) != 0 {
		t.Errorf("CheckStorable(exact %d entries) = %+v, want nil", maxAllDomainsUploadEntries, got)
	}

	// Three domainPolicies members [1, 50001, 1]: duplicate middle array still enforces entry cap (FORMAT_INVALID + LIMIT_EXCEEDED).
	var midOver strings.Builder
	midOver.WriteString(`{"domainPolicies":[{}],"domainPolicies":[`)
	for i := range maxAllDomainsUploadEntries + 1 {
		if i > 0 {
			midOver.WriteByte(',')
		}
		midOver.WriteString(`{}`)
	}
	midOver.WriteString(`],"domainPolicies":[{"domain":"d1","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`)
	wantDupAndLimit := []Error{
		{Code: FormatInvalid, Record: -1, Text: "domainPolicies: the object has two members of this name"},
		{Code: LimitExceeded, Record: -1, Text: "simplified configuration holds more than 50000 entries"},
	}
	if got := CheckStorable([]byte(midOver.String()), AllDomainsBody, 64); !reflect.DeepEqual(got, wantDupAndLimit) {
		t.Errorf("CheckStorable([1, 50001, 1] duplicate domainPolicies) = %+v, want %+v", got, wantDupAndLimit)
	}

	// Combined across duplicate occurrences: first 25,001 + duplicate 25,000 -> FORMAT_INVALID + LIMIT_EXCEEDED.
	var dupCombined strings.Builder
	dupCombined.WriteString(`{"domainPolicies":[`)
	for i := range 25001 {
		if i > 0 {
			dupCombined.WriteByte(',')
		}
		dupCombined.WriteString(`{}`)
	}
	dupCombined.WriteString(`],"domainPolicies":[`)
	for i := range 25000 {
		if i > 0 {
			dupCombined.WriteByte(',')
		}
		dupCombined.WriteString(`{}`)
	}
	dupCombined.WriteString(`]}`)
	if got := CheckStorable([]byte(dupCombined.String()), AllDomainsBody, 64); !reflect.DeepEqual(got, wantDupAndLimit) {
		t.Errorf("CheckStorable(25001 + dup 25000 domainPolicies) = %+v, want %+v", got, wantDupAndLimit)
	}
}

func TestMeasurementNumber(t *testing.T) {
	cases := []struct{ number, want string }{
		{"0", "0"},
		{"-0", "0"},
		{"-0.0", "0"},
		{"0.000", "0"},
		{"1.50", "1.5"},
		{"1.50e1", "15"},
		{"15.0", "15"},
		{"100e-2", "1"},
		{"1E+2", "100"},
		{"1e-7", "0.0000001"},
		{"-0.50e-1", "-0.05"},
	}
	for _, c := range cases {
		if got := MeasurementNumber(c.number); got != c.want {
			t.Errorf("MeasurementNumber(%q) = %q, want %q", c.number, got, c.want)
		}
	}
}

func TestMeasurementForm(t *testing.T) {
	// Keys sorted by UTF-8 byte order; minimal escapes (\b, \f, \n, \r, \t, \", \\, \u0001);
	// raw UTF-8 for <, >, &, U+2028, U+2029; plain numbers without trailing fractional zeros.
	in := "{\n  \"z\": [15.0, 0.00, -0, 1.50, 1e2],\n  \"a\": \"\\u0008\\u000c\\u0001<>&\u2028\u2029\\\"\\\\\\n\\r\\t\"\n}"
	want := "{\"a\":\"\\b\\f\\u0001<>&\u2028\u2029\\\"\\\\\\n\\r\\t\",\"z\":[15,0,0,1.5,100]}"
	got, err := MeasurementForm([]byte(in))
	if err != nil {
		t.Fatalf("MeasurementForm: %v", err)
	}
	if string(got) != want {
		t.Errorf("MeasurementForm = %q, want %q", string(got), want)
	}
	n, err := MeasurementBytes([]byte(in))
	if err != nil {
		t.Fatalf("MeasurementBytes: %v", err)
	}
	if n != int64(len(want)) {
		t.Errorf("MeasurementBytes = %d, want %d", n, len(want))
	}
}

func structJSONKeys(t reflect.Type) map[string]struct{} {
	keys := make(map[string]struct{}, t.NumField())
	for i := range t.NumField() {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name != "" {
			keys[name] = struct{}{}
		}
	}
	return keys
}

func specChildKeys(spec *memberSpec) map[string]struct{} {
	keys := make(map[string]struct{}, len(spec.children))
	for k := range spec.children {
		keys[k] = struct{}{}
	}
	return keys
}

func TestMemberSpecsMatchModelStructs(t *testing.T) {
	cases := []struct {
		name string
		spec *memberSpec
		typ  reflect.Type
	}{
		{"Record", policySpec, reflect.TypeFor[Record]()},
		{"Predicates", policySpec.children["predicates"], reflect.TypeFor[Predicates]()},
		{"PIP", pipSpec, reflect.TypeFor[PIP]()},
		{"PolicySet", policySetSpec, reflect.TypeFor[PolicySet]()},
		{"Policy", policyItemSpec, reflect.TypeFor[Policy]()},
		{"Rule", ruleItemSpec, reflect.TypeFor[Rule]()},
		{"Iterate", iterateItemSpec, reflect.TypeFor[Iterate]()},
		{"CustomPredicate", customPredSpec, reflect.TypeFor[CustomPredicate]()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := specChildKeys(c.spec)
			want := structJSONKeys(c.typ)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s memberSpec keys = %v, want %v", c.name, got, want)
			}
		})
	}
}
