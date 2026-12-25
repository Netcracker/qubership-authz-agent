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
		{"a short number with a long form in a stored PIP array", PIPBody, `[{"name":"subject.p","defaultValue":[1e131071]}]`,
			[]Error{{FormatInvalid, "subject.p", 0, "defaultValue[0]: the number takes 131072 characters in the form the database stores, more than 64"}}},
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
