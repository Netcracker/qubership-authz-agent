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

package legacy

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen"
)

// doc is the JSON text s decoded; it panics on text that is not JSON.
func doc(s string) jsonvalue.Value {
	v, err := jsonvalue.Decode([]byte(s))
	if err != nil {
		panic(err)
	}
	return v
}

// reason returns the refusal without the byte offset, which the location
// tests check separately.
func reason(err *RequestError) string {
	if err != nil && err.Err != nil {
		return err.Err.Error()
	}
	return message(err)
}

// message is the error's message, or "" for a nil error.
func message(err *RequestError) string {
	if err == nil {
		return ""
	}
	return err.Message
}

func TestCheckResource(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []regogen.Body
		err  string
	}{
		{"type, operation, and resource as sent", `{"type":"ORDER","operation":"READ","resource":{"id":1}}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "READ", Resource: doc(`{"id":1}`), HasResource: true}}, ""},
		{"an absent resource is nil", `{"type":"ORDER","operation":"READ"}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "READ"}}, ""},
		{"a null resource stays null", `{"type":"ORDER","operation":"READ","resource":null}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "READ", Resource: nil, HasResource: true}}, ""},
		{"a type that is a number is its text", `{"type":7501,"operation":"READ"}`,
			[]regogen.Body{{ResourceType: "7501", Operation: "READ"}}, ""},
		{"a number keeps the text the request wrote", `{"type":1.50,"operation":-0}`,
			[]regogen.Body{{ResourceType: "1.50", Operation: "-0"}}, ""},
		{"a type that is a boolean is its text", `{"type":true,"operation":"READ"}`,
			[]regogen.Body{{ResourceType: "true", Operation: "READ"}}, ""},
		{"a type that is a list is a bad request", `{"type":["ORDER"],"operation":"READ"}`, nil, "bad request"},
		{"a type that is an object is a bad request", `{"type":{"a":1},"operation":"READ"}`, nil, "bad request"},
		{"an operation that is a list is a bad request", `{"type":"ORDER","operation":["DELETE"]}`, nil, "bad request"},
		{"an operation that is an object is a bad request", `{"type":"ORDER","operation":{"a":1}}`, nil, "bad request"},
		{"an operation that is a number is its text", `{"type":"ORDER","operation":5}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "5"}}, ""},
		{"an operation that is a boolean is its text", `{"type":"ORDER","operation":false}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "false"}}, ""},
		{"an empty body is a bad request", ``, nil, "bad request"},
		{"a blank body is a bad request", " \n\t", nil, "bad request"},
		{"an array body is a bad request", `[{"type":"ORDER","operation":"READ"}]`, nil, "bad request"},
		{"a truncated body cannot be read", `{"type":"ORDER","operation":"READ"`, nil, errUnreadable.Message},
		{"a null body has no type", `null`, nil, "The request 'type' cannot be empty"},
		{"an absent type is missing", `{"operation":"READ"}`, nil, "The request 'type' cannot be empty"},
		{"an empty type is missing", `{"type":"","operation":"READ"}`, nil, "The request 'type' cannot be empty"},
		{"a null type is missing", `{"type":null,"operation":"READ"}`, nil, "The request 'type' cannot be empty"},
		{"type is checked before operation", `{"type":"","operation":""}`, nil, "The request 'type' cannot be empty"},
		{"an absent operation is missing", `{"type":"ORDER"}`, nil, "The request 'operation' cannot be empty"},
		{"a null operation is missing", `{"type":"ORDER","operation":null}`, nil, "The request 'operation' cannot be empty"},
		{"a type inside the resource is not the type", `{"resource":{"type":"X"},"operation":"READ"}`, nil, "The request 'type' cannot be empty"},
		{"an empty operation is missing", `{"type":"ORDER","operation":""}`, nil, "The request 'operation' cannot be empty"},
		{"a blank type is present", `{"type":" ","operation":"READ"}`,
			[]regogen.Body{{ResourceType: " ", Operation: "READ"}}, ""},
		{"keys in upper case are not the type and the operation", `{"TYPE":"ORDER","OPERATION":"READ"}`, nil,
			"The request 'type' cannot be empty"},
		{"a key in upper case is not the operation", `{"type":"ORDER","OPERATION":"READ"}`, nil,
			"The request 'operation' cannot be empty"},
		{"a capitalized Type after the type is ignored", `{"type":"ORDER","operation":"READ","Type":"SECRET"}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "READ"}}, ""},
		{"a capitalized Type before the type is ignored", `{"Type":"SECRET","type":"ORDER","operation":"READ"}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "READ"}}, ""},
		{"a repeated key is refused for the repeat", `{"type":"ORDER","type":"SECRET","operation":"READ"}`, nil,
			errRepeatedKey.Message},
		{"a repeated key inside the resource is refused for the repeat",
			`{"type":"ORDER","operation":"READ","resource":{"k":1,"k":2}}`, nil, errRepeatedKey.Message},
		{"the same key in the resource is not a repeat", `{"type":"ORDER","operation":"READ","resource":{"type":"X"}}`,
			[]regogen.Body{{ResourceType: "ORDER", Operation: "READ", Resource: doc(`{"type":"X"}`), HasResource: true}}, ""},
		{"a surrogate pair spells one character", `{"type":"\ud83d\ude00","operation":"READ"}`,
			[]regogen.Body{{ResourceType: "😀", Operation: "READ"}}, ""},
		{"surrogate escapes in reverse order", `{"type":"\udc00\ud800","operation":"READ"}`, nil, errInvalidText.Message},
		{"an unpaired surrogate is refused as invalid text", `{"type":"\ud800","operation":"READ"}`, nil,
			errInvalidText.Message},
		{"invalid UTF-8 is refused as invalid text", "{\"type\":\"ORD\xffER\",\"operation\":\"READ\"}", nil,
			errInvalidText.Message},
		{"a repeated key in an array body is refused for the repeat", `[{"a":1,"a":2}]`, nil, errRepeatedKey.Message},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CheckResource([]byte(tc.body))
			if reason(err) != tc.err {
				t.Fatalf("CheckResource(%s) error = %q, want %q", tc.body, message(err), tc.err)
			}
			if got := slices.Concat(bodies(got)...); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("CheckResource(%s) = %#v, want %#v", tc.body, got, tc.want)
			}
		})
	}
}

func TestCheckResourceBulk(t *testing.T) {
	cases := []struct {
		name string
		body string
		ids  []string
		n    int
		err  string
	}{
		{"ids follow the resources, empty for an entry without one",
			`[{"id":"a","type":"ORDER","operation":"READ"},{"type":"ORDER","operation":"DELETE"},{"id":7,"type":"X","operation":"Y"}]`,
			[]string{"a", "", "7"}, 3, ""},
		{"an escaped id is decoded", `[{"id":"a\"b","type":"ORDER","operation":"READ"}]`, []string{`a"b`}, 1, ""},
		{"an empty array has nothing to check", `[]`, []string{}, 0, ""},
		{"the same id twice is refused",
			`[{"id":"a","type":"ORDER","operation":"READ"},{"id":"a","type":"ORDER","operation":"DELETE"}]`,
			nil, 0, "Duplicate resource id in bulk request: resource ids must be unique"},
		{"1 and \"1\" are different ids", `[{"id":1,"type":"ORDER","operation":"READ"},{"id":"1","type":"ORDER","operation":"READ"}]`,
			[]string{"1", "1"}, 2, ""},
		{"null ids are not compared", `[{"id":null,"type":"ORDER","operation":"READ"},{"id":null,"type":"ORDER","operation":"READ"}]`,
			[]string{"", ""}, 2, ""},
		{"a missing type is reported before a duplicate id",
			`[{"id":"a","type":"ORDER","operation":"READ"},{"id":"a","operation":"READ"}]`, nil, 0, "The request 'type' cannot be empty"},
		{"a missing operation names the parameter", `[{"type":"ORDER"}]`, nil, 0, "The request 'operation' cannot be empty"},
		{"an element that is not an object is a bad request", `["ORDER"]`, nil, 0, "bad request"},
		{"a null element has no type", `[null]`, nil, 0, "The request 'type' cannot be empty"},
		{"an empty type names the parameter", `[{"type":"","operation":"READ"}]`, nil, 0, "The request 'type' cannot be empty"},
		{"an object body is a bad request", `{"type":"ORDER","operation":"READ"}`, nil, 0, "bad request"},
		{"a null body is a bad request", `null`, nil, 0, "bad request"},
		{"an empty body is a bad request", ``, nil, 0, "bad request"},
		{"a truncated array cannot be read", `[{"type":"ORDER","operation":"READ"}`, nil, 0, errUnreadable.Message},
		{"a capitalized ID is not the id", `[{"id":"a","type":"ORDER","operation":"READ"},{"ID":"a","type":"ORDER","operation":"READ"}]`,
			[]string{"a", ""}, 2, ""},
		{"a repeated key in an element is refused for the repeat",
			`[{"type":"ORDER","operation":"READ","operation":"DELETE"}]`, nil, 0, errRepeatedKey.Message},
		{"an unpaired surrogate in an element is refused as invalid text",
			`[{"type":"ORDER","operation":"READ","resource":{"k":"\udc00"}}]`, nil, 0, errInvalidText.Message},
		{"a repeated key in an object body is refused for the repeat", `{"a":1,"a":2}`, nil, 0, errRepeatedKey.Message},
		{"invalid UTF-8 in an object body is refused as invalid text", "{\"a\":\"\xff\"}", nil, 0, errInvalidText.Message},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resources, ids, err := CheckResourceBulk([]byte(tc.body))
			if reason(err) != tc.err {
				t.Fatalf("CheckResourceBulk(%s) error = %q, want %q", tc.body, message(err), tc.err)
			}
			if len(resources) != tc.n {
				t.Errorf("CheckResourceBulk(%s) = %d resources, want %d", tc.body, len(resources), tc.n)
			}
			if !reflect.DeepEqual(ids, tc.ids) {
				t.Errorf("CheckResourceBulk(%s) ids = %#v, want %#v", tc.body, ids, tc.ids)
			}
		})
	}
}

// One resource per operation, with the operation as a string whatever the
// caller sent, the item's type and resource repeated, and an Entry per
// resource carrying the item's id. An empty operation is one more resource,
// and a null id is no id.
func TestCheckResourceBulkOperations_ExpandsOperations(t *testing.T) {
	body := `[{"id":"a","type":"ORDER","operations":["READ",5,""],"resource":{"k":"v"}},{"id":null,"type":"DOC","operations":["WRITE"]}]`
	resources, entries, err := CheckResourceBulkOperations([]byte(body))
	if err != nil {
		t.Fatalf("CheckResourceBulkOperations(%s) error = %q", body, err.Message)
	}
	kv := doc(`{"k":"v"}`)
	wantBodies := [][]regogen.Body{
		{
			{ResourceType: "ORDER", Operation: "READ", Resource: kv, HasResource: true},
			{ResourceType: "ORDER", Operation: "5", Resource: kv, HasResource: true},
			{ResourceType: "ORDER", Operation: "", Resource: kv, HasResource: true},
		},
		{{ResourceType: "DOC", Operation: "WRITE"}},
	}
	if got := bodies(resources); !reflect.DeepEqual(got, wantBodies) {
		t.Errorf("the requests of each entry = %#v, want %#v", got, wantBodies)
	}
	wantEntries := []Entry{{ID: "a", Operation: "READ"}, {ID: "a", Operation: "5"}, {ID: "a", Operation: ""},
		{ID: "", Operation: "WRITE"}}
	if !reflect.DeepEqual(entries, wantEntries) {
		t.Errorf("entries = %#v, want %#v", entries, wantEntries)
	}
}

func TestCheckResourceBulkOperations_Refusals(t *testing.T) {
	cases := []struct {
		name string
		body string
		n    int
		err  string
	}{
		{"an empty operation is checked", `[{"type":"ORDER","operations":[""]}]`, 1, ""},
		{"a null operation is a bad request for the whole request",
			`[{"id":"odd","type":"ORDER","operations":[null,"READ"]},{"id":"plain","type":"ORDER","operations":["READ"]}]`, 0, "bad request"},
		{"an item whose only operation is null is a bad request", `[{"type":"ORDER","operations":[null]}]`, 0, "bad request"},
		{"a duplicate id is reported before a null operation",
			`[{"id":"a","type":"ORDER","operations":[null]},{"id":"a","type":"ORDER","operations":["READ"]}]`,
			0, "Duplicate resource id in bulk request: resource ids must be unique"},
		{"a type that is a list is a bad request", `[{"type":["ORDER"],"operations":["READ"]}]`, 0, "bad request"},
		{"a type that is an object is a bad request", `[{"type":{"a":1},"operations":["READ"]}]`, 0, "bad request"},
		{"an empty array has nothing to check", `[]`, 0, ""},
		{"absent operations are missing", `[{"type":"ORDER"}]`, 0, "The request 'operations' cannot be empty"},
		{"operations that are not an array are a bad request", `[{"type":"ORDER","operations":"READ"}]`, 0, "bad request"},
		{"empty operations are missing", `[{"type":"ORDER","operations":[]}]`, 0, "The request 'operations' cannot be empty"},
		{"null operations are missing", `[{"type":"ORDER","operations":null}]`, 0, "The request 'operations' cannot be empty"},
		{"a missing type names the parameter", `[{"operations":["READ"]}]`, 0, "The request 'type' cannot be empty"},
		{"an empty type names the parameter", `[{"type":"","operations":["READ"]}]`, 0, "The request 'type' cannot be empty"},
		{"an element that is not an object is a bad request", `["ORDER"]`, 0, "bad request"},
		{"the same id twice is refused", `[{"id":"a","type":"ORDER","operations":["READ"]},{"id":"a","type":"DOC","operations":["READ"]}]`,
			0, "Duplicate resource id in bulk request: resource ids must be unique"},
		{"an operation that is a list is a bad request", `[{"type":"ORDER","operations":[["DELETE"]]}]`, 0, "bad request"},
		{"an operation that is an object is a bad request", `[{"type":"ORDER","operations":[{"a":1}]}]`, 0, "bad request"},
		{"an object body is a bad request", `{"type":"ORDER","operations":["READ"]}`, 0, "bad request"},
		{"an empty body is a bad request", ``, 0, "bad request"},
		{"a key in upper case is not the type", `[{"TYPE":"ORDER","operations":["READ"]}]`, 0, "The request 'type' cannot be empty"},
		{"a repeated key in an item is refused for the repeat", `[{"type":"ORDER","type":"DOC","operations":["READ"]}]`, 0,
			errRepeatedKey.Message},
		{"a repeated key in an operations array element is refused for the repeat",
			`[{"type":"ORDER","operations":[{"a":1,"a":2}]}]`, 0, errRepeatedKey.Message},
		{"an unpaired surrogate in an operation is refused as invalid text",
			`[{"type":"ORDER","operations":["\ud800"]}]`, 0, errInvalidText.Message},
		{"a truncated array cannot be read", `[{"type":"ORDER","operations":["READ"]}`, 0, errUnreadable.Message},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resources, _, err := CheckResourceBulkOperations([]byte(tc.body))
			if reason(err) != tc.err {
				t.Fatalf("CheckResourceBulkOperations(%s) error = %q, want %q", tc.body, message(err), tc.err)
			}
			if decisions(resources) != tc.n {
				t.Errorf("CheckResourceBulkOperations(%s) = %d decisions, want %d", tc.body, decisions(resources), tc.n)
			}
		})
	}
}

// The one type of the body is repeated on every resource of every entry,
// and a null id is no id.
func TestCheckResourceBulkOperationsV2_SharesTheType(t *testing.T) {
	body := `{"type":"ORDER","entries":[{"id":"a","operations":["READ","WRITE"]},{"id":null,"operations":["READ"],"resource":{"o":1}}]}`
	resources, entries, err := CheckResourceBulkOperationsV2([]byte(body))
	if err != nil {
		t.Fatalf("CheckResourceBulkOperationsV2(%s) error = %q", body, err.Message)
	}
	wantBodies := [][]regogen.Body{
		{{ResourceType: "ORDER", Operation: "READ"}, {ResourceType: "ORDER", Operation: "WRITE"}},
		{{ResourceType: "ORDER", Operation: "READ", Resource: doc(`{"o":1}`), HasResource: true}},
	}
	if got := bodies(resources); !reflect.DeepEqual(got, wantBodies) {
		t.Errorf("the requests of each entry = %#v, want %#v", got, wantBodies)
	}
	wantEntries := []Entry{{ID: "a", Operation: "READ"}, {ID: "a", Operation: "WRITE"}, {ID: "", Operation: "READ"}}
	if !reflect.DeepEqual(entries, wantEntries) {
		t.Errorf("entries = %#v, want %#v", entries, wantEntries)
	}
}

func TestCheckResourceBulkOperationsV2_ACapitalizedIDIsNotTheID(t *testing.T) {
	body := `{"type":"ORDER","entries":[{"id":"a","operations":["READ"]},{"ID":"a","operations":["WRITE"]}]}`
	_, entries, err := CheckResourceBulkOperationsV2([]byte(body))
	if err != nil {
		t.Fatalf("CheckResourceBulkOperationsV2(%s) error = %q", body, err.Message)
	}
	want := []Entry{{ID: "a", Operation: "READ"}, {ID: "", Operation: "WRITE"}}
	if !reflect.DeepEqual(entries, want) {
		t.Errorf("CheckResourceBulkOperationsV2(%s) entries = %#v, want %#v", body, entries, want)
	}
}

func TestCheckResourceBulkOperationsV2_EmptyEntriesHaveNothingToCheck(t *testing.T) {
	body := `{"type":"ORDER","entries":[]}`
	resources, entries, err := CheckResourceBulkOperationsV2([]byte(body))
	if err != nil || len(resources) != 0 || len(entries) != 0 {
		t.Errorf("CheckResourceBulkOperationsV2(%s) = %d resources, %d entries, error %q, want none of each", body, len(resources), len(entries), message(err))
	}
}

func TestCheckResourceBulkOperationsV2_Refusals(t *testing.T) {
	cases := []struct {
		name string
		body string
		err  string
	}{
		{"an empty body is a bad request", ``, "bad request"},
		{"an array body is a bad request", `[]`, "bad request"},
		{"a null body has no type", `null`, "The request 'type' cannot be empty"},
		{"a missing type names the parameter", `{"entries":[]}`, "The request 'type' cannot be empty"},
		{"absent entries are missing", `{"type":"ORDER"}`, "The request 'entries' cannot be empty"},
		{"entries that are not an array are a bad request", `{"type":"ORDER","entries":{}}`, "bad request"},
		{"null entries are missing", `{"type":"ORDER","entries":null}`, "The request 'entries' cannot be empty"},
		{"an entry without operations names the parameter", `{"type":"ORDER","entries":[{"id":"a"}]}`, "The request 'operations' cannot be empty"},
		{"an entry that is not an object is a bad request", `{"type":"ORDER","entries":["a"]}`, "bad request"},
		{"operations of an entry that are not an array are a bad request", `{"type":"ORDER","entries":[{"operations":"READ"}]}`, "bad request"},
		{"an operation that is a list is a bad request", `{"type":"ORDER","entries":[{"operations":[["DELETE"]]}]}`, "bad request"},
		{"an operation that is an object is a bad request", `{"type":"ORDER","entries":[{"operations":[{"a":1}]}]}`, "bad request"},
		{"the same id twice is refused", `{"type":"ORDER","entries":[{"id":"a","operations":["READ"]},{"id":"a","operations":["READ"]}]}`,
			"Duplicate resource id in bulk request: resource ids must be unique"},
		{"a null operation is a bad request for the whole request",
			`{"type":"ORDER","entries":[{"id":"odd","operations":["READ",null]},{"id":"plain","operations":["READ"]}]}`, "bad request"},
		{"an entry whose only operation is null is a bad request", `{"type":"ORDER","entries":[{"operations":[null]}]}`, "bad request"},
		{"a type that is a list is a bad request", `{"type":["ORDER"],"entries":[{"operations":["READ"]}]}`, "bad request"},
		{"a type that is an object is a bad request", `{"type":{"a":1},"entries":[{"operations":["READ"]}]}`, "bad request"},
		{"a type that is a list is a bad request with no entries", `{"type":["ORDER"],"entries":[]}`, "bad request"},
		{"a type that is an object is a bad request with null entries", `{"type":{"a":1},"entries":null}`, "bad request"},
		{"a capitalized Type is not the type", `{"Type":"ORDER","entries":[{"operations":["READ"]}]}`, "The request 'type' cannot be empty"},
		{"a repeated key in the body is refused for the repeat",
			`{"type":"ORDER","type":"DOC","entries":[{"operations":["READ"]}]}`, errRepeatedKey.Message},
		{"a repeated key in an entry is refused for the repeat",
			`{"type":"ORDER","entries":[{"id":"a","id":"b","operations":["READ"]}]}`, errRepeatedKey.Message},
		{"invalid UTF-8 in an entry is refused as invalid text",
			"{\"type\":\"ORDER\",\"entries\":[{\"id\":\"\xff\",\"operations\":[\"READ\"]}]}", errInvalidText.Message},
		{"a repeated key in an array body is refused for the repeat", `[{"a":1,"a":2}]`, errRepeatedKey.Message},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := CheckResourceBulkOperationsV2([]byte(tc.body))
			if reason(err) != tc.err {
				t.Errorf("CheckResourceBulkOperationsV2(%s) error = %q, want %q", tc.body, message(err), tc.err)
			}
		})
	}
}

// A body a route cannot read is refused for a repeated key, or for invalid
// text, only where it breaks that rule alone; any other unreadable body is
// refused with the message that lists every rule, whatever kind of value the
// route reads. A value every rule allows and the route does not read is "bad
// request".
func TestCheckResource_NamesTheFaultOfABodyOnlyWhereItIsTheOnlyKind(t *testing.T) {
	deep := strings.Repeat("[", 10001) + strings.Repeat("]", 10001)
	cases := []struct {
		name string
		body string
		want *RequestError
	}{
		{"a repeated key", `{"a":1,"a":2}`, errRepeatedKey},
		{"repeated keys in two objects", `{"a":{"b":1,"b":2},"c":3,"c":4}`, errRepeatedKey},
		{"invalid UTF-8", "{\"a\":\"\xff\"}", errInvalidText},
		{"a lone surrogate escape", `{"a":"\ud800"}`, errInvalidText},
		{"invalid UTF-8 and a lone surrogate escape", "{\"a\":\"\xff\",\"b\":\"\\udc00\"}", errInvalidText},
		{"a repeated key inside an array", `[{"a":1,"a":2}]`, errRepeatedKey},
		{"a lone surrogate inside an array", `["\ud800"]`, errInvalidText},
		{"a repeated key and then a syntax error", `{"a":1,"a":2,]`, errUnreadable},
		{"a syntax error and then a repeated key", `[1 2, {"a":1,"a":2}]`, errUnreadable},
		{"invalid UTF-8 and then a syntax error", "{\"a\":\"\xff\",]", errUnreadable},
		{"a syntax error and then invalid UTF-8", "[1 2, \"\xff\"]", errUnreadable},
		{"a lone surrogate and then a syntax error", `{"a":"\ud800",]`, errUnreadable},
		{"a repeated key and then invalid UTF-8", "{\"a\":1,\"a\":\"\xff\"}", errUnreadable},
		{"invalid UTF-8 and then a repeated key", "{\"a\":\"\xff\",\"b\":1,\"b\":2}", errUnreadable},
		{"a lone surrogate that repeats an earlier key once replaced", `{"\uFFFD":1,"\udc00":2}`, errUnreadable},
		{"a body that ends inside a string", `{"a":"b`, errUnreadable},
		{"a body that ends inside a surrogate escape", `{"a":"\ud800`, errUnreadable},
		{"a body that ends inside a UTF-8 sequence", "{\"a\":\"\xe2\x82", errUnreadable},
		{"a lone low surrogate and then a cut escape", `{"a":"\udc00\u`, errUnreadable},
		{"two JSON values", `{} {}`, errUnreadable},
		{"text that is not JSON", `xyz`, errUnreadable},
		{"an array nested deeper than 10000 levels", deep, errUnreadable},
		{"an array nested 10000 levels deep", strings.Repeat("[", 10000) + strings.Repeat("]", 10000), errBadRequest},
		{"a vertical tab after the value", "{\"a\":1}\v", errUnreadable},
		{"an invalid byte outside a string", "{\"a\":1}\xff", errUnreadable},
		{"an invalid byte in place of a value", "{\"a\":\xff}", errUnreadable},
		{"an array of valid JSON", `[{"a":1}]`, errBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CheckResource([]byte(tc.body))
			if !errors.Is(err, tc.want) {
				t.Errorf("CheckResource(%.40q) error = %v, want %v", tc.body, describe(err), describe(tc.want))
			}
		})
	}
}

// The bulk route skips only the whitespace JSON allows before its array, and
// refuses the body it received: a vertical tab before a repeated key is a
// body that is not JSON, as on the routes that read an object. A body of
// other whitespace is not JSON on every route, not an empty body.
func TestCheckResourceBulk_ClassifiesTheBodyItReceived(t *testing.T) {
	cases := []struct {
		name string
		body string
		want *RequestError
	}{
		{"a vertical tab before a repeated key", "\v[{\"a\":1,\"a\":2}]", errUnreadable},
		{"JSON whitespace before a repeated key", " \t\n\r[{\"a\":1,\"a\":2}]", errRepeatedKey},
		{"an empty body", "", errBadRequest},
		{"a body of JSON whitespace", " \t\n\r", errBadRequest},
		{"a body of a vertical tab", "\v", errUnreadable},
		{"a body of a no-break space", "\u00a0", errUnreadable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := CheckResourceBulk([]byte(tc.body)); !errors.Is(err, tc.want) {
				t.Errorf("CheckResourceBulk(%q) error = %v, want %v", tc.body, describe(err), describe(tc.want))
			}
			if _, err := CheckResource([]byte(tc.body)); !errors.Is(err, tc.want) {
				t.Errorf("CheckResource(%q) error = %v, want %v", tc.body, describe(err), describe(tc.want))
			}
			if _, _, err := CheckResourceBulkOperations([]byte(tc.body)); !errors.Is(err, tc.want) {
				t.Errorf("CheckResourceBulkOperations(%q) error = %v, want %v", tc.body, describe(err), describe(tc.want))
			}
			if _, _, err := CheckResourceBulkOperationsV2([]byte(tc.body)); !errors.Is(err, tc.want) {
				t.Errorf("CheckResourceBulkOperationsV2(%q) error = %v, want %v", tc.body, describe(err), describe(tc.want))
			}
		})
	}
}

// describe is the Message and the Err of e, which tell its refusals apart.
func describe(e *RequestError) string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%q (Err: %v)", e.Message, e.Err)
}

func TestCheckFilter(t *testing.T) {
	cases := []struct {
		name                    string
		resourceType, operation string
		want                    FilterQuery
	}{
		{"an absent operation stays empty", "ORDER", "", FilterQuery{ResourceType: "ORDER", Operation: ""}},
		{"values keep their spaces", " ORDER ", " READ", FilterQuery{ResourceType: " ORDER ", Operation: " READ"}},
		{"a blank resource type is kept", " ", "READ", FilterQuery{ResourceType: " ", Operation: "READ"}},
		{"an absent resource type stays empty", "", "LIST", FilterQuery{ResourceType: "", Operation: "LIST"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckFilter(tc.resourceType, tc.operation); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("CheckFilter(%q, %q) = %#v, want %#v", tc.resourceType, tc.operation, got, tc.want)
			}
		})
	}
}

func TestInput(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string][]string
		want    map[string]any
	}{
		{"the tokens, the request id, and the other headers lowercased",
			map[string][]string{
				"Authorization": {"Bearer m2m"}, "Incoming-Token": {"Bearer user"}, "Authorization-Type": {""},
				"X-Request-Id": {"r1"}, "X-Tenant": {"acme"}, "Host": {"agent"}, "Content-Type": {"application/json"},
			},
			map[string]any{
				"authorizationToken": "Bearer m2m", "subject": "Bearer user", "authorizationType": "",
				"requestHeaders": map[string]any{"authorization-type": "", "x-tenant": "acme", "host": "agent",
					"content-type": "application/json"}, "requestId": "r1",
			}},
		{"the subject falls back to the admission token",
			map[string][]string{"Authorization": {"Bearer m2m"}},
			map[string]any{
				"authorizationToken": "Bearer m2m", "subject": "Bearer m2m", "authorizationType": "",
				"requestHeaders": map[string]any{}, "requestId": "",
			}},
		{"an authorization type other than anonymous keeps the subject",
			map[string][]string{"Authorization": {"Bearer m2m"}, "Incoming-Token": {"Bearer user"}, "Authorization-Type": {"Basic"}},
			map[string]any{
				"authorizationToken": "Bearer m2m", "subject": "Bearer user", "authorizationType": "Basic",
				"requestHeaders": map[string]any{"authorization-type": "Basic"}, "requestId": "",
			}},
		{"an anonymous caller has no subject and keeps the admission token",
			map[string][]string{"Authorization": {"Bearer m2m"}, "Incoming-Token": {"Bearer user"}, "Authorization-Type": {" Anonymous "}},
			map[string]any{
				"authorizationToken": "Bearer m2m", "subject": "", "authorizationType": " Anonymous ",
				"requestHeaders": map[string]any{"authorization-type": " Anonymous "}, "requestId": "",
			}},
		{"a repeated header contributes its last value",
			map[string][]string{"Authorization": {"Bearer first", "Bearer last"}, "X-Tenant": {"a", "b"}},
			map[string]any{
				"authorizationToken": "Bearer last", "subject": "Bearer last", "authorizationType": "",
				"requestHeaders": map[string]any{"x-tenant": "b"}, "requestId": "",
			}},
		{"no headers at all",
			nil,
			map[string]any{
				"authorizationToken": "", "subject": "", "authorizationType": "",
				"requestHeaders": map[string]any{}, "requestId": "",
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Input(tc.headers); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Input(%v) = %#v, want %#v", tc.headers, got, tc.want)
			}
		})
	}
}

func TestAuthError(t *testing.T) {
	cases := []struct {
		name    string
		result  any
		status  int
		body    string
		refused bool
	}{
		{"a decision without authError is not refused", map[string]any{"results": []any{}}, 0, "", false},
		{"status and message as the policy gave them",
			map[string]any{"authError": map[string]any{"status": json.Number("403"), "message": "Token has expired"}}, 403, `{"message":"Token has expired"}`, true},
		{"an authError without fields is 401 unauthorized", map[string]any{"authError": map[string]any{}}, 401, `{"message":"unauthorized"}`, true},
		{"a status that is not a number is 401",
			map[string]any{"authError": map[string]any{"status": "403"}}, 401, `{"message":"unauthorized"}`, true},
		{"a status as a float is truncated",
			map[string]any{"authError": map[string]any{"status": 403.9}}, 403, `{"message":"unauthorized"}`, true},
		{"a status as an int is kept",
			map[string]any{"authError": map[string]any{"status": 429}}, 429, `{"message":"unauthorized"}`, true},
		{"a message that is not a string is passed on",
			map[string]any{"authError": map[string]any{"message": map[string]any{"code": json.Number("7")}}}, 401, `{"message":{"code":7}}`, true},
		{"a null authError still refuses", map[string]any{"authError": nil}, 401, `{"message":"unauthorized"}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body, refused := AuthError(tc.result)
			if refused != tc.refused || status != tc.status || string(body) != tc.body {
				t.Errorf("AuthError(%v) = %d %s %v, want %d %s %v", tc.result, status, body, refused, tc.status, tc.body, tc.refused)
			}
		})
	}
}

func decision(results ...any) map[string]any {
	return map[string]any{"rlsIgnored": false, "results": results}
}

func allow(predicates ...any) map[string]any {
	r := map[string]any{"isAllowed": true}
	if predicates != nil {
		r["predicates"] = predicates
	}
	return r
}

var deny = map[string]any{"isAllowed": false}

func TestCheckResourceResponse(t *testing.T) {
	cases := []struct {
		name   string
		result any
		v2     bool
		want   string
	}{
		{"the first result allowed is true", decision(allow(), deny), false, `true`},
		{"the first result denied is false", decision(deny, allow()), false, `false`},
		{"no results is false", decision(), false, `false`},
		{"a result that is not an object is false", decision("yes"), false, `false`},
		{"isAllowed as a string is false", decision(map[string]any{"isAllowed": "true"}), false, `false`},
		{"v2 wraps the boolean", decision(allow()), true, `{"decision":true}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(CheckResourceResponse(tc.result, tc.v2)); got != tc.want {
				t.Errorf("CheckResourceResponse(%v, v2=%v) = %s, want %s", tc.result, tc.v2, got, tc.want)
			}
		})
	}
}

func TestCheckResourceBulkResponse(t *testing.T) {
	cases := []struct {
		name   string
		result any
		ids    []string
		want   string
	}{
		{"the ids of the allowed results, in order", decision(allow(), deny, allow()), []string{"a", "b", "c"}, `["a","c"]`},
		{"an allowed entry without an id is left out", decision(allow(), allow()), []string{"", "b"}, `["b"]`},
		{"nothing allowed is an empty array", decision(deny), []string{"a"}, `[]`},
		{"no results is an empty array", nil, []string{"a"}, `[]`},
		{"results beyond the ids are ignored", decision(allow(), allow()), []string{"a"}, `["a"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(CheckResourceBulkResponse(tc.result, tc.ids)); got != tc.want {
				t.Errorf("CheckResourceBulkResponse(%v, %v) = %s, want %s", tc.result, tc.ids, got, tc.want)
			}
		})
	}
}

func TestCheckResourceBulkOperationsResponse(t *testing.T) {
	entries := []Entry{{ID: "a", Operation: "READ"}, {ID: "a", Operation: "WRITE"}, {ID: "b", Operation: "READ"}}
	cases := []struct {
		name    string
		result  any
		entries []Entry
		v2      bool
		want    string
	}{
		{"allowed ids grouped by operation, operations sorted, none allowed as an empty array",
			decision(allow(), deny, allow()), entries, false, `{"READ":["a","b"],"WRITE":[]}`},
		{"v2 wraps the map", decision(allow(), deny, allow()), entries, true, `{"decision":{"READ":["a","b"],"WRITE":[]}}`},
		{"an allowed entry without an id keeps its operation and adds nothing",
			decision(allow()), []Entry{{ID: "", Operation: "READ"}}, false, `{"READ":[]}`},
		{"entries beyond the results keep their operations", decision(allow()), entries, false, `{"READ":["a"],"WRITE":[]}`},
		{"no entries is an empty map", nil, nil, false, `{}`},
		{"no entries in v2 is an empty decision", nil, nil, true, `{"decision":{}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(CheckResourceBulkOperationsResponse(tc.result, tc.entries, tc.v2)); got != tc.want {
				t.Errorf("CheckResourceBulkOperationsResponse(%v, %v, v2=%v) = %s, want %s", tc.result, tc.entries, tc.v2, got, tc.want)
			}
		})
	}
}

// bodies returns the request of each operation of each entry.
func bodies(entries []regogen.Entry) [][]regogen.Body {
	out := make([][]regogen.Body, len(entries))
	for i, e := range entries {
		for op := range e.Ops {
			out[i] = append(out[i], e.Body(op))
		}
	}
	return out
}

// decisions returns how many decisions entries ask for.
func decisions(entries []regogen.Entry) int {
	return len(slices.Concat(bodies(entries)...))
}

func TestTheResourceKeepsTheTextOfItsNumbersAndTheOrderOfItsMembers(t *testing.T) {
	got, err := CheckResource([]byte(`{"type":"ORDER","operation":"READ","resource":{"b":1.50,"a":2}}`))
	if err != nil {
		t.Fatalf("CheckResource: %v", err)
	}
	if got, want := jsonvalue.Encode(got[0].Resource), `{"b":1.50,"a":2}`; got != want {
		t.Errorf("CheckResource resource = %s, want %s", got, want)
	}
}

func TestATypeAndOperationsThatAreNoStringsAreTheirTextWithoutAResource(t *testing.T) {
	got, _, err := CheckResourceBulkOperations([]byte(`[{"id":"a","type":7501,"operations":["READ",5,true]}]`))
	if err != nil {
		t.Fatalf("CheckResourceBulkOperations: %v", err)
	}
	want := [][]regogen.Body{{{ResourceType: "7501", Operation: "READ"}, {ResourceType: "7501", Operation: "5"},
		{ResourceType: "7501", Operation: "true"}}}
	if got := bodies(got); !reflect.DeepEqual(got, want) {
		t.Errorf("the requests of each entry = %#v, want %#v", got, want)
	}
}

// repeat is n copies of elem separated by commas, the elements of a JSON
// array.
func repeat(elem string, n int) string {
	return strings.TrimSuffix(strings.Repeat(elem+",", n), ",")
}

func TestACheckRequestOfMoreThanMaxItemsIsRefused(t *testing.T) {
	bulk := func(body string) (int, *RequestError) {
		r, _, err := CheckResourceBulk([]byte(body))
		return decisions(r), err
	}
	v1 := func(body string) (int, *RequestError) {
		r, _, err := CheckResourceBulkOperations([]byte(body))
		return decisions(r), err
	}
	v2 := func(body string) (int, *RequestError) {
		r, _, err := CheckResourceBulkOperationsV2([]byte(body))
		return decisions(r), err
	}
	const tooMany = "The request asks for more than 1000 decisions: one for each element of a check/resource/bulk " +
		"body, or one for each operation of every item or entry of a bulk/operations body. The limit bounds the " +
		"memory and the time one request takes; split the request into requests of at most 1000 decisions."
	cases := []struct {
		name  string
		parse func(string) (int, *RequestError)
		body  string
		n     int
		err   string
	}{
		{"bulk of 1000 elements", bulk, `[` + repeat(`{"type":"T","operation":"R"}`, 1000) + `]`, 1000, ""},
		{"bulk of 1001 elements", bulk, `[` + repeat(`{"type":"T","operation":"R"}`, 1001) + `]`, 0, tooMany},
		{"bulk/operations, one item of 1000 operations", v1, `[{"type":"T","operations":[` + repeat(`"R"`, 1000) + `]}]`, 1000, ""},
		{"bulk/operations, one item of 1001 operations", v1, `[{"type":"T","operations":[` + repeat(`"R"`, 1001) + `]}]`, 0, tooMany},
		{"bulk/operations, items of 600 and 400 operations", v1,
			`[{"id":1,"type":"T","operations":[` + repeat(`"R"`, 600) + `]},{"id":2,"type":"T","operations":[` + repeat(`"R"`, 400) + `]}]`, 1000, ""},
		{"bulk/operations, items of 600 and 401 operations", v1,
			`[{"id":1,"type":"T","operations":[` + repeat(`"R"`, 600) + `]},{"id":2,"type":"T","operations":[` + repeat(`"R"`, 401) + `]}]`, 0, tooMany},
		{"bulk/operations, 1001 items", v1, `[` + repeat(`{"type":"T","operations":["R"]}`, 1001) + `]`, 0, tooMany},
		{"v2 bulk/operations, one entry of 1000 operations", v2, `{"type":"T","entries":[{"operations":[` + repeat(`"R"`, 1000) + `]}]}`, 1000, ""},
		{"v2 bulk/operations, one entry of 1001 operations", v2, `{"type":"T","entries":[{"operations":[` + repeat(`"R"`, 1001) + `]}]}`, 0, tooMany},
		{"v2 bulk/operations, entries of 600 and 401 operations", v2,
			`{"type":"T","entries":[{"id":1,"operations":[` + repeat(`"R"`, 600) + `]},{"id":2,"operations":[` + repeat(`"R"`, 401) + `]}]}`, 0, tooMany},
		{"v2 bulk/operations, 1001 entries", v2, `{"type":"T","entries":[` + repeat(`{"operations":["R"]}`, 1001) + `]}`, 0, tooMany},
		{"bulk/operations, items of 1000 null operations and one more", v1,
			`[{"id":1,"type":"T","operations":[` + repeat(`null`, 1000) + `]},{"id":2,"type":"T","operations":["R"]}]`, 0, tooMany},
		{"bulk/operations, 1000 null operations", v1, `[{"type":"T","operations":[` + repeat(`null`, 1000) + `]}]`, 0, "bad request"},
		{"v2 bulk/operations, entries of 1000 null operations and one more", v2,
			`{"type":"T","entries":[{"id":1,"operations":[` + repeat(`null`, 1000) + `]},{"id":2,"operations":["R"]}]}`, 0, tooMany},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, err := tc.parse(tc.body)
			if message(err) != tc.err {
				t.Fatalf("error = %q, want %q", message(err), tc.err)
			}
			if n != tc.n {
				t.Errorf("%d resources, want %d", n, tc.n)
			}
		})
	}
}

func TestArrayRefusesATextThatIsNotOneArray(t *testing.T) {
	atLimit := `[` + repeat(`{"type":"T","operation":"R"}`, maxItems)
	for _, body := range []string{`[{"type":"T","operation":"R"}] [1]`, `[{"type":"T","operation":"R"}`, `[1 2]`, `[1,]`,
		atLimit + `,]`} {
		if _, _, err := CheckResourceBulk([]byte(body)); !errors.Is(err, errUnreadable) {
			t.Errorf("CheckResourceBulk(%.80s) error = %v, want %v", body, describe(err), describe(errUnreadable))
		}
	}
}

func TestTheJSONRefusalLocatesTheFirstFaultInTheDecodedBody(t *testing.T) {
	// noItem is the item of a fault outside every bulk item
	const noItem = -1
	cases := []struct {
		name          string
		parse         func([]byte) *RequestError
		before, after string
		item          int
	}{
		{"a repeated key after a multibyte character", singleError, ` {"k":"☃",`, `"k":2}`, noItem},
		{"a repeated key in the second item", bulkError, ` [ {},{"k":1,`, `"k":2}]`, 1},
		{"a repeated key after two operations", operationsError, `[{"operations":["x","y"]},{"k":1,`, `"k":2}]`, 1},
		{"invalid text in the second item", bulkError, "[{}, \"", "\xff\"]", 1},
		{"an incomplete item", bulkError, `[{"k":1`, "", 0},
		{"a second value", singleError, `{}  `, `{}`, noItem},
		{"an unpaired surrogate in an entry", entriesError, `{"entries":[{},{"id":"`, `\ud800"}]}`, 1},
		{"a numeric key in an object", entriesError, `{"entries":{"2":{"a":1,`, `"a":2}}}`, noItem},
		{"an unrelated entries field", singleError, `{"entries":[{"a":1,`, `"a":2}]}`, noItem},
		{"an unpaired surrogate in an entry after the type", entriesError,
			`{"type":"T","entries":[{},{"id":"`, `\ud800"}]}`, 1},
		{"an object for entries after another entries array", entriesError,
			`{"x":{"entries":[0]},"entries":{"1":{"id":"`, `\ud800"}}}`, noItem},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.parse([]byte(tc.before + tc.after))
			at := fmt.Sprintf("at byte offset %d from the start of the decoded request body.", len(tc.before))
			suffix := " The JSON reader stopped " + at
			if tc.item != noItem {
				suffix = fmt.Sprintf(" The JSON reader stopped in bulk item %d, %s", tc.item, at)
			}
			if err == nil || !strings.HasSuffix(err.Message, suffix) {
				t.Errorf("refusal = %q, want suffix %q", message(err), suffix)
			}
		})
	}
}

func singleError(raw []byte) *RequestError {
	_, err := CheckResource(raw)
	return err
}

func bulkError(raw []byte) *RequestError {
	_, _, err := CheckResourceBulk(raw)
	return err
}

func operationsError(raw []byte) *RequestError {
	_, _, err := CheckResourceBulkOperations(raw)
	return err
}

func entriesError(raw []byte) *RequestError {
	_, _, err := CheckResourceBulkOperationsV2(raw)
	return err
}

func TestBulkRefusesIDsThatNameTheSameString(t *testing.T) {
	routes := []struct {
		name string
		body func(a, b string) error
	}{
		{"bulk", func(a, b string) error {
			_, _, err := CheckResourceBulk([]byte(`[{"id":` + a + `,"type":"T","operation":"R"},{"id":` + b +
				`,"type":"T","operation":"R"}]`))
			return errorOf(err)
		}},
		{"v1 bulk/operations", func(a, b string) error {
			_, _, err := CheckResourceBulkOperations([]byte(`[{"id":` + a + `,"type":"T","operations":["R"]},{"id":` + b +
				`,"type":"T","operations":["R"]}]`))
			return errorOf(err)
		}},
		{"v2 bulk/operations", func(a, b string) error {
			_, _, err := CheckResourceBulkOperationsV2([]byte(`{"type":"T","entries":[{"id":` + a +
				`,"operations":["R"]},{"id":` + b + `,"operations":["R"]}]}`))
			return errorOf(err)
		}},
	}
	for _, tc := range []struct {
		name, a, b string
		duplicate  bool
	}{
		{"a unicode escape", `"a"`, `"\u0061"`, true},
		{"an escaped solidus", `"a/b"`, `"a\/b"`, true},
		{"an empty string twice", `""`, `""`, true},
		{"a number and the string of its digits", `1`, `"1"`, false},
		{"an object and the string of its text", `{}`, `"{}"`, false},
		{"two null ids", `null`, `null`, false},
	} {
		for _, route := range routes {
			t.Run(tc.name+" on "+route.name, func(t *testing.T) {
				err := route.body(tc.a, tc.b)
				var want error
				if tc.duplicate {
					want = errDuplicateID
				}
				if !errors.Is(err, want) || (want == nil && err != nil) {
					t.Errorf("ids %s and %s: error = %v, want %v", tc.a, tc.b, err, want)
				}
			})
		}
	}
}

// errorOf is err as an error, nil for a nil err.
func errorOf(err *RequestError) error {
	if err == nil {
		return nil
	}
	return err
}

// The ids are limited by their bytes times their operations, summed over the
// items, to 1048576. "é" takes two bytes in UTF-8.
func TestCheckResourceBulkOperations_LimitsTheBytesOfTheIDsTimesTheOperations(t *testing.T) {
	half := strings.Repeat("é", 262144) // 524288 bytes
	const tooManyBytes = "The ids of the request take more than 1048576 bytes when each id is counted once for each operation " +
		"of its item or entry, and the answer repeats an id for each operation it allows. Shorten the ids, or split the request."
	type item struct{ id, operations string }
	cases := []struct {
		name  string
		items []item
		want  string
	}{
		{"two operations of one id at the limit", []item{{half, `"READ","WRITE"`}}, ""},
		{"one byte over in two operations", []item{{half + "x", `"READ","WRITE"`}}, tooManyBytes},
		{"one byte over with a second item", []item{{half, `"READ","WRITE"`}, {"y", `"READ"`}}, tooManyBytes},
		{"a null operation at the limit", []item{{half, `"READ",null`}}, "bad request"},
		{"one byte over with a null operation", []item{{half + "x", `"READ",null`}}, tooManyBytes},
		{"one byte over in null operations alone", []item{{half + "x", `null,null`}}, tooManyBytes},
		{"one byte over in the null operation of a second item", []item{{half, `"READ","WRITE"`}, {"y", `null`}}, tooManyBytes},
		{"one byte over in two items of one id", []item{{half + "x", `"READ"`}, {half + "x", `null`}},
			"Duplicate resource id in bulk request: resource ids must be unique"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var v1, v2 []string
			for _, it := range tc.items {
				v1 = append(v1, `{"type":"ORDER","id":"`+it.id+`","operations":[`+it.operations+`]}`)
				v2 = append(v2, `{"id":"`+it.id+`","operations":[`+it.operations+`]}`)
			}
			if _, _, err := CheckResourceBulkOperations([]byte("[" + strings.Join(v1, ",") + "]")); message(err) != tc.want {
				t.Errorf("v1 error = %q, want %q", message(err), tc.want)
			}
			body := `{"type":"ORDER","entries":[` + strings.Join(v2, ",") + `]}`
			if _, _, err := CheckResourceBulkOperationsV2([]byte(body)); message(err) != tc.want {
				t.Errorf("v2 error = %q, want %q", message(err), tc.want)
			}
		})
	}
}
