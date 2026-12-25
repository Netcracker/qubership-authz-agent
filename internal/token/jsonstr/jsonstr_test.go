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

package jsonstr

import (
	"encoding/json"
	"testing"
)

func TestDecodeStrict(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"empty string", []byte(`""`), ""},
		{"plain ascii with outer json whitespace", []byte(" \t\r\n\"hello\"\n "), "hello"},
		{"escaped U+FFFD", []byte(`"a\uFFFDb"`), "a\uFFFDb"},
		{"escaped U+FFFD at end of string", []byte(`"\uFFFD"`), "\uFFFD"},
		{"literal UTF-8 U+FFFD", append(append([]byte(`"a`), []byte("\xef\xbf\xbd")...), []byte(`b"`)...), "a\uFFFDb"},
		{"valid surrogate pair", []byte(`"a\uD83D\uDE00b"`), "a\U0001F600b"},
		{"valid surrogate pair at end of string", []byte(`"\uD83D\uDE00"`), "\U0001F600"},
		{"min surrogate pair boundary U+10000", []byte(`"\uD800\uDC00"`), "\U00010000"},
		{"max surrogate pair boundary at end of string", []byte(`"\uDBFF\uDFFF"`), "\U0010FFFF"},
		{"below surrogate range boundary U+D7FF", []byte(`"\uD7FF"`), "\uD7FF"},
		{"above surrogate range boundary U+E000", []byte(`"\uE000"`), "\uE000"},
		{"lowercase valid surrogate pair", []byte(`"a\ud83d\ude00b"`), "a\U0001F600b"},
		{"escaped backslash before uD800", []byte(`"a\\uD800b"`), `a\uD800b`},
		{"standard escapes", []byte(`"a\n\t\"\\b"`), "a\n\t\"\\b"},
	}
	for _, tc := range validCases {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := DecodeStrict(json.RawMessage(tc.raw))
			if !ok || got != tc.want {
				t.Errorf("DecodeStrict(%q) = (%q, %v), want (%q, true)", tc.raw, got, ok, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name string
		raw  []byte
	}{
		{"empty slice", nil},
		{"null", []byte(`null`)},
		{"number", []byte(`42`)},
		{"boolean", []byte(`true`)},
		{"array", []byte(`["a"]`)},
		{"object", []byte(`{"a":"b"}`)},
		{"single quote byte", []byte(`"`)},
		{"trailing garbage", []byte(`"a""b"`)},
		{"invalid raw UTF-8 byte", []byte{'"', 'a', 0xff, 'b', '"'}},
		{"lone high surrogate", []byte(`"a\uD800b"`)},
		{"non-u escape before lone high surrogate", []byte(`"\n\uD800"`)},
		{"lone high surrogate at end of string", []byte(`"\uD800"`)},
		{"max high surrogate alone at end of string", []byte(`"\uDBFF"`)},
		{"lowercase lone high surrogate", []byte(`"a\ud800b"`)},
		{"lone low surrogate", []byte(`"a\uDC00b"`)},
		{"max low surrogate alone at end of string", []byte(`"\uDFFF"`)},
		{"reversed surrogate pair", []byte(`"a\uDC00\uD800b"`)},
		{"two high surrogates", []byte(`"a\uD800\uD801b"`)},
		{"high surrogate followed by non-u escape", []byte(`"a\uD800\nb"`)},
		{"high surrogate followed by long non-u escape", []byte(`"\uD800\n1234"`)},
		{"high surrogate followed by plain text without backslash", []byte(`"\uD800ab1234"`)},
		{"high surrogate followed by truncated low surrogate", []byte(`"\uD800\uDC0"`)},
		{"high surrogate followed by non-hex low surrogate", []byte(`"\uD800\uDC0g"`)},
		{"high surrogate followed by code point above DFFF", []byte(`"\uD800\uE000"`)},
		{"truncated unicode escape 2 hex digits", []byte(`"a\u12"`)},
		{"truncated unicode escape 3 hex digits at end", []byte(`"\u123"`)},
		{"non-hex unicode escape", []byte(`"a\u123g"`)},
		{"trailing backslash before closing quote", []byte(`"a\"`)},
		{"trailing backslash", []byte(`"a\`)},
	}
	for _, tc := range invalidCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := DecodeStrict(json.RawMessage(tc.raw))
			if ok || got != "" {
				t.Errorf("DecodeStrict(%q) = (%q, %v), want (\"\", false)", tc.raw, got, ok)
			}
		})
	}
}
