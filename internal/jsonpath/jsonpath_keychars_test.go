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

package jsonpath

import "testing"

// A slash and a comma are characters of a key written after a dot, at its
// start, inside it, and after a deep scan, as Jayway 2.9.0 reads them: $.x/y
// is the member "x/y", not x followed by something else.
func TestSelect_ASlashAndACommaArePartOfADotKey(t *testing.T) {
	checkSelect(t, []selectCase{
		{"a slash inside a key", `{"x/y": 1, "x": {"y": 2}}`, `.x/y`, KindOne, `1`},
		{"a comma inside a key", `{"true,false": "n", "true": 1}`, `.true,false`, KindOne, `"n"`},
		{"a slash in a key below another", `{"m": {"x/y": 3}}`, `.m.x/y`, KindOne, `3`},
		{"a comma between words", `{"a,b": 1, "a": 2, "b": 3}`, `.a,b`, KindOne, `1`},
		{"a comma after a deep scan", `{"a": {"b,c": 1}}`, `..b,c`, KindMany, `[1]`},
		{"a slash at the end of a key", `{"a/": 1}`, `.a/`, KindOne, `1`},
		{"a comma at the start of a key", `{",a": 1}`, `.,a`, KindOne, `1`},
		{"a slash at the start of a key", `{"/a": 1}`, `./a`, KindOne, `1`},
	})
}
