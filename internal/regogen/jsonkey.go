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
	"slices"
	"strconv"
	"strings"

	"authz-agent/internal/jsonvalue"
)

// typedKey returns a text that two JSON values share exactly when they have
// the same JSON type and text: a number, at any depth, by the text the
// document writes, so 5 and 5.0 are two values; a boolean as itself; and a
// list or an object member by member, an object's members in any order.
func typedKey(v jsonvalue.Value) string {
	var b strings.Builder
	writeKey(&b, v)
	return b.String()
}

// writeKey writes the key of v that [typedKey] returns. The form of each type
// starts with its own byte, and a string is quoted, so the keys of two values
// differ wherever their forms differ.
func writeKey(b *strings.Builder, v jsonvalue.Value) {
	switch x := v.(type) {
	case nil:
		b.WriteByte('z')
	case string:
		b.WriteString(strconv.Quote(x))
	case []jsonvalue.Value:
		b.WriteByte('[')
		for _, e := range x {
			writeKey(b, e)
			b.WriteByte(',')
		}
		b.WriteByte(']')
	case *jsonvalue.Object:
		b.WriteByte('{')
		for _, k := range slices.Sorted(slices.Values(x.Keys())) {
			m, _ := x.Get(k)
			b.WriteString(strconv.Quote(k))
			b.WriteByte(':')
			writeKey(b, m)
			b.WriteByte(',')
		}
		b.WriteByte('}')
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case jsonvalue.Number:
		b.WriteByte('m')
		b.WriteString(string(x))
	}
}
