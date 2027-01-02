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
	"slices"
	"strconv"
	"strings"

	"authz-agent/internal/jsonvalue"
)

// exactOf returns the shape of v that equals only the shape of a value of the
// same shape: a list in order, an object by its member names with case in
// name order, a number as # and its value, a string as s and its text with
// case, a boolean as b: and its text, and null as null. The length of a text or
// a name in bytes and a colon come before it, so the shape needs no escapes and
// stays about as long as v. It has no spelling. A list or an object is written
// so (ADR-0083 R6).
func exactOf(v jsonvalue.Value, num numberValue) string {
	var b strings.Builder
	writeExact(&b, v, num)
	return b.String()
}

func writeExact(b *strings.Builder, v jsonvalue.Value, num numberValue) {
	switch x := v.(type) {
	case []jsonvalue.Value:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeExact(b, e, num)
		}
		b.WriteByte(']')
	case *jsonvalue.Object:
		b.WriteByte('{')
		for i, k := range slices.Sorted(slices.Values(x.Keys())) {
			if i > 0 {
				b.WriteByte(',')
			}
			writeSized(b, k)
			e, _ := x.Get(k)
			writeExact(b, e, num)
		}
		b.WriteByte('}')
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString("b:" + strconv.FormatBool(x))
	case jsonvalue.Number:
		b.WriteString("#" + num(x))
	case string:
		b.WriteByte('s')
		writeSized(b, x)
	default:
		panic(fmt.Sprintf("regogen: %T is not a Value", x))
	}
}

// writeSized writes s after its length in bytes and a colon.
func writeSized(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
}

func asList(v jsonvalue.Value) []jsonvalue.Value {
	if l, ok := v.([]jsonvalue.Value); ok {
		return l
	}
	return []jsonvalue.Value{v}
}
