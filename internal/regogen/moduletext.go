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
	"encoding/json"
	"strings"

	"authz-agent/internal/jsonvalue"
)

// The functions of this file write every text of a policy that a module
// holds: lit and litJSON the literals, and commentLine the comments. The
// scanner of OPA refuses a whole module for a NUL, a byte of invalid UTF-8, or
// a byte-order mark (U+FEFF) anywhere in it, in a string or a comment too.
// The JSON encoders leave only the byte-order mark as it is.

// escapeMark writes each byte-order mark of s, a JSON text or a comment, as
// the escape \ufeff, which a Rego string reads back as the character.
func escapeMark(s string) string { return strings.ReplaceAll(s, "\ufeff", `\ufeff`) }

// lit is the Rego literal of the string s.
func lit(s string) string {
	b, _ := json.Marshal(s)
	return escapeMark(string(b))
}

// litJSON is the Rego literal of v.
func litJSON(v jsonvalue.Value) string { return escapeMark(jsonvalue.Encode(v)) }

// commentLine makes s fit on one comment line.
func commentLine(s string) string {
	return escapeMark(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s))
}
