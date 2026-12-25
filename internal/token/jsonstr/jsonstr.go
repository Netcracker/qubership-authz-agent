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

// Package jsonstr provides strict JSON string decoding for raw JWT claims
// without silently coercing invalid UTF-8 bytes or unpaired UTF-16 surrogates
// to U+FFFD.
package jsonstr

import (
	"bytes"
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

// DecodeStrict decodes raw as a JSON string while rejecting invalid UTF-8
// bytes and unpaired UTF-16 surrogate escapes that [encoding/json] would
// otherwise coerce to U+FFFD. A genuine \uFFFD escape, literal UTF-8 U+FFFD,
// and valid UTF-16 surrogate pairs are accepted.
func DecodeStrict(raw json.RawMessage) (string, bool) {
	trimmed := bytes.Trim(raw, " \t\r\n")
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return "", false
	}
	if !utf8.Valid(trimmed) {
		return "", false
	}
	if !hasValidSurrogatePairs(trimmed[1 : len(trimmed)-1]) {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// hasValidSurrogatePairs checks that every \uXXXX escape inside a JSON string
// body either falls outside the UTF-16 surrogate range or forms a valid
// high-surrogate/low-surrogate pair.
func hasValidSurrogatePairs(body []byte) bool {
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		i++
		if i >= len(body) {
			return false
		}
		if body[i] != 'u' {
			continue
		}
		if i+4 >= len(body) {
			return false
		}
		code, err := strconv.ParseUint(string(body[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		switch {
		case code >= 0xDC00 && code <= 0xDFFF:
			return false
		case code >= 0xD800 && code <= 0xDBFF:
			if i+6 >= len(body) || body[i+1] != '\\' || body[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(body[i+3:i+7]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return false
			}
			i += 6
		}
	}
	return true
}
