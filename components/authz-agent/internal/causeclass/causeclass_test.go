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

package causeclass

import (
	"errors"
	"fmt"
	"testing"
)

// An error with no class of its own, such as the text net/http builds for a
// malformed answer, is named by its text without its quoted parts and its
// digits.
func TestOf_NamesAnUnclassifiedCauseByItsTextWithoutTheVaryingParts(t *testing.T) {
	get := func(text string) error { return fmt.Errorf("Get \"http://pap:8080/x\": %w", errors.New(text)) }
	for _, tc := range []struct {
		name string
		a, b error
		same bool
	}{
		{"two malformed answers with other first bytes",
			get(`net/http: HTTP/1.x transport connection broken: malformed HTTP response "garbage"`),
			get(`net/http: HTTP/1.x transport connection broken: malformed HTTP response "rub\"bish"`), true},
		{"a reset stream with two stream IDs", get("stream error: stream ID 3; INTERNAL_ERROR"),
			get("stream error: stream ID 5; INTERNAL_ERROR"), true},
		{"a malformed answer and a broken chunk",
			get(`net/http: HTTP/1.x transport connection broken: malformed HTTP response "garbage"`),
			get("malformed chunked encoding"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := Of(tc.a), Of(tc.b)
			if (a == b) != tc.same {
				t.Errorf("Of = %q and %q, want them equal: %t", a, b, tc.same)
			}
		})
	}
}
