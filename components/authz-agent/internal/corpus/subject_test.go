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

package corpus

import (
	"maps"
	"testing"

	"authz-agent/internal/jsonvalue"
)

func TestSubject_ARecordedRequestIsProjectedAsTheServerProjectsIt(t *testing.T) {
	headers := map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "eyJ.user.jwt", "X-Corr": "c"}
	claims := `{"sub": "u1", "n": 12345678901234567890}`
	sub, err := Subject("a", headers, &claims, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"x-corr": "c"}; !maps.Equal(sub.Headers, want) {
		t.Errorf("Headers = %v, want %v", sub.Headers, want)
	}
	if sub.IncomingToken != "eyJ.user.jwt" {
		t.Errorf("IncomingToken = %q, want eyJ.user.jwt", sub.IncomingToken)
	}
	if n, _ := sub.Claims.Get("n"); n != jsonvalue.Number("12345678901234567890") {
		t.Errorf("claim n = %#v, want jsonvalue.Number(\"12345678901234567890\")", n)
	}
}

func TestSubject_TheRecordedAnonymityMustMatchTheRequest(t *testing.T) {
	const user, service = `{"sub": "u1"}`, `{"realm_access": {"roles": ["ROLE_M2M"]}}`
	withType := func(typ string) map[string]string {
		return map[string]string{"Authorization": "Bearer a", "Authorization-Type": typ}
	}
	for _, tc := range []struct {
		name, claims string
		headers      map[string]string
		anonymous    bool // of the service
	}{
		{"an M2M token", service, map[string]string{"Authorization": "Bearer a"}, false},
		{"an M2M token with Authorization-Type anonymous", service, withType("anonymous"), true},
		{"an M2M token with Authorization-Type Anonymous", service, withType("Anonymous"), false},
		{"a user with Authorization-Type anonymous", user, withType("anonymous"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, recorded := range []bool{false, true} {
				sub, err := Subject("a", tc.headers, &tc.claims, recorded)
				if (err == nil) != (recorded == tc.anonymous) || sub.Anonymous != tc.anonymous {
					t.Errorf("Subject(recorded anonymous=%v) = anonymous %v, error %v; the service reads anonymous=%v",
						recorded, sub.Anonymous, err, tc.anonymous)
				}
				if want := tc.claims == service; sub.M2M != want {
					t.Errorf("Subject(claims %s).M2M = %t, want %t", tc.claims, sub.M2M, want)
				}
			}
		})
	}
}

func TestSubject_RefusesARequestRecordedWithoutAToken(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		if _, err := Subject("a", map[string]string{"X-Corr": "c"}, nil, anonymous); err == nil {
			t.Errorf("Subject(no token, recorded anonymous=%v) = no error, want one: the service answers it with 401",
				anonymous)
		}
	}
}
