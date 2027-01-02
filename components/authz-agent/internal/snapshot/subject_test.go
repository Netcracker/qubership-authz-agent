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

package snapshot

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"

	"authz-agent/internal/jsonvalue"
)

func TestNewSubject_ThePIPsGetNoTokenOfTheCaller(t *testing.T) {
	headers := map[string][]string{"Authorization": {"Bearer m2m"}, "Incoming-Token": {"eyJ.user.jwt"},
		"X-Request-Id": {"abc"}, "X-Corr": {"c0", "c1"}, "Host": {"agent"}}
	sub, err := NewSubject("a", headers, SubjectToken{Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"x-corr": "c1", "host": "agent"}; !maps.Equal(sub.Headers, want) {
		t.Errorf("Headers = %v, want %v", sub.Headers, want)
	}
	if sub.IncomingToken != "eyJ.user.jwt" {
		t.Errorf("IncomingToken = %q, want eyJ.user.jwt", sub.IncomingToken)
	}
	if sub.RequestID != "abc" {
		t.Errorf("RequestID = %q, want abc", sub.RequestID)
	}
}

func TestNewSubject_TheClaimsAreThePayloadObject(t *testing.T) {
	const payload = `{"sub": "u1", "n": 12345678901234567890}`
	sub, err := NewSubject("a", nil, SubjectToken{Payload: json.RawMessage(payload)})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := jsonvalue.Encode(sub.Claims), `{"sub":"u1","n":12345678901234567890}`; got != want {
		t.Errorf("NewSubject(payload %s).Claims = %s, want %s", payload, got, want)
	}
}

func TestNewSubject_RefusesAPayloadThatIsNotAnObject(t *testing.T) {
	for _, payload := range []string{``, `"u1"`, `null`, `{"sub": "u1"`} {
		t.Run(payload, func(t *testing.T) {
			if sub, err := NewSubject("a", nil, SubjectToken{Payload: json.RawMessage(payload)}); err == nil {
				t.Errorf("NewSubject(payload %s) = %+v, want an error", payload, sub)
			}
		})
	}
}

func TestNewSubject_TheKindIsTheOneOfTheToken(t *testing.T) {
	type kind struct{ M2M, Kubernetes, Anonymous bool }
	// headers and claims that would name another kind
	headers := map[string][]string{"Authorization-Type": {"anonymous"}}
	payload := json.RawMessage(`{"realm_access": {"roles": ["ROLE_M2M"]}, "kubernetes.io": {}}`)
	for _, want := range []kind{{}, {M2M: true}, {Kubernetes: true}, {Anonymous: true}} {
		t.Run(fmt.Sprintf("%+v", want), func(t *testing.T) {
			sub, err := NewSubject("a", headers, SubjectToken{Payload: payload, M2M: want.M2M,
				Kubernetes: want.Kubernetes, Anonymous: want.Anonymous})
			if err != nil {
				t.Fatal(err)
			}
			if got := (kind{sub.M2M, sub.Kubernetes, sub.Anonymous}); got != want {
				t.Errorf("NewSubject(%+v) = %+v, want %+v", want, got, want)
			}
		})
	}
}
