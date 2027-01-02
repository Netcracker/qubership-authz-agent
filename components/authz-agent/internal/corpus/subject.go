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

// Package corpus reads the specification's corpus bundles: the lines of a
// bundle file, and each recorded request as the service reads the HTTP request
// it stands for.
package corpus

import (
	"encoding/json"
	"errors"
	"fmt"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/token/verify"
)

// Subject is the [snapshot.Subject] of a recorded request in tenant, built
// by [snapshot.NewSubject] from the headers the request recorded and from
// claims, the verified claims of its subject. claims is the JSON text of an
// object, nil for none. The token counts as one of a Keycloak: the corpus
// records no Kubernetes token.
//
// anonymous is whether the specification decided the request as
// anonymous. Subject returns an error where the service would decide on
// another subject than the specification did: a request recorded without a
// token header, which the service answers with 401, or one whose anonymity the
// service reads the other way. The service reads a request as anonymous when
// its token is M2M and the header Authorization-Type is anonymous, in lower
// case.
func Subject(tenant string, headers map[string]string, claims *string, anonymous bool) (snapshot.Subject, error) {
	h := make(map[string][]string, len(headers))
	for k, v := range headers {
		h[k] = []string{v}
	}
	if legacy.Header(h, "Authorization") == "" && legacy.IncomingToken(h) == "" {
		return snapshot.Subject{}, errors.New("the request is recorded without Authorization and Incoming-Token, " +
			"and the service answers it with 401")
	}
	payload := json.RawMessage(`{}`)
	if claims != nil {
		payload = json.RawMessage(*claims)
	}
	m2m := verify.NamesM2M(payload)
	sub, err := snapshot.NewSubject(tenant, h, snapshot.SubjectToken{Payload: payload, M2M: m2m,
		Anonymous: m2m && legacy.Header(h, "Authorization-Type") == "anonymous"})
	if err != nil {
		return sub, fmt.Errorf("claims: %w", err)
	}
	if sub.Anonymous != anonymous {
		return sub, fmt.Errorf("the service reads the request as anonymous=%v, the specification recorded anonymous=%v",
			sub.Anonymous, anonymous)
	}
	return sub, nil
}
