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

package server

import (
	"context"
	"encoding/json"
	"testing"

	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

// tokenClaims holds the claims of each token of a test, a JSON object, by the
// name that the test sends in place of the token. They are added to the claims
// of [tokentest.Issuer.Claims], and replace one of the same name.
type tokenClaims map[string]string

// parityTokens are the tokens of a test that is not about tokens: m2m is a
// service that may ask about every tenant, u1 a user without a tenant, of-b a
// user of the tenant b, and the others are refused.
var parityTokens = tokenClaims{
	"m2m":              `{"sub": "m2m", "level": "m2m"}`,
	"u1":               `{"sub": "u1"}`,
	"of-b":             `{"sub": "u1", "tenant-id": "b"}`,
	"expired":          `{"sub": "u1", "iat": 1, "exp": 2}`,
	"odd-roles":        `{"sub": "u1", "realm_access": {"roles": false}}`,
	"odd-realm-access": `{"sub": "u1", "realm_access": "admin"}`,
}

// subjectToken is the tokens of a test of the subject whose claims are claims:
// the subject is u1, and m2m calls for it.
func subjectToken(claims string) tokenClaims {
	return tokenClaims{"m2m": parityTokens["m2m"], "u1": claims}
}

// namedTokens is a [tokenVerifier] that takes the name of a token for the token
// itself: it verifies the token that the issuer signed under that name.
type namedTokens struct {
	*verify.Verifier
	signed map[string]string
}

func (n namedTokens) Verify(ctx context.Context, name string) (*verify.Token, error) {
	return n.Verifier.Verify(ctx, n.signed[name])
}

// sign signs the tokens of claims with a new issuer.
func (claims tokenClaims) sign(t *testing.T) namedTokens {
	t.Helper()
	issuer := tokentest.NewIssuer()
	t.Cleanup(issuer.Close)
	n := namedTokens{verifierOn(t, issuer), map[string]string{}}
	for name, more := range claims {
		n.signed[name] = issuer.Sign(claimsWith(t, issuer, more))
	}
	return n
}

// verifierOn returns a verifier that loaded the key of issuer.
func verifierOn(t testing.TB, issuer *tokentest.Issuer) *verify.Verifier {
	t.Helper()
	set, err := keys.New(issuer.Config(), keys.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return verify.New(set, verify.Options{})
}

// claimsWith returns the claims of a token of issuer that holds more, a JSON
// object, over the claims every token has. The payload of the token holds each
// value of more as it is written there, escapes included.
func claimsWith(t *testing.T, issuer *tokentest.Issuer, more string) map[string]any {
	t.Helper()
	extra := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(more), &extra); err != nil {
		t.Fatal(err)
	}
	claims := issuer.Claims()
	for name, value := range extra {
		claims[name] = value
	}
	return claims
}
