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

package verify

import (
	"context"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"

	"authz-agent/internal/token/keys"
)

// The payload keeps the text of every number, 5.0 among them, and the order
// of every key, as the provider signed it.
func TestVerify_ReturnsAValidTokenAsSigned(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys(s))
	payload := `{"sub":"user-1","level":5.0,"realm_access":{"roles":["admin"],"b":1,"a":2},` +
		`"iss":"` + testIssuer + `","iat":1792065600,"exp":1792069200}`
	raw := s.signPayload(t, []byte(payload), nil)

	tok := mustVerify(t, v, raw)
	if got := string(tok.Payload()); got != payload {
		t.Errorf("Payload() = %s, want %s", got, payload)
	}
	if got := tok.ProviderID(); got != "realm" {
		t.Errorf("ProviderID() = %q, want %q", got, "realm")
	}
	if got := tok.KeyID(); got != "k1" {
		t.Errorf("KeyID() = %q, want %q", got, "k1")
	}
	if got := tok.Issuer(); got != testIssuer {
		t.Errorf("Issuer() = %q, want %q", got, testIssuer)
	}
	if got, want := tok.Expiry(), time.Unix(1792069200, 0); !got.Equal(want) {
		t.Errorf("Expiry() = %s, want %s", got, want)
	}
}

func TestToken_ProviderIDAndRealmAreReturnedSeparately(t *testing.T) {
	tests := []struct {
		name  string
		id    string
		realm string
	}{
		{"realm of identity-provider", keys.IdentityProviderID, "tenant-1"},
		{"single identity-provider", keys.IdentityProviderID, ""},
		{"kubernetes", keys.KubernetesID, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", providerOf(tt.id))
			s.key.Source.Realm = tt.realm
			tok := mustVerify(t, newAdmittingVerifier(newFakeKeys(s)), s.sign(t, claimsAt(start, map[string]any{"sub": serviceAccountSub})))
			if got := tok.ProviderID(); got != tt.id {
				t.Errorf("ProviderID() = %q, want %q", got, tt.id)
			}
			if got := tok.Realm(); got != tt.realm {
				t.Errorf("Realm() = %q, want %q", got, tt.realm)
			}
		})
	}
}

// The result reaches the code that builds a policy input, and a compact token is
// a credential that anyone who reads it can present.
func TestVerify_ReturnsAResultThatHoldsNoCompactToken(t *testing.T) {
	s := newSigner(t, "k1", providerOf(keys.IdentityProviderID))
	v, _ := newVerifier(newFakeKeys(s))
	raw := s.sign(t, claimsAt(start, nil))
	tok := mustVerify(t, v, raw)
	if at := pathOfText(reflect.ValueOf(tok), "Token", raw, map[uintptr]bool{}); at != "" {
		t.Errorf("Verify() result holds the compact token in %s", at)
	}
}

// pathOfText returns the path to the first string or byte slice inside v that
// contains text, and "" when there is none. The path starts with path, the name
// of v, and goes through fields (unexported ones too), elements, map keys and
// values, pointers, and interfaces. seen holds the pointers already followed.
func pathOfText(v reflect.Value, path, text string, seen map[uintptr]bool) string {
	switch v.Kind() {
	case reflect.String:
		return pathIfContains(v.String(), path, text)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return pathIfContains(string(v.Bytes()), path, text)
		}
		return pathOfElement(v, path, text, seen)
	case reflect.Array:
		return pathOfElement(v, path, text, seen)
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return ""
		}
		seen[v.Pointer()] = true
		return pathOfText(v.Elem(), path, text, seen)
	case reflect.Interface:
		if v.IsNil() {
			return ""
		}
		return pathOfText(v.Elem(), path, text, seen)
	case reflect.Map:
		return pathOfEntry(v, path, text, seen)
	case reflect.Struct:
		return pathOfField(v, path, text, seen)
	}
	return ""
}

// pathIfContains returns path when s contains text, and "" otherwise.
func pathIfContains(s, path, text string) string {
	if strings.Contains(s, text) {
		return path
	}
	return ""
}

// pathOfEntry returns the path to the first key or value of the map v that
// contains text, searched as in [pathOfText].
func pathOfEntry(v reflect.Value, path, text string, seen map[uintptr]bool) string {
	for it := v.MapRange(); it.Next(); {
		if at := pathOfText(it.Key(), path+" key", text, seen); at != "" {
			return at
		}
		if at := pathOfText(it.Value(), fmt.Sprintf("%s[%v]", path, it.Key()), text, seen); at != "" {
			return at
		}
	}
	return ""
}

// pathOfField returns the path to the first field of the struct v that
// contains text, searched as in [pathOfText].
func pathOfField(v reflect.Value, path, text string, seen map[uintptr]bool) string {
	for i := range v.NumField() {
		if at := pathOfText(v.Field(i), path+"."+v.Type().Field(i).Name, text, seen); at != "" {
			return at
		}
	}
	return ""
}

// pathOfElement returns the path to the first element of v that contains text.
// v is a slice or an array, and each element is searched as in [pathOfText].
func pathOfElement(v reflect.Value, path, text string, seen map[uintptr]bool) string {
	for i := range v.Len() {
		if at := pathOfText(v.Index(i), fmt.Sprintf("%s[%d]", path, i), text, seen); at != "" {
			return at
		}
	}
	return ""
}

func TestPathOfText_FindsTheTextInEachKindOfValue(t *testing.T) {
	type holder struct {
		s string
		b []byte
		p *string
		i any
		m map[string]string
		a []string
	}
	text := "secret"
	tests := []struct {
		name  string
		value holder
		want  string
	}{
		{"unexported string", holder{s: "a secret here"}, "h.s"},
		{"byte slice", holder{b: []byte("secret")}, "h.b"},
		{"pointer", holder{p: &text}, "h.p"},
		{"interface", holder{i: "secret"}, "h.i"},
		{"map key", holder{m: map[string]string{"secret": ""}}, "h.m key"},
		{"map value", holder{m: map[string]string{"k": "secret"}}, "h.m[k]"},
		{"slice element", holder{a: []string{"x", "secret"}}, "h.a[1]"},
		{"no value that contains it", holder{s: "secre", b: []byte("t"), m: map[string]string{"sec": "ret"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pathOfText(reflect.ValueOf(&tt.value), "h", text, map[uintptr]bool{}); got != tt.want {
				t.Errorf("pathOfText(%+v, %q) = %q, want %q", tt.value, text, got, tt.want)
			}
		})
	}
}

func TestToken_KubernetesHoldsOnlyForAKeyOfTheProviderKubernetes(t *testing.T) {
	tests := []struct {
		name  string
		id    string
		realm string
		want  bool
	}{
		{"kubernetes", keys.KubernetesID, "", true},
		{"single identity-provider", keys.IdentityProviderID, "", false},
		{"realm of identity-provider", keys.IdentityProviderID, "tenant-1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", providerOf(tt.id))
			s.key.Source.Realm = tt.realm
			tok := mustVerify(t, newAdmittingVerifier(newFakeKeys(s)), s.sign(t, claimsAt(start, map[string]any{"sub": serviceAccountSub})))
			if got := tok.Kubernetes(); got != tt.want {
				t.Errorf("Kubernetes() = %t, want %t", got, tt.want)
			}
		})
	}
}

// Verify computes the result of the M2M test once and returns it, as ADR-0091
// R54 states, so IsM2M decodes no claim.
func TestToken_IsM2MAllocatesNothing(t *testing.T) {
	s := newSignerFrom(t, "k1", keys.Source{Provider: providerOf(keys.IdentityProviderID), Realm: "r"})
	tok := mustVerify(t, newAdmittingVerifier(newFakeKeys(s)), s.sign(t, claimsAt(start, map[string]any{"level": "m2m", "realm_access": map[string]any{"roles": []string{"ROLE_M2M"}}})))
	if allocs := testing.AllocsPerRun(100, func() { _ = tok.IsM2M() }); allocs != 0 {
		t.Errorf("IsM2M() allocates %v times per call, want 0", allocs)
	}
}

func TestToken_IsM2MFollowsTheLevelTheRolesAndTheProvider(t *testing.T) {
	roles := func(values ...any) map[string]any {
		return map[string]any{"realm_access": map[string]any{"roles": values}}
	}
	realm := keys.Source{Provider: providerOf(keys.IdentityProviderID), Realm: "r"}
	single := keys.Source{Provider: providerOf(keys.IdentityProviderID)}
	kubernetes := keys.Source{Provider: providerOf(keys.KubernetesID)}
	tests := []struct {
		name   string
		source keys.Source
		fields map[string]any
		want   bool
	}{
		{"neither a level nor roles", realm, nil, false},
		{"level m2m", realm, map[string]any{"level": "m2m"}, true},
		{"level m2m in upper case", realm, map[string]any{"level": "M2M"}, true},
		{"level key-manager", realm, map[string]any{"level": "key-manager"}, true},
		{"level key-manager in mixed case", realm, map[string]any{"level": "Key-Manager"}, true},
		{"level of a user", realm, map[string]any{"level": "user"}, false},
		{"level external", realm, map[string]any{"level": "external"}, false},
		{"level with a trailing space", realm, map[string]any{"level": "m2m "}, false},
		{"empty level", realm, map[string]any{"level": ""}, false},
		{"level that is a number", realm, map[string]any{"level": 2}, false},
		{"level that is an array", realm, map[string]any{"level": []string{"m2m"}}, false},
		{"the role among others", realm, roles("offline_access", "ROLE_M2M"), true},
		{"the role beside a value that is not a string", realm, roles(1, "ROLE_M2M"), true},
		{"the role in lower case", realm, roles("role_m2m"), false},
		{"a longer role that starts with it", realm, roles("ROLE_M2M_ADMIN"), false},
		{"the role beside the level of a user", realm, map[string]any{"level": "user", "realm_access": map[string]any{"roles": []string{"ROLE_M2M"}}}, true},
		{"the role beside a level that is a number", realm, map[string]any{"level": 2, "realm_access": map[string]any{"roles": []string{"ROLE_M2M"}}}, true},
		{"level m2m beside other roles", realm, map[string]any{"level": "m2m", "realm_access": map[string]any{"roles": []string{"offline_access"}}}, true},
		{"level m2m beside the role", realm, map[string]any{"level": "m2m", "realm_access": map[string]any{"roles": []string{"ROLE_M2M"}}}, true},
		{"no roles in the array", realm, roles([]any{}...), false},
		{"roles that are null", realm, roles(), false},
		{"realm_access that is null", realm, map[string]any{"realm_access": nil}, false},
		{"the role at the top level", realm, map[string]any{"roles": []string{"ROLE_M2M"}}, false},
		{"service account sub on a realm token", realm, map[string]any{"sub": serviceAccountSub}, false},
		{"single identity-provider token with level m2m", single, map[string]any{"level": "m2m"}, true},
		{"single identity-provider token with the role", single, roles("ROLE_M2M"), true},
		{"single identity-provider token with neither", single, nil, false},
		{"single identity-provider token with a service account sub", single, map[string]any{"sub": serviceAccountSub}, false},
		{"Kubernetes token", kubernetes, map[string]any{"sub": serviceAccountSub}, true},
		{"Kubernetes token with the level of a user", kubernetes, map[string]any{"sub": serviceAccountSub, "level": "user"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSignerFrom(t, "k1", tt.source)
			v := newAdmittingVerifier(newFakeKeys(s))
			tok := mustVerify(t, v, s.sign(t, claimsAt(start, tt.fields)))
			if got := tok.IsM2M(); got != tt.want {
				t.Errorf("IsM2M() = %t, want %t", got, tt.want)
			}
			// The payload does not tell a Kubernetes token from another one.
			want := tt.want && tt.source.Provider.ID != keys.KubernetesID
			if got := NamesM2M(tok.Payload()); got != want {
				t.Errorf("NamesM2M(%s) = %t, want %t", tok.Payload(), got, want)
			}
		})
	}
}

func TestNamesM2M_IsFalseForAPayloadThatIsNotOneObject(t *testing.T) {
	for _, payload := range []string{``, `null`, `"m2m"`, `["ROLE_M2M"]`, `{"level": "m2m"`, `{"level": "m2m"} {}`} {
		if NamesM2M([]byte(payload)) {
			t.Errorf("NamesM2M(%q) = true, want false", payload)
		}
	}
}

func TestToken_KindFollowsTheIDOfTheProvider(t *testing.T) {
	atAPIServer := providerOf(keys.IdentityProviderID)
	atAPIServer.JWKSURI = "https://kubernetes.default.svc/openid/v1/jwks"
	tests := []struct {
		name   string
		source keys.Source
		want   Kind
	}{
		{"key of a realm of identity-provider", keys.Source{Provider: providerOf(keys.IdentityProviderID), Realm: "r"}, KindIdentityProvider},
		{"key of the single identity-provider", keys.Source{Provider: providerOf(keys.IdentityProviderID)}, KindIdentityProvider},
		{"key of an identity-provider whose jwksUri is at the API server", keys.Source{Provider: atAPIServer}, KindIdentityProvider},
		{"key of kubernetes", keys.Source{Provider: providerOf(keys.KubernetesID)}, KindKubernetes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSignerFrom(t, "k1", tt.source)
			v := newAdmittingVerifier(newFakeKeys(s))
			tok := mustVerify(t, v, s.sign(t, claimsAt(start, map[string]any{"sub": serviceAccountSub})))
			if got := tok.Kind(); got != tt.want {
				t.Errorf("Kind() = %q, want %q", got, tt.want)
			}
		})
	}
}

// verifyPayload verifies a token of testIssuer whose payload is the members of
// the JSON object members plus an iat and an exp, signed by a key of a
// provider that skips the aud check, at start.
func verifyPayload(t *testing.T, members string) *Token {
	t.Helper()
	s := newSigner(t, "k1", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys(s))
	payload := `{` + members + `"iss":"` + testIssuer + `","iat":1792065600,"exp":1792069200}`
	return mustVerify(t, v, s.signPayload(t, []byte(payload), nil))
}

// The claims are returned as the payload carries them, whatever their type:
// scope is a number here, level keeps the text 5.0, and tenant-id is null.
func TestToken_StandardHoldsEachClaimAsThePayloadCarriesIt(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		want    Standard
	}{
		{
			"every claim present",
			`"sub":"user-1","preferred_username":"alice","realm_access":{"roles":["admin", "viewer"]},` +
				`"scope":5,"level":5.0,"tenant-id":null,`,
			Standard{
				Subject:           json.RawMessage(`"user-1"`),
				PreferredUsername: json.RawMessage(`"alice"`),
				Roles:             json.RawMessage(`["admin", "viewer"]`),
				Scope:             json.RawMessage(`5`),
				Level:             json.RawMessage(`5.0`),
				TenantID:          json.RawMessage(`null`),
			},
		},
		{
			"roles that is null",
			`"realm_access":{"roles":null},`,
			Standard{Roles: json.RawMessage(`null`)},
		},
		{"no claim present", ``, Standard{}},
		{"realm_access that is null", `"realm_access":null,`, Standard{}},
		{"realm_access without roles", `"realm_access":{"role":"admin"},`, Standard{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := verifyPayload(t, tt.payload).Standard(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Standard() = %s, want %s", fields(got), fields(tt.want))
			}
		})
	}
}

// fields formats s with the name of every field, so that a nil field shows
// as a name with nothing after it.
func fields(s Standard) string {
	return fmt.Sprintf("{Subject: %s, PreferredUsername: %s, Roles: %s, Scope: %s, Level: %s, TenantID: %s}",
		s.Subject, s.PreferredUsername, s.Roles, s.Scope, s.Level, s.TenantID)
}

func TestToken_ClaimHoldsATopLevelClaimAsThePayloadCarriesIt(t *testing.T) {
	tok := verifyPayload(t, `"kubernetes.io":{"namespace":"ns","b":1,"a":2},`)
	tests := []struct {
		name   string
		claim  string
		want   json.RawMessage
		wantOK bool
	}{
		{"claim that is an object", "kubernetes.io", json.RawMessage(`{"namespace":"ns","b":1,"a":2}`), true},
		{"member of a claim", "namespace", nil, false},
		{"claim the payload lacks", "sub", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := tok.Claim(tt.claim)
			if !reflect.DeepEqual(got, tt.want) || ok != tt.wantOK {
				t.Errorf("Claim(%q) = %s, %t; want %s, %t", tt.claim, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

// The iss selects the keys, so a token without a string iss has none to be
// checked against. The trusted iss is the control.
func TestVerify_RefusesATokenWhoseIssNamesNoTrustedIssuer(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	tests := []struct {
		name string
		iss  any
		want Code
	}{
		{"trusted iss", testIssuer, ""},
		{"iss of another issuer", "https://other.example/oidc", CodeIssuerUnknown},
		{"iss that is a number", 5, CodeIssuerUnknown},
		{"iss that is null", json.RawMessage("null"), CodeIssuerUnknown},
		{"no iss", nil, CodeIssuerUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"iss": tt.iss})))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

// The iss of 201 bytes loses its last byte, which differs from the bytes before
// it.
func TestVerify_NamesTheIssThatMatchesNoTrustedProvider(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	head := "https://other.example/" + strings.Repeat("a", 178)
	tests := []struct {
		name   string
		iss    any
		detail string
	}{
		{"iss of 200 bytes", head, `iss "` + head + `" matches no trusted provider`},
		{"iss of 201 bytes", head + "b", `iss "` + head + `"... matches no trusted provider`},
		{"empty iss", "", `iss "" matches no trusted provider`},
		{"iss with a line feed", "https://other.example/\n", `iss "https://other.example/\n" matches no trusted provider`},
		{"no iss", nil, "token has no iss that is a string, so it matches no trusted provider"},
		{"iss that is null", json.RawMessage("null"), "token has no iss that is a string, so it matches no trusted provider"},
		{"iss that is a number", 5, "token has no iss that is a string, so it matches no trusted provider"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"iss": tt.iss})))
			var refused *Error
			if !errors.As(err, &refused) || refused.Code != CodeIssuerUnknown {
				t.Fatalf("Verify() with iss %v error = %v, want code %s", tt.iss, err, CodeIssuerUnknown)
			}
			if refused.Detail != tt.detail {
				t.Errorf("Verify() with iss %v detail = %q, want %q", tt.iss, refused.Detail, tt.detail)
			}
		})
	}
}

// Each row overwrites what one method returned and reads it again: the
// cache shares one Token between callers, so a change one caller makes must
// not reach the next.
func TestToken_ReturnsCopiesThatACallerCannotChange(t *testing.T) {
	tok := verifyPayload(t, `"sub":"user-1","preferred_username":"alice","realm_access":{"roles":["admin"]},`+
		`"scope":"openid","level":"high","tenant-id":"t1",`)
	tests := []struct {
		name string
		read func() []byte
	}{
		{"Payload", func() []byte { return tok.Payload() }},
		{"Claim", func() []byte { raw, _ := tok.Claim("sub"); return raw }},
		{"Standard().Subject", func() []byte { return tok.Standard().Subject }},
		{"Standard().PreferredUsername", func() []byte { return tok.Standard().PreferredUsername }},
		{"Standard().Roles", func() []byte { return tok.Standard().Roles }},
		{"Standard().Scope", func() []byte { return tok.Standard().Scope }},
		{"Standard().Level", func() []byte { return tok.Standard().Level }},
		{"Standard().TenantID", func() []byte { return tok.Standard().TenantID }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first := tt.read()
			want := string(first)
			for i := range first {
				first[i] = 'x'
			}
			if got := string(tt.read()); got != want {
				t.Errorf("%s after the caller overwrote the first result = %s, want %s", tt.name, got, want)
			}
		})
	}
}

func TestVerify_AcceptsEveryKeyType(t *testing.T) {
	realm := providerOf("realm")
	tests := []struct {
		name   string
		signer *signer
	}{
		{"EC key with ES256", newSigner(t, "k", realm)},
		{"RSA key with RS256", newRSASigner(t, jwa.RS256(), "k", realm)},
		{"RSA key with PS256", newRSASigner(t, jwa.PS256(), "k", realm)},
		{"OKP key with EdDSA", newEdSigner(t, "k", realm)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(tt.signer))
			if _, err := v.Verify(t.Context(), tt.signer.sign(t, claimsAt(start, nil))); err != nil {
				t.Errorf("Verify() error = %v, want none", err)
			}
		})
	}
}

func TestVerify_RefusesAMalformedToken(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	header := segment(t, map[string]any{"alg": "ES256", "kid": "k1"})
	tests := []struct {
		name string
		raw  string
	}{
		{"empty token", ""},
		{"two parts", header + "." + segment(t, claimsAt(start, nil))},
		{"five parts, as an encrypted token has", header + ".a.b.c.d"},
		{"header that is not base64url", "%%%." + segment(t, claimsAt(start, nil)) + ".c2ln"},
		{"header that is not JSON", "bm90IGpzb24." + segment(t, claimsAt(start, nil)) + ".c2ln"},
		{"header that is null", "bnVsbA." + segment(t, claimsAt(start, nil)) + ".c2ln"},
		{"header that is a JSON array", "W10." + segment(t, claimsAt(start, nil)) + ".c2ln"},
		{"kid that is not a string", unsigned(t, map[string]any{"alg": "ES256", "kid": 5}, claimsAt(start, nil))},
		{"payload that is not base64url", header + ".%%%.c2ln"},
		{"signature that is not base64url", header + "." + segment(t, claimsAt(start, nil)) + ".%%%"},
		{"alg that is not a string", unsigned(t, map[string]any{"alg": 256, "kid": "k1"}, claimsAt(start, nil))},
		{"payload that is a JSON array", s.signPayload(t, []byte(`[1, 2]`), nil)},
		{"payload that is null", s.signPayload(t, []byte(`null`), nil)},
		{"payload with data after the object", s.signPayload(t, []byte(`{"exp": 1792069200} {}`), nil)},
		{"exp that is a string", s.sign(t, claimsAt(start, map[string]any{"exp": "tomorrow"}))},
		{"exp of 2^53 seconds", s.sign(t, claimsAt(start, map[string]any{"exp": int64(1) << 53}))},
		{"exp of 1e300 seconds", s.sign(t, claimsAt(start, map[string]any{"exp": 1e300}))},
		{"nbf that is a string", s.sign(t, claimsAt(start, map[string]any{"nbf": "now"}))},
		{"iat that is a string", s.sign(t, claimsAt(start, map[string]any{"iat": "now"}))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), tt.raw)
			if codeOf(err) != CodeFormatInvalid {
				t.Errorf("Verify() error = %v, want code %s", err, CodeFormatInvalid)
			}
		})
	}
}

func TestVerify_RefusesAHeaderThatNamesNoUsableKey(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	claims := claimsAt(start, nil)
	tests := []struct {
		name string
		raw  string
		want Code
	}{
		{"alg none", unsigned(t, map[string]any{"alg": "none", "kid": "k1"}, claims), CodeAlgNotAllowed},
		{"alg HS256", unsigned(t, map[string]any{"alg": "HS256", "kid": "k1"}, claims), CodeAlgNotAllowed},
		{"alg the key type does not use", unsigned(t, map[string]any{"alg": "RS256", "kid": "k1"}, claims), CodeAlgNotAllowed},
		{"alg the curve of the key does not use", unsigned(t, map[string]any{"alg": "ES512", "kid": "k1"}, claims), CodeAlgNotAllowed},
		{"no kid", unsigned(t, map[string]any{"alg": "ES256"}, claims), CodeKIDMissing},
		{"ALG in place of alg", unsigned(t, map[string]any{"ALG": "ES256", "kid": "k1"}, claims), CodeAlgNotAllowed},
		{"KID in place of kid", unsigned(t, map[string]any{"alg": "ES256", "KID": "k1"}, claims), CodeKIDMissing},
		{"alg that is null", unsigned(t, map[string]any{"alg": nil, "kid": "k1"}, claims), CodeAlgNotAllowed},
		{"kid that is null", unsigned(t, map[string]any{"alg": "ES256", "kid": nil}, claims), CodeKIDMissing},
		{"empty kid", unsigned(t, map[string]any{"alg": "ES256", "kid": ""}, claims), CodeKIDMissing},
		{"unknown kid", unsigned(t, map[string]any{"alg": "ES256", "kid": "k2"}, claims), CodeKIDUnknown},
		{"alg none without a kid", unsigned(t, map[string]any{"alg": "none"}, claims), CodeAlgNotAllowed},
		{"alg RSFOO, which only starts like an RSA one", unsigned(t, map[string]any{"alg": "RSFOO", "kid": "k1"}, claims), CodeAlgNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), tt.raw)
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %s", err, tt.want)
			}
		})
	}
}

// The HMAC secret of each token is a published form of the key that its iss and
// kid select, so the signature verifies for a verifier that takes the alg from
// the token and the secret from the JWKS.
func TestVerify_RefusesHS256SignedWithThePublicKey(t *testing.T) {
	s := newRSASigner(t, jwa.RS256(), "k1", providerOf("realm"))
	der, err := x509.MarshalPKIXPublicKey(s.private.(*rsa.PrivateKey).Public())
	if err != nil {
		t.Fatal(err)
	}
	published, err := json.Marshal(s.key.JWK)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		secret []byte
	}{
		{"PEM", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})},
		{"DER", der},
		{"JWK", published},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signed := segment(t, map[string]any{"alg": "HS256", "kid": "k1"}) + "." + segment(t, claimsAt(start, nil))
			mac := hmac.New(sha256.New, tt.secret)
			mac.Write([]byte(signed))
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), signed+"."+base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))
			if codeOf(err) != CodeAlgNotAllowed {
				t.Errorf("Verify() error = %v, want code %s", err, CodeAlgNotAllowed)
			}
		})
	}
}

// Both keys belong to one issuer, as while a provider rotates its keys.
func TestVerify_AcceptsATokenOfEachKIDOfItsSource(t *testing.T) {
	first, second := newSigner(t, "k1", providerOf("realm")), newSigner(t, "k2", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys(first, second))
	for _, s := range []*signer{first, second} {
		tok, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, nil)))
		if err != nil {
			t.Errorf("Verify() of a token of %s: %v", s.key.ID, err)
			continue
		}
		if got := tok.KeyID(); got != s.key.ID {
			t.Errorf("KeyID() of a token of %s = %q", s.key.ID, got)
		}
	}
}

// Each row is the text of the claim sub, or "" for a token without it.
func TestVerify_RefusesASubThatIsNoStringAndNoNull(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	tests := []struct {
		name string
		sub  string
		// detail is the detail of the refusal, or "" for a token that verifies.
		detail string
	}{
		{"a number", `5`, "claim sub is a number, not a string"},
		{"a boolean", `false`, "claim sub is a boolean, not a string"},
		{"a list", `["user-1"]`, "claim sub is a list, not a string"},
		{"an empty list", `[]`, "claim sub is a list, not a string"},
		{"an object", `{"id": "user-1"}`, "claim sub is an object, not a string"},
		{"a string", `"user-1"`, ""},
		{"an empty string", `""`, ""},
		{"null", `null`, ""},
		{"no sub", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := claimsAt(start, map[string]any{"sub": nil})
			if tt.sub != "" {
				claims["sub"] = json.RawMessage(tt.sub)
			}
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claims))
			if tt.detail == "" {
				if err != nil {
					t.Errorf("Verify() of sub %s: %v", tt.sub, err)
				}
				return
			}
			var refused *Error
			if !errors.As(err, &refused) {
				t.Fatalf("Verify() of sub %s: error = %v, want an *Error", tt.sub, err)
			}
			if want := (Error{Code: CodeSubjectInvalid, Detail: tt.detail, ProviderID: "realm"}); *refused != want {
				t.Errorf("Verify() of sub %s: error = %+v, want %+v", tt.sub, *refused, want)
			}
		})
	}
}

// Each row is the text of the claim realm_access, or "" for a token without it.
func TestVerify_RefusesRolesThatAreNoFlatListInAnObject(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	const what = "claim realm_access.roles "
	tests := []struct {
		name        string
		realmAccess string
		// detail is the detail of the refusal, or "" for a token that verifies.
		detail string
	}{
		{"a string", `{"roles": "admin"}`, what + "is a string, not a list of roles"},
		{"an empty string", `{"roles": ""}`, what + "is a string, not a list of roles"},
		{"a number", `{"roles": 5}`, what + "is a number, not a list of roles"},
		{"a boolean", `{"roles": false}`, what + "is a boolean, not a list of roles"},
		{"an object", `{"roles": {"0": "admin"}}`, what + "is an object, not a list of roles"},
		{"a null after a role", `{"roles": ["admin", null]}`, what + "holds null at index 1, and a list of roles holds no null, list, or object"},
		{"a list in the list", `{"roles": [["admin"]]}`, what + "holds a list at index 0, and a list of roles holds no null, list, or object"},
		{"an object in the list", `{"roles": [{}, "admin"]}`, what + "holds an object at index 0, and a list of roles holds no null, list, or object"},
		{"a list of strings", `{"roles": ["admin", "user"]}`, ""},
		{"an empty list", `{"roles": []}`, ""},
		{"a number and a boolean in the list", `{"roles": ["admin", 5, true]}`, ""},
		{"roles that are null", `{"roles": null}`, ""},
		{"no roles", `{}`, ""},
		{"realm_access that is a string", `"admin"`, "claim realm_access is a string, not an object"},
		{"realm_access that is an empty string", `""`, "claim realm_access is a string, not an object"},
		{"realm_access that is a number", `0`, "claim realm_access is a number, not an object"},
		{"realm_access that is a boolean", `false`, "claim realm_access is a boolean, not an object"},
		{"realm_access that is a list of roles", `["admin"]`, "claim realm_access is a list, not an object"},
		{"realm_access that is an empty list", `[]`, "claim realm_access is a list, not an object"},
		{"realm_access that is null", `null`, ""},
		{"no realm_access", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := claimsAt(start, nil)
			if tt.realmAccess != "" {
				claims["realm_access"] = json.RawMessage(tt.realmAccess)
			}
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claims))
			if tt.detail == "" {
				if err != nil {
					t.Errorf("Verify() of realm_access %s: %v", tt.realmAccess, err)
				}
				return
			}
			var refused *Error
			if !errors.As(err, &refused) {
				t.Fatalf("Verify() of realm_access %s: error = %v, want an *Error", tt.realmAccess, err)
			}
			if want := (Error{Code: CodeRolesInvalid, Detail: tt.detail, ProviderID: "realm"}); *refused != want {
				t.Errorf("Verify() of realm_access %s: error = %+v, want %+v", tt.realmAccess, *refused, want)
			}
		})
	}
}

func TestVerify_RefusesTheSameTokenForItsRolesEachTime(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys(s))
	raw := s.sign(t, claimsAt(start, map[string]any{"realm_access": map[string]any{"roles": "admin"}}))
	for _, call := range []string{"first", "second"} {
		if _, err := v.Verify(t.Context(), raw); codeOf(err) != CodeRolesInvalid {
			t.Errorf("Verify(), %s call: error = %v, want code %s", call, err, CodeRolesInvalid)
		}
	}
}

// The issuer of these tokens holds the key that signed them, and a reload would
// bring it again, so the missing kid is what refuses them.
func TestVerify_RefusesATokenWithoutAKIDAndStartsNoLoad(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	tests := []struct {
		name   string
		header map[string]any
	}{
		{"no kid", map[string]any{"kid": nil}},
		{"empty kid", map[string]any{"kid": ""}},
		{"x5t in place of the kid", map[string]any{"kid": nil, "x5t": "dGh1bWI"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := newFakeKeys(s)
			loads := 0
			source.reloading = func() { loads++ }
			v, _ := newVerifier(source)
			_, err := v.Verify(t.Context(), s.signWithHeaders(t, claimsAt(start, nil), tt.header))
			if codeOf(err) != CodeKIDMissing {
				t.Errorf("Verify() error = %v, want code %s", err, CodeKIDMissing)
			}
			if loads != 0 {
				t.Errorf("loads the token started = %d, want 0", loads)
			}
		})
	}
}

// The token's exp plus the 30 s leeway falls 1 s after start, and the reload
// that brings its key takes the time in the row.
func TestVerify_ChecksExpAtTheTimeTheReloadEnds(t *testing.T) {
	tests := []struct {
		name   string
		reload time.Duration
		want   Code
	}{
		{"reload that ends before exp", 0, ""},
		{"reload that ends after exp", 2 * time.Second, CodeExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "rotated", providerOf("realm"))
			source := newFakeKeys()
			source.onReload = []keys.Key{s.key}
			v, c := newVerifier(source)
			source.reloading = func() { c.advance(tt.reload) }
			raw := s.sign(t, claimsAt(start.Add(-time.Hour), map[string]any{"exp": start.Add(-29 * time.Second).Unix()}))
			_, err := v.Verify(t.Context(), raw)
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

// The source holds no key under the token's kid until the reload that the
// unknown kid starts, and the reload brings the key only to a caller whose
// context lasts until it ends.
func TestVerify_AcceptsATokenWhoseKeyAReloadBringsWhileItsContextLasts(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		want Code
	}{
		{"context that lasts", t.Context(), ""},
		{"context that has ended", ended, CodeKeysUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "rotated", providerOf("realm"))
			source := newFakeKeys()
			source.onReload = []keys.Key{s.key}
			v, _ := newVerifier(source)
			_, err := v.Verify(tt.ctx, s.sign(t, claimsAt(start, nil)))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

// unavailableKeys is a KeyFinder whose sources never answer.
type unavailableKeys struct{}

func (unavailableKeys) Lookup(keys.Query) ([]keys.Key, error) { return nil, keys.ErrKeyUnknown }

func (unavailableKeys) LookupOrReload(context.Context, keys.Query) ([]keys.Key, error) {
	return nil, &keys.UnavailableError{Reason: "the last load of the source failed"}
}

// The iss is 97 bytes long, so the detail quotes its start and its end, and
// the kid is 1000 bytes long. TestVerify_CutsSenderValuesInTheDetail and
// TestVerify_CutsALongIssInTheDetail hold the other codes, whose
// KeyFinders answer.
func TestVerify_CutsTheSenderValuesInTheDetailOfKeysThatAreNotAvailable(t *testing.T) {
	const long = "https://keycloak.security.svc.cluster.local:8443/auth/realms/tenant-0123456789abcdefghijklmnopqrs"
	const longQuoted = `"https://keycloak.security.svc.cl"..."ster.local:8443/auth/realms/tenant-0123456789abcdefghijklmnopqrs"`
	v, _ := newVerifier(unavailableKeys{})
	_, err := v.Verify(t.Context(), unsigned(t, map[string]any{"alg": "ES256", "kid": strings.Repeat("x", 1000)}, claimsAt(start, map[string]any{"iss": long})))
	if codeOf(err) != CodeKeysUnavailable {
		t.Fatalf("Verify() error = %v, want code %q", err, CodeKeysUnavailable)
	}
	if !strings.Contains(err.Error(), "iss "+longQuoted) {
		t.Errorf("Verify() error = %q, want it to quote the iss as %s", err, longQuoted)
	}
	if size := len(err.Error()); size > 400 {
		t.Errorf("Verify() error is %d bytes, want at most 400: %.120s...", size, err)
	}
}

// fakeKeys reports the kid it does not hold under an ended context with the
// bare keys.ErrKeysUnavailable, which carries no reason.
func TestVerify_SaysThatTheKeyFinderGaveNoReasonForKeysItCannotLoad(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	s := newSigner(t, "rotated", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys())
	_, err := v.Verify(ended, s.sign(t, claimsAt(start, nil)))
	verr, ok := errors.AsType[*Error](err)
	if !ok || verr.Code != CodeKeysUnavailable {
		t.Fatalf("Verify() error = %v, want code %q", err, CodeKeysUnavailable)
	}
	if want := `the token with kid "rotated" cannot be checked: no reason given`; !strings.HasSuffix(verr.Detail, want) {
		t.Errorf("Detail = %q, want it to end with %q", verr.Detail, want)
	}
}

// Every value in a detail that comes from the sender is cut, because the
// detail goes into a log line.
func TestVerify_CutsSenderValuesInTheDetail(t *testing.T) {
	long := strings.Repeat("x", 1000)
	s := newSigner(t, "k1", matchAny("account"))
	kubernetes := newSigner(t, "k2", providerOf(keys.KubernetesID))
	tests := []struct {
		name string
		raw  string
		want Code
	}{
		{"sub", kubernetes.sign(t, claimsAt(start, map[string]any{"sub": long})), CodeSubjectInvalid},
		{"kid", unsigned(t, map[string]any{"alg": "ES256", "kid": long}, claimsAt(start, nil)), CodeKIDUnknown},
		{"iss", unsigned(t, map[string]any{"alg": "ES256", "kid": "k1"}, claimsAt(start, map[string]any{"iss": long})), CodeIssuerUnknown},
		{"alg", unsigned(t, map[string]any{"alg": long, "kid": "k1"}, claimsAt(start, nil)), CodeAlgNotAllowed},
		{"exp", s.signPayload(t, []byte(`{"iss": "`+testIssuer+`", "aud": "account", "exp": 1`+strings.Repeat("0", 1000)+`}`), nil), CodeFormatInvalid},
		{"aud", s.sign(t, claimsAt(start, map[string]any{"aud": []any{long, long, long, long, long}})), CodeAudienceInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := newAdmittingVerifier(newFakeKeys(s, kubernetes))
			_, err := v.Verify(t.Context(), tt.raw)
			if codeOf(err) != tt.want {
				t.Fatalf("Verify() error = %v, want code %s", err, tt.want)
			}
			if size := len(err.Error()); size > 400 {
				t.Errorf("Verify() error is %d bytes, want at most 400: %.120s...", size, err)
			}
		})
	}
}

// The kid is 65 bytes long, so the detail loses its last byte, which differs
// from the bytes before it.
func TestVerify_QuotesTheKIDOfAnUnknownKeyCutTo64Bytes(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	head := strings.Repeat("k", 64)
	v, _ := newVerifier(newFakeKeys(s))
	_, err := v.Verify(t.Context(), unsigned(t, map[string]any{"alg": "ES256", "kid": head + "x"}, claimsAt(start, nil)))
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != CodeKIDUnknown {
		t.Fatalf("Verify() error = %v, want code %s", err, CodeKIDUnknown)
	}
	if want := `has kid "` + head + `"...`; !strings.HasSuffix(refused.Detail, want) {
		t.Errorf("Verify() detail = %q, want one that ends with %q", refused.Detail, want)
	}
}

// Every token here carries a valid signature. A header parameter that crit
// does not name is an extension the service may ignore, and so is one whose
// name differs from crit or b64 in case: those rows verify.
func TestVerify_RefusesATokenWhoseHeaderHasCritOrB64(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	tests := []struct {
		name   string
		header map[string]any
		want   Code
	}{
		{"crit naming an unknown extension", map[string]any{"crit": []string{"x-limit"}, "x-limit": "read-only"}, CodeFormatInvalid},
		{"crit naming b64", map[string]any{"crit": []string{"b64"}, "b64": true}, CodeFormatInvalid},
		{"crit that is an empty array", map[string]any{"crit": []string{}}, CodeFormatInvalid},
		{"extension that crit does not name", map[string]any{"x-limit": "read-only"}, ""},
		{"CRIT, which is not crit", map[string]any{"CRIT": []string{"x-limit"}, "x-limit": "read-only"}, ""},
		{"b64 that is true", map[string]any{"b64": true}, CodeFormatInvalid},
		{"B64, which is not b64", map[string]any{"B64": false}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.signWithHeaders(t, claimsAt(start, nil), tt.header))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

// The header and the form are checked before the key: every kid here is
// unknown to the source, and each token gets the code of its header or
// form, not TOKEN_KID_UNKNOWN.
func TestVerify_RefusesOnTheHeaderBeforeLookingUpTheKID(t *testing.T) {
	header := segment(t, map[string]any{"alg": "ES256", "kid": "random"})
	tests := []struct {
		name string
		raw  string
		want Code
	}{
		{"alg none", unsigned(t, map[string]any{"alg": "none", "kid": "random"}, claimsAt(start, nil)), CodeAlgNotAllowed},
		{"header that is null", "bnVsbA." + segment(t, claimsAt(start, nil)) + ".c2ln", CodeFormatInvalid},
		{"payload that is not base64url", header + ".%%%.c2ln", CodeFormatInvalid},
		{"signature that is not base64url", header + "." + segment(t, claimsAt(start, nil)) + ".%%%", CodeFormatInvalid},
		{"crit naming an unknown extension", unsigned(t, map[string]any{"alg": "ES256", "kid": "random", "crit": []string{"x-limit"}, "x-limit": "read-only"}, claimsAt(start, nil)), CodeFormatInvalid},
		{"crit that is null", unsigned(t, map[string]any{"alg": "ES256", "kid": "random", "crit": nil}, claimsAt(start, nil)), CodeFormatInvalid},
		{"crit that is a string", unsigned(t, map[string]any{"alg": "ES256", "kid": "random", "crit": "x-limit"}, claimsAt(start, nil)), CodeFormatInvalid},
		{"b64 that is false", unsigned(t, map[string]any{"alg": "ES256", "kid": "random", "b64": false}, claimsAt(start, nil)), CodeFormatInvalid},
		{"b64 that is null", unsigned(t, map[string]any{"alg": "ES256", "kid": "random", "b64": nil}, claimsAt(start, nil)), CodeFormatInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := newFakeKeys()
			v, _ := newVerifier(source)
			_, err := v.Verify(t.Context(), tt.raw)
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %s", err, tt.want)
			}
		})
	}
}

// Every token here also fails a claim check: none carries the aud the
// provider requires, and one has expired. The signature is checked before
// any claim, so the forgery is what Verify reports.
func TestVerify_RefusesATokenWhoseSignatureDoesNotVerify(t *testing.T) {
	realm := matchAny("account")
	trusted := newSigner(t, "k1", realm)
	attacker := newSigner(t, "k1", realm)
	valid := trusted.sign(t, claimsAt(start, nil))
	parts := strings.Split(valid, ".")
	tests := []struct {
		name string
		raw  string
	}{
		{"signed by another key under the trusted kid", attacker.sign(t, claimsAt(start, nil))},
		{"payload replaced after signing", parts[0] + "." + segment(t, claimsAt(start, map[string]any{"sub": "admin"})) + "." + parts[2]},
		{"signature of another token", parts[0] + "." + parts[1] + "." + strings.Split(trusted.sign(t, claimsAt(start, map[string]any{"sub": "other"})), ".")[2]},
		{"forged and expired", attacker.sign(t, claimsAt(start, map[string]any{"exp": start.Add(-time.Hour).Unix()}))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(trusted))
			_, err := v.Verify(t.Context(), tt.raw)
			if codeOf(err) != CodeSignatureInvalid {
				t.Errorf("Verify() error = %v, want code %s", err, CodeSignatureInvalid)
			}
			if err != nil && strings.Contains(err.Error(), tt.raw) {
				t.Errorf("Verify() error %q quotes the token", err)
			}
		})
	}
}

// The source lists two keys under the kid k1.
func TestVerify_AcceptsATokenThatAnyKeyOfItsKIDVerifies(t *testing.T) {
	provider := providerOf("realm")
	first, second := newSigner(t, "k1", provider), newSigner(t, "k1", provider)
	tests := []struct {
		name string
		s    *signer
		want Code
	}{
		{"signed by the first key", first, ""},
		{"signed by the second key", second, ""},
		{"signed by a key the source does not list", newSigner(t, "k1", provider), CodeSignatureInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(first, second))
			_, err := v.Verify(t.Context(), tt.s.sign(t, claimsAt(start, nil)))
			if got := codeOf(err); got != tt.want || (tt.want == "" && err != nil) {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

func TestVerify_RefusesATokenOutsideItsLifetime(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	beyond := DefaultLeeway + time.Second
	tests := []struct {
		name   string
		fields map[string]any
		want   Code
	}{
		{"no exp", map[string]any{"exp": nil}, CodeExpMissing},
		{"exp passed exactly the leeway ago", map[string]any{"iat": start.Add(-time.Hour).Unix(), "exp": start.Add(-DefaultLeeway).Unix()}, CodeExpired},
		{"exp passed more than the leeway ago", map[string]any{"iat": start.Add(-time.Hour).Unix(), "exp": start.Add(-beyond).Unix()}, CodeExpired},
		{"nbf more than the leeway ahead", map[string]any{"nbf": start.Add(beyond).Unix()}, CodeNotYetValid},
		{"no iat", map[string]any{"iat": nil}, CodeIATMissing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, tt.fields)))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %s", err, tt.want)
			}
		})
	}
}

// Every iat here comes before the exp of the token, so only the rule for an
// iat in the future can refuse it. The single identity-provider differs from
// kubernetes in its id alone, so a rule that tells the two apart by anything
// but the id fails one of their rows, and a rule that also reads the claims
// fails the row with the claims of a service account.
func TestVerify_RefusesAnIATInTheFutureOnlyForAKubernetesToken(t *testing.T) {
	ahead := start.Add(DefaultLeeway + time.Second).Unix()
	tests := []struct {
		name   string
		id     string
		realm  string
		fields map[string]any
		want   Code
	}{
		{"realm of identity-provider, iat past the leeway", keys.IdentityProviderID, "tenant-1", map[string]any{"iat": ahead}, ""},
		{"single identity-provider, iat past the leeway", keys.IdentityProviderID, "", map[string]any{"iat": ahead}, ""},
		{"single identity-provider with the claims of a service account, iat past the leeway", keys.IdentityProviderID, "",
			map[string]any{"iat": ahead, "sub": "system:serviceaccount:ns-1:sa-1", "kubernetes.io": map[string]any{"namespace": "ns-1"}}, ""},
		{"kubernetes, iat past the leeway", keys.KubernetesID, "", map[string]any{"iat": ahead, "sub": serviceAccountSub}, CodeIATInvalid},
		{"kubernetes, iat exactly the leeway ahead", keys.KubernetesID, "", map[string]any{"iat": start.Add(DefaultLeeway).Unix(), "sub": serviceAccountSub}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", providerOf(tt.id))
			s.key.Source.Realm = tt.realm
			v := newAdmittingVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, tt.fields)))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

// The rule compares exp with iat and leaves the clock out, so it holds for a
// token of either provider, also for an exp that the leeway keeps from
// expiring. The iat of the kubernetes row is not ahead of the clock, so the
// rule for an iat in the future, which returns the same code, cannot be what
// refuses it.
func TestVerify_RefusesATokenThatExpiresBeforeItIsIssued(t *testing.T) {
	identityProvider := providerOf(keys.IdentityProviderID)
	kubernetes := providerOf(keys.KubernetesID)
	later := start.Add(2 * time.Hour)
	tests := []struct {
		name     string
		provider *keys.Provider
		exp, iat time.Time
		want     Code
	}{
		{"exp a second before iat, both ahead of the clock", identityProvider, later, later.Add(time.Second), CodeIATInvalid},
		{"exp a second before iat, within the leeway", identityProvider, start.Add(-time.Second), start, CodeIATInvalid},
		{"exp a second before iat, kubernetes", kubernetes, start.Add(-time.Second), start, CodeIATInvalid},
		{"exp at iat", identityProvider, start, start, ""},
		{"exp a second after iat", identityProvider, start.Add(time.Second), start, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", tt.provider)
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"exp": tt.exp.Unix(), "iat": tt.iat.Unix(), "sub": serviceAccountSub})))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

func TestVerify_RefusesAKubernetesTokenWhoseSubLacksTheServiceAccountPrefix(t *testing.T) {
	kubernetes := providerOf(keys.KubernetesID)
	tests := []struct {
		name     string
		provider *keys.Provider
		sub      any
		want     Code
	}{
		{"service account", kubernetes, serviceAccountSub, ""},
		{"the prefix alone", kubernetes, "system:serviceaccount:", ""},
		{"the prefix without its colon", kubernetes, "system:serviceaccount", CodeSubjectInvalid},
		{"the group of the service accounts of a namespace", kubernetes, "system:serviceaccounts:ns", CodeSubjectInvalid},
		{"another name", kubernetes, "user-1", CodeSubjectInvalid},
		{"the prefix after other text", kubernetes, "user:system:serviceaccount:ns:app", CodeSubjectInvalid},
		{"the prefix in another case", kubernetes, "System:ServiceAccount:ns:app", CodeSubjectInvalid},
		{"the prefix cut short", kubernetes, "system:serviceaccoun", CodeSubjectInvalid},
		{"sub that is a number", kubernetes, 5, CodeSubjectInvalid},
		{"sub that is null", kubernetes, json.RawMessage("null"), CodeSubjectInvalid},
		{"no sub", kubernetes, nil, CodeSubjectInvalid},
		{"another name in a token of identity-provider", providerOf(keys.IdentityProviderID), "user-1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", tt.provider)
			v := newAdmittingVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"sub": tt.sub})))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

func TestVerify_NamesWhyItRefusesTheSubOfAKubernetesToken(t *testing.T) {
	s := newSigner(t, "k1", providerOf(keys.KubernetesID))
	tests := []struct {
		name string
		sub  any
		want string
	}{
		{"no sub", nil, `token has no sub claim, and provider "kubernetes" issues only service account tokens, whose sub starts with system:serviceaccount:`},
		{"sub that is a number", 5, "claim sub is a number, not a string"},
		{"sub that is null", json.RawMessage("null"), `claim sub is null, and provider "kubernetes" issues only service account tokens, whose sub starts with system:serviceaccount:`},
		{"sub without the prefix", "user-1", `sub "user-1" does not start with system:serviceaccount:, and provider "kubernetes" issues only service account tokens`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newAdmittingVerifier(newFakeKeys(s)).Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"sub": tt.sub})))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Verify() error = %v, want one that contains %q", err, tt.want)
			}
		})
	}
}

// A token refused for its sub stays out of the cache, so the second
// presentation is checked again rather than served as a verified token.
func TestVerify_RefusesTheSameKubernetesTokenForItsSubEachTime(t *testing.T) {
	s := newSigner(t, "k1", providerOf(keys.KubernetesID))
	v := newAdmittingVerifier(newFakeKeys(s))
	raw := s.sign(t, claimsAt(start, map[string]any{"sub": "user-1"}))
	for _, call := range []string{"first", "second"} {
		if _, err := v.Verify(t.Context(), raw); codeOf(err) != CodeSubjectInvalid {
			t.Errorf("Verify(), %s call: error = %v, want code %s", call, err, CodeSubjectInvalid)
		}
	}
}

// The sub is checked after the lifetime, so a token that also lacks exp gets
// the code of exp.
func TestVerify_RefusesOnTheLifetimeBeforeTheSub(t *testing.T) {
	s := newSigner(t, "k1", providerOf(keys.KubernetesID))
	v := newAdmittingVerifier(newFakeKeys(s))
	_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"sub": "user-1", "exp": nil})))
	if codeOf(err) != CodeExpMissing {
		t.Errorf("Verify() error = %v, want code %s", err, CodeExpMissing)
	}
}

// Every token holds the claim kubernetes.io. The verifier has no Admit, so a
// token of the provider kubernetes whose sub passes is refused by the
// namespace check.
func TestVerify_RunsTheKubernetesChecksOnlyOnATokenOfTheProviderKubernetes(t *testing.T) {
	tests := []struct {
		name  string
		id    string
		realm string
		sub   string
		want  Code
	}{
		{"single identity-provider", keys.IdentityProviderID, "", "user-1", ""},
		{"realm of identity-provider", keys.IdentityProviderID, "tenant-1", "user-1", ""},
		{"kubernetes, sub of a user", keys.KubernetesID, "", "user-1", CodeSubjectInvalid},
		{"kubernetes, sub of a service account", keys.KubernetesID, "", serviceAccountSub, CodeNamespaceNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", providerOf(tt.id))
			s.key.Source.Realm = tt.realm
			v, _ := newVerifier(newFakeKeys(s))
			claims := claimsAt(start, map[string]any{"sub": tt.sub, "kubernetes.io": map[string]any{"namespace": "ns"}})
			_, err := v.Verify(t.Context(), s.sign(t, claims))
			if got := codeOf(err); got != tt.want || (tt.want == "" && err != nil) {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

func TestVerify_ToleratesTheLeewayAroundItsLifetime(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	within := DefaultLeeway - time.Second
	tests := []struct {
		name   string
		fields map[string]any
	}{
		{"exp passed less than the leeway ago", map[string]any{"iat": start.Add(-time.Hour).Unix(), "exp": start.Add(-within).Unix()}},
		{"nbf exactly the leeway ahead", map[string]any{"nbf": start.Add(DefaultLeeway).Unix()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			if _, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, tt.fields))); err != nil {
				t.Errorf("Verify() error = %v, want none", err)
			}
		})
	}
}

func TestVerify_AcceptsAnExpAtTheLargestExactSecond(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys(s))
	if _, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"exp": int64(1)<<53 - 1}))); err != nil {
		t.Errorf("Verify() with exp 9007199254740991 error = %v, want none", err)
	}
}

func TestVerify_RefusesAnAudienceTheProviderDoesNotList(t *testing.T) {
	s := newSigner(t, "k1", matchAny("account"))
	tests := []struct {
		name string
		aud  any
		want Code
	}{
		{"no aud", nil, CodeAudienceMissing},
		{"aud of another client", "other", CodeAudienceInvalid},
		{"aud that differs in case", "Account", CodeAudienceInvalid},
		{"array of other clients", []any{"x", "y"}, CodeAudienceInvalid},
		{"array with a number", []any{"account", 1}, CodeAudienceInvalid},
		{"aud that is a number", 42, CodeAudienceInvalid},
		{"aud that is an empty array", []any{}, CodeAudienceInvalid},
		{"aud that is null", json.RawMessage("null"), CodeAudienceInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"aud": tt.aud})))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %s", err, tt.want)
			}
		})
	}
}

// Every token here is outside its lifetime as well, and the audience is
// what Verify reports.
func TestVerify_RefusesOnTheAudienceBeforeTheLifetime(t *testing.T) {
	s := newSigner(t, "k1", matchAny("account"))
	beyond := DefaultLeeway + time.Second
	tests := []struct {
		name   string
		fields map[string]any
		want   Code
	}{
		{"no aud, expired", map[string]any{"aud": nil, "exp": start.Add(-beyond).Unix()}, CodeAudienceMissing},
		{"aud of another client, expired", map[string]any{"aud": "other", "exp": start.Add(-beyond).Unix()}, CodeAudienceInvalid},
		{"aud of another client, no exp", map[string]any{"aud": "other", "exp": nil}, CodeAudienceInvalid},
		{"aud of another client, nbf ahead", map[string]any{"aud": "other", "nbf": start.Add(beyond).Unix()}, CodeAudienceInvalid},
		{"aud of another client, no iat", map[string]any{"aud": "other", "iat": nil}, CodeAudienceInvalid},
		{"aud of another client, iat after exp", map[string]any{"aud": "other", "iat": start.Add(2 * time.Hour).Unix()}, CodeAudienceInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, tt.fields)))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %s", err, tt.want)
			}
		})
	}
}

func TestVerify_AcceptsAnAudienceTheProviderAllows(t *testing.T) {
	listed := matchAny("account")
	tests := []struct {
		name     string
		provider *keys.Provider
		aud      any
	}{
		{"aud the provider lists", listed, "account"},
		{"array that holds it", listed, []any{"other", "account"}},
		{"any aud where the provider skips the check", providerOf("realm"), "other"},
		{"no aud where the provider skips the check", providerOf("realm"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", tt.provider)
			v, _ := newVerifier(newFakeKeys(s))
			if _, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"aud": tt.aud}))); err != nil {
				t.Errorf("Verify() error = %v, want none", err)
			}
		})
	}
}

// The signer's key belongs to the realm r of a provider whose audience mode is
// matchAny, and a key of the provider itself checks aud the same way.
func TestVerify_ChecksTheAudienceOfARealmTokenAsItsProviderSays(t *testing.T) {
	s := newSigner(t, "k1", matchAny("account"))
	s.key.Source.Realm = "r"
	tests := []struct {
		name string
		aud  any
		want Code
	}{
		{"aud the provider lists", "account", ""},
		{"aud of another client", "other", CodeAudienceInvalid},
		{"no aud", nil, CodeAudienceMissing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"aud": tt.aud})))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() error = %v, want code %q", err, tt.want)
			}
		})
	}
}

// Each provider kubernetes is built with an audience, which no provider file
// gives it: the mode ignore would pass a token whatever its aud, and the value
// other would pass a token with the aud other.
func TestVerify_AcceptsAKubernetesTokenOnlyWithNetcrackerInAud(t *testing.T) {
	ignore := &keys.Provider{ID: keys.KubernetesID, Audience: keys.Audience{Mode: keys.Ignore}}
	other := &keys.Provider{ID: keys.KubernetesID, Audience: keys.Audience{Mode: keys.MatchAny, Values: []string{"other"}}}
	tests := []struct {
		name     string
		provider *keys.Provider
		aud      any
		want     Code
	}{
		{"netcracker", ignore, "netcracker", ""},
		{"array that holds netcracker", ignore, []any{"https://kubernetes.default.svc.cluster.local", "netcracker"}, ""},
		{"no aud", ignore, nil, CodeAudienceMissing},
		{"aud of the API server", ignore, "https://kubernetes.default.svc.cluster.local", CodeAudienceInvalid},
		{"netcracker in another case", ignore, "Netcracker", CodeAudienceInvalid},
		{"array that holds netcracker and a number", ignore, []any{"netcracker", 1}, CodeAudienceInvalid},
		{"aud that the audience of the provider lists", other, "other", CodeAudienceInvalid},
		{"netcracker beside the audience of the provider", other, "netcracker", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", tt.provider)
			v := newAdmittingVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"aud": tt.aud, "sub": serviceAccountSub})))
			if codeOf(err) != tt.want {
				t.Errorf("Verify() of a Kubernetes token with aud %v error = %v, want code %q", tt.aud, err, tt.want)
			}
		})
	}
}

// A provider built without an audience, which no provider file yields, checks
// aud against no value.
func TestVerify_RefusesEveryAudienceOfAProviderWithoutAnAudienceMode(t *testing.T) {
	s := newSigner(t, "k1", &keys.Provider{ID: "realm"})
	v, _ := newVerifier(newFakeKeys(s))
	_, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, map[string]any{"aud": "account"})))
	if codeOf(err) != CodeAudienceInvalid {
		t.Errorf("Verify() error = %v, want code %s", err, CodeAudienceInvalid)
	}
}

// mustVerify verifies raw and stops the test when Verify fails.
func mustVerify(t *testing.T, v *Verifier, raw string) *Token {
	t.Helper()
	tok, err := v.Verify(t.Context(), raw)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	return tok
}

// A token served from the cache is the *Token an earlier Verify returned;
// a token checked again is a new one.
func TestVerify_ServesARepeatedTokenFromTheCache(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys(s))
	raw := s.sign(t, claimsAt(start, nil))
	first := mustVerify(t, v, raw)
	if mustVerify(t, v, raw) != first {
		t.Errorf("second Verify returned a new token, want the cached one")
	}
}

// The source lists two keys under the kid k1, and the second one verifies the
// token.
func TestVerify_ServesFromTheCacheATokenThatTheSecondKeyOfItsKIDVerified(t *testing.T) {
	provider := providerOf("realm")
	first, second := newSigner(t, "k1", provider), newSigner(t, "k1", provider)
	v, _ := newVerifier(newFakeKeys(first, second))
	raw := second.sign(t, claimsAt(start, nil))
	tok := mustVerify(t, v, raw)
	if mustVerify(t, v, raw) != tok {
		t.Errorf("second Verify returned a new token, want the cached one")
	}
}

func TestVerify_WithTheCacheOffChecksEveryTime(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v := New(newFakeKeys(s), Options{CacheSize: -1, now: func() time.Time { return start }})
	raw := s.sign(t, claimsAt(start, nil))
	first := mustVerify(t, v, raw)
	if mustVerify(t, v, raw) == first {
		t.Errorf("second Verify returned the first token, want a new check")
	}
}

func TestVerify_RefusesACachedTokenWhoseKeyIsGone(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	source := newFakeKeys(s)
	v, _ := newVerifier(source)
	raw := s.sign(t, claimsAt(start, nil))
	mustVerify(t, v, raw)
	source.remove("k1")
	_, err := v.Verify(t.Context(), raw)
	if codeOf(err) != CodeKIDUnknown {
		t.Errorf("Verify() after the key is gone error = %v, want code %s", err, CodeKIDUnknown)
	}
}

func TestVerify_RefusesACachedTokenWhoseKeyIsWithdrawnBesideSiblingKeysOfOneKID(t *testing.T) {
	p := providerOf("realm")
	s1 := newSigner(t, "shared", p)
	s2 := newSigner(t, "shared", p)
	s3 := newSigner(t, "shared", p)
	source := newFakeKeys(s1, s2, s3)
	v, _ := newVerifier(source)
	raw := s2.sign(t, claimsAt(start, nil))
	mustVerify(t, v, raw)
	source.mu.Lock()
	source.byKID["shared"] = []keys.Key{s1.key, s3.key}
	source.mu.Unlock()
	_, err := v.Verify(t.Context(), raw)
	if codeOf(err) != CodeSignatureInvalid {
		t.Errorf("Verify() after withdrawing the signing key while siblings keep its kid: error = %v, want code %s", err, CodeSignatureInvalid)
	}
}

// A reload that fetches the same JWKS again yields a new key value.
func TestVerify_ChecksACachedTokenAgainAfterItsKeyIsReloaded(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	source := newFakeKeys(s)
	v, _ := newVerifier(source)
	raw := s.sign(t, claimsAt(start, nil))
	first := mustVerify(t, v, raw)
	source.set(s.republished(t))
	if mustVerify(t, v, raw) == first {
		t.Errorf("Verify after the reload returned the cached token, want a new check")
	}
}

func TestVerify_AFullCacheRefreshesATokenWhoseKeyWasReloaded(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	source := newFakeKeys(s)
	v := New(source, Options{CacheSize: 1, now: func() time.Time { return start }})
	raw := s.sign(t, claimsAt(start, nil))
	mustVerify(t, v, raw)
	source.set(s.republished(t))
	rechecked := mustVerify(t, v, raw)
	if mustVerify(t, v, raw) != rechecked {
		t.Errorf("Verify after the recheck returned a new token, want the refreshed cache entry")
	}
}

func TestVerify_ServesACachedTokenWithinTheLeewayAfterExp(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v, c := newVerifier(newFakeKeys(s))
	raw := s.sign(t, claimsAt(start, nil))
	first := mustVerify(t, v, raw)
	c.advance(time.Hour + DefaultLeeway - time.Second)
	if mustVerify(t, v, raw) != first {
		t.Errorf("Verify within the leeway returned a new token, want the cached one")
	}
}

func TestVerify_RefusesACachedTokenOnceItExpires(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v, c := newVerifier(newFakeKeys(s))
	raw := s.sign(t, claimsAt(start, nil))
	mustVerify(t, v, raw)
	c.advance(time.Hour + DefaultLeeway)
	_, err := v.Verify(t.Context(), raw)
	if codeOf(err) != CodeExpired {
		t.Errorf("Verify() after exp error = %v, want code %s", err, CodeExpired)
	}
}

// The cache holds two tokens. Reading a again makes b the token used least
// recently, so c takes the place of b, and a stays cached.
func TestVerify_AFullCacheReplacesTheTokenUsedLeastRecently(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v := New(newFakeKeys(s), Options{CacheSize: 2, now: func() time.Time { return start }})
	a := s.sign(t, claimsAt(start, map[string]any{"sub": "a"}))
	b := s.sign(t, claimsAt(start, map[string]any{"sub": "b"}))
	c := s.sign(t, claimsAt(start, map[string]any{"sub": "c"}))
	cachedA := mustVerify(t, v, a)
	cachedB := mustVerify(t, v, b)
	mustVerify(t, v, a)
	mustVerify(t, v, c)
	if mustVerify(t, v, a) != cachedA {
		t.Errorf("Verify(a) returned a new token, want the cached one")
	}
	if mustVerify(t, v, b) == cachedB {
		t.Errorf("Verify(b) returned the cached token, want a new check")
	}
}

// The cache holds two tokens. Once short has expired, reading it again
// takes it out of the cache, so b takes its place and a stays cached.
func TestVerify_AnExpiredTokenLeavesTheCache(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	c := &clock{now: start}
	v := New(newFakeKeys(s), Options{CacheSize: 2, now: c.Now})
	short := s.sign(t, claimsAt(start, map[string]any{"exp": start.Add(time.Minute).Unix()}))
	a := s.sign(t, claimsAt(start, map[string]any{"sub": "a"}))
	b := s.sign(t, claimsAt(start, map[string]any{"sub": "b"}))
	mustVerify(t, v, short)
	cachedA := mustVerify(t, v, a)
	c.advance(time.Minute + DefaultLeeway)
	if _, err := v.Verify(t.Context(), short); codeOf(err) != CodeExpired {
		t.Fatalf("Verify(short) after exp error = %v, want code %s", err, CodeExpired)
	}
	mustVerify(t, v, b)
	if mustVerify(t, v, a) != cachedA {
		t.Errorf("Verify(a) returned a new token, want the cached one")
	}
}

func TestVerify_IsSafeForConcurrentUse(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v, _ := newVerifier(newFakeKeys(s))
	tokens := []string{
		s.sign(t, claimsAt(start, map[string]any{"sub": "a"})),
		s.sign(t, claimsAt(start, map[string]any{"sub": "b"})),
	}
	errs := make([]error, 16)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			var tok *Token
			if tok, errs[i] = v.Verify(t.Context(), tokens[i%len(tokens)]); tok != nil {
				tok.Payload()
				tok.Claim("sub")
				tok.Standard()
				tok.Issuer()
			}
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("Verify() in goroutine %d error = %v", i, err)
		}
	}
}

func TestVerify_RunsAdmitOnAFreshlyVerifiedToken(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	v := New(newFakeKeys(s), Options{now: func() time.Time { return start }, Admit: func(*Token) *Error {
		return &Error{Code: CodeNamespaceNotAllowed}
	}})
	if _, err := v.Verify(t.Context(), s.sign(t, claimsAt(start, nil))); codeOf(err) != CodeNamespaceNotAllowed {
		t.Errorf("Verify() error = %v, want code %s", err, CodeNamespaceNotAllowed)
	}
}

// The answer of Admit can change while a token stays cached, as the allowed
// namespaces of a Kubernetes token do, so Admit runs on the cached token too.
func TestVerify_RunsAdmitOnACachedTokenToo(t *testing.T) {
	s := newSigner(t, "k1", providerOf("realm"))
	var refuse bool
	v := New(newFakeKeys(s), Options{now: func() time.Time { return start }, Admit: func(*Token) *Error {
		if refuse {
			return &Error{Code: CodeNamespaceNotAllowed}
		}
		return nil
	}})
	raw := s.sign(t, claimsAt(start, nil))
	mustVerify(t, v, raw)
	refuse = true
	if _, err := v.Verify(t.Context(), raw); codeOf(err) != CodeNamespaceNotAllowed {
		t.Errorf("Verify() of the cached token error = %v, want code %s", err, CodeNamespaceNotAllowed)
	}
}

func TestVerify_RunsNoAdmitForARefusedToken(t *testing.T) {
	realm := providerOf("realm")
	published := newSigner(t, "k1", realm)
	forger := newSigner(t, "k1", realm)
	var calls int
	v := New(newFakeKeys(published), Options{now: func() time.Time { return start }, Admit: func(*Token) *Error {
		calls++
		return nil
	}})
	if _, err := v.Verify(t.Context(), forger.sign(t, claimsAt(start, nil))); codeOf(err) != CodeSignatureInvalid {
		t.Fatalf("Verify() of a forged token error = %v, want code %s", err, CodeSignatureInvalid)
	}
	if calls != 0 {
		t.Errorf("Admit calls = %d, want 0", calls)
	}
}

// A token whose signature has not verified only claims to come from a source,
// so its refusal names none. The verifier has no Admit, so a token that passes
// every check reaches the refusal of a Kubernetes token.
func TestError_NamesTheProviderOnceTheSignatureVerifies(t *testing.T) {
	provider := &keys.Provider{ID: keys.KubernetesID, Audience: keys.Audience{Mode: keys.MatchAny, Values: []string{"netcracker"}}}
	s := newSigner(t, "k1", provider)
	attacker := newSigner(t, "k1", provider)
	realm := newSignerFrom(t, "r1", keys.Source{Provider: providerOf(keys.IdentityProviderID), Realm: "r"})
	realmAttacker := newSignerFrom(t, "r1", realm.key.Source)
	valid := func(fields map[string]any) map[string]any {
		claims := claimsAt(start, map[string]any{"sub": serviceAccountSub, "aud": "netcracker"})
		for name, value := range fields {
			claims[name] = value
		}
		return claims
	}
	tests := []struct {
		name         string
		raw          string
		wantCode     Code
		wantProvider string
		wantRealm    string
	}{
		{"format of the token", "not-a-token", CodeFormatInvalid, "", ""},
		{"alg nothing accepts", unsigned(t, map[string]any{"alg": "HS256", "kid": "k1"}, valid(nil)), CodeAlgNotAllowed, "", ""},
		{"issuer", s.sign(t, valid(map[string]any{"iss": "https://other.example"})), CodeIssuerUnknown, "", ""},
		{"kid", unsigned(t, map[string]any{"alg": "ES256", "kid": "k2"}, valid(nil)), CodeKIDUnknown, "", ""},
		{"no kid", unsigned(t, map[string]any{"alg": "ES256"}, valid(nil)), CodeKIDMissing, "", ""},
		{"alg the found key does not accept", unsigned(t, map[string]any{"alg": "RS256", "kid": "k1"}, valid(nil)), CodeAlgNotAllowed, "", ""},
		{"signature", attacker.sign(t, valid(nil)), CodeSignatureInvalid, "", ""},
		{"signature, key of a realm", realmAttacker.sign(t, claimsAt(start, nil)), CodeSignatureInvalid, "", ""},
		{"aud", s.sign(t, valid(map[string]any{"aud": "other"})), CodeAudienceInvalid, "kubernetes", ""},
		{"exp that is not a number", s.sign(t, valid(map[string]any{"exp": "soon"})), CodeFormatInvalid, "kubernetes", ""},
		{"exp in the past", s.sign(t, valid(map[string]any{"iat": start.Add(-2 * time.Hour).Unix(), "exp": start.Add(-time.Hour).Unix()})), CodeExpired, "kubernetes", ""},
		{"nbf in the future", s.sign(t, valid(map[string]any{"nbf": start.Add(time.Minute).Unix()})), CodeNotYetValid, "kubernetes", ""},
		{"iat in the future", s.sign(t, valid(map[string]any{"iat": start.Add(time.Minute).Unix()})), CodeIATInvalid, "kubernetes", ""},
		{"sub", s.sign(t, valid(map[string]any{"sub": "user-1"})), CodeSubjectInvalid, "kubernetes", ""},
		{"no namespace check", s.sign(t, valid(nil)), CodeNamespaceNotAllowed, "kubernetes", ""},
		{"exp in the past, key of a realm", realm.sign(t, claimsAt(start, map[string]any{"iat": start.Add(-2 * time.Hour).Unix(), "exp": start.Add(-time.Hour).Unix()})), CodeExpired, "identity-provider", "r"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s, realm))
			_, err := v.Verify(t.Context(), tt.raw)
			var refused *Error
			if !errors.As(err, &refused) {
				t.Fatalf("Verify() error = %v, want an *Error", err)
			}
			if refused.Code != tt.wantCode {
				t.Errorf("Verify() code = %s, want %s", refused.Code, tt.wantCode)
			}
			if refused.ProviderID != tt.wantProvider {
				t.Errorf("Verify() ProviderID = %q, want %q", refused.ProviderID, tt.wantProvider)
			}
			if refused.Realm != tt.wantRealm {
				t.Errorf("Verify() Realm = %q, want %q", refused.Realm, tt.wantRealm)
			}
		})
	}
}

// The detail reaches a log line, so it quotes the iss, which is text from the
// token, and, like Error.ProviderID, names no provider.
func TestError_DetailOfARefusalByTheSelectedKeyQuotesTheIssNotTheProvider(t *testing.T) {
	provider := providerOf(keys.IdentityProviderID)
	s := newSigner(t, "k1", provider)
	attacker := newSigner(t, "k1", provider)
	tests := []struct {
		name       string
		raw        string
		want       Code
		wantDetail string
	}{
		{"alg the found key does not accept", unsigned(t, map[string]any{"alg": "RS256", "kid": "k1"}, claimsAt(start, nil)), CodeAlgNotAllowed,
			`no key "k1" of iss "` + testIssuer + `" accepts RS256`},
		{"signature", attacker.sign(t, claimsAt(start, nil)), CodeSignatureInvalid,
			`signature verifies with no key "k1" of iss "` + testIssuer + `"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _ := newVerifier(newFakeKeys(s))
			_, err := v.Verify(t.Context(), tt.raw)
			if codeOf(err) != tt.want {
				t.Fatalf("Verify() error = %v, want code %s", err, tt.want)
			}
			if refused, _ := errors.AsType[*Error](err); refused.Detail != tt.wantDetail {
				t.Errorf("Verify() Detail = %q, want %q", refused.Detail, tt.wantDetail)
			}
			if strings.Contains(err.Error(), provider.ID) {
				t.Errorf("Verify() error = %q, want it to name no provider", err)
			}
			if !strings.Contains(err.Error(), strconv.Quote(testIssuer)) {
				t.Errorf("Verify() error = %q, want it to quote the iss %q", err, testIssuer)
			}
		})
	}
}

// Admit may return one *Error for many tokens, and the tokens may come from
// different sources, so Verify leaves that value as it is.
func TestVerify_NamesTheProviderOnACopyOfTheRefusalOfAdmit(t *testing.T) {
	tests := []struct {
		name      string
		source    keys.Source
		wantRealm string
	}{
		{"key of a single provider", keys.Source{Provider: providerOf(keys.IdentityProviderID)}, ""},
		{"key of a realm", keys.Source{Provider: providerOf(keys.IdentityProviderID), Realm: "r"}, "r"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSignerFrom(t, "k1", tt.source)
			refusal := &Error{Code: CodeNamespaceNotAllowed, Detail: "refused", ProviderID: "set-by-admit", Realm: "set-by-admit"}
			v := New(newFakeKeys(s), Options{now: func() time.Time { return start }, Admit: func(*Token) *Error { return refusal }})
			raw := s.sign(t, claimsAt(start, nil))
			for _, call := range []string{"first", "second, from the cache"} {
				_, err := v.Verify(t.Context(), raw)
				var refused *Error
				if !errors.As(err, &refused) {
					t.Fatalf("Verify(), %s call: error = %v, want an *Error", call, err)
				}
				if refused.ProviderID != keys.IdentityProviderID {
					t.Errorf("Verify(), %s call: ProviderID = %q, want %q", call, refused.ProviderID, keys.IdentityProviderID)
				}
				if refused.Realm != tt.wantRealm {
					t.Errorf("Verify(), %s call: Realm = %q, want %q", call, refused.Realm, tt.wantRealm)
				}
			}
			if refusal.ProviderID != "set-by-admit" || refusal.Realm != "set-by-admit" {
				t.Errorf("the value Admit returned has ProviderID %q and Realm %q, want both unchanged, %q", refusal.ProviderID, refusal.Realm, "set-by-admit")
			}
		})
	}
}

// Each token is presented twice, so the second call takes it from the cache.
func TestVerify_RefusesAKubernetesTokenWithoutAdmit(t *testing.T) {
	tests := []struct {
		name   string
		id     string
		want   Code
		detail string
	}{
		{"kubernetes", keys.KubernetesID, CodeNamespaceNotAllowed, `a Kubernetes token of provider "kubernetes" needs a namespace check, and the verifier has none`},
		{"identity-provider", keys.IdentityProviderID, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSigner(t, "k1", providerOf(tt.id))
			v, _ := newVerifier(newFakeKeys(s))
			raw := s.sign(t, claimsAt(start, map[string]any{"sub": serviceAccountSub}))
			for _, call := range []string{"first", "second, from the cache"} {
				_, err := v.Verify(t.Context(), raw)
				var detail string
				var refused *Error
				if errors.As(err, &refused) {
					detail = refused.Detail
				}
				if got := codeOf(err); got != tt.want || detail != tt.detail || (tt.want == "" && err != nil) {
					t.Errorf("Verify(), %s call: error = %v, want code %q with the Detail %q", call, err, tt.want, tt.detail)
				}
			}
		})
	}
}
