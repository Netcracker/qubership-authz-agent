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
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"

	"authz-agent/internal/token/keys"
)

// maxNumericDate is the largest magnitude exp, nbf, and iat may have, in
// seconds: 2^53 - 1 (9007199254740991), the integer range I-JSON (RFC 7493)
// allows. Past it a float64 no longer holds every whole second, so the
// time read could differ from the one the provider wrote.
const maxNumericDate = 1<<53 - 1

// serviceAccountPrefix starts the sub of every token that a Kubernetes API
// server issues for a service account, system:serviceaccount:<namespace>:<name>.
const serviceAccountPrefix = "system:serviceaccount:"

// m2mRole is the realm role that makes a token M2M, whatever its level.
const m2mRole = "ROLE_M2M"

// checkTimes checks exp, nbf, and iat, and returns the time exp names. exp
// and iat are required; nbf is optional. exp and nbf are compared with now,
// with leeway either way. An exp before iat is refused, with no leeway. An iat
// later than now by more than leeway is refused only for a Kubernetes token,
// a token whose source is the provider [keys.KubernetesID].
func checkTimes(claims map[string]json.RawMessage, from keys.Source, now time.Time, leeway time.Duration) (time.Time, *Error) {
	exp, present, err := numericDate(claims, "exp")
	if err != nil {
		return time.Time{}, err
	}
	if !present {
		return time.Time{}, fail(CodeExpMissing, "token has no exp claim")
	}
	if !now.Before(exp.Add(leeway)) {
		return time.Time{}, fail(CodeExpired, "token expired at %s", exp.UTC().Format(time.RFC3339))
	}
	nbf, present, err := numericDate(claims, "nbf")
	if err != nil {
		return time.Time{}, err
	}
	if present && now.Before(nbf.Add(-leeway)) {
		return time.Time{}, fail(CodeNotYetValid, "token is not valid before %s", nbf.UTC().Format(time.RFC3339))
	}
	iat, present, err := numericDate(claims, "iat")
	if err != nil {
		return time.Time{}, err
	}
	if !present {
		return time.Time{}, fail(CodeIATMissing, "token has no iat claim")
	}
	if exp.Before(iat) {
		return time.Time{}, fail(CodeIATInvalid, "token expires at %s, before it was issued at %s", exp.UTC().Format(time.RFC3339), iat.UTC().Format(time.RFC3339))
	}
	if from.Kubernetes() && iat.After(now.Add(leeway)) {
		return time.Time{}, fail(CodeIATInvalid, "token was issued at %s, in the future", iat.UTC().Format(time.RFC3339))
	}
	return exp, nil
}

// numericDate reads the claim name as a number of seconds since the epoch;
// present is false when the payload has no such claim.
func numericDate(claims map[string]json.RawMessage, name string) (t time.Time, present bool, refused *Error) {
	raw, ok := claims[name]
	if !ok {
		return time.Time{}, false, nil
	}
	n, ok := decode(raw).(json.Number)
	if !ok {
		return time.Time{}, true, fail(CodeFormatInvalid, "claim %s is not a number", name)
	}
	seconds, parseErr := n.Float64()
	if parseErr != nil || math.Abs(seconds) > maxNumericDate {
		return time.Time{}, true, fail(CodeFormatInvalid, "claim %s is %s, outside ±%d seconds", name, short(n.String()), int64(maxNumericDate))
	}
	whole, fraction := math.Modf(seconds)
	return time.Unix(int64(whole), int64(fraction*float64(time.Second))), true, nil
}

// checkSubject refuses a sub that is a number, a boolean, a list, or an
// object. A Kubernetes token, one whose source is the provider
// [keys.KubernetesID], also needs a sub that starts with serviceAccountPrefix;
// any other token may have no sub or a null. The rest of the sub of a
// Kubernetes token is not parsed, because the namespace of the token comes from
// its kubernetes.io claim.
func checkSubject(claims map[string]json.RawMessage, from keys.Source) *Error {
	raw, present := claims["sub"]
	value := decode(raw)
	sub, isString := value.(string)
	if value != nil && !isString {
		return fail(CodeSubjectInvalid, "claim sub is %s, not a string", jsonType(value))
	}
	if !from.Kubernetes() {
		return nil
	}
	id := from.Provider.ID
	if !present {
		return fail(CodeSubjectInvalid, "token has no sub claim, and provider %q issues only service account tokens, whose sub starts with %s", id, serviceAccountPrefix)
	}
	if !isString {
		return fail(CodeSubjectInvalid, "claim sub is null, and provider %q issues only service account tokens, whose sub starts with %s", id, serviceAccountPrefix)
	}
	if !strings.HasPrefix(sub, serviceAccountPrefix) {
		return fail(CodeSubjectInvalid, "sub %s does not start with %s, and provider %q issues only service account tokens", short(sub), serviceAccountPrefix, id)
	}
	return nil
}

// checkRoles refuses a realm_access that is not an object, and a
// realm_access.roles that is not a list or holds a null, a list, or an object
// among its elements. Either claim may be absent or null. The detail names the
// JSON type at fault and quotes no value.
func checkRoles(claims map[string]json.RawMessage) *Error {
	access := decode(claims["realm_access"])
	if access == nil {
		return nil
	}
	object, isObject := access.(map[string]any)
	if !isObject {
		return fail(CodeRolesInvalid, "claim realm_access is %s, not an object", jsonType(access))
	}
	switch value := object["roles"].(type) {
	case nil:
		return nil
	case []any:
		for i, role := range value {
			switch role.(type) {
			case nil, []any, map[string]any:
				return fail(CodeRolesInvalid, "claim realm_access.roles holds %s at index %d, and a list of roles holds no null, list, or object", jsonType(role), i)
			}
		}
		return nil
	default:
		return fail(CodeRolesInvalid, "claim realm_access.roles is %s, not a list of roles", jsonType(value))
	}
}

// jsonType names the JSON type of value, a result of [decode], with its article.
func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case []any:
		return "a list"
	case map[string]any:
		return "an object"
	default:
		return "a number"
	}
}

// kindOf returns the kind of a token that a key of the source from verified.
func kindOf(from keys.Source) Kind {
	if from.Kubernetes() {
		return KindKubernetes
	}
	return KindIdentityProvider
}

// isM2M reports whether a token of the given kind with the claims s is M2M, as
// [Token.IsM2M] states.
func isM2M(kind Kind, s Standard) bool {
	if kind == KindKubernetes {
		return true
	}
	return namesM2M(s)
}

// namesM2M reports whether the level or the roles of s make a token M2M.
func namesM2M(s Standard) bool {
	level, _ := decode(s.Level).(string)
	if strings.EqualFold(level, "m2m") || strings.EqualFold(level, "key-manager") {
		return true
	}
	roles, _ := decode(s.Roles).([]any)
	return slices.Contains(roles, any(m2mRole))
}

// NamesM2M reports whether the claims of payload, the JSON text of a token's
// payload, make the token machine-to-machine by the rule that [Token.IsM2M]
// states for [KindIdentityProvider]: by the level claim or by a role. It checks
// neither the signature nor any claim, and it does not recognize a Kubernetes
// token, which only the key that verified it identifies. It returns false for a
// payload that is not a JSON object.
func NamesM2M(payload []byte) bool {
	claims, err := decodeClaims(payload)
	return err == nil && namesM2M(standardOf(claims))
}

// kubernetesAudience is the aud that a token of the provider
// [keys.KubernetesID] needs, in every installation and whatever its provider
// file holds.
const kubernetesAudience = "netcracker"

// checkAudience applies the audience of the provider of from, the same for a
// single provider and for each realm of a realms provider. A token of the
// provider [keys.KubernetesID] needs kubernetesAudience, and the
// [keys.Provider.Audience] of that provider is not read. The mode [keys.Ignore]
// lets every token pass. Any other mode, [keys.MatchAny] or an unset one,
// requires aud, a string or an array of strings, to name one of the audience
// values exactly.
func checkAudience(claims map[string]json.RawMessage, from keys.Source) *Error {
	p := from.Provider
	values := p.Audience.Values
	switch {
	case p.ID == keys.KubernetesID:
		values = []string{kubernetesAudience}
	case p.Audience.Mode == keys.Ignore:
		return nil
	}
	raw, present := claims["aud"]
	if !present {
		return fail(CodeAudienceMissing, "token has no aud claim, and provider %q requires one of %q", p.ID, values)
	}
	var audiences []string
	switch v := decode(raw).(type) {
	case string:
		audiences = []string{v}
	case []any:
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return fail(CodeAudienceInvalid, "aud holds a value that is not a string")
			}
			audiences = append(audiences, s)
		}
	default:
		return fail(CodeAudienceInvalid, "aud is neither a string nor an array of strings")
	}
	for _, aud := range audiences {
		if slices.Contains(values, aud) {
			return nil
		}
	}
	return fail(CodeAudienceInvalid, "aud %s names none of %q, the audience values of provider %q", shortList(audiences), values, p.ID)
}

// decode parses raw, the JSON text of a claim, with numbers as
// [json.Number]. It returns nil when raw holds no JSON value.
func decode(raw json.RawMessage) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	_ = dec.Decode(&v)
	return v
}
