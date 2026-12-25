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
	"strconv"
	"strings"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/regogen/spectables"
)

// The keys of the subject's members ([Ref.Key]).
var (
	keySubjID             = specKey("subj", "id")
	keySubjName           = specKey("subj", "name")
	keySubjType           = specKey("subj", "type")
	keySubjServiceAccount = specKey("subj", "serviceAccount")
	keySubjScopes         = specKey("subj", "scopes")
	keySubjRoles          = specKey("subj", "roles")
)

// The values of subject.type.
const (
	typeUser      = "USER"
	typeService   = "SERVICE"
	typeAnonymous = "ANONYMOUS"
)

// Subject is the subject of a request as a module reads it.
type Subject struct {
	// Values holds the value of subject.id, name, type, serviceAccount,
	// scopes, and roles, by [Ref.Key].
	Values map[string]Resolved
	// Roles holds the text of each role, which a simplified policy matches.
	Roles []string
	// M2M is the value of subject.isM2M.
	M2M bool
}

// SubjectToken is the token that [SubjectOf] reads a subject from. Choosing the
// token and checking it are the caller's.
type SubjectToken struct {
	// Claims is the payload of the token, nil for none.
	Claims *jsonvalue.Object
	// M2M is whether the token is a machine-to-machine one, as
	// [authz-agent/internal/token/verify.Token.IsM2M] states. SubjectOf does not
	// work it out from Claims.
	M2M bool
	// Kubernetes is whether the token is a Kubernetes service account token,
	// as [authz-agent/internal/token/verify.Token.Kubernetes] states.
	// SubjectOf reads the claim kubernetes.io only in such a token.
	Kubernetes bool
	// Anonymous is set for a request that names an anonymous subject.
	Anonymous bool
}

// SubjectOf reads the subject from its token. subject.isM2M is st.M2M.
// subject.type is ANONYMOUS for an anonymous request, else SERVICE for an M2M
// token and for one whose claim level is external in any case, else USER.
//
// subject.id reads the claim client_id of a SERVICE and the claim sub of any
// other subject; subject.name reads preferred_username, subject.scopes the claim
// scope, and subject.roles realm_access.roles. The state each of them gets
// for every JSON type of its claim, a missing or null claim included, is the
// table of claim readings: [clientIDClaim], [subClaim], [nameClaim],
// [scopeClaim], and [rolesClaim].
//
// subject.serviceAccount is the name in the claim kubernetes.io of a Kubernetes
// token, by [serviceAccountClaim], and NULL for any other token, whatever its
// claims are.
func SubjectOf(st SubjectToken) Subject {
	claims := st.Claims
	if claims == nil {
		claims = jsonvalue.NewObject()
	}
	t := token{claims: claims}
	s := Subject{Values: make(map[string]Resolved, 6), M2M: st.M2M}
	s.Values[keySubjName] = t.read(nameClaim, "preferred_username")
	typ, id, reading := typeUser, "sub", subClaim
	switch {
	case st.Anonymous:
		typ = typeAnonymous
	case st.M2M || t.external():
		typ, id, reading = typeService, "client_id", clientIDClaim
	}
	s.Values[keySubjID] = t.read(reading, id)
	s.Values[keySubjType] = Resolved{State: spectables.StateValue, Value: typ}
	s.Values[keySubjServiceAccount] = Resolved{State: spectables.StateNull}
	if st.Kubernetes {
		s.Values[keySubjServiceAccount] = t.read(serviceAccountClaim, "kubernetes.io", "serviceaccount", "name")
	}
	s.Values[keySubjScopes] = t.read(scopeClaim, "scope")
	roles := t.read(rolesClaim, "realm_access", "roles")
	s.Values[keySubjRoles] = roles
	if l, ok := roles.Value.([]jsonvalue.Value); ok {
		for _, r := range l {
			s.Roles = append(s.Roles, roleText(r))
		}
	}
	return s
}

// Apply sets in req the subject's values, its roles, and subject.isM2M.
func (s Subject) Apply(req *Request) {
	if req.Values == nil {
		req.Values = map[string]Resolved{}
	}
	for k, v := range s.Values {
		req.Values[k] = v
	}
	req.Roles, req.M2M = s.Roles, s.M2M
}

type token struct{ claims *jsonvalue.Object }

// claimType is the JSON type of a claim, a missing claim included.
type claimType int

const (
	claimMissing claimType = iota
	claimNull
	claimString
	claimNumber
	claimBool
	claimList
	claimObject
	claimTypes
)

var claimTypeNames = [claimTypes]string{"missing", "null", "string", "number", "boolean", "list", "object"}

func (c claimType) String() string { return claimTypeNames[c] }

func typeOfClaim(v jsonvalue.Value, ok bool) claimType {
	if !ok {
		return claimMissing
	}
	switch v.(type) {
	case nil:
		return claimNull
	case string:
		return claimString
	case jsonvalue.Number:
		return claimNumber
	case bool:
		return claimBool
	case []jsonvalue.Value:
		return claimList
	}
	return claimObject
}

// claimReading gives a subject attribute its state and value from one claim,
// by the JSON type of the claim. subject.id, name, serviceAccount, scopes, and
// roles take their value from a claim only through a claim reading ([token.read]), so
// the state of a claim to which legacy gives no value is set in the readings
// and nowhere else. subject.type only tests whether a claim is a given string,
// and reads it with [token.claim].
type claimReading [claimTypes]func(v jsonvalue.Value) Resolved

// The claim readings of the subject's attributes.
var (
	// subClaim is subject.id read from sub: a string is itself, and a missing
	// or null claim is NULL. Every other claim is ERROR, and no verified token
	// holds one ([authz-agent/internal/token/verify.CodeSubjectInvalid]).
	subClaim = claimReading{
		claimMissing: stateOnly(spectables.StateNull), claimNull: stateOnly(spectables.StateNull),
		claimString: itself, claimNumber: stateOnly(spectables.StateError), claimBool: stateOnly(spectables.StateError),
		claimList: stateOnly(spectables.StateError), claimObject: stateOnly(spectables.StateError),
	}
	// clientIDClaim is subject.id read from client_id: a missing or null claim
	// is NULL, a list is its Java text, and any other value is itself.
	clientIDClaim = claimReading{
		claimMissing: stateOnly(spectables.StateNull), claimNull: stateOnly(spectables.StateNull),
		claimString: itself, claimNumber: itself, claimBool: itself, claimList: javaText, claimObject: itself,
	}
	// nameClaim is subject.name: clientIDClaim, except that a number is NULL.
	nameClaim = claimReading{
		claimMissing: stateOnly(spectables.StateNull), claimNull: stateOnly(spectables.StateNull),
		claimString: itself, claimNumber: stateOnly(spectables.StateNull), claimBool: itself, claimList: javaText,
		claimObject: itself,
	}
	// serviceAccountClaim is subject.serviceAccount: a string is itself, and
	// any other claim is NULL.
	serviceAccountClaim = claimReading{
		claimMissing: stateOnly(spectables.StateNull), claimNull: stateOnly(spectables.StateNull),
		claimString: itself, claimNumber: stateOnly(spectables.StateNull), claimBool: stateOnly(spectables.StateNull),
		claimList: stateOnly(spectables.StateNull), claimObject: stateOnly(spectables.StateNull),
	}
	// scopeClaim is subject.scopes: a string split at white space, and
	// PIP_NULL for a string that holds no scope and for any other claim.
	scopeClaim = claimReading{
		claimMissing: stateOnly(spectables.StatePIPNull), claimNull: stateOnly(spectables.StatePIPNull),
		claimString: splitScopes, claimNumber: stateOnly(spectables.StatePIPNull),
		claimBool: stateOnly(spectables.StatePIPNull), claimList: stateOnly(spectables.StatePIPNull),
		claimObject: stateOnly(spectables.StatePIPNull),
	}
	// rolesClaim is subject.roles: a missing or null claim is PIP_NULL, a
	// null collection; an empty list is ABSENT, a subject without roles; a
	// list of strings, numbers, and booleans is itself. Every other claim is
	// ERROR, and no verified token holds one
	// ([authz-agent/internal/token/verify.CodeRolesInvalid]).
	rolesClaim = claimReading{
		claimMissing: stateOnly(spectables.StatePIPNull), claimNull: stateOnly(spectables.StatePIPNull),
		claimString: stateOnly(spectables.StateError), claimNumber: stateOnly(spectables.StateError),
		claimBool: stateOnly(spectables.StateError), claimList: roleList,
		claimObject: stateOnly(spectables.StateError),
	}
)

func stateOnly(st spectables.State) func(jsonvalue.Value) Resolved {
	return func(jsonvalue.Value) Resolved { return Resolved{State: st} }
}

func itself(v jsonvalue.Value) Resolved { return Resolved{State: spectables.StateValue, Value: v} }

func javaText(v jsonvalue.Value) Resolved {
	return Resolved{State: spectables.StateValue, Value: legacyvalue.Text(v)}
}

func splitScopes(v jsonvalue.Value) Resolved {
	scopes := strings.FieldsFunc(v.(string), isPySpace)
	if len(scopes) == 0 {
		return Resolved{State: spectables.StatePIPNull}
	}
	l := make([]jsonvalue.Value, len(scopes))
	for i, x := range scopes {
		l[i] = x
	}
	return Resolved{State: spectables.StateValue, Value: l}
}

func roleList(v jsonvalue.Value) Resolved {
	l := v.([]jsonvalue.Value)
	if len(l) == 0 {
		return Resolved{State: spectables.StateAbsent}
	}
	for _, r := range l {
		switch r.(type) {
		case nil, []jsonvalue.Value, *jsonvalue.Object:
			return Resolved{State: spectables.StateError}
		}
	}
	return Resolved{State: spectables.StateValue, Value: v}
}

// claim is the claim at path: every step but the last names a member of an
// object, and a step that is not an object leaves the claim missing.
func (t token) claim(path ...string) (jsonvalue.Value, bool) {
	var v jsonvalue.Value = t.claims
	for _, name := range path {
		o, ok := v.(*jsonvalue.Object)
		if !ok {
			return nil, false
		}
		if v, ok = o.Get(name); !ok {
			return nil, false
		}
	}
	return v, true
}

// read is the attribute r reads from the claim at path.
func (t token) read(r claimReading, path ...string) Resolved {
	v, ok := t.claim(path...)
	return r[typeOfClaim(v, ok)](v)
}

// external reports whether the claim level is the string external in any case.
func (t token) external() bool {
	level, _ := t.claim("level")
	s, ok := level.(string)
	return ok && strings.EqualFold(s, "external")
}

// isPySpace reports the characters at which the specification splits the
// claim scope: those of Python's str.split, which are Go's white space and
// the separators U+001C to U+001F.
func isPySpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f,
		0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// roleText is the text of a role that a simplified policy matches: a string
// as itself, a number as written, true, false, and null as Python prints
// them (True, False, None), and a list or an object as its Java text.
func roleText(v jsonvalue.Value) string {
	switch v := v.(type) {
	case string:
		return v
	case jsonvalue.Number:
		return string(v)
	case bool:
		return strings.ToUpper(strconv.FormatBool(v)[:1]) + strconv.FormatBool(v)[1:]
	case nil:
		return "None"
	}
	return legacyvalue.Text(v)
}
