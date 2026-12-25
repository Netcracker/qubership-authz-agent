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
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen/spectables"
	"authz-agent/internal/token/verify"
)

// The expected values in this file are what the specification's agent profile
// reads from the same claims.

const (
	userClaims = `{"sub": "u1", "preferred_username": "alice", "scope": "openid profile",
		"realm_access": {"roles": ["r1", "R2"]}}`
	// a service account of a client without the scope that adds client_id;
	// its token is M2M
	serviceClaims = `{"sub": "generated-id", "preferred_username": "service-account-c", "azp": "c",
		"scope": "profile", "realm_access": {"roles": ["ROLE_M2M"]}}`
)

func claimsOf(t testing.TB, text string) *jsonvalue.Object {
	t.Helper()
	v, err := jsonvalue.Decode([]byte(text))
	if err != nil {
		t.Fatalf("jsonvalue.Decode(%s): %v", text, err)
	}
	return v.(*jsonvalue.Object)
}

// tokenOf is the token with claims, M2M where [verify.NamesM2M] reports them so.
func tokenOf(claims *jsonvalue.Object) SubjectToken {
	return SubjectToken{Claims: claims, M2M: verify.NamesM2M([]byte(jsonvalue.Encode(claims)))}
}

func TestSubjectOfReadsTheMembersFromTheClaims(t *testing.T) {
	for _, tc := range []struct {
		name, claims, member string
		state                spectables.State
		value                string
	}{
		{"the name", userClaims, "name", spectables.StateValue, `"alice"`},
		{"the scopes", userClaims, "scopes", spectables.StateValue, `["openid","profile"]`},
		{"the roles", userClaims, "roles", spectables.StateValue, `["r1","R2"]`},
		{"scopes split at any white space", `{"scope": " a\tb\u001cc d "}`, "scopes", spectables.StateValue,
			`["a","b","c","d"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SubjectOf(tokenOf(claimsOf(t, tc.claims))).Values[specKey("subj", tc.member)]
			if value := valueText(got); got.State != tc.state || value != tc.value {
				t.Errorf("SubjectOf(%s): %s = %s %s, want %s %s", tc.claims, tc.member, got.State, value, tc.state,
					tc.value)
			}
		})
	}
}

// valueText is the JSON text of the value of r, "" for a state without one.
func valueText(r Resolved) string {
	if r.State != spectables.StateValue {
		return ""
	}
	return jsonvalue.Encode(r.Value)
}

// The type, the id, and isM2M of the subject are those the legacy service
// reads from the same token (TokenSubjectExtractor).
func TestSubjectOfReadsTheTypeAndTheIDByTheKindOfTheToken(t *testing.T) {
	const ids = `"sub": "s1", "client_id": "c1"`
	for _, tc := range []struct {
		name  string
		token SubjectToken
		typ   string
		id    string // "" for NULL
	}{
		{"a user", SubjectToken{Claims: claimsOf(t, `{`+ids+`}`)}, `"USER"`, `"s1"`},
		{"a user named as a service account", SubjectToken{Claims: claimsOf(t,
			`{`+ids+`, "preferred_username": "service-account-c"}`)}, `"USER"`, `"s1"`},
		{"an M2M token", SubjectToken{Claims: claimsOf(t, `{`+ids+`}`), M2M: true}, `"SERVICE"`, `"c1"`},
		{"an M2M token without client_id", SubjectToken{Claims: claimsOf(t, serviceClaims), M2M: true}, `"SERVICE"`, ""},
		{"an M2M token whose client_id is null", SubjectToken{Claims: claimsOf(t, `{"sub": "s1", "client_id": null}`),
			M2M: true}, `"SERVICE"`, ""},
		{"level external", SubjectToken{Claims: claimsOf(t, `{`+ids+`, "level": "external"}`)}, `"SERVICE"`, `"c1"`},
		{"level external in another case", SubjectToken{Claims: claimsOf(t, `{`+ids+`, "level": "External"}`)},
			`"SERVICE"`, `"c1"`},
		{"level external without client_id", SubjectToken{Claims: claimsOf(t, `{"sub": "s1", "level": "external"}`)},
			`"SERVICE"`, ""},
		{"level user", SubjectToken{Claims: claimsOf(t, `{`+ids+`, "level": "user"}`)}, `"USER"`, `"s1"`},
		{"a level that is a list", SubjectToken{Claims: claimsOf(t, `{`+ids+`, "level": ["external"]}`)}, `"USER"`,
			`"s1"`},
		{"an anonymous M2M token", SubjectToken{Claims: claimsOf(t, `{`+ids+`}`), M2M: true, Anonymous: true},
			`"ANONYMOUS"`, `"s1"`},
		{"an anonymous token without sub", SubjectToken{Claims: claimsOf(t, `{"client_id": "c1"}`), M2M: true,
			Anonymous: true}, `"ANONYMOUS"`, ""},
		{"no claims", SubjectToken{}, `"USER"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := SubjectOf(tc.token)
			claims := "none"
			if tc.token.Claims != nil {
				claims = jsonvalue.Encode(tc.token.Claims)
			}
			if got := valueText(s.Values[keySubjType]); got != tc.typ {
				t.Errorf("SubjectOf(claims %s, M2M %t, anonymous %t): type = %s, want %s", claims, tc.token.M2M,
					tc.token.Anonymous, got, tc.typ)
			}
			state := spectables.StateValue
			if tc.id == "" {
				state = spectables.StateNull
			}
			if got := s.Values[keySubjID]; got.State != state || valueText(got) != tc.id {
				t.Errorf("SubjectOf(claims %s, M2M %t, anonymous %t): id = %s %s, want %s %s", claims, tc.token.M2M,
					tc.token.Anonymous, got.State, valueText(got), state, tc.id)
			}
			if s.M2M != tc.token.M2M {
				t.Errorf("SubjectOf(claims %s, M2M %t, anonymous %t).M2M = %t, want %t", claims, tc.token.M2M,
					tc.token.Anonymous, s.M2M, tc.token.M2M)
			}
		})
	}
}

func TestSubjectOfReadsTheServiceAccountOfAKubernetesTokenOnly(t *testing.T) {
	const named = `{"sub": "system:serviceaccount:ns:sa", "kubernetes.io": {"namespace": "ns", "serviceaccount": {"name": "sa"}}}`
	for _, tc := range []struct {
		name, claims string
		kubernetes   bool
		state        spectables.State
		value        string
	}{
		{"a Kubernetes token", named, true, spectables.StateValue, `"sa"`},
		{"a Kubernetes token without a name", `{"kubernetes.io": {"serviceaccount": {}}}`, true, spectables.StateNull, ""},
		{"a Kubernetes token without kubernetes.io", `{}`, true, spectables.StateNull, ""},
		{"a null name", `{"kubernetes.io": {"serviceaccount": {"name": null}}}`, true, spectables.StateNull, ""},
		{"a name that is a number", `{"kubernetes.io": {"serviceaccount": {"name": 5}}}`, true, spectables.StateNull, ""},
		{"a name that is a boolean", `{"kubernetes.io": {"serviceaccount": {"name": true}}}`, true, spectables.StateNull, ""},
		{"a name that is a list", `{"kubernetes.io": {"serviceaccount": {"name": ["sa"]}}}`, true, spectables.StateNull, ""},
		{"a name that is an object", `{"kubernetes.io": {"serviceaccount": {"name": {"k": "v"}}}}`, true, spectables.StateNull, ""},
		{"a Keycloak token with the claim kubernetes.io", named, false, spectables.StateNull, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SubjectOf(SubjectToken{Claims: claimsOf(t, tc.claims), M2M: true,
				Kubernetes: tc.kubernetes}).Values[keySubjServiceAccount]
			if value := valueText(got); got.State != tc.state || value != tc.value {
				t.Errorf("SubjectOf(%s, Kubernetes %t): serviceAccount = %s %s, want %s %s", tc.claims, tc.kubernetes,
					got.State, value, tc.state, tc.value)
			}
		})
	}
}

// Providers other than Keycloak put roles or groups into these claims, and a
// token may carry them beside realm_access.
func TestSubjectOfReadsRolesFromRealmAccessOnly(t *testing.T) {
	const foreign = `"groups": ["g"], "roles": ["r"], "authorities": ["a"], "resource_access": {"app": {"roles": ["c"]}}`
	for _, tc := range []struct {
		name, claims string
		state        spectables.State
		value        string
	}{
		{"groups", `{"groups": ["g"]}`, spectables.StatePIPNull, ""},
		{"roles at the top level", `{"roles": ["r"]}`, spectables.StatePIPNull, ""},
		{"authorities", `{"authorities": ["a"]}`, spectables.StatePIPNull, ""},
		{"roles of a client", `{"resource_access": {"app": {"roles": ["c"]}}}`, spectables.StatePIPNull, ""},
		{"all four", `{` + foreign + `}`, spectables.StatePIPNull, ""},
		{"all four beside realm_access", `{` + foreign + `, "realm_access": {"roles": ["admin"]}}`, spectables.StateValue, `["admin"]`},
		{"all four beside an empty realm_access.roles", `{` + foreign + `, "realm_access": {"roles": []}}`, spectables.StateAbsent, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := SubjectOf(tokenOf(claimsOf(t, tc.claims)))
			got := s.Values[specKey("subj", "roles")]
			value := ""
			if got.State == spectables.StateValue {
				value = jsonvalue.Encode(got.Value)
			}
			if got.State != tc.state || value != tc.value {
				t.Errorf("SubjectOf(%s): roles = %s %s, want %s %s", tc.claims, got.State, value, tc.state, tc.value)
			}
			var texts []string
			if tc.state == spectables.StateValue {
				texts = []string{"admin"}
			}
			if !slices.Equal(s.Roles, texts) {
				t.Errorf("SubjectOf(%s): Roles = %q, want %q", tc.claims, s.Roles, texts)
			}
		})
	}
}

// Each row is a subject attribute read from a claim of one JSON type; the
// source names the golden of the legacy service that shows the state, the
// specification where no golden does, or the rule of the agent where the
// agent refuses the token that legacy reads.
func TestSubjectOfReadsAClaimByItsJSONType(t *testing.T) {
	for _, tc := range []struct {
		member, claims string
		state          spectables.State
		value          string
		source         string
	}{
		{"id", `{}`, spectables.StateNull, "", "golden ic72-sub-absent"},
		{"id", `{"sub": null}`, spectables.StateNull, "", "golden ic72-sub-null"},
		{"id", `{"sub": "u"}`, spectables.StateValue, `"u"`, "golden ic72-name-number"},
		{"id", `{"sub": 7}`, spectables.StateError, "", "ADR-0095 R21"},
		{"id", `{"sub": true}`, spectables.StateError, "", "ADR-0095 R21"},
		{"id", `{"sub": ["a", 1]}`, spectables.StateError, "", "ADR-0095 R21"},
		{"id", `{"sub": {"k": "v"}}`, spectables.StateError, "", "ADR-0095 R21"},
		{"id", `{"level": "external"}`, spectables.StateNull, "", "specification"},
		{"id", `{"level": "external", "client_id": null}`, spectables.StateNull, "", "specification"},
		{"id", `{"level": "external", "client_id": "c"}`, spectables.StateValue, `"c"`, "specification"},
		{"id", `{"level": "external", "client_id": 7}`, spectables.StateValue, `7`, "specification"},
		{"id", `{"level": "external", "client_id": true}`, spectables.StateValue, `true`, "specification"},
		{"id", `{"level": "external", "client_id": ["a", 1]}`, spectables.StateValue, `"[a, 1]"`, "specification"},
		{"id", `{"level": "external", "client_id": {"k": "v"}}`, spectables.StateValue, `{"k":"v"}`, "specification"},

		{"name", `{}`, spectables.StateNull, "", "golden ic72-sub-array, whose claims legacy drops"},
		{"name", `{"preferred_username": null}`, spectables.StateNull, "", "specification"},
		{"name", `{"preferred_username": "alice"}`, spectables.StateValue, `"alice"`, "golden ic72-sub-null"},
		{"name", `{"preferred_username": 7202}`, spectables.StateNull, "", "golden ic72-name-number"},
		{"name", `{"preferred_username": true}`, spectables.StateValue, `true`, "specification"},
		{"name", `{"preferred_username": ["a", 1]}`, spectables.StateValue, `"[a, 1]"`, "specification"},
		{"name", `{"preferred_username": {"k": "v"}}`, spectables.StateValue, `{"k":"v"}`, "specification"},

		{"scopes", `{}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": null}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": "a b"}`, spectables.StateValue, `["a","b"]`, "golden r68ts-bare-user"},
		{"scopes", `{"scope": "  "}`, spectables.StatePIPNull, "", "golden ts69-bare-service"},
		{"scopes", `{"scope": 5}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": true}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": ["openid"]}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": {"k": "v"}}`, spectables.StatePIPNull, "", "specification"},

		{"roles", `{}`, spectables.StatePIPNull, "", "golden ic72-sub-array, whose claims legacy drops"},
		{"roles", `{"realm_access": 5}`, spectables.StatePIPNull, "", "specification"},
		{"roles", `{"realm_access": {}}`, spectables.StatePIPNull, "", "specification"},
		{"roles", `{"realm_access": {"roles": null}}`, spectables.StatePIPNull, "", "specification"},
		{"roles", `{"realm_access": {"roles": "admin"}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": 5}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": true}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r"]}}`, spectables.StateValue, `["r"]`, "golden ic72-sub-null"},
		{"roles", `{"realm_access": {"roles": ["r", 5, true]}}`, spectables.StateValue, `["r",5,true]`, "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": []}}`, spectables.StateAbsent, "", "golden r29gaps-user-without-roles"},
		{"roles", `{"realm_access": {"roles": {"k": "v"}}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r", null]}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r", ["s"]]}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r", {"k": "v"}]}}`, spectables.StateError, "", "ADR-0095 R19"},
	} {
		t.Run(tc.member+" of "+tc.claims, func(t *testing.T) {
			got := SubjectOf(tokenOf(claimsOf(t, tc.claims))).Values[specKey("subj", tc.member)]
			value := ""
			if got.State == spectables.StateValue {
				value = jsonvalue.Encode(got.Value)
			}
			if got.State != tc.state || value != tc.value {
				t.Errorf("SubjectOf(%s): %s = %s %s, want %s %s (%s)", tc.claims, tc.member, got.State, value,
					tc.state, tc.value, tc.source)
			}
		})
	}
}

// Every claim reading answers every JSON type of a claim.
func TestEveryClaimReadingAnswersEveryClaimType(t *testing.T) {
	for name, r := range map[string]claimReading{"sub": subClaim, "client_id": clientIDClaim, "name": nameClaim,
		"serviceAccount": serviceAccountClaim, "scopes": scopeClaim, "roles": rolesClaim} {
		for c := range claimTypes {
			if r[c] == nil {
				t.Errorf("the %s reading has no state for a claim that is %s", name, c)
			}
		}
	}
}

// The state of a claim is the claim readings' alone: only token.claim calls a
// method of the claims object, and only token.read, which applies a claim
// reading, and token.external, which only tests a claim for subject.type, call
// token.claim.
func TestOnlyTheClaimReadingsReadTheClaims(t *testing.T) {
	fset := gotoken.NewFileSet()
	f, err := parser.ParseFile(fset, "subject.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := claimReadsPastTheTable(fset, f); len(got) > 0 {
		t.Errorf("subject.go reads the claims past token.read and a claim reading:\n%s", strings.Join(got, "\n"))
	}
}

func TestClaimReadsPastTheTableAreFoundWhateverHoldsTheClaims(t *testing.T) {
	const src = `package regogen

func SubjectOf(claims *jsonvalue.Object) {
	claims.Get("preferred_username")
	_ = jsonvalue.NewObject()
}

func (t token) name() {
	c := t.claims
	c.Keys()
	t.claim("preferred_username")
}
`
	fset := gotoken.NewFileSet()
	f, err := parser.ParseFile(fset, "bypass.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bypass.go:4:2: SubjectOf calls Get", "bypass.go:10:2: name calls Keys",
		"bypass.go:11:2: name calls claim"}
	if got := claimReadsPastTheTable(fset, f); !slices.Equal(got, want) {
		t.Errorf("claimReadsPastTheTable(bypass.go) = %q, want %q", got, want)
	}
}

// claimReadsPastTheTable lists the calls in f that read the claims outside
// token.claim, or call token.claim outside token.read and the subject type:
// any call of a method of [jsonvalue.Object] on a receiver that is not a
// package, whatever variable holds the object.
func claimReadsPastTheTable(fset *gotoken.FileSet, f *ast.File) []string {
	objectMethods := map[string]bool{}
	ot := reflect.TypeFor[*jsonvalue.Object]()
	for i := range ot.NumMethod() {
		objectMethods[ot.Method(i).Name] = true
	}
	imports := map[string]bool{}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		imports[path.Base(p)] = true
	}
	var found []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && (imports[id.Name] || id.Name == "jsonvalue") {
				return true
			}
			name := sel.Sel.Name
			bad := objectMethods[name] && fn.Name.Name != "claim" ||
				name == "claim" && fn.Name.Name != "read" && fn.Name.Name != "external"
			if bad {
				found = append(found, fmt.Sprintf("%s: %s calls %s", fset.Position(call.Pos()), fn.Name.Name, name))
			}
			return true
		})
	}
	return found
}

func TestSubjectOfReadsTheTextOfEachRole(t *testing.T) {
	s := SubjectOf(SubjectToken{Claims: claimsOf(t, `{"realm_access": {"roles": ["a", 5, 1.5, true, false]}}`)})
	if want := []string{"a", "5", "1.5", "True", "False"}; !slices.Equal(s.Roles, want) {
		t.Errorf("SubjectOf().Roles = %q, want %q", s.Roles, want)
	}
}

// A null, a list, or an object, which no role the agent reads can be, keeps
// its Java text for the entitlements, whose resourceType may be any of them.
func TestTheTextOfAValueThatIsNoRole(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{`null`, "None"},
		{`["a", 1.5]`, "[a, 1.5]"},
		{`{"k": "v"}`, "{k=v}"},
		{`[["x"]]`, "[[x]]"},
	} {
		v, err := jsonvalue.Decode([]byte(tc.value))
		if err != nil {
			t.Fatal(err)
		}
		if got := roleText(v); got != tc.want {
			t.Errorf("roleText(%s) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

// The module reads the subject that Apply puts into the request.
func TestSubjectApplyFeedsTheModule(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.type == 'SERVICE'"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, tc := range []struct {
		name, claims string
		want         bool
	}{
		{"a service account", serviceClaims, true},
		{"a user", userClaims, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}}
			SubjectOf(tokenOf(claimsOf(t, tc.claims))).Apply(&req)
			if got := evalModule(t, m, req); got != tc.want {
				t.Errorf("allow = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAConditionReadsTheServiceAccountOfAKubernetesToken(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.serviceAccount == 'sa'"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, tc := range []struct {
		name  string
		token SubjectToken
		want  bool
	}{
		{"the service account sa", SubjectToken{Kubernetes: true, M2M: true,
			Claims: claimsOf(t, `{"kubernetes.io": {"serviceaccount": {"name": "sa"}}}`)}, true},
		{"another service account", SubjectToken{Kubernetes: true, M2M: true,
			Claims: claimsOf(t, `{"kubernetes.io": {"serviceaccount": {"name": "sb"}}}`)}, false},
		{"a Keycloak token that names sa", SubjectToken{M2M: true,
			Claims: claimsOf(t, `{"kubernetes.io": {"serviceaccount": {"name": "sa"}}}`)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}}
			SubjectOf(tc.token).Apply(&req)
			if got := evalModule(t, m, req); got != tc.want {
				t.Errorf("allow = %v, want %v", got, tc.want)
			}
		})
	}
}

// A claim the legacy service reads as no value decides a rule as that value
// does: a name that is a number is NULL to an ALLOW rule and to a DENY rule,
// a null sub is NULL to an ALLOW rule, and in a DENY rule roles without
// realm_access fail IS EMPTY and null roles fail IS NOT EMPTY, while an
// empty role list makes IS NOT EMPTY false there.
func TestSubjectApplyDecidesAClaimWithoutAValue(t *testing.T) {
	for _, tc := range []struct {
		name, algorithm, effect, condition, claims string
		want                                       bool
	}{
		{"a name that is a number is NULL", "DENY_UNLESS_PERMIT", "ALLOW",
			"subject.name IS NULL OR resource.a == 'y'", `{"sub": "u", "preferred_username": 7202}`, true},
		{"a name that is a number is NULL to a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.name IS NULL", `{"sub": "u", "preferred_username": 7202}`, false},
		{"a null sub is NULL", "DENY_UNLESS_PERMIT", "ALLOW",
			"subject.id IS NULL OR resource.a == 'y'", `{"sub": null}`, true},
		{"roles without realm_access fail IS EMPTY in a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.roles IS EMPTY", `{"sub": "u"}`, false},
		{"null roles fail IS NOT EMPTY in a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.roles IS NOT EMPTY", `{"sub": "u", "realm_access": {"roles": null}}`, false},
		{"an empty role list ends IS NOT EMPTY in a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.roles IS NOT EMPTY", `{"sub": "u", "realm_access": {"roles": []}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Generate(tenantWithSet(t, tc.algorithm, tc.effect, tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			b, err := ReadBody([]byte(`{"operation": "read", "resourceType": "doc", "resource": {"a": "n"}}`))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			req := Request{Body: b, Values: map[string]Resolved{}}
			m.Resolve(b, req.Values)
			SubjectOf(tokenOf(claimsOf(t, tc.claims))).Apply(&req)
			if got := evalModule(t, m, req); got != tc.want {
				t.Errorf("allow(%s %s %q, claims %s) = %v, want %v", tc.algorithm, tc.effect, tc.condition,
					tc.claims, got, tc.want)
			}
		})
	}
}
