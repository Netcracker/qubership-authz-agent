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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/baseproviders"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/ctxmanager"
	"github.com/valyala/fasthttp"

	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

// checkRoutes are one route of each form of a check request.
var checkRoutes = []struct{ name, method, path string }{
	{"check", http.MethodPost, "/access/v1/check/resource"},
	{"bulk", http.MethodPost, "/access/v1/check/resource/bulk"},
	{"filter", http.MethodGet, "/access/v1/check/filter"},
}

// admissionBench serves checkRoutes with an admission over the tokens of one
// issuer, and records what the admission does with a request.
type admissionBench struct {
	issuer *tokentest.Issuer
	app    *fiber.App
	// defaultTenant is what the admission reads as the default tenant.
	defaultTenant string
	// seen is what the request in progress did so far.
	seen      *observed
	verifier  *verify.Verifier
	admission *admission
	// cluster issues Kubernetes tokens, which clusterVerifier verifies.
	// clusterToken is the last of them.
	cluster         *tokentest.Issuer
	clusterVerifier *verify.Verifier
	clusterToken    string
}

// observed is what the admission did with one request.
type observed struct {
	// path is the path of the request.
	path string
	// verified holds the tokens given to the verifier, calls the calls of
	// evaluate and deny, and claims and kind those given to evaluate.
	verified []string
	calls    []string
	claims   json.RawMessage
	kind     verify.Kind
	// defaultReads counts the reads of the default tenant.
	defaultReads int
	log          levels
	// contexts holds the request ids of the contexts that the verifier and
	// the logger got.
	contexts contextIDs
}

func (o *observed) DebugC(ctx context.Context, format string, args ...any) {
	o.contexts.record(ctx)
	o.log.DebugC(ctx, format, args...)
}

func (o *observed) WarnC(ctx context.Context, format string, args ...any) {
	o.contexts.record(ctx)
	o.log.WarnC(ctx, format, args...)
}

func (o *observed) ErrorC(ctx context.Context, format string, args ...any) {
	o.contexts.record(ctx)
	o.log.ErrorC(ctx, format, args...)
}

// Verify refuses a raw that is a reason code with that code, and verifies any
// other one against the keys of the issuer.
func (b *admissionBench) Verify(ctx context.Context, raw string) (*verify.Token, error) {
	b.seen.verified = append(b.seen.verified, raw)
	b.seen.contexts.record(ctx)
	if strings.HasPrefix(raw, "TOKEN_") {
		return nil, &verify.Error{Code: verify.Code(raw), Detail: "unverified text"}
	}
	if raw == b.clusterToken {
		return b.clusterVerifier.Verify(ctx, raw)
	}
	return b.verifier.Verify(ctx, raw)
}

func newAdmissionBench(t *testing.T) *admissionBench {
	t.Helper()
	b := &admissionBench{issuer: tokentest.NewIssuer(), cluster: tokentest.NewIssuer(), defaultTenant: "d", seen: &observed{}}
	t.Cleanup(b.issuer.Close)
	t.Cleanup(b.cluster.Close)
	set, err := keys.New(b.issuer.Config(), keys.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.verifier = verify.New(set, verify.Options{})
	b.clusterVerifier = verify.New(b.cluster.KubernetesKeys(), verify.Options{Admit: func(*verify.Token) *verify.Error { return nil }})
	b.admission = &admission{verifier: b, defaultTenant: func() string {
		b.seen.defaultReads++
		return b.defaultTenant
	}}
	b.app = fiber.New(fiber.Config{Immutable: true, DisableStartupMessage: true})
	b.app.Use(platformContext, (&Server{}).requestID)
	for _, r := range checkRoutes {
		b.app.All(r.path, func(c *fiber.Ctx) error {
			return b.admission.admit(c, func(q admitted) error {
				var claims struct{ Sub string }
				if err := json.Unmarshal(q.claims, &claims); err != nil {
					t.Errorf("claims %s: %v", q.claims, err)
				}
				b.seen.claims, b.seen.kind = q.claims, q.kind
				b.seen.calls = append(b.seen.calls, fmt.Sprintf("evaluate %s in %s anonymous=%t m2m=%t", claims.Sub, q.tenant, q.anonymous, q.m2m))
				return nil
			}, func(tenant, reason string) error {
				b.seen.calls = append(b.seen.calls, fmt.Sprintf("deny in %s: %s", tenant, reason))
				return nil
			})
		})
	}
	return b
}

// token returns a token of the user sub that holds more, a JSON object, over
// the claims every token has. The payload holds each value of more as it is
// written there, escapes included.
func (b *admissionBench) token(t *testing.T, sub, more string) string {
	t.Helper()
	extra := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(more), &extra); err != nil {
		t.Fatal(err)
	}
	claims := b.issuer.Claims()
	claims["sub"] = sub
	for name, value := range extra {
		claims[name] = value
	}
	return b.issuer.Sign(claims)
}

func (b *admissionBench) m2m(t *testing.T) string {
	return "Bearer " + b.token(t, "m2m", `{"level": "m2m"}`)
}

// kubernetes returns a header with the token of the service account app of the
// namespace ns.
func (b *admissionBench) kubernetes(t *testing.T) string {
	t.Helper()
	claims := b.cluster.Claims()
	claims["sub"], claims["aud"] = "system:serviceaccount:ns:app", []string{"netcracker"}
	b.clusterToken = b.cluster.Sign(claims)
	return "Bearer " + b.clusterToken
}

// ofTenant returns a header with a token of the user sub, whose tenant-id is
// claim, a JSON value.
func (b *admissionBench) ofTenant(t *testing.T, sub, claim string) string {
	return "Bearer " + b.token(t, sub, `{"tenant-id": `+claim+`}`)
}

// header is one header line of a request, so that a name can repeat.
type header struct{ name, value string }

// ask sends a request to each of checkRoutes and checks that each gets want:
// the calls of evaluate and deny, or the refusal, as outcomeOf writes it.
func (b *admissionBench) ask(t *testing.T, query, want string, headers ...header) {
	t.Helper()
	b.askAndCheck(t, query, want, func(*testing.T, *observed) {}, headers...)
}

// askAndCheck does what ask does, and has check read what the admission did
// with the request to each route.
func (b *admissionBench) askAndCheck(t *testing.T, query, want string, check func(*testing.T, *observed), headers ...header) {
	t.Helper()
	for _, r := range checkRoutes {
		t.Run(r.name, func(t *testing.T) {
			seen := &observed{path: r.path}
			b.seen, b.admission.log = seen, lineLogger{seen}
			req := httptest.NewRequest(r.method, r.path+query, nil)
			for _, h := range headers {
				req.Header.Add(h.name, h.value)
			}
			resp, err := b.app.Test(req, -1)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			got := outcomeOf(resp, seen.calls)
			if got != want {
				t.Errorf("outcome = %s, want %s", got, want)
			}
			if len(body) != 0 {
				t.Errorf("body = %q, want none", body)
			}
			if resp.Header.Get("X-Request-Id") == "" {
				t.Error("the response has no X-Request-Id")
			}
			check(t, seen)
		})
	}
}

// outcomeOf is the calls of evaluate and deny, and for a status other than
// 200 the status, its challenge, and its Retry-After.
func outcomeOf(resp *http.Response, calls []string) string {
	parts := slices.Clone(calls)
	if resp.StatusCode != http.StatusOK {
		parts = append(parts, fmt.Sprint(resp.StatusCode))
	}
	for _, name := range []string{"WWW-Authenticate", "Retry-After"} {
		if v := resp.Header.Get(name); v != "" {
			parts = append(parts, name+": "+v)
		}
	}
	return strings.Join(parts, ", ")
}

const (
	noToken      = `401, WWW-Authenticate: Bearer`
	invalidToken = `401, WWW-Authenticate: Bearer error="invalid_token"`
	tryLater     = `503, Retry-After: 60`
)

// refusingCodes are the codes of a verifier that refuse the token itself,
// rather than report that its keys are not available.
var refusingCodes = []verify.Code{
	verify.CodeFormatInvalid, verify.CodeAlgNotAllowed, verify.CodeIssuerUnknown, verify.CodeKIDMissing, verify.CodeKIDUnknown,
	verify.CodeSignatureInvalid, verify.CodeExpMissing, verify.CodeExpired, verify.CodeNotYetValid, verify.CodeIATMissing,
	verify.CodeIATInvalid, verify.CodeAudienceMissing, verify.CodeAudienceInvalid, verify.CodeSubjectInvalid,
	verify.CodeNamespaceNotAllowed, verify.CodeRolesInvalid,
}

func TestAdmit_RefusesTheCallerTokenWith401(t *testing.T) {
	b := newAdmissionBench(t)
	for _, code := range refusingCodes {
		t.Run(string(code), func(t *testing.T) {
			b.ask(t, "", invalidToken, header{"Authorization", "Bearer " + string(code)})
		})
	}
	t.Run("no Authorization", func(t *testing.T) { b.ask(t, "", noToken) })
	t.Run("no Authorization beside a valid Incoming-Token", func(t *testing.T) {
		b.ask(t, "", noToken, header{"Incoming-Token", b.m2m(t)})
	})
	t.Run("keys not available", func(t *testing.T) {
		b.ask(t, "", tryLater, header{"Authorization", "Bearer " + string(verify.CodeKeysUnavailable)})
	})
}

func TestAdmit_ARefusedIncomingTokenDeniesWith200(t *testing.T) {
	b := newAdmissionBench(t)
	caller := header{"Authorization", b.m2m(t)}
	anonymous := header{"Authorization-Type", "anonymous"}
	for _, code := range refusingCodes {
		t.Run(string(code), func(t *testing.T) {
			incoming := header{"Incoming-Token", "Bearer " + string(code)}
			b.ask(t, "?tenant_id=a", "deny in a: "+string(code), caller, incoming)
			t.Run("anonymous", func(t *testing.T) {
				b.ask(t, "?tenant_id=a", "deny in a: "+string(code), caller, incoming, anonymous)
			})
		})
	}
	t.Run("another scheme, anonymous", func(t *testing.T) {
		b.ask(t, "?tenant_id=a", "deny in a: TOKEN_SCHEME_INVALID", caller, header{"Incoming-Token", "Basic dTpw"}, anonymous)
	})
	expired := header{"Incoming-Token", "Bearer " + string(verify.CodeExpired)}
	t.Run("keys not available", func(t *testing.T) {
		b.ask(t, "?tenant_id=a", tryLater, header{"Authorization", b.ofTenant(t, "c", `"b"`)},
			header{"Incoming-Token", "Bearer " + string(verify.CodeKeysUnavailable)})
	})
	t.Run("a caller of another tenant", func(t *testing.T) {
		b.ask(t, "?tenant_id=a", "403", header{"Authorization", b.ofTenant(t, "c", `"b"`)}, expired)
	})
	t.Run("the default tenant before its translation", func(t *testing.T) {
		b.defaultTenant = ""
		b.ask(t, "", tryLater, caller, expired)
	})
}

func TestAdmit_ChecksTheCallerFirst(t *testing.T) {
	b := newAdmissionBench(t)
	for _, c := range []struct {
		caller, user verify.Code
		want, status string
	}{
		{verify.CodeExpired, verify.CodeKeysUnavailable, invalidToken, "401"},
		{verify.CodeKeysUnavailable, verify.CodeExpired, tryLater, "503"},
	} {
		t.Run(string(c.caller)+" before "+string(c.user), func(t *testing.T) {
			b.askAndCheck(t, "", c.want, func(t *testing.T, seen *observed) {
				if want := []string{string(c.caller)}; !slices.Equal(seen.verified, want) {
					t.Errorf("tokens verified = %q, want %q", seen.verified, want)
				}
				want := []string{"debug: request refused path=" + seen.path + " status=" + c.status + " header=Authorization reason=" + string(c.caller)}
				if !slices.Equal(seen.log.lines, want) {
					t.Errorf("lines = %q, want %q", seen.log.lines, want)
				}
			}, header{"Authorization", "Bearer " + string(c.caller)}, header{"Incoming-Token", "Bearer " + string(c.user)})
		})
	}
	t.Run("then Incoming-Token, each once", func(t *testing.T) {
		caller, user := b.m2m(t), b.ofTenant(t, "u", `"a"`)
		want := []string{strings.TrimPrefix(caller, "Bearer "), strings.TrimPrefix(user, "Bearer ")}
		b.askAndCheck(t, "", "evaluate u in a anonymous=false m2m=false", func(t *testing.T, seen *observed) {
			if !slices.Equal(seen.verified, want) {
				t.Errorf("tokens verified = %q, want %q", seen.verified, want)
			}
		}, header{"Authorization", caller}, header{"Incoming-Token", user})
	})
}

func TestAdmit_ReadsTheSchemeOfEachHeader(t *testing.T) {
	b := newAdmissionBench(t)
	caller, user := b.m2m(t), b.ofTenant(t, "u", `"a"`)
	bare := func(token string) string { return strings.TrimPrefix(token, "Bearer ") }
	const callerDecides = "evaluate m2m in d anonymous=false m2m=true"
	const userDecides = "evaluate u in a anonymous=false m2m=false"
	const schemeDenied = "deny in d: TOKEN_SCHEME_INVALID"
	for _, c := range []struct {
		name    string
		headers []header
		want    string
	}{
		{"Authorization in lower case", []header{{"Authorization", "bearer " + bare(caller)}}, callerDecides},
		{"Authorization with two spaces", []header{{"Authorization", "Bearer  " + bare(caller)}}, callerDecides},
		{"Authorization without a scheme", []header{{"Authorization", bare(caller)}}, noToken},
		{"Authorization of another scheme", []header{{"Authorization", "Basic " + bare(caller)}}, noToken},
		{"Authorization with a scheme alone", []header{{"Authorization", "Bearer"}}, noToken},
		{"the last Authorization", []header{{"Authorization", "Basic x"}, {"Authorization", caller}}, callerDecides},
		{"an empty last Authorization", []header{{"Authorization", caller}, {"Authorization", ""}}, noToken},
		{"Incoming-Token in lower case", []header{{"Authorization", caller}, {"Incoming-Token", "bearer " + bare(user)}}, userDecides},
		{"Incoming-Token without a scheme", []header{{"Authorization", caller}, {"Incoming-Token", bare(user)}}, schemeDenied},
		{"Incoming-Token of another scheme", []header{{"Authorization", caller}, {"Incoming-Token", "Basic " + bare(user)}}, schemeDenied},
		{"an empty Incoming-Token", []header{{"Authorization", caller}, {"Incoming-Token", ""}}, callerDecides},
		{"Incoming-Token, empty then valid", []header{{"Authorization", caller}, {"Incoming-Token", ""}, {"Incoming-Token", user}}, userDecides},
		{"Incoming-Token, valid then empty", []header{{"Authorization", caller}, {"Incoming-Token", user}, {"Incoming-Token", ""}}, callerDecides},
		{"Incoming-Token, valid then refused", []header{{"Authorization", caller}, {"Incoming-Token", user},
			{"Incoming-Token", "Bearer TOKEN_EXPIRED"}}, "deny in d: TOKEN_EXPIRED"},
		{"the last Authorization-Type", []header{{"Authorization", caller}, {"Authorization-Type", "x"},
			{"Authorization-Type", "anonymous"}}, "evaluate m2m in d anonymous=true m2m=true"},
		{"Authorization-Type in another case", []header{{"Authorization", caller}, {"Authorization-Type", "Anonymous"}}, callerDecides},
		{"a last Authorization-Type that is not anonymous", []header{{"Authorization", caller}, {"Authorization-Type", "anonymous"},
			{"Authorization-Type", "x"}}, callerDecides},
	} {
		t.Run(c.name, func(t *testing.T) { b.ask(t, "", c.want, c.headers...) })
	}
}

func TestAdmit_OnlyAnM2MSubjectIsAnonymous(t *testing.T) {
	b := newAdmissionBench(t)
	reader, adm := b.ofTenant(t, "reader", `"a"`), b.ofTenant(t, "admin", `"a"`)
	external := "Bearer " + b.token(t, "external", `{"tenant-id": "a", "level": "external"}`)
	externalM2M := "Bearer " + b.token(t, "external", `{"level": "external", "realm_access": {"roles": ["ROLE_M2M"]}}`)
	incoming := func(value string) []header { return []header{{"Incoming-Token", value}} }
	for _, c := range []struct {
		name, caller string
		user         []header
		want         string
	}{
		{"a reader calls for an admin", reader, incoming(adm), "evaluate admin in a anonymous=false m2m=false"},
		{"an admin calls for a reader", adm, incoming(reader), "evaluate reader in a anonymous=false m2m=false"},
		{"an M2M token calls for a reader", b.m2m(t), incoming(reader), "evaluate reader in a anonymous=false m2m=false"},
		{"a reader calls for an M2M token", reader, incoming(b.m2m(t)), "evaluate m2m in a anonymous=true m2m=true"},
		{"an M2M token without Incoming-Token", b.m2m(t), nil, "evaluate m2m in a anonymous=true m2m=true"},
		{"an M2M token with an empty Incoming-Token", b.m2m(t), incoming(""), "evaluate m2m in a anonymous=true m2m=true"},
		{"an M2M token with an Incoming-Token of spaces", b.m2m(t), incoming("   "), "evaluate m2m in a anonymous=true m2m=true"},
		{"a reader without Incoming-Token", reader, nil, "evaluate reader in a anonymous=false m2m=false"},
		{"a reader with an empty Incoming-Token", reader, incoming(""), "evaluate reader in a anonymous=false m2m=false"},
		{"a reader with an Incoming-Token of spaces", reader, incoming("   "), "evaluate reader in a anonymous=false m2m=false"},
		{"the level external", external, nil, "evaluate external in a anonymous=false m2m=false"},
		{"the level external with ROLE_M2M", externalM2M, nil, "evaluate external in a anonymous=true m2m=true"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.ask(t, "?tenant_id=a", c.want, append(c.user, header{"Authorization", c.caller}, header{"Authorization-Type", "anonymous"})...)
		})
	}
}

func TestAdmit_PassesTheKindOfTheSubjectToken(t *testing.T) {
	b := newAdmissionBench(t)
	user, pod := b.ofTenant(t, "u", `"a"`), b.kubernetes(t)
	const podDecides = "evaluate system:serviceaccount:ns:app in a anonymous=false m2m=true"
	for _, c := range []struct {
		name, want string
		kind       verify.Kind
		headers    []header
	}{
		{"of Authorization", podDecides, verify.KindKubernetes, []header{{"Authorization", pod}}},
		{"of Incoming-Token", podDecides, verify.KindKubernetes, []header{{"Authorization", user}, {"Incoming-Token", pod}}},
		{"of Incoming-Token beside a Kubernetes caller", "evaluate u in a anonymous=false m2m=false", verify.KindIdentityProvider,
			[]header{{"Authorization", pod}, {"Incoming-Token", user}}},
		{"of an anonymous subject", "evaluate system:serviceaccount:ns:app in a anonymous=true m2m=true", verify.KindKubernetes,
			[]header{{"Authorization", pod}, {"Authorization-Type", "anonymous"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.askAndCheck(t, "?tenant_id=a", c.want, func(t *testing.T, seen *observed) {
				if seen.kind != c.kind {
					t.Errorf("kind = %q, want %q", seen.kind, c.kind)
				}
			}, c.headers...)
		})
	}
}

func TestAdmit_TakesIsM2MFromTheTokenOfTheSubject(t *testing.T) {
	b := newAdmissionBench(t)
	user := b.ofTenant(t, "u", `"a"`)
	for _, c := range []struct{ name, caller, user, want string }{
		{"an M2M caller alone", b.m2m(t), "", "evaluate m2m in a anonymous=false m2m=true"},
		{"a user alone", user, "", "evaluate u in a anonymous=false m2m=false"},
		{"an M2M caller for a user", b.m2m(t), user, "evaluate u in a anonymous=false m2m=false"},
		{"a user for an M2M token", user, b.m2m(t), "evaluate m2m in a anonymous=false m2m=true"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.ask(t, "?tenant_id=a", c.want, header{"Authorization", c.caller}, header{"Incoming-Token", c.user})
		})
	}
}

func TestAdmit_PassesThePayloadOfTheSubjectToken(t *testing.T) {
	b := newAdmissionBench(t)
	caller, user := b.m2m(t), "Bearer "+b.token(t, "u", `{"tenant-id": "a", "n": 1e2, "nested": {"b": [1, null], "a": "é"}}`)
	for _, c := range []struct {
		name, want string
		headers    []header
	}{
		{"of Authorization", caller, nil},
		{"of Incoming-Token", user, []header{{"Incoming-Token", user}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			sub := "m2m in d anonymous=false m2m=true"
			if c.want == user {
				sub = "u in a anonymous=false m2m=false"
			}
			want, err := base64.RawURLEncoding.DecodeString(strings.Split(c.want, ".")[1])
			if err != nil {
				t.Fatal(err)
			}
			b.askAndCheck(t, "", "evaluate "+sub, func(t *testing.T, seen *observed) {
				if string(seen.claims) != string(want) {
					t.Errorf("claims = %s, want the payload as signed: %s", seen.claims, want)
				}
			}, append(c.headers, header{"Authorization", caller})...)
		})
	}
}

// refusedTokens are tokens that a verifier over the keys of b refuses.
func (b *admissionBench) refusedTokens(t *testing.T) map[verify.Code]string {
	t.Helper()
	signed := b.token(t, "forged", `{"tenant-id": "a"}`)
	parts := strings.Split(signed, ".")
	other := strings.Split(b.token(t, "other", `{}`), ".")
	return map[verify.Code]string{
		verify.CodeSignatureInvalid: parts[0] + "." + parts[1] + "." + other[2],
		verify.CodeExpired:          b.token(t, "expired", `{"tenant-id": "a", "iat": 1, "exp": 2}`),
		verify.CodeRolesInvalid:     b.token(t, "roles", `{"tenant-id": "a", "realm_access": {"roles": "admin"}}`),
		verify.CodeIssuerUnknown:    b.token(t, "stranger", `{"iss": "https://stranger.example"}`),
	}
}

func TestAdmit_ARefusedTokenReachesNoPolicy(t *testing.T) {
	b := newAdmissionBench(t)
	for code, token := range b.refusedTokens(t) {
		t.Run(string(code), func(t *testing.T) {
			t.Run("Authorization", func(t *testing.T) {
				b.ask(t, "", invalidToken, header{"Authorization", "Bearer " + token}, header{"Incoming-Token", b.m2m(t)})
			})
			t.Run("Incoming-Token", func(t *testing.T) {
				b.ask(t, "", "deny in d: "+string(code), header{"Authorization", b.m2m(t)}, header{"Incoming-Token", "Bearer " + token})
			})
		})
	}
}

// [admissionBench.ask] checks that the body is empty.
func TestAdmit_TheBodyNamesNoToken(t *testing.T) {
	b := newAdmissionBench(t)
	forged := "Bearer " + b.refusedTokens(t)[verify.CodeSignatureInvalid]
	for _, c := range []struct {
		name, want string
		headers    []header
	}{
		{"401", invalidToken, []header{{"Authorization", forged}}},
		{"403", "403", []header{{"Authorization", b.ofTenant(t, "c", `"b"`)}}},
		{"503", tryLater, []header{{"Authorization", "Bearer TOKEN_KEYS_UNAVAILABLE"}, {"Incoming-Token", forged}}},
		{"a denial", "deny in a: TOKEN_SIGNATURE_INVALID", []header{{"Authorization", b.m2m(t)}, {"Incoming-Token", forged}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.askAndCheck(t, "?tenant_id=a", c.want, func(t *testing.T, seen *observed) {
				for _, h := range c.headers {
					if token := strings.TrimPrefix(h.value, "Bearer "); strings.HasPrefix(token, "ey") && strings.Contains(strings.Join(seen.log.lines, "\n"), token) {
						t.Errorf("the log lines %q hold the token of %s", seen.log.lines, h.name)
					}
				}
			}, c.headers...)
		})
	}
}

func TestAdmit_TakesTheTenantOfTheUserThenOfTheRequest(t *testing.T) {
	b := newAdmissionBench(t)
	caller := header{"Authorization", b.m2m(t)}
	tenant := func(name string) header { return header{"Tenant", name} }
	incoming := func(claims string) header { return header{"Incoming-Token", "Bearer " + b.token(t, "u", claims)} }
	for _, c := range []struct {
		name, query string
		headers     []header
		want        string
	}{
		{"the claim over both", "?tenant_id=q", []header{caller, tenant("h"), incoming(`{"tenant-id": "a"}`)}, "evaluate u in a anonymous=false m2m=false"},
		{"tenant_id over the header", "?tenant_id=q", []header{caller, tenant("h")}, "evaluate m2m in q anonymous=false m2m=true"},
		{"the last tenant_id", "?tenant_id=x&tenant_id=q", []header{caller}, "evaluate m2m in q anonymous=false m2m=true"},
		{"the header under an empty tenant_id", "?tenant_id=", []header{caller, tenant("h")}, "evaluate m2m in h anonymous=false m2m=true"},
		{"the last header", "", []header{caller, tenant("x"), tenant("h")}, "evaluate m2m in h anonymous=false m2m=true"},
		{"the default tenant", "", []header{caller, tenant("")}, "evaluate m2m in d anonymous=false m2m=true"},
		{"a user without the claim", "?tenant_id=q", []header{caller, incoming(`{}`)}, "evaluate u in q anonymous=false m2m=false"},
		{"a null claim", "?tenant_id=q", []header{caller, incoming(`{"tenant-id": null}`)}, "evaluate u in q anonymous=false m2m=false"},
		{"an empty claim", "?tenant_id=q", []header{caller, incoming(`{"tenant-id": ""}`)}, "evaluate u in q anonymous=false m2m=false"},
		{"a claim with JSON escapes", "", []header{caller, incoming(`{"tenant-id": "a\"\u003c"}`)}, `evaluate u in a"< anonymous=false m2m=false`},
		{"a claim with spaces", "", []header{caller, incoming(`{"tenant-id": " a "}`)}, "evaluate u in  a  anonymous=false m2m=false"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.ask(t, c.query, c.want, c.headers...)
		})
	}
	t.Run("an M2M token selects none", func(t *testing.T) {
		m2m := "Bearer " + b.token(t, "m", `{"level": "m2m", "tenant-id": "a"}`)
		b.ask(t, "", "evaluate m in d anonymous=false m2m=true", header{"Authorization", m2m})
		b.ask(t, "", "evaluate m in d anonymous=false m2m=true", caller, header{"Incoming-Token", m2m})
	})
	t.Run("an anonymous request keeps the claim of its user", func(t *testing.T) {
		b.askAndCheck(t, "?tenant_id=q", "evaluate u in a anonymous=false m2m=false", func(t *testing.T, seen *observed) {
			if got := len(seen.log.at("warn")); got != 1 {
				t.Errorf("warnings = %d, want 1 about tenant_id: %q", got, seen.log.lines)
			}
		}, caller, incoming(`{"tenant-id": "a"}`), header{"Authorization-Type", "anonymous"})
	})
	t.Run("a claim that is not a string is no tenant", func(t *testing.T) {
		b.ask(t, "?tenant_id=5", "deny in 5: the tenant-id claim of Incoming-Token is not a string", caller, incoming(`{"tenant-id": 5}`))
		b.ask(t, "?tenant_id=5", "403", header{"Authorization", b.ofTenant(t, "c", `"5"`)}, incoming(`{"tenant-id": 5}`))
	})
}

func TestAdmit_WarnsAboutEachTenantThatContradictsTheClaim(t *testing.T) {
	b := newAdmissionBench(t)
	caller, user := header{"Authorization", b.m2m(t)}, header{"Incoming-Token", b.ofTenant(t, "u", `"a"`)}
	warning := func(source, name string) string {
		return `warn: the ` + source + ` names tenant "` + name + `", and the tenant-id claim of Incoming-Token names "a": ` +
			`the request is decided in the tenant of the claim path=`
	}
	for _, c := range []struct {
		name, query, tenant string
		want                []string
	}{
		{"both", "?tenant_id=q", "h", []string{warning("query parameter tenant_id", "q"), warning("header Tenant", "h")}},
		{"tenant_id", "?tenant_id=A", "a", []string{warning("query parameter tenant_id", "A")}},
		{"the header", "?tenant_id=a", "h", []string{warning("header Tenant", "h")}},
		{"neither", "?tenant_id=a", "a", nil},
		{"no tenant in the request", "", "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.askAndCheck(t, c.query, "evaluate u in a anonymous=false m2m=false", func(t *testing.T, seen *observed) {
				var want []string
				for _, line := range c.want {
					want = append(want, line+seen.path)
				}
				if got := seen.log.at("warn"); !slices.Equal(got, want) {
					t.Errorf("warnings = %q, want %q", got, want)
				}
			}, caller, user, header{"Tenant", c.tenant})
		})
	}
}

func TestAdmit_ComparesTheCallerWithTheTenantOfTheRequest(t *testing.T) {
	b := newAdmissionBench(t)
	user := func(tenant string) header { return header{"Incoming-Token", b.ofTenant(t, "u", `"`+tenant+`"`)} }
	const evaluated = "evaluate c in %s anonymous=false m2m=false"
	for _, c := range []struct{ name, claim, tenant, want string }{
		{"its own tenant", `"a"`, "a", fmt.Sprintf(evaluated, "a")},
		{"another tenant", `"a"`, "b", "403"},
		{"another tenant by case", `"a"`, "A", "403"},
		{"the default tenant", `"a"`, "d", "403"},
		{"a null claim and the default tenant", `null`, "d", fmt.Sprintf(evaluated, "d")},
		{"a null claim and another tenant", `null`, "a", "403"},
		{"an empty claim and the default tenant", `""`, "d", fmt.Sprintf(evaluated, "d")},
		{"a claim that is a number", `5`, "5", "403"},
		{"a claim with a JSON escape", `"\u0061"`, "a", fmt.Sprintf(evaluated, "a")},
		{"a claim with a space", `"a "`, "a", "403"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.askAndCheck(t, "?tenant_id="+c.tenant, c.want, func(t *testing.T, seen *observed) {
				if signed := `"tenant-id":` + c.claim; c.want != "403" && !strings.Contains(string(seen.claims), signed) {
					t.Errorf("claims = %s, want them to hold %s as signed", seen.claims, signed)
				}
			}, header{"Authorization", b.ofTenant(t, "c", c.claim)})
		})
	}
	t.Run("no claim and the default tenant", func(t *testing.T) {
		b.ask(t, "", fmt.Sprintf(evaluated, "d"), header{"Authorization", "Bearer " + b.token(t, "c", `{}`)})
	})
	t.Run("the tenant of its user, not of the request", func(t *testing.T) {
		caller := header{"Authorization", b.ofTenant(t, "c", `"a"`)}
		b.ask(t, "?tenant_id=a", "403", caller, user("b"))
		b.ask(t, "?tenant_id=b", "evaluate u in a anonymous=false m2m=false", caller, user("a"))
	})
}

func TestAdmit_RefusesARequestThatNeedsTheDefaultTenantBeforeItsTranslation(t *testing.T) {
	b := newAdmissionBench(t)
	b.defaultTenant = ""
	for _, c := range []struct{ name, caller, query, want string }{
		{"an M2M caller, no tenant named", b.m2m(t), "", tryLater},
		{"an M2M caller, a tenant named", b.m2m(t), "?tenant_id=a", "evaluate m2m in a anonymous=false m2m=true"},
		{"a caller of a tenant, no tenant named", b.ofTenant(t, "c", `"a"`), "", tryLater},
		{"a caller of a tenant, its tenant named", b.ofTenant(t, "c", `"a"`), "?tenant_id=a", "evaluate c in a anonymous=false m2m=false"},
		{"a caller of a tenant, another tenant named", b.ofTenant(t, "c", `"a"`), "?tenant_id=b", "403"},
		{"a caller without a tenant, a tenant named", b.ofTenant(t, "c", `null`), "?tenant_id=b", tryLater},
	} {
		t.Run(c.name, func(t *testing.T) { b.ask(t, c.query, c.want, header{"Authorization", c.caller}) })
	}
}

// The name of the default tenant may be translated while a request is
// checked, and a caller of the default tenant asks for it twice.
func TestAdmit_ReadsTheDefaultTenantOnce(t *testing.T) {
	b := newAdmissionBench(t)
	b.askAndCheck(t, "", "evaluate c in d anonymous=false m2m=false", func(t *testing.T, seen *observed) {
		if seen.defaultReads != 1 {
			t.Errorf("reads of the default tenant = %d, want 1", seen.defaultReads)
		}
	}, header{"Authorization", b.ofTenant(t, "c", `null`)})
}

func TestAdmit_LogsTheDetailOnlyOfATokenWhoseSignatureVerified(t *testing.T) {
	b := newAdmissionBench(t)
	tokens := b.refusedTokens(t)
	for _, c := range []struct {
		name   string
		code   verify.Code
		detail bool
	}{
		{"verified", verify.CodeRolesInvalid, true},
		{"not verified", verify.CodeIssuerUnknown, false},
	} {
		for _, name := range []string{"Authorization", "Incoming-Token"} {
			t.Run(c.name+" in "+name, func(t *testing.T) {
				headers, want := []header{{name, "Bearer " + tokens[c.code]}}, invalidToken
				before, after := "debug: request refused path=", " status=401 header="+name+" reason="+string(c.code)
				if name == "Incoming-Token" {
					headers, want = append(headers, header{"Authorization", b.m2m(t)}), "deny in d: "+string(c.code)
					before, after = "debug: token refused path=", " header="+name+" reason="+string(c.code)
				}
				b.askAndCheck(t, "", want, func(t *testing.T, seen *observed) {
					if len(seen.log.lines) != 1 {
						t.Fatalf("lines = %q, want 1", seen.log.lines)
					}
					prefix := before + seen.path + after
					if rest, ok := strings.CutPrefix(seen.log.lines[0], prefix); !ok || strings.HasPrefix(rest, " detail=") != c.detail || !c.detail && rest != "" {
						t.Errorf("line = %q, want %q, and a detail after it: %t", seen.log.lines[0], prefix, c.detail)
					}
				}, headers...)
			})
		}
	}
}

func TestAdmit_LogsWhyAHeaderHoldsNoToken(t *testing.T) {
	b := newAdmissionBench(t)
	for _, c := range []struct{ name, authorization, code string }{
		{"no header", "", "TOKEN_MISSING"},
		{"another scheme", "Basic dTpw", "TOKEN_SCHEME_INVALID"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.askAndCheck(t, "", noToken, func(t *testing.T, seen *observed) {
				want := []string{"debug: request refused path=" + seen.path + " status=401 header=Authorization reason=" + c.code}
				if !slices.Equal(seen.log.lines, want) {
					t.Errorf("lines = %q, want %q", seen.log.lines, want)
				}
			}, header{"Authorization", c.authorization})
		})
	}
}

func TestAdmit_VerifiesAndLogsInTheContextOfTheRequest(t *testing.T) {
	ctxmanager.Register(baseproviders.Get())
	b := newAdmissionBench(t)
	caller, id := header{"Authorization", b.m2m(t)}, header{"X-Request-Id", "r1"}
	expired := "Bearer " + string(verify.CodeExpired)
	for _, c := range []struct {
		name, query, want string
		headers           []header
		contexts          int
	}{
		{"a refused caller", "", invalidToken, []header{{"Authorization", expired}}, 2},
		{"a refused Incoming-Token", "", "deny in d: TOKEN_EXPIRED", []header{caller, {"Incoming-Token", expired}}, 3},
		{"a tenant that contradicts the claim", "?tenant_id=q", "evaluate u in a anonymous=false m2m=false",
			[]header{caller, {"Incoming-Token", b.ofTenant(t, "u", `"a"`)}}, 3},
		{"a caller of another tenant", "?tenant_id=q", "403", []header{{"Authorization", b.ofTenant(t, "c", `"a"`)}}, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			b.askAndCheck(t, c.query, c.want, func(t *testing.T, seen *observed) {
				if want := slices.Repeat([]string{"r1"}, c.contexts); !slices.Equal(seen.contexts.seen, want) {
					t.Errorf("request ids of the contexts = %q, want %q", seen.contexts.seen, want)
				}
			}, append(c.headers, id)...)
		})
	}
}

func TestAdmission_PanicsOnAVerifierErrorWithoutACode(t *testing.T) {
	b := newAdmissionBench(t)
	b.admission.verifier = failingVerifier{}
	c := b.app.AcquireCtx(&fasthttp.RequestCtx{})
	defer b.app.ReleaseCtx(c)
	defer func() {
		const want = "the token verifier returned a *errors.errorString, want a *verify.Error"
		if got := recover(); got != want {
			t.Errorf("panic = %v, want %s", got, want)
		}
	}()
	_, _ = b.admission.verify(c, "Bearer t")
}

type failingVerifier struct{}

func (failingVerifier) Verify(context.Context, string) (*verify.Token, error) {
	return nil, errors.New("no code")
}
