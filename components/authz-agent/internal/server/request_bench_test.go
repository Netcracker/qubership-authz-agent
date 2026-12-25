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
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"

	"authz-agent/internal/token/tokentest"
)

// benchRoles is the number of roles of the subject, the largest number of
// permissions a subject holds in a production installation.
const benchRoles = 1200

// benchSets is the policy of the tenant a: a READ of an ORDER is allowed to
// the owner of its region that holds the last role.
const benchSets = `{"policySets": [{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
	"target": "resourceType == 'ORDER'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
	"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
		"rules": [{"ruleId": "r", "target": "operation == 'READ'", "effect": "ALLOW", "tenantId": "a",
			"condition": "subject.roles CONTAINS 'ROLE_1199' AND resource.owner == subject.id"}]}]}]}`

// benchRequests makes the requests of a subject with roles roles to the public
// handler over benchSets.
type benchRequests struct {
	handler fasthttp.RequestHandler
	issuer  *tokentest.Issuer
	roles   []string
	// signed counts the tokens signed so far, so that no two are the same.
	signed int
}

func newBenchRequests(t testing.TB, roles int) *benchRequests {
	t.Helper()
	r := &benchRequests{issuer: tokentest.NewIssuer()}
	t.Cleanup(r.issuer.Close)
	for i := range roles {
		r.roles = append(r.roles, fmt.Sprintf("ROLE_%d", i))
	}
	r.handler = publicApp(verifierOn(t, r.issuer), Options{Snapshots: registry(t, benchSets)}).Handler()
	return r
}

func (r *benchRequests) sign(more map[string]any) string {
	r.signed++
	claims := r.issuer.Claims()
	claims["jti"] = fmt.Sprint(r.signed)
	maps.Copy(claims, more)
	return "Bearer " + r.issuer.Sign(claims)
}

// user returns a header with a new token of the subject.
func (r *benchRequests) user() string {
	return r.sign(map[string]any{"sub": "u1", "tenant-id": "a", "realm_access": map[string]any{"roles": r.roles}})
}

// service returns a header with a new token of an M2M caller.
func (r *benchRequests) service() string {
	return r.sign(map[string]any{"sub": "s1", "client_id": "s1", "level": "m2m"})
}

// benchBulk is the body of a bulk request of n items that benchSets allows, and
// its answer.
func benchBulk(n int) (body, want string) {
	items, ids := make([]string, n), make([]string, n)
	for i := range n {
		items[i] = fmt.Sprintf(`{"id": "%d", "type": "ORDER", "operation": "READ", "resource": {"owner": "u1", "n": %d}}`, i, i)
		ids[i] = fmt.Sprintf(`"%d"`, i)
	}
	return "[" + strings.Join(items, ",") + "]", "[" + strings.Join(ids, ",") + "]"
}

// benchPost is a request with body to path in the tenant a.
func benchPost(path, body string, headers map[string]string) *fasthttp.RequestCtx {
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(http.MethodPost)
	ctx.Request.SetRequestURI(path + "?tenant_id=a")
	ctx.Request.Header.SetContentType(fiber.MIMEApplicationJSON)
	for name, value := range headers {
		ctx.Request.Header.Set(name, value)
	}
	ctx.Request.SetBodyString(body)
	return &ctx
}

// BenchmarkRequest is one request to the public handler, the checks of its
// tokens included, by a subject with [benchRoles] roles. The budget of a
// request is 5 ms, whatever its form. A request of "repeated tokens" has the
// tokens of the previous one, and a request of "new tokens" has tokens the
// agent has not seen.
func BenchmarkRequest(b *testing.B) {
	r := newBenchRequests(b, benchRoles)
	for _, shape := range []struct {
		name  string
		items int
	}{{"check", 0}, {"bulk of 20", 20}, {"bulk of 50", 50}} {
		path, body, want := "/access/v1/check/resource", `{"type": "ORDER", "operation": "READ", "resource": {"owner": "u1"}}`, "true"
		if shape.items > 0 {
			path += "/bulk"
			body, want = benchBulk(shape.items)
		}
		for _, tokens := range []struct {
			name    string
			headers func() map[string]string
		}{
			{"one token", func() map[string]string { return map[string]string{"Authorization": r.user()} }},
			{"two tokens", func() map[string]string {
				return map[string]string{"Authorization": r.service(), "Incoming-Token": r.user()}
			}},
		} {
			for _, age := range []struct {
				name string
				new  bool
			}{{"repeated tokens", false}, {"new tokens", true}} {
				b.Run(shape.name+"/"+tokens.name+"/"+age.name, func(b *testing.B) {
					headers := tokens.headers()
					b.ReportAllocs()
					for b.Loop() {
						b.StopTimer()
						if age.new {
							headers = tokens.headers()
						}
						ctx := benchPost(path, body, headers)
						b.StartTimer()
						r.handler(ctx)
						if got := string(ctx.Response.Body()); got != want {
							b.Fatalf("answer = %d %s, want 200 %s", ctx.Response.StatusCode(), got, want)
						}
					}
				})
			}
		}
	}
}
