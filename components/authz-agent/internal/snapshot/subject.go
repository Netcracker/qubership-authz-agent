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
	"context"
	"encoding/json"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
	"authz-agent/internal/token/verify"
)

// Subject is what a check request and a check/filter request share: the
// tenant the request is decided in, the claims, the M2M flag, and the anonymity
// the subject is read from, and the parts of the HTTP request that the PIPs
// receive.
type Subject struct {
	Tenant string
	// Claims are the verified claims the subject is read from: those of
	// the subject's token, or of the admission token for an anonymous
	// request; nil for none.
	Claims *jsonvalue.Object
	// M2M is whether the token that Claims come from is a machine-to-machine
	// one, also for an anonymous request.
	M2M       bool
	Anonymous bool
	// Headers holds the request's headers by lower-case name, the last
	// value of a repeated one.
	Headers map[string]string
	// IncomingToken is the Incoming-Token header as sent, which a PIP
	// receives when its declaration names it; "" for none.
	IncomingToken string
	// RequestID is the id of the decision request, which every call of a
	// PIP carries in X-Request-Id; "" for none.
	RequestID string
}

// NewSubject is the subject of an HTTP request decided in tenant, with the
// request's headers and the token payload that the admission policies
// verified. The request is anonymous when it carries no subject token
// ([legacy.SubjectToken]). Headers are those of [legacy.RequestHeaders], so
// they leave out Authorization and Incoming-Token; the Incoming-Token header
// is kept apart in IncomingToken. M2M is what [verify.NamesM2M] reports for the
// payload. A payload that is not a JSON object gives empty claims and M2M false.
func NewSubject(tenant string, headers map[string][]string, payload any) (Subject, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return Subject{}, err
	}
	claims, err := claimsOf(raw)
	if err != nil {
		return Subject{}, err
	}
	return Subject{Tenant: tenant, Claims: claims, M2M: verify.NamesM2M(raw), Anonymous: legacy.SubjectToken(headers) == "",
		Headers: legacy.RequestHeaders(headers), IncomingToken: legacy.IncomingToken(headers),
		RequestID: legacy.Header(headers, "X-Request-Id")}, nil
}

// NewFilterRequest is the check/filter request of sub for the resource type
// and the operation of q as the query sent them, an empty operation as none.
func NewFilterRequest(sub Subject, q legacy.FilterQuery) FilterRequest {
	req := FilterRequest{Subject: sub, ResourceType: q.ResourceType}
	if op := q.Operation; op != "" {
		req.Operation = &op
	}
	return req
}

// claimsOf is the JSON text raw as claims, an empty object for a text that is
// not one.
func claimsOf(raw []byte) (*jsonvalue.Object, error) {
	v, err := jsonvalue.Decode(raw)
	if err != nil {
		return nil, err
	}
	claims, ok := v.(*jsonvalue.Object)
	if !ok {
		claims = jsonvalue.NewObject()
	}
	return claims, nil
}

// subjectOf is the subject that the claims of sub name.
func subjectOf(sub Subject) regogen.Subject {
	return regogen.SubjectOf(regogen.SubjectToken{Claims: sub.Claims, M2M: sub.M2M, Anonymous: sub.Anonymous})
}

// prepare is the request of module m for sub before any item or scope call. subj
// is the subject that the claims of sub name ([subjectOf]).
// unread names the sources of the values prepare could not read. The
// context carries the calls of the PIPs that the request shares, the
// Incoming-Token they forward, and the tenant they are counted and logged
// under.
func (r *Registry) prepare(ctx context.Context, m *regogen.Module, sub Subject, subj regogen.Subject) (regogen.Request, []string, context.Context) {
	req := regogen.Request{Tenant: sub.Tenant, Claims: sub.Claims, Headers: sub.Headers,
		HasIncomingToken: sub.IncomingToken != "", Entitlements: r.cfg.Entitlements}
	subj.Apply(&req)
	unread := m.ResolveSubject(&req)
	ctx = regobuiltins.WithRequestID(regobuiltins.WithCalls(ctx), sub.RequestID)
	ctx = regobuiltins.WithIncomingToken(ctx, sub.IncomingToken)
	ctx = regobuiltins.WithTenant(ctx, sub.Tenant)
	if r.cfg.HTTP != nil {
		ctx = r.cfg.HTTP.Context(ctx)
	}
	return req, unread, ctx
}
