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
	"errors"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

// Subject is what a check request and a check/filter request share: the
// tenant the request is decided in, the token the subject is read from, and
// the parts of the HTTP request that the PIPs receive.
type Subject struct {
	Tenant string
	// Claims are the verified claims of the token; nil for none.
	Claims *jsonvalue.Object
	// M2M is whether the token is a machine-to-machine one, also for an
	// anonymous request.
	M2M bool
	// Kubernetes is whether the token is a Kubernetes service account token.
	Kubernetes bool
	Anonymous  bool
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

// SubjectToken is the verified token that a subject is read from.
type SubjectToken struct {
	// Payload is the claims, a JSON object.
	Payload json.RawMessage
	// M2M, Kubernetes, and Anonymous are those of [Subject].
	M2M, Kubernetes, Anonymous bool
}

// NewSubject is the subject that token names in an HTTP request decided in
// tenant with the headers given. Headers are those of [legacy.RequestHeaders],
// so they leave out Authorization and Incoming-Token; the Incoming-Token header
// is kept apart in IncomingToken. The error reports a Payload that is not one
// JSON object.
func NewSubject(tenant string, headers map[string][]string, token SubjectToken) (Subject, error) {
	v, err := jsonvalue.Decode(token.Payload)
	if err != nil {
		return Subject{}, err
	}
	claims, ok := v.(*jsonvalue.Object)
	if !ok {
		return Subject{}, errors.New("the payload of the token is not a JSON object")
	}
	return Subject{Tenant: tenant, Claims: claims, M2M: token.M2M, Kubernetes: token.Kubernetes, Anonymous: token.Anonymous,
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

// prepare is the request of module m for sub before any item or scope call.
// unread names the sources of the values prepare could not read. The
// context carries the calls of the PIPs that the request shares, the
// Incoming-Token they forward, and the tenant they are counted and logged
// under.
func (r *Registry) prepare(ctx context.Context, m *regogen.Module, sub Subject) (regogen.Request, []string, context.Context) {
	req := regogen.Request{Tenant: sub.Tenant, Claims: sub.Claims, Headers: sub.Headers,
		IncomingTokenBytes: len(sub.IncomingToken), Entitlements: r.cfg.Entitlements}
	regogen.SubjectOf(regogen.SubjectToken{Claims: sub.Claims, M2M: sub.M2M, Kubernetes: sub.Kubernetes,
		Anonymous: sub.Anonymous}).Apply(&req)
	unread := m.ResolveSubject(&req)
	ctx = regobuiltins.WithRequestID(regobuiltins.WithCalls(ctx), sub.RequestID)
	ctx = regobuiltins.WithIncomingToken(ctx, sub.IncomingToken)
	ctx = regobuiltins.WithTenant(ctx, sub.Tenant)
	if r.cfg.HTTP != nil {
		ctx = r.cfg.HTTP.Context(ctx)
	}
	return req, unread, ctx
}
