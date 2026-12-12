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

package authn

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"authz-agent/components/authz-agent/internal/tenantmanager"
)

// realmResolver turns a realm display name into the realm name Keycloak
// serves under. A tenant realm is created with a generated UUID as its name
// and keeps the readable name only as its display name, so a configured
// issuer that ends in the display name is not addressable until resolved.
// A nil resolver resolves nothing.
type realmResolver struct {
	tenants *tenantmanager.Client
	log     Logger
	// cache keeps one answer per name for the life of the process; a
	// negative answer is cached too, so an unknown name is asked once.
	cache map[string]string
}

// newRealmResolver returns the resolver of the tenant-manager at baseURL,
// whose lookups give up after timeout; nil where baseURL is empty.
func newRealmResolver(baseURL string, timeout time.Duration, log Logger) *realmResolver {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil
	}
	return &realmResolver{tenants: tenantmanager.New(trimmed, timeout, nil), log: log, cache: map[string]string{}}
}

// resolveIssuer rewrites the last path segment of issuer when it is a
// tenant display name; scheme, host, and the rest of the path stay as
// configured. ok is false when nothing was rewritten.
func (r *realmResolver) resolveIssuer(issuer string) (string, bool) {
	if r == nil {
		return issuer, false
	}
	prefix, segment, ok := issuerRealm(issuer)
	if !ok {
		return issuer, false
	}
	resolved, ok := r.resolve(segment)
	if !ok {
		return issuer, false
	}
	return prefix + "/" + resolved, true
}

// issuerRealm returns the last segment of the URL path of issuer and the
// part of issuer before that segment, with trailing slashes ignored. ok is
// false when issuer does not parse as a URL, has a query or a fragment, or
// has no slash in its path, which includes a bare host such as
// https://login.example.com. ok is also false when the segment does not
// have the shape of a realm name.
func issuerRealm(issuer string) (prefix, segment string, ok bool) {
	trimmed := strings.TrimRight(issuer, "/")
	u, err := url.Parse(trimmed)
	idx := strings.LastIndex(trimmed, "/")
	if err != nil || u.Path == "" || u.RawQuery != "" || u.Fragment != "" || idx == -1 {
		return "", "", false
	}
	prefix, segment = trimmed[:idx], trimmed[idx+1:]
	if !tenantmanager.ValidID(segment) || strings.Trim(segment, ".") == "" {
		return "", "", false
	}
	return prefix, segment, true
}

// resolve maps a display name to a realm name; ok is false when the name
// is not a known tenant, tenant-manager is unreachable, or the answer is
// not a realm name, so a resolver that cannot answer never breaks a
// bootstrap that would otherwise work.
func (r *realmResolver) resolve(displayName string) (string, bool) {
	if r == nil || displayName == "" {
		return "", false
	}
	if cached, ok := r.cache[displayName]; ok {
		return cached, cached != ""
	}
	resolved, ok := r.lookup(displayName)
	if !ok {
		r.cache[displayName] = ""
		return "", false
	}
	r.cache[displayName] = resolved
	return resolved, true
}

func (r *realmResolver) lookup(displayName string) (string, bool) {
	resolved, err := r.tenants.Lookup(context.Background(), displayName)
	if ae, ok := errors.AsType[*tenantmanager.AnswerError](err); ok && ae.State == tenantmanager.NotAnID {
		r.log.Warnf("trusted providers: realm %q is not resolved via tenant-manager (%v); using it as the realm name", displayName, err)
		return "", false
	}
	if err != nil {
		r.log.Infof("trusted providers: realm %q not resolved via tenant-manager (%v); using it as the realm name", displayName, err)
		return "", false
	}
	if strings.Trim(resolved, ".") == "" {
		r.log.Warnf("trusted providers: tenant-manager answered %q for realm %q, which is not a usable realm name; ignoring", resolved, displayName)
		return "", false
	}
	if resolved == displayName {
		return "", false
	}
	r.log.Infof("trusted providers: realm %q resolved to %q via tenant-manager", displayName, resolved)
	return resolved, true
}
