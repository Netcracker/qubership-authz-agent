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

package access

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"authz-agent/internal/token/outbound"
)

// NewTenantManagerTransport returns an [http.RoundTripper] that attaches the
// bearer token returned by token only to requests matching the scheme, host,
// and effective port of managerURL (ADR-0111 R5). When base is nil,
// [http.DefaultTransport] is used.
func NewTenantManagerTransport(base http.RoundTripper, managerURL string, token func() string) (http.RoundTripper, error) {
	if token == nil {
		return nil, errors.New("tenant-manager transport requires a token function")
	}
	target, err := parseOriginURL(managerURL)
	if err != nil {
		return nil, err
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return outbound.NewTransport(base, token, outbound.TransportOptions{
		Authorize: SameOrigin(target),
	}), nil
}

// SameOrigin returns a function that reports whether u matches target in
// scheme, host (both compared case-insensitively), and effective port (80 for
// http and 443 for https when omitted). The returned function returns false
// when either URL is nil, uses a non-HTTP(S) scheme, has an empty host, or
// carries an invalid port.
func SameOrigin(target *url.URL) func(u *url.URL) bool {
	if target == nil {
		return func(*url.URL) bool { return false }
	}
	targetPort := effectivePort(target)
	targetHost := target.Hostname()
	if targetPort == "" || targetHost == "" {
		return func(*url.URL) bool { return false }
	}
	return func(u *url.URL) bool {
		if u == nil {
			return false
		}
		return strings.EqualFold(u.Scheme, target.Scheme) &&
			strings.EqualFold(u.Hostname(), targetHost) &&
			effectivePort(u) == targetPort
	}
}

func parseOriginURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || effectivePort(u) == "" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?#") {
		return nil, errors.New("tenant-manager URL must be an absolute http or https URL with a host, an optional port from 1 to 65535 without leading zeros, and no userinfo, query, or fragment")
	}
	return u, nil
}

func effectivePort(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	if strings.HasSuffix(u.Host, ":") {
		return ""
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != p {
			return ""
		}
		return p
	}
	if scheme == "https" {
		return "443"
	}
	return "80"
}
