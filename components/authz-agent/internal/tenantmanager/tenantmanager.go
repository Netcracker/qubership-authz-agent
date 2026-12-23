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

// Package tenantmanager resolves a tenant's display name to its ID through
// tenant-manager. The callers differ only in how they retry and cache.
package tenantmanager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"authz-agent/components/authz-agent/internal/urltext"
	"authz-agent/internal/httpclient"
)

// LookupPath resolves one of a tenant's names to its ID. The endpoint
// answers with the ID as a bare text body and needs no credentials.
const LookupPath = "/api/v4/tenant-manager/registration/tenants"

// id is the accepted shape of an ID, applied to tenant-manager's answer,
// which is input: the ID becomes a URL path segment of a discovery request
// and a key of the policy data. The realm resolver also requires it of the
// realm segment it sends as a name.
var id = regexp.MustCompile(`^[A-Za-z0-9._-]{1,` + strconv.Itoa(maxIDLength) + `}$`)

// maxIDLength is the most bytes of an ID that [Lookup] accepts.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxIDLength = 128

// maxAnswer is the most bytes a 200 answer of tenant-manager may have; a
// longer one is no ID, whatever its first bytes hold.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxAnswer = 4096

// ValidID reports whether s has the shape [Lookup] accepts for an ID: 1 to
// [maxIDLength] letters, digits, dots, underscores, and hyphens, not dots
// only, since "." and ".." name a url path itself and its parent.
func ValidID(s string) bool { return id.MatchString(s) && strings.Trim(s, ".") != "" }

// NotAnID is the [AnswerError.State] of a 200 answer whose body is not an
// ID.
const NotAnID = "not a tenant ID"

// AnswerError is a lookup that tenant-manager answered without an ID: a
// status other than 200, or a body that is not an ID.
type AnswerError struct {
	// State names how the lookup failed, from a closed set: "HTTP <status>"
	// or [NotAnID]. It stays the same while tenant-manager keeps
	// answering the same way, whatever the body holds.
	State string
	err   error
}

func (e *AnswerError) Error() string { return e.err.Error() }

// Client looks up tenant IDs at one tenant-manager. A lookup follows the
// redirects [httpclient.Check] admits, so the ID comes from the origin of
// the configured url.
type Client struct {
	baseURL string
	http    *httpclient.Client
}

// New returns the Client of the tenant-manager at baseURL, which has no
// trailing slash. A lookup gives up after timeout, with no limit where it is zero,
// and is sent through transport, [http.DefaultTransport] where it is nil.
func New(baseURL string, timeout time.Duration, transport http.RoundTripper) *Client {
	return &Client{baseURL: baseURL, http: httpclient.New(timeout, transport, nil)}
}

// Lookup returns the ID tenant-manager gives the display name name. Its
// errors name the url of the request that failed or answered, a redirect
// target included: a transport error is the error of [httpclient.Do] with
// that url, and an answer without an ID is an [*AnswerError]: a status other
// than 200, whose body Lookup does not read, or a 200 body over [maxAnswer]
// bytes or of another shape than an ID. A redirect it
// does not follow fails with an error that wraps the
// [*httpclient.RedirectError], which names the url that redirected, and
// adds AUTHZ_TENANT_MANAGER_URL, where the base url of every Client is set,
// as the setting to change.
func (c *Client) Lookup(ctx context.Context, name string) (string, error) {
	endpoint := fmt.Sprintf("%s%s?dns=%s", c.baseURL, LookupPath, url.QueryEscape(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", urltext.Error(err)
	}
	resp, at, err := httpclient.Do(c.http, req)
	if _, ok := errors.AsType[*httpclient.RedirectError](err); ok {
		return "", fmt.Errorf("%w; set AUTHZ_TENANT_MANAGER_URL to a base url whose routes answer without a redirect", urltext.ErrorAt(err, at))
	}
	if err != nil {
		return "", urltext.ErrorAt(err, at)
	}
	defer func() { _ = resp.Body.Close() }()
	shown := urltext.AtText(at)
	if resp.StatusCode != http.StatusOK {
		return "", &AnswerError{State: fmt.Sprintf("HTTP %d", resp.StatusCode),
			err: fmt.Errorf("%s: HTTP %d", shown, resp.StatusCode)}
	}
	// one byte past the limit tells a longer answer from one of that length
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return "", fmt.Errorf("%s: read the answer: %w", shown, urltext.CauseAt(err, at))
	}
	if len(body) > maxAnswer {
		return "", &AnswerError{State: NotAnID,
			err: fmt.Errorf("%s: the answer is longer than %d bytes, so it is not a tenant ID", shown, maxAnswer)}
	}
	answer := strings.TrimSpace(string(body))
	if !ValidID(answer) {
		return "", &AnswerError{State: NotAnID,
			err: fmt.Errorf("%s: the answer %.80q is not a tenant ID", shown, answer)}
	}
	return answer, nil
}
