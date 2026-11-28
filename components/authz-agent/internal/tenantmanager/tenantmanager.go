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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// LookupPath resolves one of a tenant's names to its ID. The endpoint
// answers with the ID as a bare text body and needs no credentials.
const LookupPath = "/api/v4/tenant-manager/registration/tenants"

// id is the accepted shape of an ID, applied to tenant-manager's answer,
// which is input: the ID becomes a URL path segment of a discovery request
// and a key of the policy data. The realm resolver also requires it of the
// realm segment it sends as a name.
var id = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// ValidID reports whether s has the shape [Lookup] accepts for an ID.
func ValidID(s string) bool { return id.MatchString(s) }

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

// Lookup returns the ID tenant-manager at baseURL gives the display name
// name. baseURL has no trailing slash. A transport error is returned as
// client.Do returns it; an answer without an ID is an [*AnswerError]. The
// error text shows the URL with its password masked.
func Lookup(ctx context.Context, client *http.Client, baseURL, name string) (string, error) {
	endpoint := fmt.Sprintf("%s%s?dns=%s", baseURL, LookupPath, url.QueryEscape(name))
	shown := Redacted(endpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", &AnswerError{State: fmt.Sprintf("HTTP %d", resp.StatusCode),
			err: fmt.Errorf("%s: HTTP %d", shown, resp.StatusCode)}
	}
	answer := strings.TrimSpace(string(body))
	if !ValidID(answer) {
		return "", &AnswerError{State: NotAnID,
			err: fmt.Errorf("%s: the answer %.80q is not a tenant ID", shown, answer)}
	}
	return answer, nil
}

// Redacted is raw with the password of its user info masked, for a log
// line; raw that is not a URL is returned as it is.
func Redacted(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Redacted()
}
