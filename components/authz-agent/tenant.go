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

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"authz-agent/components/authz-agent/internal/causeclass"
	"authz-agent/components/authz-agent/internal/tenantmanager"
	"authz-agent/components/authz-agent/internal/urltext"
)

// defaultTenant is the tenant a check request that names none is decided
// in. It starts as the configured display name and becomes the tenant's ID
// once tenant-manager resolves the name; until then a check request that
// needs the default tenant is refused with 503, whatever the policy data
// holds under the display name, and /ready answers 503.
type defaultTenant struct {
	name     string
	baseURL  string
	lookup   *tenantmanager.Client
	log      tenantLog
	id       atomic.Pointer[string]
	resolved atomic.Bool
}

// tenantLog receives the transitions of the lookup.
type tenantLog interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// defaultTenantLookupTimeout bounds one lookup of the default tenant in
// tenant-manager, from the connection attempt to the end of the answer.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const defaultTenantLookupTimeout = 10 * time.Second

func newDefaultTenant(name, tenantManagerURL string, log tenantLog) *defaultTenant {
	baseURL := strings.TrimRight(strings.TrimSpace(tenantManagerURL), "/")
	d := &defaultTenant{name: name, baseURL: baseURL,
		lookup: tenantmanager.New(baseURL, defaultTenantLookupTimeout, nil), log: log}
	d.id.Store(&name)
	return d
}

// Get returns the ID of the default tenant, or its display name before it
// is resolved.
func (d *defaultTenant) Get() string { return *d.id.Load() }

// Unresolved returns the display name while a tenant-manager URL is set and
// tenant-manager has not resolved the name yet, and "" otherwise.
func (d *defaultTenant) Unresolved() string {
	if d.baseURL == "" || d.name == "" || d.resolved.Load() {
		return ""
	}
	return d.name
}

// Run resolves the display name until tenant-manager answers or ctx ends.
// The first attempt is immediate; the pause after a failed one starts at a
// second and doubles up to maxPause. Without a tenant-manager URL the name
// is the ID.
//
// While the name is unresolved, /ready reports the state, and Run logs only
// its changes: one warning for each of the first [maxWarnedStates] ways the
// lookup fails, as [lookupState] names them, and a debug line when the
// lookup switches back to a way it has warned of, or to a way past that
// limit. A failure the same as the previous one logs nothing, so a lookup
// that alternates between two failures writes two warnings and then a debug
// line per lookup. An info line on resolution ends the state and says how
// long it lasted. A lookup that fails because ctx ended logs nothing.
func (d *defaultTenant) Run(ctx context.Context, maxPause time.Duration) {
	if d.baseURL == "" || d.name == "" {
		return
	}
	var firstFailure time.Time
	warned := map[string]bool{}
	var previous string
	for attempt := 0; ; attempt++ {
		id, err := d.lookup.Lookup(ctx, d.name)
		if err == nil {
			d.id.Store(&id)
			d.resolved.Store(true)
			if attempt == 0 {
				d.log.Infof("default tenant: AUTHZ_DEFAULT_TENANT %q resolved to %q via tenant-manager", d.name, id)
			} else {
				d.log.Infof("default tenant: AUTHZ_DEFAULT_TENANT %q resolved to %q via tenant-manager "+
					"after %d failed attempts over %s",
					d.name, id, attempt, time.Since(firstFailure).Round(time.Millisecond))
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		if attempt == 0 {
			firstFailure = time.Now()
		}
		state := lookupState(err)
		switch {
		case !warned[state] && len(warned) == maxWarnedStates:
			if state != previous {
				d.log.Debugf("default tenant: AUTHZ_DEFAULT_TENANT %q is not resolved via tenant-manager: %v. "+
					"The agent warns about at most %d distinct lookup failures", d.name, err, maxWarnedStates)
			}
		case !warned[state]:
			warned[state] = true
			next := "The agent will warn again only for a new cause"
			if len(warned) == maxWarnedStates {
				next = fmt.Sprintf("Lookup warnings stop after %d distinct failures. Further changes log at debug", maxWarnedStates)
			}
			d.log.Warnf("default tenant: AUTHZ_DEFAULT_TENANT %q is not resolved via tenant-manager at "+
				"AUTHZ_TENANT_MANAGER_URL %s: %v; retrying with a pause that doubles from a second up to %s. %s. "+
				"Until the name resolves, the service is not ready and refuses checks that need the default tenant "+
				"with 503", d.name, urltext.Text(d.baseURL), err, maxPause, next)
		case state != previous:
			d.log.Debugf("default tenant: AUTHZ_DEFAULT_TENANT %q is not resolved via tenant-manager, "+
				"which fails again as warned before: %v", d.name, err)
		}
		previous = state
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryPause(attempt, maxPause)):
		}
	}
}

// maxWarnedStates is the most ways a failing lookup of the default tenant
// is warned of, as [lookupState] names them, while it stays unresolved. A
// way past the limit logs a debug line. The limit bounds the states Run
// keeps, and the warnings, where tenant-manager or a proxy before it
// varies the text of its failures. The Limits section of
// components/authz-agent/README.md lists this limit.
const maxWarnedStates = 16

// lookupState names the way a lookup failed, which Run warns of at most
// once: the answer tenant-manager gave, or else the cause [causeclass.Of]
// names.
func lookupState(err error) string {
	if ae, ok := errors.AsType[*tenantmanager.AnswerError](err); ok {
		return ae.State
	}
	return causeclass.Of(err)
}

// retryPause is the pause after the failed attempt numbered attempt, from 0:
// a second, doubled after each attempt, and maxPause at most.
func retryPause(attempt int, maxPause time.Duration) time.Duration {
	return min(time.Second<<min(attempt, 30), maxPause)
}
