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
	"strconv"
	"strings"
	"sync/atomic"

	"authz-agent/components/authz-agent/internal/pull"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/namespaces"
	"authz-agent/internal/token/verify"
)

// tokenCheck is what verifies the tokens of the check requests. An agent has
// one, so every request finds the same keys and the same cache of verified
// tokens.
type tokenCheck struct {
	keys     *keys.Set
	verifier *verify.Verifier
	// namespaces are the namespaces that a Kubernetes token may come from;
	// nil without the provider kubernetes, whose tokens no key then verifies.
	namespaces *namespaces.Allowlist
}

// newTokenCheck returns the tokenCheck for the provider files in dir, with no
// key loaded yet. namespace is the namespace the agent runs in, which the
// provider kubernetes needs.
func newTokenCheck(dir, namespace string, log keys.Logger) (*tokenCheck, error) {
	cfg, err := keys.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	c := &tokenCheck{}
	if c.keys, err = keys.New(cfg, keys.Options{Log: log}); err != nil {
		return nil, err
	}
	var opts verify.Options
	for _, p := range cfg.Providers {
		if p.ID != keys.KubernetesID {
			continue
		}
		if namespace == "" {
			return nil, errors.New("POD_NAMESPACE is not set, and the provider " + keys.KubernetesID + " in " + dir +
				" needs it: set POD_NAMESPACE to the namespace the agent runs in, whose service account tokens the agent admits")
		}
		c.namespaces = namespaces.New(namespaces.Options{Namespace: namespace, Log: log})
		opts.Admit = c.namespaces.Admit
	}
	c.verifier = verify.New(c.keys, opts)
	return c, nil
}

// run starts the loops that keep the keys and the namespaces current until ctx
// ends, and returns at once.
func (c *tokenCheck) run(ctx context.Context) {
	go c.keys.Run(ctx)
	if c.namespaces != nil {
		go c.namespaces.Run(ctx)
	}
}

// requiredKeys are the sources of keys that the agent waits for.
// [*keys.Set] implements it.
type requiredKeys interface {
	Unready() []keys.Source
	StopRetries()
}

// readiness decides when the agent becomes ready. It then stays ready,
// whatever happens to the conditions later (ADR-0091 R14, R20).
type readiness struct {
	keys     requiredKeys
	policies func() pull.Status
	// defaultTenant returns the ID of the default tenant, "" until it is
	// known; defaultTenantName is the name it is looked up by.
	defaultTenant     func() string
	defaultTenantName string
	reached           atomic.Bool
}

// unmet returns what the agent still waits for, one text for each unmet
// condition, and nil from the first call that finds every condition met at
// once. That call also ends the retries of the required keys.
func (r *readiness) unmet() []string {
	if r.reached.Load() {
		return nil
	}
	var unmet []string
	for _, source := range r.keys.Unready() {
		if source.Realm == "" {
			unmet = append(unmet, "no usable key yet of provider "+source.Provider.ID)
		} else {
			unmet = append(unmet, "no usable key yet of realm "+strconv.Quote(source.Realm)+" of provider "+source.Provider.ID)
		}
	}
	if status := r.policies(); !status.PoliciesLoaded {
		if len(status.Waiting) > 0 {
			unmet = append(unmet, "no snapshot accepted yet for tenants "+strings.Join(status.Waiting, ", "))
		} else {
			unmet = append(unmet, "policies not loaded yet")
		}
	}
	if r.defaultTenant() == "" {
		unmet = append(unmet, "default tenant "+strconv.Quote(r.defaultTenantName)+" not resolved via tenant-manager yet")
	}
	if len(unmet) == 0 {
		r.reached.Store(true)
		r.keys.StopRetries()
	}
	return unmet
}
