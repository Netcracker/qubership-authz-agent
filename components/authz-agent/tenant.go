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
	"authz-agent/internal/tenant"
)

// newDefaultTenant returns the default tenant that cfg names. A request to the
// tenant-manager at AUTHZ_TENANT_MANAGER_URL carries the agent's token from
// tokens (ADR-0096 R10).
func newDefaultTenant(cfg config, tokens tenant.Tokens, log tenant.Logger) (*tenant.Default, error) {
	return tenant.NewDefault(tenant.Config{
		Name:       cfg.DefaultTenant,
		ManagerURL: cfg.Authn.TenantManagerURL,
		Tokens:     tokens,
		Log:        log,
	})
}

// unresolvedTenant returns the name of the default tenant while its ID is not
// known, and "" once it is.
func unresolvedTenant(name string, d *tenant.Default) string {
	if d.ID() != "" {
		return ""
	}
	return name
}
