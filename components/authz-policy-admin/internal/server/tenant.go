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
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"

	"authz-agent/components/authz-policy-admin/internal/model"
)

// Selectors of the tenant of a request.
const (
	tenantParam  = "tenant_id"
	tenantHeader = "Tenant"
)

// maxTenantBytes is the longest tenant, in bytes, that a request may select.
const maxTenantBytes = 128

// requestTenant returns the tenant whose data the request of c reads and
// writes: the query parameter tenant_id where it is not empty, else the
// header Tenant where it is not empty, else the default tenant, taken as the
// bytes the request carries. A selected value longer than 128 bytes, not
// valid UTF-8, or holding a control character gives a [model.FormatInvalid]
// error whose text names the parameter or the header; a value that is not
// selected is not checked.
func requestTenant(c fiber.Ctx, defaultTenant string) (string, *model.Error) {
	tenant, source := c.Query(tenantParam), "the query parameter "+tenantParam
	if tenant == "" {
		tenant, source = c.Get(tenantHeader), "the header "+tenantHeader
	}
	if tenant == "" {
		return defaultTenant, nil
	}
	var problem string
	switch {
	case len(tenant) > maxTenantBytes:
		problem = "is longer than 128 bytes"
	case !utf8.ValidString(tenant):
		problem = "is not valid UTF-8"
	case strings.ContainsFunc(tenant, unicode.IsControl):
		problem = "holds a control character"
	default:
		return tenant, nil
	}
	return "", &model.Error{Code: model.FormatInvalid, Record: -1, Text: source + " " + problem}
}
