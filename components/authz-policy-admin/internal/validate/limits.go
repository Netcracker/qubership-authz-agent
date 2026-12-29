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

// Package validate checks written policy sets, PIP declarations, and tenant
// and installation limits on write requests (ADR-0112).
package validate

import (
	"fmt"

	"authz-agent/components/authz-policy-admin/internal/model"
)

// Limits holds the size, element-count, nesting-depth, expression-length, and
// collection-response bounds enforced on writes (ADR-0112 R10 to R13, R16, O1).
type Limits struct {
	MaxSetDepth        int
	MaxExprChars       int
	MaxTenantElements  int64
	MaxTenantBytes     int64
	MaxTotalElements   int64
	MaxTotalBytes      int64
	MaxCollectionBytes int64
}

const (
	defaultMaxExprChars       = 64 << 10
	defaultMaxCollectionBytes = 24 << 20
)

// DefaultLimits holds the production write limits agreed for ADR-0112 O1.
var DefaultLimits = Limits{
	MaxSetDepth:        8,
	MaxExprChars:       defaultMaxExprChars,
	MaxTenantElements:  50_000,
	MaxTenantBytes:     16 << 20,
	MaxTotalElements:   150_000,
	MaxTotalBytes:      64 << 20,
	MaxCollectionBytes: defaultMaxCollectionBytes,
}

// Usage is the stored byte size and element count of a tenant or of the whole
// installation.
type Usage struct {
	Bytes    int64
	Elements int64
}

// CheckLimits checks the per-tenant and installation-wide element and stored
// size limits (ADR-0112 R11, R12, R16, R17). Each limit refuses only when the
// post-write measure both exceeds the limit and increases over the pre-write
// measure. When removalOnly is true, R12 and R16 are skipped (ADR-0112 R17).
func CheckLimits(beforeTenant, afterTenant, beforeTotal, afterTotal Usage, lim Limits, removalOnly bool) []model.Error {
	var errs []model.Error
	if afterTenant.Elements > lim.MaxTenantElements && afterTenant.Elements > beforeTenant.Elements {
		errs = append(errs, model.Error{
			Code:   model.LimitExceeded,
			Record: -1,
			Text: fmt.Sprintf("tenant would hold %d elements, exceeding the limit of %d",
				afterTenant.Elements, lim.MaxTenantElements),
		})
	}
	if removalOnly {
		return errs
	}
	if afterTenant.Bytes > lim.MaxTenantBytes && afterTenant.Bytes > beforeTenant.Bytes {
		errs = append(errs, model.Error{
			Code:   model.LimitExceeded,
			Record: -1,
			Text: fmt.Sprintf("tenant stored size would be %d bytes, exceeding the limit of %d bytes",
				afterTenant.Bytes, lim.MaxTenantBytes),
		})
	}
	if afterTotal.Bytes > lim.MaxTotalBytes && afterTotal.Bytes > beforeTotal.Bytes {
		errs = append(errs, model.Error{
			Code:   model.LimitExceeded,
			Record: -1,
			Text: fmt.Sprintf("installation stored size would be %d bytes, exceeding the limit of %d bytes",
				afterTotal.Bytes, lim.MaxTotalBytes),
		})
	}
	if afterTotal.Elements > lim.MaxTotalElements && afterTotal.Elements > beforeTotal.Elements {
		errs = append(errs, model.Error{
			Code:   model.LimitExceeded,
			Record: -1,
			Text: fmt.Sprintf("installation would hold %d elements, exceeding the limit of %d",
				afterTotal.Elements, lim.MaxTotalElements),
		})
	}
	return errs
}

// CheckCollectionLimit checks the v3 collection response size limit
// (ADR-0112 R13, R17). It refuses whenever afterBytes both exceeds
// lim.MaxCollectionBytes and increases over beforeBytes, including on
// removal-only writes (R17 does not exempt growth past R13).
func CheckCollectionLimit(collection string, beforeBytes, afterBytes int64, lim Limits, removalOnly bool) []model.Error {
	return CheckVersionedCollectionLimit("v3", collection, beforeBytes, afterBytes, lim, removalOnly)
}

// CheckVersionedCollectionLimit checks the collection response size limit for
// version (such as "v3" or "v4") and collection (ADR-0112 R13, R17). It
// refuses whenever afterBytes both exceeds lim.MaxCollectionBytes and
// increases over beforeBytes, including on removal-only writes.
func CheckVersionedCollectionLimit(version, collection string, beforeBytes, afterBytes int64, lim Limits, _ bool) []model.Error {
	if afterBytes > lim.MaxCollectionBytes && afterBytes > beforeBytes {
		return []model.Error{{
			Code:   model.LimitExceeded,
			Record: -1,
			Text: fmt.Sprintf("%s %s response would be %d bytes, exceeding the limit of %d bytes",
				version, collection, afterBytes, lim.MaxCollectionBytes),
		}}
	}
	return nil
}
