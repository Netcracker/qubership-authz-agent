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

package regogen

import (
	"strings"

	"authz-agent/internal/jsonvalue"
)

// pipReadsItem reports whether a call of the plan plan carries the item's
// resource: a requestAttribute the call sends ([callPlan].body) that holds a
// placeholder of the resource, as [mapAttrPlaceholders] finds them. The url
// of a call carries ${subject.id} alone ([callURL]), and ${resourceType}
// stays as written.
func pipReadsItem(plan *callPlan) bool {
	reads := false
	for _, a := range plan.body {
		mapAttrPlaceholders(a.value, func(expr string) jsonvalue.Value {
			if strings.HasPrefix(expr, "resource") && expr != "resourceType" {
				reads = true
			}
			return nil
		})
	}
	return reads
}
