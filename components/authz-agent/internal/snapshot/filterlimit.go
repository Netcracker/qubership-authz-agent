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

package snapshot

import (
	"sync"
	"time"
)

// filterWarnInterval is the shortest time between two warnings of one tenant
// about filters a limit refused.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const filterWarnInterval = time.Minute

// refusedFilters counts by tenant the filters that a limit made DENY, and
// when the agent last warned of one. Only a tenant with a snapshot gets an
// entry, so requests cannot grow the map. The zero value is ready to use, by
// several goroutines at once.
type refusedFilters struct {
	mu       sync.Mutex
	byTenant map[string]*refusedFilter
}

type refusedFilter struct {
	count  float64
	warned time.Time
}

// add counts a filter of tenant and reports whether to warn of it: it is the
// first of the tenant, or the last warning is filterWarnInterval old.
func (f *refusedFilters) add(tenant string) (warn bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.byTenant == nil {
		f.byTenant = map[string]*refusedFilter{}
	}
	t := f.byTenant[tenant]
	if t == nil {
		t = &refusedFilter{}
		f.byTenant[tenant] = t
	}
	t.count++
	if now := time.Now(); now.Sub(t.warned) >= filterWarnInterval {
		t.warned = now
		return true
	}
	return false
}

// count is the number of filters of tenant that add counted.
func (f *refusedFilters) count(tenant string) float64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t := f.byTenant[tenant]; t != nil {
		return t.count
	}
	return 0
}
