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

package keys

import "sync"

// requiredSources holds the sources that a service needs keys of before it is
// ready. It is safe for concurrent use.
type requiredSources struct {
	// list holds the sources in the order of [Config.Providers], and the
	// realms of one provider in the order of its [Provider.ReadinessRealms],
	// each where its name first stands.
	// It does not change after [New].
	list []*source

	// mu keeps a load from storing its result while withoutKeys reads the
	// sources, so withoutKeys returns what held at one moment.
	mu sync.Mutex
}

// store makes res the result of src.
func (r *requiredSources) store(src *source, res *loadResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	src.current.Store(res)
}

// withoutKeys returns the required sources that hold no usable key now.
func (r *requiredSources) withoutKeys() []Source {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Source
	for _, src := range r.list {
		if !src.last().usable() {
			out = append(out, src.fetcher.source)
		}
	}
	return out
}
