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

//go:build complexity

package regogen

import "sync/atomic"

// listSteps and listBytes sum the arguments of [countListWork].
var listSteps, listBytes atomic.Int64

// countListWork counts steps elements or keys that a comparison of lists has
// read, and bytes of text that it has read.
func countListWork(steps, bytes int) {
	listSteps.Add(int64(steps))
	listBytes.Add(int64(bytes))
}
