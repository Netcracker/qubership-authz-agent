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

// NewBulk is [PrepareBulk] before the items are known, which [Bulk.Item] adds.
func NewBulk(m *Module, req Request) (*Bulk, error) {
	b := newBulk(m)
	return b, b.project(req)
}

// Item prepares and builds the input of body, an entry with one operation.
func (b *Bulk) Item(body Body) (*Input, error) {
	b.mu.Lock()
	items, err := b.prepare(entriesOf(body))
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return items[0].Input()
}

// entriesOf returns the entries of a bulk request that asks bodies, one
// operation each.
func entriesOf(bodies ...Body) []Entry {
	entries := make([]Entry, len(bodies))
	for i, b := range bodies {
		entries[i] = Entry{Resource: b.Resource, HasResource: b.HasResource, Type: NewKey(b.ResourceType),
			Ops: []*Key{NewKey(b.Operation)}}
	}
	return entries
}
