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
	"context"
)

type inputKey struct{}

// Context returns ctx with in; evaluate the module's query with it. Four
// functions read in from it: nc.resource_path, to find input.resource as the
// document it was built from; [answerRecord], to share the record of a
// source's answer among the items of a bulk request; nc.list.compare, to
// share a list comparison among those items; and nc.bulk.pass, to read the
// answer of an iterate pass those items share.
//
// Context also counts under the [regobuiltins.HTTP] of ctx each value the
// projection of in refused that no earlier call of Context counted
// ([refusal.note]), so a query context built another way leaves them
// uncounted.
func (in *Input) Context(ctx context.Context) context.Context {
	in.refused.note(ctx)
	return context.WithValue(in.docs.Context(ctx), inputKey{}, in)
}
