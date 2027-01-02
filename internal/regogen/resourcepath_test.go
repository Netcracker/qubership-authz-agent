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
	"errors"
	"fmt"
	"testing"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

func TestTheLoadChecksTheResourcePathTheRequestReads(t *testing.T) {
	for _, tc := range []struct {
		key     string
		refused bool
	}{
		{`a`, false}, {`a\u00e9`, false}, {`a\uZZZZ`, true}, {`\uD800`, true},
	} {
		for _, prefix := range []string{"resource", "resource.nested"} {
			cond := fmt.Sprintf("%s['%s'] == 'x'", prefix, tc.key)
			tree := tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", cond)
			for name, gen := range map[string]func(*policyir.Tree, *spectables.Table, Options) (*Module, error){"check": Generate, "filter": GenerateFilter} {
				_, err := gen(tree, table(t), DefaultOptions())
				var rej *RejectedError
				refused := errors.As(err, &rej) && len(rej.Rejections) > 0 && rej.Rejections[0].Form == policyir.FormJSONPath
				if refused != tc.refused || err != nil && !refused {
					t.Errorf("%s load of %s = %v, want jsonpath rejection %t", name, cond, err, tc.refused)
				}
			}
		}
	}
}
