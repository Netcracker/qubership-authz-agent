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

import "testing"

// An expression reads the pass where it reads the variable p, and not where
// only a string literal or another variable's name holds "p." or "(p)".
func TestAnExpressionReadsThePassOnlyWhereItReadsTheVariableP(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{`p.state[0] == "VALUE"`, true},
		{`set_s_pass_surePermit(p)`, true},
		{`not set_s_pass_surePermit(p)`, true},
		{`input.key.subject_id != "app.example"`, false},
		{`input.key.operation == "read(p)"`, false},
		{`p_g.state == "VALUE"`, false},
		{`input.state[0] == "VALUE"`, false},
	} {
		g := &gen{}
		if got := g.readsPass(dnf{{{text: c.text}}}); got != c.want {
			t.Errorf("readsPass(%s) = %v, want %v", c.text, got, c.want)
		}
	}
}
