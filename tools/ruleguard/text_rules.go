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

//go:build ruleguard

package gorules

import "github.com/quasilyte/go-ruleguard/dsl"

// textOutsideItsConstructors flags a policyir.Text built anywhere but in
// internal/policyir/note.go: a conversion to Text of a string that is not a
// constant, and the + of a Text with anything. The constructors of note.go
// cut the text of the export they are given, so the warnings, findings,
// rejections, and failures that a load keeps per node stay under a bound that
// no ID, jsonPath, url, or condition of the export moves; a conversion or a
// concatenation keeps the text whole. Pass a string through policyir.Clip,
// Quote, Excerpt, Textf, or Join instead.
func textOutsideItsConstructors(m dsl.Matcher) {
	m.Import("authz-agent/internal/policyir")
	m.Match(`$t($x)`).
		Where(m["$$"].Type.Is(`policyir.Text`) && m["t"].Object.Is(`TypeName`) && !m["x"].Const &&
			!m["x"].Type.Is(`policyir.Text`) &&
			!(m.File().PkgPath.Matches(`(^|/)internal/policyir$`) && m.File().Name.Matches(`^note\.go$`)) &&
			!m.File().Name.Matches(`_test\.go$`)).
		Report(`a Text is built by the constructors in policyir/note.go, which cut the export's text; use policyir.Clip, Quote, Excerpt, Textf, or Join`)
	m.Match(`$a + $b`).
		Where(m["$$"].Type.Is(`policyir.Text`) &&
			!(m.File().PkgPath.Matches(`(^|/)internal/policyir$`) && m.File().Name.Matches(`^note\.go$`)) &&
			!m.File().Name.Matches(`_test\.go$`)).
		Report(`the + of a Text keeps both texts whole; build it with policyir.Textf or Join, which cut it`)
	m.Match(`$a += $b`).
		Where(m["a"].Type.Is(`policyir.Text`) &&
			!(m.File().PkgPath.Matches(`(^|/)internal/policyir$`) && m.File().Name.Matches(`^note\.go$`)) &&
			!m.File().Name.Matches(`_test\.go$`)).
		Report(`the + of a Text keeps both texts whole; build it with policyir.Textf or Join, which cut it`)
}
