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
	"github.com/open-policy-agent/opa/v1/ast"
)

// termPool returns one term for each string, integer, and deep, so the
// fields of a record built through one pool hold each text
// once instead of a copy per index. A term is not changed once built, so one
// term may stand in several places of a value, and [termCost] counts it once.
type termPool struct {
	strs  map[string]*ast.Term
	ints  map[int]*ast.Term
	deeps map[deep]*ast.Term
	// Most keys have one id. The shape, spelling, and alias of an element
	// can all refer to the same singleton array.
	singletons map[int]*ast.Term
}

func newTermPool() *termPool {
	return &termPool{strs: map[string]*ast.Term{}, ints: map[int]*ast.Term{}, deeps: map[deep]*ast.Term{}}
}

func (p *termPool) str(s string) *ast.Term {
	t, ok := p.strs[s]
	if !ok {
		t = ast.StringTerm(s)
		p.strs[s] = t
	}
	return t
}

func (p *termPool) int(i int) *ast.Term {
	t, ok := p.ints[i]
	if !ok {
		t = ast.IntNumberTerm(i)
		p.ints[i] = t
	}
	return t
}

func (p *termPool) strsTerm(ss []string) *ast.Term {
	ts := make([]*ast.Term, len(ss))
	for i, s := range ss {
		ts[i] = p.str(s)
	}
	return ast.ArrayTerm(ts...)
}

// keysTerm is the term of a list the module only tests membership in or
// iterates, such as element_keys: a Rego set, so that x in it costs one
// lookup and not a scan of the list.
func (p *termPool) keysTerm(ss []string) *ast.Term {
	ts := make([]*ast.Term, len(ss))
	for i, s := range ss {
		ts[i] = p.str(s)
	}
	return ast.SetTerm(ts...)
}

// deep returns the pair [shape, spelling] of d.
func (p *termPool) deep(d deep) *ast.Term {
	t, ok := p.deeps[d]
	if !ok {
		t = ast.ArrayTerm(p.str(d.shape), p.str(d.text))
		p.deeps[d] = t
	}
	return t
}
