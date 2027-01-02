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
	"authz-agent/internal/jsonpath"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// localSources holds the compiled claim and the checked fallback of each
// local PIP. A bad fallback leaves an explicit header or claim usable.
type localSources map[*policyir.PIP]*localSource

type localSource struct {
	claim    *jsonpath.Path
	fallback Resolved
	// refusal is the reason the fallback is refused for, one of the Refused
	// constants of regobuiltins, and "" for one within the limits; why says
	// which limit it is over, after the name of the value.
	refusal, why string
}

// claimUse is what reads the value of a TOKEN PIP.
type claimUse int

const (
	// claimValue is a mapping key or a placeholder of a predicate, which read
	// a claim [5] as the value 5.
	claimValue claimUse = iota
	// claimBody is a placeholder of requestAttributes. It reads an empty list,
	// whether the claim holds it or the path selects nothing, as the
	// defaultValue of the PIP, or as [] where that gives no value (ADR-0098
	// R20). The other uses keep the empty list that a claim holds.
	claimBody
	// claimOperand is an operand of a comparison, which reads one element
	// other than a string as a list of one, as [readPIPValue] reads the answer
	// of a PIP (ADR-0083 R11).
	claimOperand
)

func prepareLocalSources(decls []*policyir.PIP) localSources {
	out := localSources{}
	for _, p := range decls {
		if p.Type == policyir.PIPHeader || p.Type == policyir.PIPToken {
			out[p] = newLocalSource(p)
		}
	}
	return out
}

// newLocalSource returns the local source of the TOKEN or HEADER PIP p.
func newLocalSource(p *policyir.PIP) *localSource {
	src := &localSource{fallback: Resolved{State: spectables.StatePIPEmpty}}
	switch p.Type {
	case policyir.PIPHeader:
		src.fallback = headerPIP(p, nil)
	case policyir.PIPToken:
		src.claim, _ = claimPath(p)
		if text, ok := tokenDefault(p); ok {
			src.fallback = pipList(splitItems(text))
		}
	}
	if src.fallback.State == spectables.StateValue {
		ref := &Ref{read: fieldsKnown | fieldBit(fieldSubsetLeft)}
		if rec := record(ref.whole(), src.fallback); rec.TooBig {
			src.refusal, src.why = rec.refusal().reason, indexWords
			if words, ok := limitWords[rec.tooBig.over]; ok {
				src.why = words
			}
			if src.failsWithoutLookup() {
				src.fallback = Resolved{State: spectables.StateError,
					refusedBy: readRefusal{kind: refusedDefault, words: src.why}}
			} else {
				src.fallback.indexRefused = true
			}
		}
	}
	return src
}

// failDefault records at s the failure of the PIP named pip, whose
// defaultValue a limit refuses ([Failure.Default]).
func (g *gen) failDefault(s readSite, pip string, src *localSource) {
	g.fail(Failure{Set: policyir.Clip(s.set), PIP: policyir.Clip(pip), Reason: src.fault(), Filter: s.filter,
		Default: true})
}

func (g *gen) checkDefault(site readSite, p *policyir.PIP) {
	if src := g.locals[p]; src.failsWithoutLookup() {
		g.failDefault(site, p.Name, src)
	}
}

func (locals localSources) read(p *policyir.PIP, req *Request) Resolved {
	return locals[p].read(p, req)
}

// readOperand returns the value of p as an operand of a comparison, where a
// claim such as [5] keeps the state SINGLE_ODD ([claimOperand]).
func (locals localSources) readOperand(p *policyir.PIP, req *Request) Resolved {
	if p.Type == policyir.PIPToken {
		return locals[p].token(req.Claims, claimOperand)
	}
	return locals[p].read(p, req)
}

func (src *localSource) read(p *policyir.PIP, req *Request) Resolved {
	if p.Type == policyir.PIPHeader {
		return readHeader(p, req.Headers, src)
	}
	return src.token(req.Claims, claimValue)
}

func (src *localSource) token(claims *jsonvalue.Object, use claimUse) Resolved {
	if src.claim == nil {
		return Resolved{State: spectables.StateError}
	}
	if claims == nil {
		claims = jsonvalue.NewObject()
	}
	return selectedToken(src.claim.Select(claims), src, use)
}

// comparisonCell adds the failure of a refused HEADER default to the
// specification, which only knows present and missing headers.
func (g *gen) comparisonCell(k spectables.Key) (spectables.Cell, error) {
	refused := func(p spectables.Point) bool {
		return p.Kind == spectables.KindPIPHeader && p.State == spectables.StateError
	}
	if refused(k.Left) || refused(k.Right) {
		return spectables.Cell{Outcome: spectables.OutcomeU}, nil
	}
	return g.tab.Lookup(k)
}

// fault is the entry of /health for the refused fallback: the limit it is over,
// and what to change.
func (src *localSource) fault() policyir.Text {
	if src.refusal == regobuiltins.RefusedIndex {
		return policyir.Excerpt("defaultValue " + src.why + ". Write equal elements of the defaultValue the same way, " +
			"or supply the value in the request.")
	}
	return policyir.Excerpt("defaultValue " + src.why + "; the limit bounds the memory that comparing a value takes. " +
		"Shorten the defaultValue, or supply the value in the request.")
}

func (src *localSource) failsWithoutLookup() bool {
	return src != nil && src.refusal != "" && src.refusal != regobuiltins.RefusedIndex
}
