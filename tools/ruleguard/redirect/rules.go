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

// Package gorules holds the ruleguard rule on outgoing HTTP clients, which
// golangci-lint runs through gocritic beside the rules of
// tools/ruleguard/rules.go and tools/ruleguard/text_rules.go (see
// .github/linters/.golangci.yml). It is a
// package of its own because the ruleguard analyzer loads one rule set per
// process, and its test loads only this file.
package gorules

import "github.com/quasilyte/go-ruleguard/dsl"

// sendThroughNetHTTP flags an outgoing request of the agent sent through
// net/http itself anywhere but in internal/httpclient: the method Do, Get,
// Head, Post, or PostForm of a net/http.Client, http.DefaultClient
// included, and http.Get, Head, Post, and PostForm, whether called or taken
// as a method value or expression. Such a request follows
// up to 10 redirects to any host and carries the agent's token to any port
// and scheme of the same host or a subdomain. httpclient.Do sends only
// with a client of httpclient.New, so building a net/http.Client, as a
// carrier of a transport and a timeout, is not reported. Not reported
// either: a send through an interface the client satisfies, a method
// promoted through a struct that embeds a client, and a client handed to a
// library that sends with it.
//
// The packages left out send no request of the agent's policy decisions and
// belong to the work on tokens: the M2M token client, the token keys and
// outbound writer, the base tenant fetcher (which refuses every redirect and
// the agent does not import), and authn.go, whose client reads the OIDC
// discovery document and the signing keys.
func sendThroughNetHTTP(m dsl.Matcher) {
	m.Import("net/http")
	const report = `send with httpclient.Do through a client of httpclient.New, which follows the redirects ` +
		`httpclient.Check admits and returns the url that failed`
	m.Match(`http.Get`, `http.Head`, `http.Post`, `http.PostForm`).
		Where(m.File().PkgPath.Matches(`^authz-agent/(internal|components)/`) &&
			!m.File().PkgPath.Matches(`^authz-agent/(internal/httpclient|internal/token/.*|internal/tenant|components/authz-agent/internal/m2m)$`) &&
			!(m.File().PkgPath.Matches(`^authz-agent/components/authz-agent/internal/authn$`) &&
				m.File().Name.Matches(`^authn\.go$`)) &&
			!m.File().Name.Matches(`_test\.go$`)).
		Report(report)
	m.Match(`$c.Do`, `$c.Get`, `$c.Head`, `$c.Post`, `$c.PostForm`).
		Where((m["c"].Type.Is(`*http.Client`) || m["c"].Type.Is(`http.Client`)) &&
			m.File().PkgPath.Matches(`^authz-agent/(internal|components)/`) &&
			!m.File().PkgPath.Matches(`^authz-agent/(internal/httpclient|internal/token/.*|internal/tenant|components/authz-agent/internal/m2m)$`) &&
			!(m.File().PkgPath.Matches(`^authz-agent/components/authz-agent/internal/authn$`) &&
				m.File().Name.Matches(`^authn\.go$`)) &&
			!m.File().Name.Matches(`_test\.go$`)).
		Report(report)
}
