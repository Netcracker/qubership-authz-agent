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
// tools/ruleguard/rules.go (see .github/linters/.golangci.yml). It is a
// package of its own because the ruleguard analyzer loads one rule set per
// process, and its test loads only this file.
package gorules

import "github.com/quasilyte/go-ruleguard/dsl"

// httpClientOutsideItsConstructor flags an outgoing HTTP client of the agent
// built, configured, or used anywhere but in internal/httpclient, in these
// forms: a net/http.Client literal; new(http.Client); a declared zero
// client; an assignment of CheckRedirect; a call of Do, Get, Head, Post, or
// PostForm on a net/http.Client; an &x passed to httpclient.Do, since New
// returns a pointer and never the address of a variable; http.DefaultClient;
// and http.Get, Head, Post, and PostForm, which use it. Such a client
// follows up to 10 redirects to any host and carries the agent's token to
// any port and scheme of the same host or a subdomain.
//
// A client reached some other way is not reported: a zero client in a struct
// field returned by a method, or an element of a slice taken by pointer
// first.
//
// The packages left out send no request of the agent's policy decisions and
// belong to the work on tokens: the M2M token client, the token keys and
// outbound writer, the base tenant fetcher (which refuses every redirect and
// the agent does not import), and authn.go, whose client reads the OIDC
// discovery document and the signing keys.
func httpClientOutsideItsConstructor(m dsl.Matcher) {
	m.Import("net/http")
	m.Import("authz-agent/internal/httpclient")
	const report = `build the client with httpclient.New and send with httpclient.Do, which follow the redirects ` +
		`httpclient.Check admits and return the url that failed`
	m.Match(`http.Client{$*_}`, `new(http.Client)`, `var $_ http.Client`, `httpclient.Do(&$_, $_)`,
		`http.DefaultClient`, `http.Get($*_)`, `http.Head($*_)`, `http.Post($*_)`,
		`http.PostForm($*_)`).
		Where(m.File().PkgPath.Matches(`^authz-agent/(internal|components)/`) &&
			!m.File().PkgPath.Matches(`^authz-agent/(internal/httpclient|internal/token/.*|internal/tenant|components/authz-agent/internal/m2m)$`) &&
			!(m.File().PkgPath.Matches(`^authz-agent/components/authz-agent/internal/authn$`) &&
				m.File().Name.Matches(`^authn\.go$`)) &&
			!m.File().Name.Matches(`_test\.go$`)).
		Report(report)
	m.Match(`$c.CheckRedirect = $_`, `$c.Do($_)`, `$c.Get($*_)`, `$c.Head($*_)`, `$c.Post($*_)`,
		`$c.PostForm($*_)`).
		Where((m["c"].Type.Is(`*http.Client`) || m["c"].Type.Is(`http.Client`)) &&
			m.File().PkgPath.Matches(`^authz-agent/(internal|components)/`) &&
			!m.File().PkgPath.Matches(`^authz-agent/(internal/httpclient|internal/token/.*|internal/tenant|components/authz-agent/internal/m2m)$`) &&
			!(m.File().PkgPath.Matches(`^authz-agent/components/authz-agent/internal/authn$`) &&
				m.File().Name.Matches(`^authn\.go$`)) &&
			!m.File().Name.Matches(`_test\.go$`)).
		Report(report)
}
