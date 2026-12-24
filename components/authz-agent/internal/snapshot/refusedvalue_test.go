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

package snapshot

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
)

// bodies is a transport that keeps the body of each call and answers ["y"].
type bodies struct{ got []string }

func (b *bodies) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	b.got = append(b.got, string(raw))
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`["y"]`)), Request: r}, nil
}

// refusedLimit is a limit that refuses a value a call reads.
type refusedLimit struct {
	name string
	// code is the name of the constant of the limit, as
	// TestEveryLimitAndReadPlaceHasARow collects them.
	code string
	// dflt is the defaultValue that is over the limit, or "" where the
	// limit is one of a jsonPath selection.
	dflt string
}

// refusedPlace is a place where the requestAttributes of a call read a value.
type refusedPlace struct {
	name string
	// kind is the bodyKind of the placeholder.
	kind string
	// attribute is the value of requestAttributes.p of the GENERAL PIP
	// subject.g.
	attribute string
	// source declares the PIP of the value, with %q for the claim of a TOKEN
	// PIP and for the defaultValue, and is "" for a resource path.
	source string
	// mapping declares the MAPPING PIP over source, or is "".
	mapping string
	// claim is set where a claim path can reach the value.
	claim bool
	// header is set where the value comes from a header.
	header bool
	// faultOf is the PIP that /health lists for a refused defaultValue.
	faultOf string
}

const (
	tokenK   = `{"tenantId": "t", "name": "subject.k", "pipType": "TOKEN", "claim": %q, "defaultValue": %q}`
	headerH  = `{"tenantId": "t", "name": "subject.h", "pipType": "HEADER", "header": "x-h", "defaultValue": %q}`
	mappingK = `, {"tenantId": "t", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.k": {"r": ["p1"]}}}`
	mappingH = `, {"tenantId": "t", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.h": {"r": ["p1"]}}}`
)

var refusedLimits = []refusedLimit{
	{name: "elements of a default", code: "overElements", dflt: listOf(numbered(10001))},
	{name: "length of a default", code: "overText", dflt: strings.Repeat("x", 70000)},
	{name: "total length of a default", code: "overTotal", dflt: longItems(20, 60000)},
	{name: "work of a jsonPath", code: "KindTooLarge"},
}

var refusedPlaces = []refusedPlace{
	{name: "a TOKEN PIP", kind: "bodyPIP", attribute: `"${subject.k}"`, source: tokenK, claim: true, faultOf: "subject.k"},
	{name: "a TOKEN PIP in a nested object", kind: "bodyPIP", attribute: `{"q": {"r": "${subject.k}"}}`,
		source: tokenK, claim: true, faultOf: "subject.k"},
	// a body over 1024 bytes goes into the call as one JSON string
	{name: "a TOKEN PIP in a body over 1024 bytes", kind: "bodyPIP",
		attribute: `{"q": "${subject.k}", "r": "` + strings.Repeat("x", 2000) + `"}`,
		source:    tokenK, claim: true, faultOf: "subject.k"},
	{name: "a HEADER PIP", kind: "bodyPIP", attribute: `"${subject.h}"`, source: headerH, header: true, faultOf: "subject.h"},
	{name: "a HEADER PIP in a nested object", kind: "bodyPIP", attribute: `{"q": {"r": "${subject.h}"}}`,
		source: headerH, header: true, faultOf: "subject.h"},
	{name: "a mapping key over a TOKEN PIP", kind: "bodySubject", attribute: `"${subject.permissions}"`,
		source: tokenK, mapping: mappingK, claim: true, faultOf: "subject.permissions"},
	{name: "a mapping key over a HEADER PIP", kind: "bodySubject", attribute: `"${subject.permissions}"`,
		source: headerH, mapping: mappingH, header: true, faultOf: "subject.permissions"},
	{name: "a path of the resource", kind: "bodyResource", attribute: `"${resource..secret}"`},
}

// A call whose requestAttributes read a value that a limit refuses is not
// made, for check, bulk, and filter, and /health lists a defaultValue over a
// limit wherever it is read.
func TestACallThatReadsARefusedValueIsNotMade(t *testing.T) {
	for _, lim := range refusedLimits {
		for _, place := range refusedPlaces {
			switch {
			case lim.dflt != "" && place.source == "":
				continue // a resource path has no default
			case lim.dflt == "" && !place.claim && place.source != "":
				continue // a header is read whole
			}
			t.Run(lim.name+" read by "+place.name, func(t *testing.T) {
				checkRefused(t, lim, place)
			})
		}
	}
}

func checkRefused(t *testing.T, lim refusedLimit, place refusedPlace) {
	t.Helper()
	claim, claims, resource := "k", `{"sub": "u1"}`, `{"a": "x"}`
	if lim.dflt == "" {
		claim = "$..secret"
		claims = `{"sub": "u1", "secret": ` + nestedSecret(200) + `}`
		resource = `{"a": "x", "secret": ` + nestedSecret(200) + `}`
	}
	tr := &bodies{}
	r := refusedRegistry(t, tr)
	load(t, r, refusedPIPs(place, claim, lim.dflt), set("t", "subject.g CONTAINS 'y'"))
	for _, bulk := range []bool{false, true} {
		req := readDoc(t, "t", "x", 1)
		req.Claims = mustObject(t, claims).(*jsonvalue.Object)
		req.Entries = append(req.Entries[:0], readEntry(t, resource))
		if bulk {
			req.Entries = append(req.Entries, readEntry(t, resource))
			req.Bulk = true
		}
		for _, got := range decide(t, r, req) {
			if got.Allowed || !strings.Contains(got.Reason, "PIP resolution failed: subject.g") {
				t.Errorf("bulk=%t: allowed = %t, reason = %q, want a denial that names subject.g", bulk, got.Allowed, got.Reason)
			}
		}
	}
	filterRefused(t, lim, place, claim, claims, tr)
	var faults []string
	th, _ := tenantHealth(r, "t")
	for _, f := range th.Failures {
		if strings.Contains(f.Reason, "defaultValue exceeds a value limit") {
			faults = append(faults, f.PIP)
		}
	}
	var want []string
	if lim.dflt != "" {
		want = []string{place.faultOf}
	}
	if !slices.Equal(faults, want) {
		t.Errorf("PIPs of the refused defaults in /health = %q, want %q", faults, want)
	}
	if len(tr.got) != 0 {
		t.Errorf("calls of subject.g = %d with bodies %.200q, want none", len(tr.got), tr.got)
	}
}

// /health lists each fault of a mapping table that a condition reads, also
// where requestAttributes, which list only what a limit refuses, read it too.
func TestAMappingReadByRequestAttributesAndAConditionListsEveryFault(t *testing.T) {
	pips := fmt.Sprintf(tokenK, "k", listOf(numbered(10001))) +
		`, {"tenantId": "t", "name": "subject.b", "pipType": "TOKEN"},
		{"tenantId": "t", "name": "subject.permissions", "pipType": "MAPPING",
			"customMapping": {"subject.b": {"r": ["p1"]}, "subject.k": {"r": ["p1"]}}},
		{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
			"requestAttributes": {"p": "${subject.permissions}"}}`
	for _, condition := range []string{
		"subject.g CONTAINS 'y' OR subject.permissions CONTAINS 'p1'",
		"subject.permissions CONTAINS 'p1' OR subject.g CONTAINS 'y'",
	} {
		t.Run(condition, func(t *testing.T) {
			r := refusedRegistry(t, &bodies{})
			load(t, r, pips, set("t", condition))

			th, _ := tenantHealth(r, "t")

			listed := fmt.Sprint(th.Failures)
			for _, want := range []string{"the claim is blank", "defaultValue exceeds a value limit"} {
				if !strings.Contains(listed, want) {
					t.Errorf("/health lists %s, want a fault with %q", listed, want)
				}
			}
		})
	}
}

// A call that a refused value cancels counts once under the outcome
// request_attributes, and its warning names the placeholder and the limit
// and carries nothing of the claims.
func TestARefusedValueOfRequestAttributesIsCountedAndWarned(t *testing.T) {
	var log lockedWarnings
	pipLog := regobuiltins.NewPIPLog(&log)
	h := &regobuiltins.HTTP{Transport: &bodies{}, Token: func() (string, error) { return "own", nil }, Log: pipLog}
	r := New(Config{HTTP: h}, tab(t), quiet{})
	load(t, r, `{"tenantId": "t", "name": "subject.k", "pipType": "TOKEN", "claim": "$..secret"},
		{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
			"requestAttributes": {"p": "${subject.k}"}}`, set("t", "subject.g CONTAINS 'y'"))
	req := readDoc(t, "t", "x", 1)
	req.Claims = mustObject(t, `{"sub": "u1", "secret": `+strings.Replace(nestedSecret(200), `"x"`, `"claim-value"`, 1)+`}`).(*jsonvalue.Object)

	decide(t, r, req)

	got := calls(t, pipLog)
	if wantCalls := []string{"request_attributes subject.g 1"}; !slices.Equal(got, wantCalls) {
		t.Errorf("calls = %q, want %q", got, wantCalls)
	}
	warnings := log.all()
	wantWarning := `PIP "subject.g" of tenant "t": call not made (${subject.k} in requestAttributes: ` +
		`its jsonPath selection stopped at the work limit), so the PIP fails`
	if !slices.Equal(warnings, []string{wantWarning}) {
		t.Errorf("warnings = %q, want %q", warnings, wantWarning)
	}
}

// calls returns "outcome pip count" for each counter of calls of l.
func calls(t *testing.T, l *regobuiltins.PIPLog) []string {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(l)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range families {
		if f.GetName() != "authz_agent_pip_calls_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			out = append(out, fmt.Sprintf("%s %s %g", labels["outcome"], labels["pip"], m.GetCounter().GetValue()))
		}
	}
	return out
}

// filterRefused checks that a filter over the PIPs of place denies without a
// call, both where a condition reads subject.g and where a predicate does. A
// resource path is not read by a filter, which carries no resource.
func filterRefused(t *testing.T, lim refusedLimit, place refusedPlace, claim, claims string, tr *bodies) {
	t.Helper()
	if place.source == "" {
		return
	}
	for name, sets := range map[string]string{
		"a condition": set("t", "subject.g CONTAINS 'y'"),
		"a predicate": allowSet(`"sqlPredicate": "owner IN (${subject.g})"`),
	} {
		r := refusedRegistry(t, tr)
		load(t, r, refusedPIPs(place, claim, lim.dflt), sets)
		if got := filterOfClaims(t, r, mustObject(t, claims).(*jsonvalue.Object), "t", "read"); got != deny {
			t.Errorf("filter of %s = %.200s, want DENY", name, got)
		}
	}
}

func refusedRegistry(t *testing.T, tr *bodies) *Registry {
	t.Helper()
	return New(Config{HTTP: &regobuiltins.HTTP{Transport: tr, Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
}

// refusedPIPs declares the source of place and the GENERAL PIP subject.g that
// sends place.attribute.
func refusedPIPs(place refusedPlace, claim, dflt string) string {
	g := `{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
		"requestAttributes": {"p": ` + place.attribute + `}}`
	switch place.source {
	case "":
		return g
	case tokenK:
		return fmt.Sprintf(tokenK, claim, dflt) + place.mapping + ", " + g
	}
	return fmt.Sprintf(headerH, dflt) + place.mapping + ", " + g
}

// A call is made, with the value or with null, where no limit refuses what
// its requestAttributes read: the explicit claim or header beside a default
// over a limit, a value the agent does not have, and a default that is only
// too crowded to look up in.
func TestACallThatReadsNoRefusedValueIsMade(t *testing.T) {
	long := listOf(numbered(10001))
	// 17 ways to write one number, more than a lookup steps through
	crowded := "1"
	for i := 1; i < 17; i++ {
		crowded += ",1." + strings.Repeat("0", i)
	}
	token := func(claim, dflt string) string { return fmt.Sprintf(tokenK, claim, dflt) }
	for _, tc := range []struct {
		name, source, attribute, claims, resource, header, body string
		// fault is set where /health lists the defaultValue although the
		// call is made
		fault bool
		// noFault is set where /health lists nothing
		noFault bool
	}{
		{name: "the claim beside a default over a limit", source: token("k", long), claims: `"k": "v"`,
			attribute: `"${subject.k}"`, body: `"v"`},
		{name: "the claim behind a mapping key beside a default over a limit", source: token("k", long) + mappingK,
			claims: `"k": "r"`, attribute: `"${subject.permissions}"`, body: `["p1"]`},
		{name: "the header beside a default over a limit", source: fmt.Sprintf(headerH, long), header: "v",
			attribute: `"${subject.h}"`, body: `"v"`},
		{name: "a claim of an empty string", source: token("k", ""), claims: `"k": ""`, attribute: `"${subject.k}"`, body: `""`},
		{name: "a claim the PIP leaves blank", source: token("", ""), attribute: `"${subject.k}"`, body: `null`},
		{name: "a mapping key over a claim the PIP leaves blank", source: token("", "") + mappingK,
			attribute: `"${subject.permissions}"`, body: `null`, noFault: true},
		{name: "a claim the token lacks", source: token("k", ""), attribute: `"${subject.k}"`, body: `null`},
		{name: "a shallow path of the resource", attribute: `"${resource..secret}"`,
			resource: `{"a": "x", "secret": "x"}`, body: `["x"]`},
		{name: "a path the resource lacks", attribute: `"${resource.nosuch}"`, body: `null`},
		{name: "a default that only a lookup refuses", source: token("k", crowded), attribute: `"${subject.k}"`,
			resource: `{"a": "x", "l": ["1", "2"]}`, body: listOf(strings.Split(crowded, ",")), fault: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &bodies{}
			r := refusedRegistry(t, tr)
			pips := `{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
				"requestAttributes": {"p": ` + tc.attribute + `}}`
			if tc.source != "" {
				pips = tc.source + ", " + pips
			}
			condition := "subject.g CONTAINS 'y'"
			if tc.fault {
				// a comparison that needs the lookup, so that the load finds
				// the default too crowded
				condition += " OR subject.k IS SUBSET resource.l"
			}
			load(t, r, pips, set("t", condition))
			claims := `{"sub": "u1"}`
			if tc.claims != "" {
				claims = `{"sub": "u1", ` + tc.claims + `}`
			}
			resource := tc.resource
			if resource == "" {
				resource = `{"a": "x"}`
			}
			req := readDoc(t, "t", "x", 1)
			req.Claims = mustObject(t, claims).(*jsonvalue.Object)
			if tc.header != "" {
				req.Headers["x-h"] = tc.header
			}
			req.Entries = append(req.Entries[:0], readEntry(t, resource))
			got := decide(t, r, req)
			if !got[0].Allowed {
				t.Errorf("allowed = false (%s), want true", got[0].Reason)
			}
			if len(tr.got) != 1 {
				t.Fatalf("calls of subject.g = %d, want 1", len(tr.got))
			}
			if th, _ := tenantHealth(r, "t"); tc.fault && len(th.Failures) == 0 {
				t.Errorf("/health lists no failure, want the default that a lookup refuses")
			}
			if th, _ := tenantHealth(r, "t"); tc.noFault && len(th.Failures) != 0 {
				t.Errorf("/health lists %v, want nothing", th.Failures)
			}
			want := `{"requestAttributes":{"p":` + tc.body + `}}`
			if body := mustObject(t, tr.got[0]); string(jsonvalue.Encode(body)) != string(jsonvalue.Encode(mustObject(t, want))) {
				t.Errorf("body = %.200s, want %.200s", tr.got[0], want)
			}
		})
	}
}

// refusedLimits and refusedPlaces have a row for each limit and each place
// that reads a value, as the constants of the code list them, so that a new one
// fails here until it has a row.
func TestEveryLimitAndReadPlaceHasARow(t *testing.T) {
	src := parseRegogen(t)
	inTable := map[string]bool{}
	for _, l := range refusedLimits {
		inTable[l.code] = true
	}
	for _, p := range refusedPlaces {
		inTable[p.kind] = true
	}
	for _, tc := range []struct {
		typ string
		// skip are the constants that refuse nothing and read no value: a
		// new constant belongs in the table or here.
		skip []string
	}{
		{typ: "overLimit", skip: []string{"withinLimits"}},
		{typ: "Kind", skip: []string{"KindOne", "KindMany", "KindMissing", "KindNullParent", "KindIndexOutOfBounds", "KindBracket"}},
		// ${resourceType} goes into the body as written
		{typ: "bodyKind", skip: []string{"bodyResourceType"}},
		// the url and the path of a call take subject.id, which no limit
		// refuses, and a filter fails on every value without one
		{typ: "nvConsumer", skip: []string{"inBody", "inFilter", "inURL", "inPath"}},
	} {
		consts := src.consts[tc.typ]
		if len(consts) == 0 {
			t.Errorf("no constants of type %s in the sources", tc.typ)
		}
		for _, c := range consts {
			if !inTable[c] && !slices.Contains(tc.skip, c) {
				t.Errorf("constant %s of type %s has no row in the table of TestACallThatReadsARefusedValueIsNotMade", c, tc.typ)
			}
		}
	}
	// each function that records a refusal of a value
	want := []string{"Module.permissions", "prepareLocalSources", "selectedToken", "selection"}
	if got := slices.Sorted(maps.Keys(src.refusers)); !slices.Equal(got, want) {
		t.Errorf("functions that set Resolved.refusedBy = %q, want %q: add the limit of a new one to the table", got, want)
	}
}

type regogenSources struct {
	consts   map[string][]string
	refusers map[string]bool
}

// parseRegogen collects from the sources of regogen and jsonpath the typed
// constants and the functions that set Resolved.refusedBy.
func parseRegogen(t *testing.T) regogenSources {
	t.Helper()
	out := regogenSources{consts: map[string][]string{}, refusers: map[string]bool{}}
	var files []string
	for _, dir := range []string{"../../../../internal/regogen", "../../../../internal/jsonpath"} {
		m, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(m) == 0 {
			t.Fatalf("Glob(%s) = %d files, err %v", dir, len(m), err)
		}
		files = append(files, m...)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok == token.CONST {
					constsOf(d, out.consts)
				}
			case *ast.FuncDecl:
				if setsRefusedBy(d) {
					out.refusers[funcName(d)] = true
				}
			}
		}
	}
	return out
}

// constsOf adds the constants of d to by, under the name of their type: an
// iota block gives each constant the type of the first.
func constsOf(d *ast.GenDecl, by map[string][]string) {
	typ := ""
	for _, spec := range d.Specs {
		v := spec.(*ast.ValueSpec)
		if v.Type != nil {
			if id, ok := v.Type.(*ast.Ident); ok {
				typ = id.Name
			}
		} else if len(v.Values) > 0 {
			typ = ""
		}
		if typ != "" {
			for _, n := range v.Names {
				by[typ] = append(by[typ], n.Name)
			}
		}
	}
}

// setsRefusedBy reports whether d writes the field refusedBy.
func setsRefusedBy(d *ast.FuncDecl) bool {
	found := false
	ast.Inspect(d, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			if id, ok := x.Key.(*ast.Ident); ok && id.Name == "refusedBy" {
				found = true
			}
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "refusedBy" {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

func funcName(d *ast.FuncDecl) string {
	if d.Recv == nil {
		return d.Name.Name
	}
	typ := d.Recv.List[0].Type
	if s, ok := typ.(*ast.StarExpr); ok {
		typ = s.X
	}
	return fmt.Sprintf("%s.%s", typ, d.Name.Name)
}

func numbered(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("e%d", i)
	}
	return out
}

func listOf(texts []string) string { return `["` + strings.Join(texts, `","`) + `"]` }

// longItems is a list of n distinct strings of size bytes each.
func longItems(n, size int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprintf("%d-", i) + strings.Repeat("x", size)
	}
	return listOf(items)
}

// nestedSecret is depth objects, each the member secret of the one around it.
func nestedSecret(depth int) string {
	return strings.Repeat(`{"secret": `, depth) + `"x"` + strings.Repeat(`}`, depth)
}
