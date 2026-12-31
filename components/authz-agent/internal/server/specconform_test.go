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

package server

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v2"
	"go.yaml.in/yaml/v3"
)

// specPath is the OpenAPI description of the public surface.
const specPath = "../../../../api/openapi.yaml"

// knownSpecDrift lists the requests and answers of this package's tests that
// api/openapi.yaml does not declare today, keyed by the case name
// checkAgainstSpec reports. Each entry is a known defect: the test logs it
// instead of failing, and TestMain fails once the entry no longer matches
// any request, so that the change that fixes the defect also removes the
// entry.
var knownSpecDrift = map[string]string{
	"POST /access/v1/check/resource: header X-Request-Id": "N-E8: the public routes read X-Request-Id " +
		"and echo it in the response, and the spec declares it on none of them",
	"GET /health: status 500": "N-E7: a panicking handler answers 500, and the spec of the public /health " +
		"declares only 200",
}

// headersOfEveryRoute are the request headers the spec leaves to HTTP: no
// operation declares them, and every route accepts them.
var headersOfEveryRoute = map[string]bool{
	"accept":         true,
	"content-length": true,
	"content-type":   true,
}

type specParameter struct {
	Ref  string `yaml:"$ref"`
	Name string `yaml:"name"`
	In   string `yaml:"in"`
}

type specOperation struct {
	Parameters []specParameter        `yaml:"parameters"`
	Responses  map[string]yaml.Node   `yaml:"responses"`
	Security   *[]map[string][]string `yaml:"security"`
}

type specDocument struct {
	Paths      map[string]map[string]yaml.Node `yaml:"paths"`
	Security   []map[string][]string           `yaml:"security"`
	Components struct {
		Parameters map[string]specParameter `yaml:"parameters"`
		Responses  map[string]yaml.Node     `yaml:"responses"`
		Examples   map[string]yaml.Node     `yaml:"examples"`
	} `yaml:"components"`
}

var (
	specOnce   sync.Once
	spec       specDocument
	specErr    error
	driftMu    sync.Mutex
	driftFound = map[string]bool{}
)

func loadSpec(t *testing.T) *specDocument {
	t.Helper()
	specOnce.Do(func() {
		raw, err := os.ReadFile(specPath)
		if err != nil {
			specErr = err
			return
		}
		specErr = yaml.Unmarshal(raw, &spec)
		if specErr == nil && len(spec.Paths) == 0 {
			specErr = fmt.Errorf("%s declares no paths", specPath)
		}
	})
	if specErr != nil {
		t.Fatalf("load %s: %v", specPath, specErr)
	}
	return &spec
}

// isPublic reports whether app serves the public surface, the one
// api/openapi.yaml describes; the internal surface serves its own /health.
func isPublic(app *fiber.App) bool {
	return slices.ContainsFunc(app.GetRoutes(true), func(r fiber.Route) bool {
		return r.Path == "/access/v1/check/resource"
	})
}

// operation returns the operation of the spec for method and path, and the
// parameters it declares, path-level ones included, as "in:name", with the
// name of a header in lower case; header:authorization is among them where
// the operation requires security. ok is false where the spec has no such
// operation.
func (d *specDocument) operation(t *testing.T, method, path string) (op specOperation, declared map[string]bool, ok bool) {
	t.Helper()
	item, ok := d.Paths[path]
	if !ok {
		return op, nil, false
	}
	node, ok := item[strings.ToLower(method)]
	if !ok {
		return op, nil, false
	}
	if err := node.Decode(&op); err != nil {
		t.Fatalf("%s %s in %s: %v", method, path, specPath, err)
	}
	params := op.Parameters
	if shared, ok := item["parameters"]; ok {
		var more []specParameter
		if err := shared.Decode(&more); err != nil {
			t.Fatalf("parameters of %s in %s: %v", path, specPath, err)
		}
		params = append(params, more...)
	}
	declared = map[string]bool{}
	for _, p := range params {
		if p.Ref != "" {
			p = d.Components.Parameters[strings.TrimPrefix(p.Ref, "#/components/parameters/")]
		}
		if p.In == "header" {
			p.Name = strings.ToLower(p.Name)
		}
		declared[p.In+":"+p.Name] = true
	}
	security := d.Security
	if op.Security != nil {
		security = *op.Security
	}
	if len(security) > 0 {
		declared["header:authorization"] = true
	}
	return op, declared, true
}

// checkAgainstSpec fails t unless the spec declares, on the operation req
// was sent to, every query parameter and every header of req outside
// headersOfEveryRoute, and the status the app answered. A case
// knownSpecDrift lists is logged instead. A request the spec
// has no operation for, such as a probe of an unknown path or a method the
// route refuses, is not checked; neither is a request to an app that does
// not serve the public surface.
func checkAgainstSpec(t *testing.T, app *fiber.App, req *http.Request, status int) {
	t.Helper()
	if !isPublic(app) {
		return
	}
	op, declared, ok := loadSpec(t).operation(t, req.Method, req.URL.Path)
	if !ok {
		return
	}
	prefix := req.Method + " " + req.URL.Path + ": "
	var found []string
	for name := range req.URL.Query() {
		if !declared["query:"+name] {
			found = append(found, prefix+"query "+name)
		}
	}
	for name := range req.Header {
		lower := strings.ToLower(name)
		if !headersOfEveryRoute[lower] && !declared["header:"+lower] {
			found = append(found, prefix+"header "+name)
		}
	}
	if _, ok := op.Responses[strconv.Itoa(status)]; !ok {
		if _, ok := op.Responses["default"]; !ok {
			found = append(found, prefix+"status "+strconv.Itoa(status))
		}
	}
	slices.Sort(found)
	for _, name := range found {
		driftMu.Lock()
		driftFound[name] = true
		driftMu.Unlock()
		if defect, ok := knownSpecDrift[name]; ok {
			t.Logf("known spec drift %q (%s)", name, defect)
			continue
		}
		t.Errorf("%s: api/openapi.yaml does not declare it on this operation", name)
	}
}

// TestMain runs the tests and then fails the run for every entry of
// knownSpecDrift that no request matched. It skips that step where -run,
// -skip, or -list leaves tests out, because the request that matches an
// entry may be in a test that did not run.
func TestMain(m *testing.M) {
	flag.Parse()
	code := m.Run()
	if code != 0 || slices.ContainsFunc([]string{"test.run", "test.skip", "test.list"}, func(name string) bool {
		return flag.Lookup(name).Value.String() != ""
	}) {
		os.Exit(code)
	}
	for _, name := range slices.Sorted(maps.Keys(knownSpecDrift)) {
		if !driftFound[name] {
			fmt.Fprintf(os.Stderr, "FAIL: %q no longer drifts from api/openapi.yaml; remove it from knownSpecDrift\n", name)
			code = 1
		}
	}
	os.Exit(code)
}

// The public surface registers the paths api/openapi.yaml declares, and no
// other: a path the spec leaves out is one no generated client can call.
func TestSpecConformance_ThePublicRoutesAreThePathsOfTheSpec(t *testing.T) {
	declared := slices.Sorted(maps.Keys(loadSpec(t).Paths))
	routes := map[string]bool{}
	for _, r := range newPublicApp(t).GetRoutes(true) {
		if r.Path != "/" { // the middleware app.Use installs
			routes[r.Path] = true
		}
	}
	for _, path := range declared {
		if !routes[path] {
			t.Errorf("%s declares %s, and the public app does not register it", specPath, path)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(routes)) {
		if !slices.Contains(declared, path) {
			t.Errorf("the public app registers %s, and %s does not declare it", path, specPath)
		}
	}
}

// An operation that can answer 403 CallerTenantMismatch takes the tenant
// from the query parameter tenant_id and from the header Tenant, so the spec
// declares both on it.
func TestSpecConformance_AnOperationThatRefusesACallerOutsideItsTenantDeclaresTheTenantInputs(t *testing.T) {
	d := loadSpec(t)
	operations := 0
	for _, path := range slices.Sorted(maps.Keys(d.Paths)) {
		for method := range d.Paths[path] {
			if method == "parameters" {
				continue
			}
			op, declared, ok := d.operation(t, method, path)
			if !ok {
				continue
			}
			response, ok := op.Responses["403"]
			if !ok || !strings.HasSuffix(refOf(t, response), "/CallerTenantMismatch") {
				continue
			}
			operations++
			for _, want := range []string{"query:tenant_id", "header:tenant"} {
				if !declared[want] {
					t.Errorf("%s %s answers 403 CallerTenantMismatch and does not declare %s", strings.ToUpper(method), path, want)
				}
			}
		}
	}
	if operations != 9 {
		t.Errorf("operations that answer 403 CallerTenantMismatch = %d, want the 9 check routes", operations)
	}
}

// refOf returns the $ref of a response node, "" when it has none.
func refOf(t *testing.T, n yaml.Node) string {
	t.Helper()
	var r struct {
		Ref string `yaml:"$ref"`
	}
	if err := n.Decode(&r); err != nil {
		t.Fatalf("a response in %s: %v", specPath, err)
	}
	return r.Ref
}

// TestSpecConformance_BadRequestExamples sends the input behind every
// documented 400. The position of a JSON error depends on the envelope.
func TestSpecConformance_BadRequestExamples(t *testing.T) {
	d := loadSpec(t)
	checks := newPublicApp(t)
	filters := newPublicAppOver(t, subjectToken(`{"sub": "`+strings.Repeat("x", 65537)+`"}`),
		inTenantA(registry(t, `{"policySets": [`+tenantSet("a", "subject.id == 'x'")+`]}`)))
	for _, path := range slices.Sorted(maps.Keys(d.Paths)) {
		op, _, ok := d.operation(t, http.MethodPost, path)
		if !ok || !strings.Contains(path, "/check/") {
			continue
		}
		response := op.Responses["400"]
		if ref := refOf(t, response); ref != "" {
			response = d.Components.Responses[strings.TrimPrefix(ref, "#/components/responses/")]
		}
		var r struct {
			Content map[string]struct {
				Examples map[string]yaml.Node `yaml:"examples"`
			} `yaml:"content"`
		}
		if err := response.Decode(&r); err != nil {
			t.Fatal(err)
		}
		app, inputs := checks, badRequestInputs(path)
		if strings.HasSuffix(path, "/filter") {
			app = filters
			inputs = map[string]checkInput{
				"claim_too_big":         {params: "tenant_id=a&resourceType=doc&operation=read"},
				"missing_resource_type": {params: "tenant_id=a&operation=read"},
				"user_id":               {params: "tenant_id=a&resourceType=doc&operation=read&userId=u2"},
			}
		}
		examples := r.Content["application/json"].Examples
		if len(examples) != len(inputs) {
			t.Errorf("%s has %d examples of 400, want %d", path, len(examples), len(inputs))
		}
		for name, node := range examples {
			input, ok := inputs[name]
			if !ok {
				t.Errorf("%s has no test input for example %s", path, name)
				continue
			}
			if ref := refOf(t, node); ref != "" {
				node = d.Components.Examples[strings.TrimPrefix(ref, "#/components/examples/")]
			}
			var example struct {
				Value map[string]string `yaml:"value"`
			}
			if err := node.Decode(&example); err != nil {
				t.Fatal(err)
			}
			code, body, _ := call(t, app, http.MethodPost, path+"?"+input.params, input.body, admin)
			var got map[string]string
			if code != http.StatusBadRequest || json.Unmarshal([]byte(body), &got) != nil || !maps.Equal(got, example.Value) {
				t.Errorf("%s example %s with %+v returned %d %s, want 400 %v", path, name, input, code, body, example.Value)
			}
		}
	}
}

func badRequestInputs(path string) map[string]checkInput {
	wrap := func(item string) string {
		switch {
		case strings.Contains(path, "/v2/check/resource/bulk"):
			return `{"entries":[` + item + `]}`
		case strings.Contains(path, "/bulk"):
			return `[` + item + `]`
		default:
			return item
		}
	}
	inputs := map[string]checkInput{
		"bad_request":  {},
		"unreadable":   {body: `{"a":`},
		"repeated_key": {body: wrap(`{"a":1,"a":2}`)},
		"invalid_text": {body: wrap(`{"a":"\ud800"}`)},
		"user_id":      {params: "userId=u2", body: wellFormed[path].body},
	}
	if strings.HasSuffix(path, "/bulk") {
		const item = `{"type":"doc","operation":"read","id":"a"}`
		inputs["duplicate_id"] = checkInput{body: wrap(item + "," + item)}
	} else {
		inputs["empty_field"] = checkInput{body: wrap("{}")}
	}
	return inputs
}
