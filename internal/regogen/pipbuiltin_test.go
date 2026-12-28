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
	"fmt"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// A PIP that a tenant declares under the name of a built-in attribute of the
// subject does not stand for that attribute where a call puts in a value,
// as it does not in a condition. The url of a call gets ${subject.id} from
// the subject alone, and no value for any other placeholder. In
// requestAttributes a HEADER PIP of that name puts in the text of its
// header, as the specification's lookup_placeholder reads it under
// request_attr_local_raw=HEADER, and a PIP of any other kind gives way to the
// subject's own attribute (ADR-0098 R20). subject.permissions is no attribute
// that requestAttributes read, so a TOKEN PIP of that name puts in its claim,
// and a PIP of another kind keeps the call from being made.
func TestAPIPNamedLikeABuiltInSubjectAttributeDoesNotStandForIt(t *testing.T) {
	builtin := map[string]string{
		"id": `"u1"`, "name": `"n1"`, "type": `"t1"`, "serviceAccount": `"sa1"`, "roles": `["r1"]`,
		"scopes": `["s1"]`, "permissions": `["p1"]`, "isM2M": `true`,
	}
	kinds := map[string]string{
		"HEADER":   `"pipType": "HEADER", "header": "X-P"`,
		"TOKEN":    `"pipType": "TOKEN", "claim": "c"`,
		"GENERAL":  `"pipType": "GENERAL", "url": "http://p"`,
		"FILTERED": `"pipType": "FILTERED", "url": "http://p"`,
		"MAPPING":  `"pipType": "MAPPING", "subjectKey": "subject.roles", "customMapping": {}`,
	}
	values := map[string]Resolved{}
	for attr, v := range builtin {
		if attr != "isM2M" {
			values[specKey("subj", attr)] = resolved(t, "VALUE", v)
		}
	}
	req := Request{Values: values, M2M: true, Headers: map[string]string{"x-p": "hdr"},
		Claims: mustDecode(t, `{"c": "tok"}`).(*jsonvalue.Object)}
	for kind, fields := range kinds {
		for attr, own := range builtin {
			name := "subject." + attr
			pip := fmt.Sprintf(`{"name": %q, %s}`, name, fields)
			t.Run(kind+" "+name+" in the path of the url", func(t *testing.T) {
				urlCase(t, pip, req, "http://g/u/${"+name+"}", attr == "id", "http://g/u/u1")
			})
			t.Run(kind+" "+name+" in the query of the url", func(t *testing.T) {
				urlCase(t, pip, req, "http://g/u?id=${"+name+"}", attr == "id", "http://g/u?id=u1")
			})
			t.Run(kind+" "+name+" in requestAttributes", func(t *testing.T) {
				want := own
				switch {
				case kind == "HEADER":
					want = `"hdr"`
				case kind == "TOKEN" && attr == "permissions":
					want = `"tok"`
				}
				decl := `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
					"requestAttributes": {"u": "${` + name + `}"}}, ` + pip
				if attr == "permissions" && kind != "HEADER" && kind != "TOKEN" {
					checkPIPCases(t, decl, req, []pipCase{{name: "no call", response: answer, state: "ERROR"}})
					return
				}
				checkPIPCases(t, decl, req, []pipCase{{name: "call", response: answer, state: "VALUE",
					want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false,
						"pip": "subject.g", "body": {"requestAttributes": {"u": ` + want + `}}}`}})
			})
		}
	}
}

// urlCase checks the call of a GENERAL PIP subject.g whose url is url, beside
// the declaration pip: where calls is true the call goes to want, and
// otherwise no call is made, so the record of subject.g is ERROR.
func urlCase(t *testing.T, pip string, req Request, url string, calls bool, want string) {
	t.Helper()
	decl := `{"name": "subject.g", "pipType": "GENERAL", "url": "` + url + `"}, ` + pip
	if !calls {
		checkPIPCases(t, decl, req, []pipCase{{name: "no call", response: answer, state: "ERROR"}})
		return
	}
	checkPIPCases(t, decl, req, []pipCase{{name: "call", response: answer, state: "VALUE",
		want: `{"method": "POST", "url": "` + want + `", "headers": {}, "raise_error": false,
			"pip": "subject.g", "body": {"requestAttributes": null}}`}})
}
