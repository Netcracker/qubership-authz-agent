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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"
)

const (
	callerJWT  = "eyJjYWxsZXI.eyJzdWIiOiJzdmMifQ.c2lnMQ"
	subjectJWT = "eyJ1c2Vy.eyJzdWIiOiJ1MSJ9.c2lnMg"
)

// tokenPIPServer answers every call with ["x"] and returns a function that
// takes the calls so far, each as its path and the Incoming-Token it carried,
// in lexical order.
func tokenPIPServer(t *testing.T) (url string, take func() []string) {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.URL.Path+" "+strings.Join(r.Header.Values("Incoming-Token"), ","))
		mu.Unlock()
		_, _ = w.Write([]byte(`["x"]`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := calls
		calls = nil
		slices.Sort(got)
		return got
	}
}

// loadTokenPIPs loads tenant a, whose rule for reading a doc needs a PIP that
// names Incoming-Token, at /named, and one that does not, at /other.
func loadTokenPIPs(t *testing.T, url string) *Registry {
	t.Helper()
	r := pipRegistry(t)
	load(t, r, `{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "`+url+`/named",
			"httpMethod": "GET", "headers": "X-Corr, Incoming-Token"},
		{"tenantId": "a", "name": "subject.h", "pipType": "GENERAL", "url": "`+url+`/other",
			"httpMethod": "GET", "headers": "X-Corr"}`,
		set("a", "subject.g == 'x' AND subject.h == 'x'"))
	return r
}

// tokenSubject is the subject of a request that carries a token of the caller
// and two Incoming-Token headers, of which the last one counts.
func tokenSubject(t *testing.T) Subject {
	t.Helper()
	sub, err := NewSubject("a", map[string][]string{"Authorization": {"Bearer " + callerJWT},
		"Incoming-Token": {"Bearer first", "Bearer " + subjectJWT}, "X-Corr": {"c1"}},
		SubjectToken{Payload: json.RawMessage(`{"sub": "u1", "preferred_username": "alice"}`)})
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func TestOnlyAPIPThatNamesTheIncomingTokenReceivesIt(t *testing.T) {
	url, calls := tokenPIPServer(t)
	r := loadTokenPIPs(t, url)
	sub := tokenSubject(t)
	want := []string{"/named Bearer " + subjectJWT, "/other "}

	for _, tc := range []struct {
		name  string
		items int
		bulk  bool
	}{{"check", 1, false}, {"bulk of 20", 20, true}} {
		t.Run(tc.name, func(t *testing.T) {
			req := readDoc(t, "a", "y", tc.items)
			req.Subject, req.Bulk = sub, tc.bulk
			for i, got := range decide(t, r, req) {
				if !got.Allowed {
					t.Errorf("item %d = %+v, want it allowed", i, got)
				}
			}
			if got := calls(); !slices.Equal(got, want) {
				t.Errorf("calls of the PIPs with their Incoming-Token = %q, want %q", got, want)
			}
		})
	}
	t.Run("filter", func(t *testing.T) {
		op := "read"
		a, err := r.Filter(t.Context(), FilterRequest{Subject: sub, ResourceType: "doc", Operation: &op})
		if err != nil {
			t.Fatal(err)
		}
		if a.Result != "ALLOW" {
			t.Errorf("Filter = %+v, want ALLOW", a)
		}
		if got := calls(); !slices.Equal(got, want) {
			t.Errorf("calls of the PIPs with their Incoming-Token = %q, want %q", got, want)
		}
	})
}

// captured is a query that hands its whole input to see and is undefined.
func captured(t *testing.T, see func(ast.Value)) rego.PreparedEvalQuery {
	t.Helper()
	q, err := rego.New(rego.Query("test.see(input)"), rego.Function1(
		&rego.Function{Name: "test.see", Decl: types.NewFunction(types.Args(types.A), types.B)},
		func(_ rego.BuiltinContext, in *ast.Term) (*ast.Term, error) {
			see(in.Value)
			return nil, nil
		})).PrepareForEval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// Each query of the snapshot is replaced by one that records its input, so a
// token in any member of the input fails the test, wherever the member comes
// from. The first part of a token is enough to find it.
func TestTheInputOfThePoliciesHoldsNoTokenOfTheRequest(t *testing.T) {
	url, _ := tokenPIPServer(t)
	r := loadTokenPIPs(t, url)
	s, ok := r.Snapshot("a")
	if !ok {
		t.Fatal("no snapshot of tenant a")
	}
	// The passes of a bulk request evaluate their queries at the same time.
	var mu sync.Mutex
	var inputs []string
	q := captured(t, func(v ast.Value) {
		mu.Lock()
		defer mu.Unlock()
		inputs = append(inputs, v.String())
	})
	s.q.allow, s.q.maybe, s.q.filter = q, q, q
	sub := tokenSubject(t)
	op := "read"

	for _, tc := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"check", func(t *testing.T) {
			req := readDoc(t, "a", "y", 1)
			req.Subject = sub
			decide(t, r, req)
		}},
		{"bulk", func(t *testing.T) {
			req := readDoc(t, "a", "y", 3)
			req.Subject, req.Bulk = sub, true
			decide(t, r, req)
		}},
		{"filter", func(t *testing.T) {
			// the recording query gives the filter no answer to read
			if _, err := r.Filter(t.Context(), FilterRequest{Subject: sub, ResourceType: "doc", Operation: &op}); err == nil {
				t.Error("Filter over a query without a result: no error")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inputs = nil
			tc.run(t)
			if len(inputs) == 0 {
				t.Fatal("no query read the input")
			}
			for _, in := range inputs {
				if !strings.Contains(in, "/named") {
					t.Fatalf("the input holds no call of the PIP at /named: %s", in)
				}
				for name, token := range map[string]string{"caller": callerJWT, "subject": subjectJWT} {
					head, _, _ := strings.Cut(token, ".")
					if strings.Contains(in, head) {
						t.Errorf("the input holds the token of the %s: %s", name, in)
					}
				}
			}
		})
	}
}
