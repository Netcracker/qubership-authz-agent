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

package paritysuite

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// checkWithHeader is check with header name set to value in place of the
// Authorization label.
func checkWithHeader(name, value string) exportEvent {
	ev := check("")
	ev.Headers = map[string]string{name: value}
	return ev
}

func TestExportReplayer_MintsATokenHeaderOnlyWhenItsValueIsALabel(t *testing.T) {
	cases := []struct {
		name, header, value, want string
	}{
		{"a text that is no label", "Incoming-Token", "parity-not-a-jwt", "parity-not-a-jwt"},
		{"a ready JWT", "Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"},
		{"a label in Incoming-Token", "Incoming-Token", "parity/m2m:parity-m2m", "Bearer token-of-parity/m2m:parity-m2m"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fn := exportFunction{Test: "TestX", Events: []exportEvent{
				{Ev: "export", ID: "allows"}, checkWithHeader(tc.header, tc.value),
				golden(outcomePath+"q.json", "agree", "")}}
			results, stand := replayBundle(t, fn, map[string]string{outcomePath + "q.json": `{"status":200,"decision":true}`})
			if len(stand.sent) != 1 {
				t.Fatalf("the agent received %d requests, want 1; results %+v", len(stand.sent), results)
			}
			if got := stand.sent[0].Header.Get(tc.header); got != tc.want {
				t.Errorf("%s recorded as %q was sent as %q, want %q", tc.header, tc.value, got, tc.want)
			}
			if len(results) != 1 || results[0].Verdict != verdictMatch {
				t.Errorf("results = %+v, want one match", results)
			}
		})
	}
}

func TestTokenHeaderValue_ReadsALabelOnlyInATokenHeader(t *testing.T) {
	tokens := func(label string) (string, error) { return "token-of-" + label, nil }
	cases := []struct {
		name, header, want string
	}{
		{"another header", "X-Request-Label", "parity/m2m:parity-m2m"},
		{"a token header spelled in lower case", "incoming-token", "Bearer token-of-parity/m2m:parity-m2m"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tokenHeaderValue(tc.header, "parity/m2m:parity-m2m", tokens)
			if err != nil || got != tc.want {
				t.Errorf("tokenHeaderValue(%q, a label) = %q, %v; want %q", tc.header, got, err, tc.want)
			}
		})
	}
}

func TestExportReplayer_ReportsALabelWhoseTokenTheSuiteCannotMintApartFromTheAgentsAnswers(t *testing.T) {
	fn := exportFunction{Test: "TestX", Events: []exportEvent{
		{Ev: "export", ID: "allows"}, check("nosecret/m2m:parity-unknown"),
		golden(outcomePath+"q.json", "agree", "")}}
	results, stand := replayBundle(t, fn, map[string]string{outcomePath + "q.json": `{"status":200,"decision":true}`})
	if len(stand.sent) != 0 {
		t.Errorf("the agent received %d requests, want none: the suite has no token to send", len(stand.sent))
	}
	if len(results) != 1 || results[0].Verdict != verdictCannotReplay || !strings.Contains(results[0].Detail, "no secret") {
		t.Fatalf("results = %+v, want one golden the suite cannot replay, naming the client it has no secret for", results)
	}
	report := exportReport(results)
	if !strings.Contains(report, cannotReplayPrefix+" "+outcomePath+"q.json (TestX): request: ") || strings.Contains(report, "DIFFERS") {
		t.Errorf("exportReport lists the golden as an answer of the agent, or not as one the suite cannot replay:\n%s", report)
	}
}

// A verdict of its own for a failure of the stand is
// https://github.com/Netcracker/qubership-authz-agent/issues/390; this test
// pins the answer until then.
func TestExportReplayer_JudgesALabelTheIdentityProviderFailsOnAsTheAgentsAnswer(t *testing.T) {
	fn := exportFunction{Test: "TestX", Events: []exportEvent{
		{Ev: "export", ID: "allows"}, check("idpdown/m2m:parity-m2m"),
		golden(outcomePath+"q.json", "agree", "")}}
	results, _ := replayBundle(t, fn, map[string]string{outcomePath + "q.json": `{"status":200,"decision":true}`})
	if len(results) != 1 || results[0].Verdict != verdictDiffers || !strings.Contains(results[0].Detail, "503") {
		t.Errorf("results = %+v, want one difference naming the failed token request: the bundle replays, the stand failed", results)
	}
}

func TestLabelTokens_MarksAClientWithNoSecret(t *testing.T) {
	lt := newLabelTokens(Config{IDPBaseURL: "http://127.0.0.1:1/auth/realms/parity", M2MClientID: "parity-m2m"})
	if _, err := lt.token("parity/m2m:no-such-client"); !errors.Is(err, errNoSecret) {
		t.Errorf("token(a client the suite has no secret for) = %v, want errNoSecret", err)
	}
}

// configClients returns every ClientCredentials that v holds, in a field, a
// nested struct, or a map, so that a client added to Config is found without
// editing this test.
func configClients(v reflect.Value) []ClientCredentials {
	switch {
	case v.Type() == reflect.TypeOf(ClientCredentials{}):
		return []ClientCredentials{v.Interface().(ClientCredentials)}
	case v.Kind() == reflect.Struct:
		var out []ClientCredentials
		for i := range v.NumField() {
			out = append(out, configClients(v.Field(i))...)
		}
		return out
	case v.Kind() == reflect.Map:
		var out []ClientCredentials
		for it := v.MapRange(); it.Next(); {
			out = append(out, configClients(it.Value())...)
		}
		return out
	}
	return nil
}

func TestNewLabelTokens_MintsForEveryClientOfTheConfig(t *testing.T) {
	cfg := LoadConfig()
	lt := newLabelTokens(cfg)
	clients := configClients(reflect.ValueOf(cfg))
	if len(clients) == 0 {
		t.Fatal("Config holds no ClientCredentials")
	}
	for _, c := range clients {
		if got, ok := lt.clients[c.ID]; !ok || got != c {
			t.Errorf("newLabelTokens holds %+v for client %q of Config, want %+v", got, c.ID, c)
		}
	}
}
