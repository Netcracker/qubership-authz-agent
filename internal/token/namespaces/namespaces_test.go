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

package namespaces

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/verify"
)

// composite is a topology with a baseline and two satellites; the satellite
// solo has no peer.
const composite = `{
  "cloudProvider": "OnPrem",
  "composite": {
    "baseline": {"controller": "bg-ctl", "origin": "base-origin", "peer": "base-peer"},
    "satellites": [
      {"origin": "sat-origin", "peer": "sat-peer"},
      {"origin": "solo"}
    ]
  }
}`

// withoutComposite is the topology of an installation outside a composite.
const withoutComposite = `{"cloudProvider": "OnPrem"}`

// emptyComposite is a composite whose domains name no origin or peer.
const emptyComposite = `{"composite": {"baseline": {"controller": "bg-ctl"}, "satellites": [null, {"origin": ""}]}}`

// writeTopology writes content to a topology file in a new directory and
// returns its path.
func writeTopology(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAllowlist_AllowsTheOriginAndPeerOfEveryDomain(t *testing.T) {
	a := New(Options{TopologyFile: writeTopology(t, composite)})
	tests := []struct {
		namespace string
		want      bool
	}{
		{"base-origin", true},
		{"base-peer", true},
		{"sat-origin", true},
		{"sat-peer", true},
		{"solo", true},
		{"bg-ctl", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := a.Allows(tt.namespace); got != tt.want {
			t.Errorf("Allows(%q) = %t, want %t", tt.namespace, got, tt.want)
		}
	}
}

func TestAllowlist_AllowsTheSatellitesOfACompositeWithoutABaseline(t *testing.T) {
	a := New(Options{TopologyFile: writeTopology(t, `{"composite": {"satellites": [null, {"origin": "sat-origin"}]}}`)})
	if !a.Allows("sat-origin") {
		t.Errorf("Allows(%q) = false, want true", "sat-origin")
	}
}

func TestAllowlist_AlwaysAllowsItsOwnNamespace(t *testing.T) {
	tests := []struct {
		name string
		file string
	}{
		{"missing file", filepath.Join(t.TempDir(), "absent")},
		{"file that is not JSON", writeTopology(t, "composite: yes")},
		{"file without a composite", writeTopology(t, withoutComposite)},
		{"composite that names no namespace", writeTopology(t, emptyComposite)},
		{"composite that does not name it", writeTopology(t, composite)},
		{"composite with satellites and no baseline", writeTopology(t, `{"composite": {"satellites": [{"origin": "sat-origin"}]}}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := New(Options{TopologyFile: tt.file, Namespace: "own"})
			if !a.Allows("own") {
				t.Errorf("Allows(%q) = false, want true", "own")
			}
			if a.Allows("other") {
				t.Errorf("Allows(%q) = true, want false", "other")
			}
		})
	}
}

func TestAllowlist_AllowsNoneWithoutACompositeOrAnOwnNamespace(t *testing.T) {
	tests := []struct {
		name string
		file string
	}{
		{"missing file", filepath.Join(t.TempDir(), "absent")},
		{"file without a composite", writeTopology(t, withoutComposite)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := New(Options{TopologyFile: tt.file})
			if a.Allows("") {
				t.Errorf("Allows(%q) = true, want false", "")
			}
		})
	}
}

// Allows keeps answering from the file as New read it: the change is
// allowed only once reload reads the file again.
func TestAllowlist_KeepsTheNamespacesUntilTheFileIsReadAgain(t *testing.T) {
	path := writeTopology(t, `{"composite": {"baseline": {"origin": "first"}}}`)
	a := New(Options{TopologyFile: path})
	if err := os.WriteFile(path, []byte(`{"composite": {"baseline": {"origin": "second"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !a.Allows("first") {
		t.Errorf("Allows(%q) before the file is read again = false, want true", "first")
	}
	if a.Allows("second") {
		t.Errorf("Allows(%q) before the file is read again = true, want false", "second")
	}
	a.reload()
	if !a.Allows("second") {
		t.Errorf("Allows(%q) after the file is read again = false, want true", "second")
	}
	if a.Allows("first") {
		t.Errorf("Allows(%q) after the file is read again = true, want false", "first")
	}
}

func TestAllowlist_KeepsItsOwnNamespaceAfterTheTopologyDropsIt(t *testing.T) {
	path := writeTopology(t, `{"composite": {"baseline": {"origin": "own", "peer": "gone"}}}`)
	a := New(Options{TopologyFile: path, Namespace: "own"})
	if err := os.WriteFile(path, []byte(`{"composite": {"baseline": {"origin": "new-origin"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a.reload()
	for namespace, want := range map[string]bool{"own": true, "new-origin": true, "gone": false} {
		if got := a.Allows(namespace); got != want {
			t.Errorf("Allows(%q) after the file is read again = %t, want %t", namespace, got, want)
		}
	}
}

func TestAllowlist_RunReadsTheFileAgainOnTheInterval(t *testing.T) {
	path := writeTopology(t, `{"composite": {"baseline": {"origin": "first"}}}`)
	a := New(Options{TopologyFile: path, RefreshInterval: 10 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	if err := os.WriteFile(path, []byte(`{"composite": {"baseline": {"origin": "second"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !a.Allows("second") {
		if time.Now().After(deadline) {
			t.Fatalf("Allows(%q) is still false 5 s after the change; Allows(%q) = %t", "second", "first", a.Allows("first"))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// recordingLogger keeps every warning and informational record it receives,
// and every error among the warnings' arguments.
type recordingLogger struct {
	mu       sync.Mutex
	infos    []string
	messages []string
	causes   []error
}

func (l *recordingLogger) Infof(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.infos = append(l.infos, fmt.Sprintf(format, args...))
}

func (l *recordingLogger) Warnf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.messages = append(l.messages, format)
	for _, arg := range args {
		if err, ok := arg.(error); ok {
			l.causes = append(l.causes, err)
		}
	}
}

func (l *recordingLogger) infoMessages() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.infos)
}

func (l *recordingLogger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.messages)
}

func (l *recordingLogger) loggedCauses() []error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.causes)
}

func TestAllowlist_WarnsOnceWhileTheTopologyIsMissing(t *testing.T) {
	log := &recordingLogger{}
	a := New(Options{TopologyFile: filepath.Join(t.TempDir(), "absent"), Namespace: "own", Log: log})
	a.reload()
	a.reload()
	if got := log.count(); got != 1 {
		t.Errorf("warnings = %d, want 1", got)
	}
}

func TestAllowlist_WarnsOnlyWhenTheTopologyCannotBeReadOrParsedOrItsCompositeNamesNoNamespace(t *testing.T) {
	tests := []struct {
		name string
		file string
		want int
	}{
		{"missing file", filepath.Join(t.TempDir(), "absent"), 1},
		{"file that is not JSON", writeTopology(t, "composite: yes"), 1},
		{"composite that names no namespace", writeTopology(t, emptyComposite), 1},
		{"composite whose satellites name no namespace beside a baseline that does", writeTopology(t, `{"composite": {"baseline": {"origin": "base-origin"}, "satellites": [null, {"originNamespace": "sat-origin"}]}}`), 0},
		{"file without a composite", writeTopology(t, withoutComposite), 0},
		{"composite", writeTopology(t, composite), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := &recordingLogger{}
			New(Options{TopologyFile: tt.file, Namespace: "own", Log: log})
			if got := log.count(); got != tt.want {
				t.Errorf("warnings = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAllowlist_WarnsWithTheCause(t *testing.T) {
	tests := []struct {
		name string
		file string
		want error
	}{
		{"missing file", filepath.Join(t.TempDir(), "absent"), fs.ErrNotExist},
		{"composite that names no namespace", writeTopology(t, emptyComposite), errNoNamespace},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := &recordingLogger{}
			New(Options{TopologyFile: tt.file, Namespace: "own", Log: log})
			if causes := log.loggedCauses(); len(causes) != 1 || !errors.Is(causes[0], tt.want) {
				t.Errorf("warning causes = %v, want one that is %v", causes, tt.want)
			}
		})
	}
}

func TestAllowlist_WarnsAgainWhenTheTopologyGoesAwayAgain(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"composite", composite},
		{"file without a composite", withoutComposite},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := &recordingLogger{}
			path := filepath.Join(t.TempDir(), "data")
			a := New(Options{TopologyFile: path, Namespace: "own", Log: log})
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			a.reload()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			a.reload()
			if got := log.count(); got != 2 {
				t.Errorf("warnings = %d, want 2: one for each time the file went missing", got)
			}
		})
	}
}

func TestAllowlist_WarnsAgainWhenTheCauseChanges(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"file that is not JSON", "composite: yes"},
		{"composite that names no namespace", emptyComposite},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := &recordingLogger{}
			path := filepath.Join(t.TempDir(), "data")
			a := New(Options{TopologyFile: path, Namespace: "own", Log: log})
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			a.reload()
			a.reload()
			if got := log.count(); got != 2 {
				t.Errorf("warnings = %d, want 2: one for the missing file and one for the %s", got, tt.name)
			}
		})
	}
}

func TestAllowlist_LogsOnceWhenTheTopologyRecoversAfterAWarning(t *testing.T) {
	tests := []struct {
		name        string
		namespace   string
		initial     string // empty means the file is missing initially
		recovered   string
		wantAllowed int
	}{
		{"missing file to composite", "own", "", composite, 6},
		{"invalid JSON to composite", "own", "composite: yes", composite, 6},
		{"empty composite to composite", "own", emptyComposite, composite, 6},
		{"missing file to file without a composite", "own", "", withoutComposite, 1},
		{"missing file to empty object with no own namespace", "", "", "{}", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := &recordingLogger{}
			path := filepath.Join(t.TempDir(), "data")
			if tt.initial != "" {
				if err := os.WriteFile(path, []byte(tt.initial), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			a := New(Options{TopologyFile: path, Namespace: tt.namespace, Log: log})
			if got := log.infoMessages(); len(got) != 0 {
				t.Fatalf("info records before recovery = %q, want none", got)
			}

			// Repeated read while the same fault persists emits no info record.
			a.reload()
			if got := log.infoMessages(); len(got) != 0 {
				t.Fatalf("info records while fault persists = %q, want none", got)
			}

			if err := os.WriteFile(path, []byte(tt.recovered), 0o600); err != nil {
				t.Fatal(err)
			}
			a.reload()
			infos := log.infoMessages()
			want := fmt.Sprintf("topology file %s: loaded; allowed namespaces: %d", path, tt.wantAllowed)
			if len(infos) != 1 || infos[0] != want {
				t.Fatalf("info records after recovery = %q, want [%q]", infos, want)
			}

			// A second read of the same valid file emits nothing.
			a.reload()
			if got := log.infoMessages(); len(got) != 1 {
				t.Errorf("info records after second valid read = %q, want 1", got)
			}
		})
	}

	t.Run("valid to valid without a prior warning emits nothing", func(t *testing.T) {
		log := &recordingLogger{}
		path := writeTopology(t, composite)
		a := New(Options{TopologyFile: path, Namespace: "own", Log: log})
		if err := os.WriteFile(path, []byte(withoutComposite), 0o600); err != nil {
			t.Fatal(err)
		}
		a.reload()
		if got := log.count(); got != 0 {
			t.Errorf("warnings = %d, want 0", got)
		}
		if got := log.infoMessages(); len(got) != 0 {
			t.Errorf("info records = %q, want none", got)
		}
	})

	t.Run("repeated failure and recovery logs each transition once", func(t *testing.T) {
		log := &recordingLogger{}
		path := filepath.Join(t.TempDir(), "data")
		a := New(Options{TopologyFile: path, Namespace: "own", Log: log})
		if err := os.WriteFile(path, []byte(composite), 0o600); err != nil {
			t.Fatal(err)
		}
		a.reload()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		a.reload()
		if err := os.WriteFile(path, []byte(composite), 0o600); err != nil {
			t.Fatal(err)
		}
		a.reload()
		if got := log.count(); got != 2 {
			t.Errorf("warnings = %d, want 2", got)
		}
		if got := log.infoMessages(); len(got) != 2 {
			t.Errorf("info records = %q (len %d), want 2", got, len(got))
		}
	})

	t.Run("changing from one fault to another emits no info record", func(t *testing.T) {
		log := &recordingLogger{}
		path := filepath.Join(t.TempDir(), "data")
		a := New(Options{TopologyFile: path, Namespace: "own", Log: log})
		if err := os.WriteFile(path, []byte("composite: yes"), 0o600); err != nil {
			t.Fatal(err)
		}
		a.reload()
		a.reload()
		if got := log.count(); got != 2 {
			t.Errorf("warnings = %d, want 2", got)
		}
		if got := log.infoMessages(); len(got) != 0 {
			t.Errorf("info records after fault change = %q, want none", got)
		}
	})
}

// Run with -race: eight readers call Allows while the file is read again
// fifty times.
func TestAllowlist_IsSafeForConcurrentUse(t *testing.T) {
	a := New(Options{TopologyFile: writeTopology(t, composite)})
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 50 {
			a.reload()
		}
	})
	for range 8 {
		wg.Go(func() {
			for range 50 {
				if !a.Allows("base-origin") {
					t.Errorf("Allows(%q) = false, want true", "base-origin")
					return
				}
			}
		})
	}
	wg.Wait()
}

// oneKey is a verify.KeyFinder that publishes one key.
type oneKey struct{ key keys.Key }

func (o oneKey) Lookup(q keys.Query) ([]keys.Key, error) {
	if q.KID != o.key.ID {
		return nil, keys.ErrKeyUnknown
	}
	return []keys.Key{o.key}, nil
}

func (o oneKey) LookupOrReload(_ context.Context, q keys.Query) ([]keys.Key, error) {
	return o.Lookup(q)
}

// verifierFor returns a Verifier that trusts one EC key of the provider with id
// and runs admit, and a function that signs a token with that key whose claims
// are an iss, the aud netcracker, which a Kubernetes token needs, a service
// account sub, an unexpired iat and exp, and fields.
func verifierFor(t *testing.T, id string, admit func(*verify.Token) *verify.Error) (*verify.Verifier, func(fields map[string]any) string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := jwk.Import(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	key := keys.Key{Source: keys.Source{Provider: &keys.Provider{ID: id, Audience: keys.Audience{Mode: keys.Ignore}}}, ID: "k1", JWK: public}
	v := verify.New(oneKey{key}, verify.Options{Admit: admit})
	sign := func(fields map[string]any) string {
		now := time.Now()
		claims := map[string]any{"iss": "https://issuer.example", "aud": "netcracker", "sub": "system:serviceaccount:ns:app", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
		maps.Copy(claims, fields)
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		headers := jws.NewHeaders()
		if err := headers.Set(jws.KeyIDKey, key.ID); err != nil {
			t.Fatal(err)
		}
		token, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), private, jws.WithProtectedHeaders(headers)))
		if err != nil {
			t.Fatal(err)
		}
		return string(token)
	}
	return v, sign
}

// A token without a namespace and one from a namespace outside the topology get
// the same code, so the Detail tells them apart.
func TestAllowlist_AdmitNamesWhyItRefusesAKubernetesToken(t *testing.T) {
	a := New(Options{TopologyFile: writeTopology(t, composite), Namespace: "own"})
	const noNamespace = "token names no kubernetes.io namespace"
	tests := []struct {
		name   string
		claims map[string]any
		want   string
	}{
		{"no kubernetes.io claim", map[string]any{}, noNamespace},
		{"kubernetes.io that is a string", map[string]any{"kubernetes.io": "sat-peer"}, noNamespace},
		{"namespace that is not a string", map[string]any{"kubernetes.io": map[string]any{"namespace": 5}}, noNamespace},
		{"namespace outside the topology", map[string]any{"kubernetes.io": map[string]any{"namespace": "other"}}, `namespace "other" is not an allowed namespace`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, sign := verifierFor(t, keys.KubernetesID, a.Admit)
			_, err := v.Verify(t.Context(), sign(tt.claims))
			var refused *verify.Error
			if !errors.As(err, &refused) || refused.Detail != tt.want {
				t.Errorf("Verify() error = %v, want a *verify.Error with the Detail %q", err, tt.want)
			}
		})
	}
}

func TestAllowlist_AdmitChecksTheTokensOfTheProviderKubernetes(t *testing.T) {
	a := New(Options{TopologyFile: writeTopology(t, composite), Namespace: "own"})
	tests := []struct {
		name     string
		provider string
		claims   map[string]any
		want     verify.Code
	}{
		{"allowed namespace", keys.KubernetesID,
			map[string]any{"kubernetes.io": map[string]any{"namespace": "sat-peer"}}, ""},
		{"namespace outside the topology", keys.KubernetesID,
			map[string]any{"kubernetes.io": map[string]any{"namespace": "other"}}, verify.CodeNamespaceNotAllowed},
		{"no kubernetes.io claim", keys.KubernetesID,
			map[string]any{"sub": "system:serviceaccount:own:agent"}, verify.CodeNamespaceNotAllowed},
		{"kubernetes.io that is a string", keys.KubernetesID,
			map[string]any{"kubernetes.io": "sat-peer"}, verify.CodeNamespaceNotAllowed},
		{"namespace that is not a string", keys.KubernetesID,
			map[string]any{"kubernetes.io": map[string]any{"namespace": 5}}, verify.CodeNamespaceNotAllowed},
		{"Namespace that differs in case", keys.KubernetesID,
			map[string]any{"kubernetes.io": map[string]any{"Namespace": "sat-peer"}}, verify.CodeNamespaceNotAllowed},
		{"namespace outside the topology beside a Namespace inside it", keys.KubernetesID,
			map[string]any{"kubernetes.io": json.RawMessage(`{"namespace": "other", "Namespace": "sat-peer"}`)}, verify.CodeNamespaceNotAllowed},
		{"namespace given twice, the last time as a number", keys.KubernetesID,
			map[string]any{"kubernetes.io": json.RawMessage(`{"namespace": "sat-peer", "namespace": 5}`)}, verify.CodeNamespaceNotAllowed},
		{"identity-provider token with a namespace outside the topology", keys.IdentityProviderID,
			map[string]any{"kubernetes.io": map[string]any{"namespace": "other"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, sign := verifierFor(t, tt.provider, a.Admit)
			_, err := v.Verify(t.Context(), sign(tt.claims))
			var got verify.Code
			var refused *verify.Error
			if errors.As(err, &refused) {
				got = refused.Code
			} else if err != nil {
				t.Fatalf("Verify() error = %v, want a *verify.Error or none", err)
			}
			if got != tt.want {
				t.Errorf("Verify() code = %q, want %q", got, tt.want)
			}
		})
	}
}
