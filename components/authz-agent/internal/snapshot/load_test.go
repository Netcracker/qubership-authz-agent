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
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/logline"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen"
	"authz-agent/internal/regogen/spectables"
)

// A panic of the generator or the compiler for one tenant's candidate
// rejects that candidate at the stage it reached, and the tenant keeps its
// previous snapshot, while another tenant of the same load is published. A
// second load of the same documents repeats the rejection without
// generating the candidate again. The stage panics only on a text that
// contains the marker, which tenant a's new condition and its set ID put in
// every module.
func TestAPanicDuringALoadRejectsOnlyThatTenant(t *testing.T) {
	const marker = "zzpanic"
	panicGenerate := func(gen func(*policyir.Tree, *spectables.Table, regogen.Options) (*regogen.Module, error),
		calls *atomic.Int32) func(*policyir.Tree, *spectables.Table, regogen.Options) (*regogen.Module, error) {
		return func(tree *policyir.Tree, tab *spectables.Table, opt regogen.Options) (*regogen.Module, error) {
			calls.Add(1)
			m, err := gen(tree, tab, opt)
			if err == nil && strings.Contains(m.Text, marker) {
				panic("a defect in the generator")
			}
			return m, err
		}
	}
	panicPrepare := func(file string, calls *atomic.Int32) func(context.Context, string, string, string) (rego.PreparedEvalQuery, error) {
		return func(ctx context.Context, query, f, text string) (rego.PreparedEvalQuery, error) {
			calls.Add(1)
			if f == file && strings.Contains(text, marker) {
				panic("a defect in the compiler")
			}
			return prepareQuery(ctx, query, f, text)
		}
	}
	for _, tc := range []struct {
		name       string
		fail       func(r *Registry, calls *atomic.Int32)
		wantStage  string
		wantReason string
	}{
		{"the module generator", func(r *Registry, calls *atomic.Int32) { r.generate = panicGenerate(r.generate, calls) },
			"generate", "a defect in the agent: a defect in the generator"},
		{"the filter generator", func(r *Registry, calls *atomic.Int32) { r.generateFilter = panicGenerate(r.generateFilter, calls) },
			"generate", "a defect in the agent: a defect in the generator"},
		{"the compiler of the module", func(r *Registry, calls *atomic.Int32) { r.prepareQuery = panicPrepare("tenant.rego", calls) },
			"compile", "a defect in the agent: a defect in the compiler"},
		{"the compiler of the filter", func(r *Registry, calls *atomic.Int32) { r.prepareQuery = panicPrepare("filter.rego", calls) },
			"compile", "a defect in the agent: a defect in the compiler"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &lockedWarnings{}
			r := New(Config{Workers: 2}, tab(t), logline.New(w))
			load(t, r, ``, set("a", "true"), set("b", "false"))
			prev, _ := r.Snapshot("a")
			var calls atomic.Int32
			tc.fail(r, &calls)

			panicking := strings.Replace(set("a", "resource.a == '"+marker+"'"), `"s-a"`, `"s-`+marker+`"`, 1)
			sum := loadUnchecked(t, r, ``, panicking, set("b", "true"))

			if sum.Rejected != 1 || sum.Generated != 1 {
				t.Errorf("Load summary = %+v, want 1 rejected and 1 generated", sum)
			}
			if got, _ := r.Snapshot("a"); got != prev {
				t.Errorf("snapshot of a = %+v, want the previous one %+v", got, prev)
			}
			if got := decide(t, r, readDoc(t, "b", "y", 1)); !got[0].Allowed {
				t.Errorf("Decide(tenant b) = %+v, want allowed by the new snapshot", got[0])
			}
			th, _ := tenantHealth(r, "a")
			if !th.Ready || th.Rejected == nil || th.Rejected.Stage != tc.wantStage || th.Rejected.Reason != tc.wantReason {
				t.Errorf("health of a = %+v, rejected %+v, want ready with a rejection at stage %s: %q",
					th, th.Rejected, tc.wantStage, tc.wantReason)
			}
			if !slices.ContainsFunc(w.all(), func(l string) bool {
				return strings.Contains(l, "tenant a: a defect in the agent panicked") && strings.Contains(l, " [running]:\n")
			}) {
				t.Errorf("warnings = %q, want one naming the panic of tenant a with its stack", w.all())
			}

			calls.Store(0)
			w.reset()
			sum = loadUnchecked(t, r, ``, panicking, set("b", "true"), set("c", "true"))
			if calls.Load() == 0 {
				t.Fatalf("the second load called the replaced stage for no tenant, want it called for tenant c")
			}
			if th, _ := tenantHealth(r, "a"); sum.Rejected != 0 || th.Rejected == nil || th.Rejected.Reason != tc.wantReason {
				t.Errorf("after a second load of the same tree: summary %+v, rejection of a %+v; want no rejection counted "+
					"and the rejection kept", sum, th.Rejected)
			}
			if slices.ContainsFunc(w.all(), func(l string) bool { return strings.Contains(l, "panicked") }) {
				t.Errorf("warnings of the second load = %q, want no panic: the candidate of a is not generated again", w.all())
			}
		})
	}
}

// lockedWarnings records the warnings of a registry whose load workers may
// warn at once.
type lockedWarnings struct {
	quiet
	logline.RequestLines
	mu    sync.Mutex
	lines []string
}

func (*lockedWarnings) Debugf(string, ...any) {}

func (w *lockedWarnings) Warnf(format string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = append(w.lines, fmt.Sprintf(format, args...))
}

func (w *lockedWarnings) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.lines)
}

func (w *lockedWarnings) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = nil
}

// New takes a quarter of runtime.GOMAXPROCS, at least one, as the number of
// load workers, whatever the number of CPUs of the machine.
func TestNewTakesAQuarterOfGOMAXPROCSAsTheLoadWorkers(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	for _, tc := range []struct{ procs, want int }{{1, 1}, {3, 1}, {8, 2}, {9, 2}} {
		runtime.GOMAXPROCS(tc.procs)
		if got := New(Config{}, tab(t), quiet{}).cfg.Workers; got != tc.want {
			t.Errorf("Workers with GOMAXPROCS %d and %d CPUs = %d, want %d", tc.procs, runtime.NumCPU(), got, tc.want)
		}
	}
	runtime.GOMAXPROCS(8)
	if got := New(Config{Workers: 5}, tab(t), quiet{}).cfg.Workers; got != 5 {
		t.Errorf("Workers of Config{Workers: 5} = %d, want 5", got)
	}
}

// A document that is not a JSON object of the expected shape fails Load
// and LoadSnapshots, and the tenants keep the snapshots they had.
func TestAMalformedDocumentFailsTheLoadAndPublishesNothing(t *testing.T) {
	for _, tc := range []struct{ name, policySets, pips string }{
		{"a policy-sets document that is a list", `[]`, `{"pips": []}`},
		{"a policy-sets document that is not JSON", `{"policySets": [`, `{"pips": []}`},
		{"a PIP document that is a list", `{"policySets": []}`, `[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{}, tab(t), quiet{})
			load(t, r, ``, set("a", "true"))
			prev, _ := r.Snapshot("a")

			if _, err := r.Load(context.Background(), []byte(tc.policySets), []byte(tc.pips)); err == nil {
				t.Errorf("Load = nil, want an error")
			}
			if err := r.LoadSnapshots(context.Background(), []byte(tc.policySets), []byte(tc.pips)); err == nil {
				t.Errorf("LoadSnapshots = nil, want an error")
			}
			if got, ok := r.Snapshot("a"); !ok || got != prev {
				t.Errorf("snapshot of a after the failed loads = %+v, %t; want the previous one", got, ok)
			}
		})
	}
}

// Health names what the load warnings send the operator to: the elements
// of no tenant under orphans, what the tree of a tenant leaves out under
// dropped, the time of the load, and the snapshot of each tenant with the
// time it was published.
func TestHealthListsWhatTheLoadWarnsOf(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	inactive := strings.Replace(set("a", "true"), `"ACTIVE"`, `"INACTIVE"`, 1)
	inactive = strings.Replace(inactive, `"s-a"`, `"s-a2"`, 1)
	orphan := strings.Replace(set("", "true"), `"tenantId": ""`, `"x": 1`, 1)
	before := time.Now().UTC().Truncate(time.Second)
	loadUnchecked(t, r, ``, set("a", "true"), inactive, orphan)

	h := r.Health()
	if want := []string{`policy set 2 "s-": tenantId absent, empty, or not a string`}; !slices.Equal(h.Orphans, want) {
		t.Errorf("Orphans = %q, want %q", h.Orphans, want)
	}
	if at, err := time.Parse(time.RFC3339, h.LoadedAt); err != nil || at.Before(before) {
		t.Errorf("LoadedAt = %q (%v), want an RFC 3339 time not before %s", h.LoadedAt, err, before.Format(time.RFC3339))
	}
	th, _ := tenantHealth(r, "a")
	if want := []string{`policy set 1 "s-a2": status INACTIVE`}; !slices.Equal(th.Dropped, want) {
		t.Errorf("Dropped of a = %q, want %q", th.Dropped, want)
	}
	snap, _ := r.Snapshot("a")
	if th.Snapshot != snap.Hash[:16] || th.PublishedAt != snap.PublishedAt.UTC().Format(time.RFC3339) {
		t.Errorf("Snapshot, PublishedAt of a = %q, %q; want %q, %q", th.Snapshot, th.PublishedAt,
			snap.Hash[:16], snap.PublishedAt.UTC().Format(time.RFC3339))
	}
}

func TestTheSourceKeyReadsOnlyThePolicySetsAndThePIPs(t *testing.T) {
	const pips = `{"pips": [{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "http://pip"}]}`
	sets := `{"lastModificationTimestamp": "2026-12-01T00:00:00.000000", "hash": "h1", "policySets": [` + set("a", "true") + `]}`
	base, keyed := sourceKey([]byte(sets), []byte(pips))
	if !keyed {
		t.Fatalf("sourceKey(%s, %s) is not keyed", sets, pips)
	}
	for _, tc := range []struct {
		name, sets, pips string
		same             bool
	}{
		{"another response time", strings.Replace(sets, "00:00:00", "00:00:30", 1), pips, true},
		{"another hash", strings.Replace(sets, `"h1"`, `"h2"`, 1), pips, true},
		{"another set", strings.Replace(sets, `"true"`, `"false"`, 1), pips, false},
		{"another PIP", sets, strings.Replace(pips, "http://pip", "http://pip2", 1), false},
		{"a key PolicySets after the array", strings.TrimSuffix(sets, "}") + `, "PolicySets": []}`, pips, true},
		{"a key PolicySets before the array", `{"PolicySets": [], ` + strings.TrimPrefix(sets, "{"), pips, true},
		{"a key Pips after the array", sets, strings.TrimSuffix(pips, "}") + `, "Pips": []}`, true},
		{"a second policySets key, which counts", strings.TrimSuffix(sets, "}") + `, "policySets": []}`, pips, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, keyed := sourceKey([]byte(tc.sets), []byte(tc.pips))
			if !keyed || (key == base) != tc.same {
				t.Errorf("sourceKey(%s, %s) = %s, %v; same key as before: %v, want %v", tc.sets, tc.pips, key, keyed,
					key == base, tc.same)
			}
		})
	}
	if _, keyed := sourceKey([]byte(`[]`), []byte(pips)); keyed {
		t.Errorf("sourceKey of a policy sets document that is an array is keyed, want it read in full")
	}
}

// A reload whose documents differ from the last only outside the policySets
// and pips arrays, such as in the response time an export stamps, takes the
// shortcut: it keeps the state's snapshots map rather than building a new one
// from the export.
func TestAReloadThatChangesOnlyTheTimestampSkipsTheExport(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	sets := func(at string) []byte {
		return []byte(`{"lastModificationTimestamp": "` + at + `", "policySets": [` + set("a", "true") + `]}`)
	}
	_, pips := documents(``)
	if _, err := r.Load(context.Background(), sets("2026-12-01T00:00:00"), pips); err != nil {
		t.Fatal(err)
	}
	before := reflect.ValueOf(r.cur.Load().snapshots).Pointer()
	if _, err := r.Load(context.Background(), sets("2026-12-01T00:00:30"), pips); err != nil {
		t.Fatal(err)
	}
	if after := reflect.ValueOf(r.cur.Load().snapshots).Pointer(); after != before {
		t.Errorf("a reload that changes only lastModificationTimestamp built a new snapshots map, want the shortcut")
	}
}

func TestAReloadOfAnUnchangedSourceMovesLoadedAt(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	policySets, pips := documents(``, set("a", "true"))
	if _, err := r.Load(context.Background(), policySets, pips); err != nil {
		t.Fatal(err)
	}
	r.cur.Load().loadedAt = time.Unix(0, 0)
	before := time.Now().UTC().Truncate(time.Second)
	if _, err := r.Load(context.Background(), policySets, pips); err != nil {
		t.Fatal(err)
	}
	if at, err := time.Parse(time.RFC3339, r.Health().LoadedAt); err != nil || at.Before(before) {
		t.Errorf("LoadedAt after a reload of the same documents = %q (%v), want a time not before %s",
			r.Health().LoadedAt, err, before.Format(time.RFC3339))
	}
}
