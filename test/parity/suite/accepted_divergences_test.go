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
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// repositoryRoot is the root of the repository, relative to the directory the
// suite's tests run in. A Decision of an accepted divergence is a path under it.
const repositoryRoot = "../../.."

// decisionsNotWritten lists the Decision pages that entries of
// acceptedDivergences name and that do not exist yet. A page leaves the list in
// the commit that adds it.
var decisionsNotWritten = map[string]bool{
	"docs/parity/general-pip-dict-divergences.md": true,
}

// acceptedEntry is an entry of acceptedDivergences with its key split into the
// row and the subcase.
type acceptedEntry struct {
	id      ParityEndpointID
	subCase string
	AcceptedDivergence
}

func acceptedEntries(t *testing.T) []acceptedEntry {
	t.Helper()
	var entries []acceptedEntry
	for k, d := range acceptedDivergences {
		row, subCase, ok := strings.Cut(k, "|")
		id, err := strconv.Atoi(row)
		if !ok || err != nil {
			t.Fatalf("acceptedDivergences key %q is not <row id>|<subcase>", k)
		}
		entries = append(entries, acceptedEntry{id: ParityEndpointID(id), subCase: subCase, AcceptedDivergence: d})
	}
	sort.Slice(entries, func(i, j int) bool {
		return GoldenKey(entries[i].id, entries[i].subCase) < GoldenKey(entries[j].id, entries[j].subCase)
	})
	return entries
}

// decodeStrictly decodes raw into a new golden target of row id and refuses a
// member the target has no field for, so a misspelled member of an answer file
// fails here and not as a drift on the stand.
func decodeStrictly(id ParityEndpointID, raw []byte) (any, error) {
	target := NewGoldenTarget(id)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return nil, err
	}
	return target, nil
}

// An accepted answer replaces a recorded golden, so the golden of its key has
// to be recorded, and the answer has to be a target of the row that differs
// from the golden under the comparison the runners make.
func TestAcceptedDivergences_EveryAnswerReplacesARecordedGoldenItDiffersFrom(t *testing.T) {
	gc := &GoldenComparator{goldenRoot: "testdata/golden"}
	for _, e := range acceptedEntries(t) {
		key := GoldenKey(e.id, e.subCase)
		t.Run(key, func(t *testing.T) {
			golden, ok, err := gc.Recorded(e.id, e.subCase)
			if err != nil || !ok {
				t.Fatalf("golden %s: recorded %t, error %v; an accepted answer needs the golden it replaces", key, ok, err)
			}
			path := acceptedDivergencePath(key)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read the accepted answer: %v", err)
			}
			accepted, err := decodeStrictly(e.id, raw)
			if err != nil {
				t.Fatalf("decode %s into %T: %v", path, NewGoldenTarget(e.id), err)
			}
			recorded, err := decodeStrictly(e.id, golden)
			if err != nil {
				t.Fatalf("decode the golden %s into %T: %v", key, NewGoldenTarget(e.id), err)
			}
			if cmp.Diff(normalizeComparable(e.id, e.subCase, recorded), normalizeComparable(e.id, e.subCase, accepted),
				compareOptionsFor(e.id)...) == "" {
				t.Errorf("%s compares equal to the golden %s; an entry whose answer is the golden accepts nothing", path, key)
			}
		})
	}
}

// Every file under acceptedDivergenceRoot is the answer of an entry of
// acceptedDivergences; the runners read no other file there.
func TestAcceptedDivergences_EveryAnswerFileHasAnEntry(t *testing.T) {
	t.Parallel()
	entries := map[string]bool{}
	for _, e := range acceptedEntries(t) {
		entries[acceptedDivergencePath(GoldenKey(e.id, e.subCase))] = true
	}
	err := filepath.WalkDir(acceptedDivergenceRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !entries[path] {
			t.Errorf("%s is the answer of no entry of acceptedDivergences", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", acceptedDivergenceRoot, err)
	}
}

// Every entry of acceptedDivergences and acceptedExportDivergences states its
// reason and names a page of the repository that records the decision.
func TestAcceptedDivergences_EveryEntryNamesItsDecisionPage(t *testing.T) {
	t.Parallel()
	entries := map[string]AcceptedDivergence{}
	for _, e := range acceptedEntries(t) {
		entries["acceptedDivergences/"+GoldenKey(e.id, e.subCase)] = e.AcceptedDivergence
	}
	for class, d := range acceptedExportDivergences {
		entries["acceptedExportDivergences/"+class] = d
	}
	for name, d := range entries {
		t.Run(name, func(t *testing.T) {
			if strings.TrimSpace(d.Reason) == "" {
				t.Errorf("the entry has no Reason")
			}
			_, err := os.Stat(filepath.Join(repositoryRoot, d.Decision))
			switch {
			case d.Decision == "":
				t.Errorf("the entry has no Decision")
			case decisionsNotWritten[d.Decision] && err == nil:
				t.Errorf("Decision %s exists; remove it from decisionsNotWritten", d.Decision)
			case !decisionsNotWritten[d.Decision] && errors.Is(err, fs.ErrNotExist):
				t.Errorf("Decision %s does not exist", d.Decision)
			case err != nil && !errors.Is(err, fs.ErrNotExist):
				t.Errorf("stat Decision %s: %v", d.Decision, err)
			}
		})
	}
}
