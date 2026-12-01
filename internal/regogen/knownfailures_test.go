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
	"bufio"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// knownFailures is the list of inputs a check of a class of defects fails on
// today, read from testdata/known-failures/<class>.txt. Each line is a key,
// a tab, and the id of the finding the input belongs to with a short note; a
// line starting with # is a comment. A listed input that fails is logged, an
// unlisted one fails the test, and a listed one that passes fails it too, so
// the change that fixes an input also deletes its line.
//
// A line whose note says "owner decision pending" marks an input on
// which the agent departs from the check by a choice the owner has not made
// yet: it is logged as such and held to the same rule.
type knownFailures struct {
	file    string
	entries map[string]string
	mu      sync.Mutex
	ran     map[string]bool
}

// loadKnownFailures reads the list of class; a missing file is an empty list.
// A key listed twice fails the test.
func loadKnownFailures(t *testing.T, class string) *knownFailures {
	t.Helper()
	k := &knownFailures{file: filepath.Join("testdata", "known-failures", class+".txt"),
		entries: map[string]string{}, ran: map[string]bool{}}
	f, err := os.Open(k.file)
	if os.IsNotExist(err) {
		return k
	}
	if err != nil {
		t.Fatalf("open %s: %v", k.file, err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, why, ok := strings.Cut(line, "\t")
		if !ok || strings.TrimSpace(why) == "" {
			t.Fatalf("%s:%d: want a key, a tab, and the finding id; got %q", k.file, n, line)
		}
		if _, dup := k.entries[key]; dup {
			t.Fatalf("%s:%d: key %q is listed twice", k.file, n, key)
		}
		k.entries[key] = why
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read %s: %v", k.file, err)
	}
	return k
}

// report records the outcome of the input key: failure is "" where the input
// meets the check, and otherwise what the check found. It is safe for
// parallel subtests.
func (k *knownFailures) report(t *testing.T, key, failure string) {
	t.Helper()
	k.mu.Lock()
	k.ran[key] = true
	k.mu.Unlock()
	why, listed := k.entries[key]
	switch {
	case failure == "" && listed:
		t.Errorf("%s passes now: delete its line (%s) from %s", key, why, k.file)
	case failure != "" && listed && strings.Contains(why, "owner decision pending"):
		t.Logf("%s: departure pending an owner decision (%s): %s", key, why, failure)
	case failure != "" && listed:
		t.Logf("%s: known failure (%s): %s", key, why, failure)
	case failure != "":
		t.Errorf("%s: %s\n(list it in %s only with the id of the finding it belongs to)", key, failure, k.file)
	}
}

// checkListed fails t for each listed key with prefix that no case reported,
// so a line whose input the check no longer builds is deleted too. It checks
// nothing when -run selects subtests, since a subtest left out did not run.
func (k *knownFailures) checkListed(t *testing.T, prefix string) {
	t.Helper()
	if f := flag.Lookup("test.run"); f != nil && strings.Contains(f.Value.String(), "/") {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	var stale []string
	for key := range k.entries {
		if strings.HasPrefix(key, prefix) && !k.ran[key] {
			stale = append(stale, key)
		}
	}
	slices.Sort(stale)
	for _, key := range stale {
		t.Errorf("%s is listed in %s, but no case has this key: delete its line", key, k.file)
	}
}
