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

package corpus_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"authz-agent/components/authz-agent/internal/corpus"
)

func TestLines_EndsWithAnErrorUnlessItReadTheWholeFile(t *testing.T) {
	file := func(text string) string {
		path := filepath.Join(t.TempDir(), "lines.jsonl")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct{ name, path, want string }{
		{"two lines", file("1\n2\n"), "[1 2] failed=false"},
		{"an empty file", file(""), "[] failed=false"},
		// longer than the 1 MiB buffer the reader starts with
		{"a line of 2 MiB", file(strings.Repeat(" ", 2<<20) + "7\n"), "[7] failed=false"},
		{"a line that does not decode", file("1\nx\n3\n"), "[1] failed=true"},
		// os.Open succeeds on a directory, and the first read fails
		{"a directory", t.TempDir(), "[] failed=true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := []int{}
			var last error
			for v, err := range corpus.Lines[int](tc.path) {
				if last = err; err == nil {
					values = append(values, v)
				}
			}
			if got := fmt.Sprintf("%v failed=%t", values, last != nil); got != tc.want {
				t.Errorf("Lines = %s (error %v), want %s", got, last, tc.want)
			}
		})
	}
}

func TestLines_YieldsTheErrorOfOpeningTheFile(t *testing.T) {
	var errs []error
	for _, err := range corpus.Lines[int](filepath.Join(t.TempDir(), "none")) {
		errs = append(errs, err)
	}
	if len(errs) != 1 || !errors.Is(errs[0], fs.ErrNotExist) {
		t.Errorf("Lines of a missing file yields the errors %v, want one: %v", errs, fs.ErrNotExist)
	}
}

func TestLines_StopsWhereTheLoopBreaks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lines.jsonl")
	if err := os.WriteFile(path, []byte("1\n2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for v, err := range corpus.Lines[int](path) {
		if v != 1 || err != nil {
			t.Errorf("first pair = %d, %v, want 1, <nil>", v, err)
		}
		break
	}
}
