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

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeGit struct {
	answers map[string]struct {
		out string
		err error
	}
}

func (f fakeGit) run(args ...string) (string, error) {
	key := strings.Join(args, " ")
	a, ok := f.answers[key]
	if !ok {
		return "", errors.New("unexpected git call: " + key)
	}
	return a.out, a.err
}

func TestResolveBase_ExplicitDiffBase(t *testing.T) {
	t.Parallel()

	g := fakeGit{answers: map[string]struct {
		out string
		err error
	}{
		"rev-parse --verify --quiet upstream/main^{commit}": {out: "aaaa111122223333\n"},
		"merge-base HEAD aaaa111122223333":                  {out: "bbbb444455556666\n"},
	}}
	got, err := resolveBase(g, "upstream/main")
	if err != nil {
		t.Fatalf("resolveBase(upstream/main) error = %v, want nil", err)
	}
	if got.ref != "upstream/main" || got.mergeBase != "bbbb444455556666" || got.warning != "" {
		t.Errorf("resolveBase(upstream/main) = %+v, want ref=upstream/main mergeBase=bbbb444455556666 warning=\"\"", got)
	}
}

func TestResolveBase_InvalidExplicitDiffBaseFails(t *testing.T) {
	t.Parallel()

	g := fakeGit{answers: map[string]struct {
		out string
		err error
	}{
		"rev-parse --verify --quiet no-such-ref^{commit}": {err: errors.New("exit status 1")},
	}}
	_, err := resolveBase(g, "no-such-ref")
	if !errors.Is(err, errBadDiffBase) || !strings.Contains(err.Error(), "no-such-ref") {
		t.Errorf("resolveBase(no-such-ref) error = %v, want errBadDiffBase naming no-such-ref", err)
	}
}

func TestResolveBase_DefaultSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		answers map[string]struct {
			out string
			err error
		}
		wantRef       string
		wantMergeBase string
		wantWarning   bool
	}{
		{
			name: "upstream points at another branch",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {out: "origin/feat/parent\n"},
				"symbolic-ref --quiet HEAD":                               {out: "refs/heads/feat/child\n"},
				"config --get branch.feat/child.merge":                    {out: "refs/heads/feat/parent\n"},
				"rev-parse --verify --quiet origin/feat/parent^{commit}":  {out: "1111111111\n"},
				"merge-base HEAD 1111111111":                              {out: "2222222222\n"},
			},
			wantRef:       "origin/feat/parent",
			wantMergeBase: "2222222222",
		},
		{
			name: "upstream is the branch's own pushed copy in a fork",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {out: "fork/feat/x\n"},
				"symbolic-ref --quiet HEAD":                               {out: "refs/heads/feat/x\n"},
				"config --get branch.feat/x.merge":                        {out: "refs/heads/feat/x\n"},
				"rev-parse --verify --quiet origin/main^{commit}":         {out: "3333333333\n"},
				"merge-base HEAD 3333333333":                              {out: "4444444444\n"},
			},
			wantRef:       "origin/main",
			wantMergeBase: "4444444444",
		},
		{
			name: "local main tracking upstream/main keeps upstream/main",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {out: "upstream/main\n"},
				"symbolic-ref --quiet HEAD":                               {out: "refs/heads/main\n"},
				"config --get branch.main.merge":                          {out: "refs/heads/main\n"},
				"rev-parse --verify --quiet upstream/main^{commit}":       {out: "5555555555\n"},
				"merge-base HEAD 5555555555":                              {out: "6666666666\n"},
			},
			wantRef:       "upstream/main",
			wantMergeBase: "6666666666",
		},
		{
			name: "local master tracking upstream/master keeps upstream/master",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {out: "upstream/master\n"},
				"symbolic-ref --quiet HEAD":                               {out: "refs/heads/master\n"},
				"config --get branch.master.merge":                        {out: "refs/heads/master\n"},
				"rev-parse --verify --quiet upstream/master^{commit}":     {out: "5555555555\n"},
				"merge-base HEAD 5555555555":                              {out: "6666666666\n"},
			},
			wantRef:       "upstream/master",
			wantMergeBase: "6666666666",
		},
		{
			name: "empty upstream output falls back to origin/main",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {out: "\n"},
				"rev-parse --verify --quiet origin/main^{commit}":         {out: "7777777777\n"},
				"merge-base HEAD 7777777777":                              {out: "8888888888\n"},
			},
			wantRef:       "origin/main",
			wantMergeBase: "8888888888",
		},
		{
			name: "upstream set while HEAD is detached falls back to origin/main",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {out: "origin/feat/x\n"},
				"symbolic-ref --quiet HEAD":                               {err: errors.New("detached")},
				"rev-parse --verify --quiet origin/main^{commit}":         {out: "7777777777\n"},
				"merge-base HEAD 7777777777":                              {out: "8888888888\n"},
			},
			wantRef:       "origin/main",
			wantMergeBase: "8888888888",
		},
		{
			name: "detached HEAD falls back to origin/main",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {err: errors.New("no upstream")},
				"rev-parse --verify --quiet origin/main^{commit}":         {out: "7777777777\n"},
				"merge-base HEAD 7777777777":                              {out: "8888888888\n"},
			},
			wantRef:       "origin/main",
			wantMergeBase: "8888888888",
		},
		{
			name: "shallow clone with no merge base falls back to tip with warning",
			answers: map[string]struct {
				out string
				err error
			}{
				"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {err: errors.New("no upstream")},
				"rev-parse --verify --quiet origin/main^{commit}":         {out: "9999999999\n"},
				"merge-base HEAD 9999999999":                              {err: errors.New("no common ancestor")},
			},
			wantRef:       "origin/main",
			wantMergeBase: "9999999999",
			wantWarning:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := resolveBase(fakeGit{answers: tt.answers}, "")
			if err != nil {
				t.Fatalf("resolveBase() error = %v, want nil", err)
			}
			if got.ref != tt.wantRef || got.mergeBase != tt.wantMergeBase {
				t.Errorf("resolveBase() = {ref:%q mergeBase:%q}, want {ref:%q mergeBase:%q}",
					got.ref, got.mergeBase, tt.wantRef, tt.wantMergeBase)
			}
			if (got.warning != "") != tt.wantWarning {
				t.Errorf("resolveBase() warning = %q, wantWarning = %t", got.warning, tt.wantWarning)
			}
		})
	}
}

func TestResolveBase_MissingDefaultBaseIsNonFatal(t *testing.T) {
	t.Parallel()

	g := fakeGit{answers: map[string]struct {
		out string
		err error
	}{
		"rev-parse --abbrev-ref --symbolic-full-name @{upstream}": {err: errors.New("no upstream")},
		"rev-parse --verify --quiet origin/main^{commit}":         {err: errors.New("not found")},
	}}
	_, err := resolveBase(g, "")
	if err == nil {
		t.Fatal("resolveBase() error = nil, want an error")
	}
	if errors.Is(err, errBadDiffBase) {
		t.Errorf("resolveBase() error = %v, must not wrap errBadDiffBase when DIFF_BASE was unset", err)
	}
	if !strings.Contains(err.Error(), "origin/main") {
		t.Errorf("resolveBase() error = %v, want error naming origin/main", err)
	}
}

func TestParseUnifiedDiff(t *testing.T) {
	t.Parallel()

	diff := strings.Join([]string{
		"diff --git a/internal/pips/a.go b/internal/pips/a.go",
		"index 111..222 100644",
		"--- a/internal/pips/a.go",
		"+++ b/internal/pips/a.go",
		"@@ -4,2 +4,0 @@ func deletedOnly() {}",
		"@@ -10 +10 @@ func singleLine() {",
		"@@ -20,1 +22,3 @@ func multiLine() {",
		"+const fakeHeader = `",
		"+++ b/fake/hijack.go",
		"+`",
		"diff --git a/internal/pips/removed.go b/internal/pips/removed.go",
		"deleted file mode 100644",
		"--- a/internal/pips/removed.go",
		"+++ /dev/null",
		"@@ -1,5 +0,0 @@",
		"diff --git a/dir with space/b.go b/dir with space/b.go",
		"--- /dev/null",
		"+++ b/dir with space/b.go",
		"@@ -0,0 +1,2 @@",
	}, "\n")

	got := parseUnifiedDiff(diff)
	if len(got) != 2 {
		t.Fatalf("parseUnifiedDiff() returned %d files (%v), want 2", len(got), got)
	}
	if want := []int{10, 22, 23, 24}; !slices.Equal(got["internal/pips/a.go"], want) {
		t.Errorf("a.go lines = %v, want %v", got["internal/pips/a.go"], want)
	}
	if want := []int{1, 2}; !slices.Equal(got["dir with space/b.go"], want) {
		t.Errorf("b.go lines = %v, want %v", got["dir with space/b.go"], want)
	}
}

func TestSanitizedGitEnv(t *testing.T) {
	t.Parallel()

	in := []string{
		"PATH=/usr/bin",
		"GIT_EXTERNAL_DIFF=/bin/false",
		"GIT_CONFIG_PARAMETERS='color.diff=always'",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=user.name",
		"GIT_CONFIG_VALUE_0=test",
	}
	got := sanitizedGitEnv(in)
	for _, entry := range got {
		if strings.HasPrefix(entry, "GIT_EXTERNAL_DIFF=") || strings.HasPrefix(entry, "GIT_CONFIG_PARAMETERS=") {
			t.Errorf("sanitizedGitEnv() kept %q", entry)
		}
	}
	if !slices.Contains(got, "GIT_CONFIG_KEY_1=color.diff") || !slices.Contains(got, "GIT_CONFIG_VALUE_1=false") {
		t.Errorf("sanitizedGitEnv() missing color.diff override after existing index 0: %v", got)
	}
	if !slices.Contains(got, "GIT_CONFIG_COUNT=7") {
		t.Errorf("sanitizedGitEnv() missing updated GIT_CONFIG_COUNT=7: %v", got)
	}

	malformed := sanitizedGitEnv([]string{"NOEQUALS", "GIT_CONFIG_COUNT=0", "KEEP=1"})
	if slices.Contains(malformed, "NOEQUALS") || !slices.Contains(malformed, "KEEP=1") || !slices.Contains(malformed, "GIT_CONFIG_KEY_0=color.diff") {
		t.Errorf("sanitizedGitEnv(malformed) = %v, want NOEQUALS dropped, KEEP=1 kept, overrides starting at 0", malformed)
	}
}

func TestBaseResolutionLabel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		b    baseResolution
		want string
	}{
		{"empty mergeBase returns ref", baseResolution{ref: "origin/main"}, "origin/main"},
		{"mergeBase equals ref returns ref", baseResolution{ref: "1234567", mergeBase: "1234567"}, "1234567"},
		{"7-char mergeBase kept whole", baseResolution{ref: "origin/main", mergeBase: "1234567"}, "origin/main (merge base 1234567)"},
		{"long mergeBase truncated to 7", baseResolution{ref: "origin/main", mergeBase: "1234567890abcdef"}, "origin/main (merge base 1234567)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.b.label(); got != tt.want {
				t.Errorf("label() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFindNestedModuleDirsAndInNestedModule(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for _, rel := range []string{
		"go.mod",
		"nested/go.mod",
		"tools/other/go.mod",
		"node_modules/pkg/go.mod",
		"vendor/pkg/go.mod",
		"apm_modules/pkg/go.mod",
		".git/go.mod",
	} {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("module x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := findNestedModuleDirs(root)
	if err != nil {
		t.Fatalf("findNestedModuleDirs() error = %v", err)
	}
	slices.Sort(got)
	want := []string{"nested", "tools/other"}
	if !slices.Equal(got, want) {
		t.Errorf("findNestedModuleDirs() = %v, want %v", got, want)
	}

	cases := []struct {
		path string
		want bool
	}{
		{"nested", true},
		{"nested/a.go", true},
		{"tools/other/x.go", true},
		{"nested2/a.go", false},
		{"internal/a.go", false},
	}
	for _, tc := range cases {
		if actual := inNestedModule(tc.path, got); actual != tc.want {
			t.Errorf("inNestedModule(%q, %v) = %t, want %t", tc.path, got, actual, tc.want)
		}
	}
}

func TestParseNewHunkRange_InvalidHeaders(t *testing.T) {
	t.Parallel()

	for _, hdr := range []string{
		"not a hunk",
		"@@ -1,2 +1,2",
		"@@ -1,2 @@",
		"@@ -1,2 +abc @@",
		"@@ -1,2 +1,abc @@",
		"@@ -1,2 +1,-3 @@",
	} {
		if s, c, ok := parseNewHunkRange(hdr); ok {
			t.Errorf("parseNewHunkRange(%q) = (%d, %d, true), want ok=false", hdr, s, c)
		}
	}
}

func TestCountLines(t *testing.T) {
	t.Parallel()

	if got := countLines(nil); got != 0 {
		t.Errorf("countLines(nil) = %d, want 0", got)
	}
	if got := countLines([]byte("a\nb\n")); got != 2 {
		t.Errorf("countLines(trailing newline) = %d, want 2", got)
	}
	if got := countLines([]byte("a\nb")); got != 2 {
		t.Errorf("countLines(no trailing newline) = %d, want 2", got)
	}
}
