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
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// defaultBaseRef is the fallback base ref when DIFF_BASE is unset and the
// current branch has no upstream other than a non-default branch's own pushed
// copy.
const defaultBaseRef = "origin/main"

// errBadDiffBase marks an explicit DIFF_BASE that does not resolve to a commit.
var errBadDiffBase = errors.New("invalid DIFF_BASE")

// baseResolution records the ref and commit that diff coverage compares against.
type baseResolution struct {
	ref       string
	mergeBase string
	warning   string
}

func (b baseResolution) label() string {
	short := b.mergeBase
	if len(short) > 7 {
		short = short[:7]
	}
	if short == "" || short == b.ref {
		return b.ref
	}
	return fmt.Sprintf("%s (merge base %s)", b.ref, short)
}

type gitClient interface {
	run(args ...string) (string, error)
}

type gitRunner struct {
	dir string
}

// run invokes git in g.dir with formatting overrides so user diff settings do
// not alter hunk headers, prefixes, or path quoting.
func (g gitRunner) run(args ...string) (string, error) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return "", fmt.Errorf("locate git: %w", err)
	}
	cmd := exec.Command(gitBin, args...)
	cmd.Dir = g.dir
	cmd.Env = sanitizedGitEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return "", err
		}
		return "", fmt.Errorf("%w: %s", err, msg)
	}
	return stdout.String(), nil
}

var gitConfigOverrides = [][2]string{
	{"color.diff", "false"},
	{"diff.mnemonicPrefix", "false"},
	{"diff.noprefix", "false"},
	{"diff.srcPrefix", "a/"},
	{"diff.dstPrefix", "b/"},
	{"core.quotePath", "false"},
}

func sanitizedGitEnv(env []string) []string {
	out := make([]string, 0, len(env)+2*len(gitConfigOverrides)+1)
	count := 0
	for _, entry := range env {
		key, val, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if key == "GIT_EXTERNAL_DIFF" || key == "GIT_CONFIG_PARAMETERS" {
			continue
		}
		if key == "GIT_CONFIG_COUNT" {
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				count = n
			}
			continue
		}
		out = append(out, entry)
	}
	for _, kv := range gitConfigOverrides {
		out = append(out,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", count, kv[0]),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", count, kv[1]),
		)
		count++
	}
	out = append(out, fmt.Sprintf("GIT_CONFIG_COUNT=%d", count))
	return out
}

// resolveBase selects the base ref and computes its merge base with HEAD.
// When diffBase is non-empty and does not resolve to a commit, resolveBase
// returns an error wrapping errBadDiffBase.
func resolveBase(g gitClient, diffBase string) (baseResolution, error) {
	ref := strings.TrimSpace(diffBase)
	explicit := ref != ""
	if !explicit {
		ref = selectDefaultBaseRef(g)
	}

	commit, err := g.run("rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		if explicit {
			return baseResolution{}, fmt.Errorf("%w: DIFF_BASE=%s is not a commit in this clone; fetch the remote it names or pass a valid ref", errBadDiffBase, ref)
		}
		return baseResolution{}, fmt.Errorf("base ref %s is not a commit in this clone; fetch origin or set DIFF_BASE=<ref>", ref)
	}
	commit = strings.TrimSpace(commit)

	mb, err := g.run("merge-base", "HEAD", commit)
	if err != nil {
		return baseResolution{
			ref:       ref,
			mergeBase: commit,
			warning:   fmt.Sprintf("HEAD and %s have no merge base in this clone; comparing against %s directly (in a shallow clone, run git fetch --unshallow)", ref, ref),
		}, nil
	}
	return baseResolution{
		ref:       ref,
		mergeBase: strings.TrimSpace(mb),
	}, nil
}

// selectDefaultBaseRef returns the current branch's upstream unless it is a
// non-default branch's own pushed copy (same short branch name, other than main
// or master), in which case it falls back to defaultBaseRef.
func selectDefaultBaseRef(g gitClient) string {
	upstream, err := g.run("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
	if err != nil {
		return defaultBaseRef
	}
	upstream = strings.TrimSpace(upstream)
	if upstream == "" {
		return defaultBaseRef
	}
	headRef, err := g.run("symbolic-ref", "--quiet", "HEAD")
	if err != nil {
		// Detached HEAD has no branch of its own.
		return defaultBaseRef
	}
	branch := strings.TrimPrefix(strings.TrimSpace(headRef), "refs/heads/")
	mergeRef, err := g.run("config", "--get", "branch."+branch+".merge")
	if err == nil {
		upstreamBranch := strings.TrimPrefix(strings.TrimSpace(mergeRef), "refs/heads/")
		if upstreamBranch == branch && branch != "main" && branch != "master" {
			return defaultBaseRef
		}
	}
	return upstream
}

// collectChangedLines returns the 1-based line numbers added or modified since
// mergeBase (including staged, unstaged, and untracked files) for non-test,
// non-generated Go files belonging to the root module.
func collectChangedLines(g gitClient, repoRoot, mergeBase string) (map[string][]int, error) {
	nestedMods, err := findNestedModuleDirs(repoRoot)
	if err != nil {
		return nil, err
	}

	diffOut, err := g.run("diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=AMCR", mergeBase, "--", "*.go", ":!:*_test.go")
	if err != nil {
		return nil, fmt.Errorf("git diff: %w", err)
	}
	raw := parseUnifiedDiff(diffOut)

	if err := addUntrackedGoFiles(g, repoRoot, raw); err != nil {
		return nil, err
	}
	return filterRootGoFiles(repoRoot, raw, nestedMods), nil
}

func addUntrackedGoFiles(g gitClient, repoRoot string, raw map[string][]int) error {
	untrackedOut, err := g.run("ls-files", "--others", "--exclude-standard", "--", "*.go", ":!:*_test.go")
	if err != nil {
		return fmt.Errorf("git ls-files: %w", err)
	}
	for _, line := range strings.Split(untrackedOut, "\n") {
		rel := strings.TrimSpace(line)
		if rel == "" {
			continue
		}
		if _, exists := raw[rel]; exists {
			continue
		}
		if nums := allFileLines(filepath.Join(repoRoot, filepath.FromSlash(rel))); len(nums) > 0 {
			raw[rel] = nums
		}
	}
	return nil
}

func allFileLines(path string) []int {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	n := countLines(data)
	if n == 0 {
		return nil
	}
	nums := make([]int, n)
	for i := range nums {
		nums[i] = i + 1
	}
	return nums
}

func filterRootGoFiles(repoRoot string, raw map[string][]int, nestedMods []string) map[string][]int {
	filtered := make(map[string][]int, len(raw))
	for rel, lines := range raw {
		if strings.HasSuffix(rel, "_test.go") || inNestedModule(rel, nestedMods) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil || isGenerated(data) {
			continue
		}
		filtered[rel] = lines
	}
	return filtered
}

// findNestedModuleDirs returns slash-separated directory paths below repoRoot
// that contain their own go.mod file.
func findNestedModuleDirs(repoRoot string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if isSkippedDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "go.mod" {
			return nil
		}
		dir := filepath.Dir(p)
		if dir == repoRoot {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, dir)
		if err != nil {
			return err
		}
		dirs = append(dirs, filepath.ToSlash(rel))
		return nil
	})
	return dirs, err
}

func isSkippedDir(name string) bool {
	return name == ".git" || name == "node_modules" || name == "vendor" || name == "apm_modules"
}

func inNestedModule(rel string, nestedMods []string) bool {
	for _, mod := range nestedMods {
		if rel == mod || strings.HasPrefix(rel, mod+"/") {
			return true
		}
	}
	return false
}

// parseUnifiedDiff extracts added and modified 1-based line numbers from the
// output of git diff -U0.
func parseUnifiedDiff(diff string) map[string][]int {
	byFile := make(map[string]map[int]struct{})
	var current string
	sawMinus := false
	for _, line := range strings.Split(diff, "\n") {
		if sawMinus {
			sawMinus = false
			if next, ok := parsePlusHeader(line); ok {
				current = next
				continue
			}
		}
		if strings.HasPrefix(line, "--- ") {
			sawMinus = true
			continue
		}
		if strings.HasPrefix(line, "@@ ") && current != "" {
			recordHunkLines(byFile, current, line)
		}
	}
	return sortedFileLines(byFile)
}

func parsePlusHeader(line string) (string, bool) {
	if after, ok := strings.CutPrefix(line, "+++ b/"); ok {
		return after, true
	}
	if line == "+++ /dev/null" {
		return "", true
	}
	return "", false
}

func recordHunkLines(byFile map[string]map[int]struct{}, file, header string) {
	start, count, ok := parseNewHunkRange(header)
	if !ok || count == 0 {
		return
	}
	set := byFile[file]
	if set == nil {
		set = make(map[int]struct{}, count)
		byFile[file] = set
	}
	for i := 0; i < count; i++ {
		set[start+i] = struct{}{}
	}
}

func sortedFileLines(byFile map[string]map[int]struct{}) map[string][]int {
	out := make(map[string][]int, len(byFile))
	for file, set := range byFile {
		nums := make([]int, 0, len(set))
		for n := range set {
			nums = append(nums, n)
		}
		slices.Sort(nums)
		out[file] = nums
	}
	return out
}

// parseNewHunkRange parses the "+start[,count]" part of a unified diff hunk
// header such as "@@ -10,0 +11,3 @@" or "@@ -10 +10 @@".
func parseNewHunkRange(header string) (start, count int, ok bool) {
	rest, found := strings.CutPrefix(header, "@@ ")
	if !found {
		return 0, 0, false
	}
	rangePart, _, found := strings.Cut(rest, " @@")
	if !found {
		return 0, 0, false
	}
	for _, field := range strings.Fields(rangePart) {
		after, isNew := strings.CutPrefix(field, "+")
		if !isNew {
			continue
		}
		startStr, countStr, hasComma := strings.Cut(after, ",")
		s, err := strconv.Atoi(startStr)
		if err != nil {
			return 0, 0, false
		}
		if !hasComma {
			return s, 1, true
		}
		c, err := strconv.Atoi(countStr)
		if err != nil || c < 0 {
			return 0, 0, false
		}
		return s, c, true
	}
	return 0, 0, false
}

func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte("\n"))
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}
