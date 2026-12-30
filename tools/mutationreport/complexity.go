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
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// complexityTestTimeout bounds one package's complexity-test coverage run.
const complexityTestTimeout = "30m"

// coverSet holds the repository-relative files and 1-based line numbers
// covered by at least one executed statement in a coverage profile.
type coverSet map[string]map[int]bool

// has reports whether line in file is marked covered.
func (c coverSet) has(file string, line int) bool {
	return c[normalizeRelPath(file)][line]
}

// merge copies every covered line from other into c.
func (c coverSet) merge(other coverSet) {
	for file, lines := range other {
		if c[file] == nil {
			c[file] = map[int]bool{}
		}
		maps.Copy(c[file], lines)
	}
}

// moduleDir pairs a Go module path from go.work or go.mod with its
// repository-relative directory ("." for the repository root).
type moduleDir struct {
	path   string
	relDir string
}

// parseCoverProfile reads a Go coverage profile and marks every line inside a
// statement block whose execution count is greater than zero. Each matching
// module path prefix in modules is rewritten (longest path first) to its
// repository-relative directory so file keys match mutago's relative paths.
func parseCoverProfile(data []byte, modules []moduleDir) coverSet {
	type modulePrefix struct {
		prefix string
		relDir string
	}
	prefixes := make([]modulePrefix, 0, len(modules))
	for _, m := range modules {
		if m.path != "" {
			prefixes = append(prefixes, modulePrefix{
				prefix: strings.TrimSuffix(m.path, "/") + "/",
				relDir: normalizeRelPath(m.relDir),
			})
		}
	}
	slices.SortFunc(prefixes, func(a, b modulePrefix) int { return len(b.prefix) - len(a.prefix) })

	covered := coverSet{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		count, err := strconv.Atoi(fields[2])
		if err != nil || count <= 0 {
			continue
		}
		file, startLine, endLine, ok := parseCoverBlock(fields[0])
		if !ok {
			continue
		}
		file = normalizeRelPath(file)
		for _, p := range prefixes {
			if rest, ok := strings.CutPrefix(file, p.prefix); ok {
				file = path.Join(p.relDir, rest)
				break
			}
		}
		if covered[file] == nil {
			covered[file] = map[int]bool{}
		}
		for n := startLine; n <= endLine; n++ {
			covered[file][n] = true
		}
	}
	return covered
}

// parseCoverBlock parses "<file>:<startLine>.<startCol>,<endLine>.<endCol>".
func parseCoverBlock(spec string) (file string, startLine, endLine int, ok bool) {
	colon := strings.LastIndexByte(spec, ':')
	if colon <= 0 {
		return "", 0, 0, false
	}
	file = spec[:colon]
	startPart, endPart, found := strings.Cut(spec[colon+1:], ",")
	if !found {
		return "", 0, 0, false
	}
	startStr, _, foundStart := strings.Cut(startPart, ".")
	endStr, _, foundEnd := strings.Cut(endPart, ".")
	if !foundStart || !foundEnd {
		return "", 0, 0, false
	}
	start, err1 := strconv.Atoi(startStr)
	end, err2 := strconv.Atoi(endStr)
	if err1 != nil || err2 != nil || start <= 0 || end < start {
		return "", 0, 0, false
	}
	return file, start, end, true
}

// complexityTestsInDir returns the sorted top-level Test function names
// declared in *_test.go files of dir that do not build under the default build
// context but do build when the "complexity" tag is enabled.
func complexityTestsInDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	defaultCtx := build.Default
	complexityCtx := build.Default
	complexityCtx.BuildTags = append(slices.Clone(defaultCtx.BuildTags), "complexity")

	seen := map[string]struct{}{}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		if ok, err := defaultCtx.MatchFile(dir, name); err != nil || ok {
			continue
		}
		if ok, err := complexityCtx.MatchFile(dir, name); err != nil || !ok {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			if isTestFuncName(fn.Name.Name) {
				seen[fn.Name.Name] = struct{}{}
			}
		}
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

// isTestFuncName matches Go's testing rule: "Test" alone or followed by a
// non-lowercase rune. When rest is empty, DecodeRuneInString returns RuneError,
// which is not lowercase.
func isTestFuncName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Test")
	if !ok {
		return false
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return !unicode.IsLower(r)
}

// collectComplexityCoverage runs the complexity-tagged tests once per package
// that has surviving mutants and complexity test files, returning the lines
// those tests cover and any warnings for packages whose coverage run failed.
func collectComplexityCoverage(mutants []mutant) (coverSet, []string) {
	pkgSet := map[string]struct{}{}
	for _, m := range mutants {
		if !m.errored && m.File != "" {
			pkgSet[path.Dir(normalizeRelPath(m.File))] = struct{}{}
		}
	}
	var dirs []string
	testsByDir := map[string][]string{}
	for _, dir := range slices.Sorted(maps.Keys(pkgSet)) {
		tests, err := complexityTestsInDir(dir)
		if err != nil || len(tests) == 0 {
			continue
		}
		dirs = append(dirs, dir)
		testsByDir[dir] = tests
	}
	if len(dirs) == 0 {
		return nil, nil
	}

	modules := workspaceModules()
	covered := coverSet{}
	var warnings []string
	for _, dir := range dirs {
		prof, err := runComplexityCover(dir, testsByDir[dir], modules)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Complexity test coverage for %s failed: %v", formatPkgDir(dir), err))
			continue
		}
		covered.merge(prof)
	}
	return covered, warnings
}

func formatPkgDir(dir string) string {
	if dir == "." {
		return "."
	}
	return "./" + dir
}

func workspaceModules() []moduleDir {
	cwd, err := os.Getwd()
	if err != nil {
		return nil
	}
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Path}}\t{{.Dir}}").Output()
	if err != nil {
		return nil
	}
	return parseWorkspaceModules(cwd, out)
}

// parseWorkspaceModules parses "go list -m -f '{{.Path}}\t{{.Dir}}'" output
// into module-path to repository-relative-directory mappings.
func parseWorkspaceModules(cwd string, out []byte) []moduleDir {
	var modules []moduleDir
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		modPath, dir, ok := strings.Cut(strings.TrimRight(line, "\r"), "\t")
		if !ok || modPath == "" {
			continue
		}
		rel, err := filepath.Rel(cwd, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel = "."
		}
		modules = append(modules, moduleDir{path: modPath, relDir: rel})
	}
	return modules
}

func runComplexityCover(dir string, tests []string, modules []moduleDir) (coverSet, error) {
	tmp, err := os.CreateTemp("", "mutation-complexity-*.out")
	if err != nil {
		return nil, err
	}
	profilePath := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(profilePath) }()

	pattern := "^(" + strings.Join(tests, "|") + ")$"
	cmd := exec.Command("go", "test", "-count=1", "-timeout", complexityTestTimeout,
		"-tags", "complexity", "-covermode=set", "-coverprofile="+profilePath,
		"-run", pattern, formatPkgDir(dir))
	if out, err := cmd.CombinedOutput(); err != nil {
		first, _ := firstLine(strings.Split(strings.TrimSpace(string(out)), "\n"))
		if first != "" {
			return nil, fmt.Errorf("%v (%s)", err, first)
		}
		return nil, err
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		return nil, err
	}
	return parseCoverProfile(data, modules), nil
}
