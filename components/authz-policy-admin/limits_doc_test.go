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
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

type limitValue struct {
	isDuration bool
	duration   time.Duration
	integer    int64
}

func (v limitValue) String() string {
	if v.isDuration {
		return v.duration.String()
	}
	return strconv.FormatInt(v.integer, 10)
}

var (
	constCellPattern = regexp.MustCompile("^`([A-Za-z_][A-Za-z0-9_]*)` \\(`([^`]+\\.go)`\\)$")
	adrRefPattern    = regexp.MustCompile(`\bADR-[0-9]{4}\b`)
)

func TestLimitsTableMatchesCode(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("os.ReadFile(README.md) = %v", err)
	}
	errs := verifyLimitsMarkdown(".", string(raw))
	for _, err := range errs {
		t.Errorf("%v", err)
	}
}

func TestVerifyLimitsMarkdown_Accepts(t *testing.T) {
	dir := t.TempDir()
	sampleGo := `package sample

import "time"

const (
	wait   = 2 * time.Minute
	header = 10240
	depth  = (64)
	body   = 10 << 20
	zero   = 0
)
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(sampleGo), 0o600); err != nil {
		t.Fatalf("os.WriteFile(sample.go) = %v", err)
	}
	for _, tt := range []struct {
		name string
		md   string
	}{
		{
			name: "ADR-cited row with dash constant",
			md: "## Limits\n\n" +
				"| Limit | Value | Constant | Scope and behavior |\n" +
				"| --- | --- | --- | --- |\n" +
				"| Fixed limit | ADR-0112 R9 | `-` | Body limit |\n",
		},
		{
			name: "duration, byte size, and integer constants",
			md: "## Limits\n\n" +
				"| Limit | Value | Constant | Scope and behavior |\n" +
				"| --- | --- | --- | --- |\n" +
				"| Wait | `120s` | `wait` (`sample.go`) | Two minutes |\n" +
				"| Header | `10240 bytes` | `header` (`sample.go`) | Header cap |\n" +
				"| Header KiB | `10 KiB` | `header` (`sample.go`) | Same cap in KiB |\n" +
				"| Depth | `64 levels` | `depth` (`sample.go`) | Nesting depth |\n" +
				"| Body | `10 MiB` | `body` (`sample.go`) | Body cap |\n" +
				"| Zero | `0` | `zero` (`sample.go`) | Integer zero |\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if errs := verifyLimitsMarkdown(dir, tt.md); len(errs) != 0 {
				t.Errorf("verifyLimitsMarkdown() = %v, want no errors", errs)
			}
		})
	}
}

func TestVerifyLimitsMarkdown_DetectsDrift(t *testing.T) {
	for _, tt := range []struct {
		name string
		md   string
		want string
	}{
		{
			name: "missing Limits section",
			md:   "# Service\n\n## Database\n\nNo limits here.\n",
			want: "missing ## Limits section",
		},
		{
			name: "mismatched duration value",
			md: "## Limits\n\n" +
				"| Limit | Value | Constant | Scope and behavior |\n" +
				"| --- | --- | --- | --- |\n" +
				"| Migration lock wait and apply | `60s` | `migrationTimeout` (`database.go`) | Wait bound |\n",
			want: "migrationTimeout in database.go = 2m0s, README table says 1m0s",
		},
		{
			name: "nonexistent constant",
			md: "## Limits\n\n" +
				"| Limit | Value | Constant | Scope and behavior |\n" +
				"| --- | --- | --- | --- |\n" +
				"| Ghost limit | `10s` | `noSuchConst` (`database.go`) | Missing |\n",
			want: "constant noSuchConst not found in database.go",
		},
		{
			name: "malformed constant reference",
			md: "## Limits\n\n" +
				"| Limit | Value | Constant | Scope and behavior |\n" +
				"| --- | --- | --- | --- |\n" +
				"| Unchecked limit | `10s` | `migrationTimeout` | Missing file path |\n",
			want: "Constant cell",
		},
		{
			name: "test file constant reference",
			md: "## Limits\n\n" +
				"| Limit | Value | Constant | Scope and behavior |\n" +
				"| --- | --- | --- | --- |\n" +
				"| Test limit | `10s` | `migrationTimeout` (`limits_doc_test.go`) | Must be production code |\n",
			want: "production Go file",
		},
		{
			name: "dash constant without ADR citation",
			md: "## Limits\n\n" +
				"| Limit | Value | Constant | Scope and behavior |\n" +
				"| --- | --- | --- | --- |\n" +
				"| Uncited limit | `10s` | `-` | No ADR rule named |\n",
			want: "cites no ADR rule",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			errs := verifyLimitsMarkdown(".", tt.md)
			if len(errs) == 0 {
				t.Fatalf("verifyLimitsMarkdown() returned no errors, want an error containing %q", tt.want)
			}
			var combined strings.Builder
			for _, err := range errs {
				combined.WriteString(err.Error())
				combined.WriteByte('\n')
			}
			if !strings.Contains(combined.String(), tt.want) {
				t.Errorf("verifyLimitsMarkdown() errors = %q, want substring %q", combined.String(), tt.want)
			}
		})
	}
}

func verifyLimitsMarkdown(baseDir, md string) []error {
	rows, err := parseLimitsTable(md)
	if err != nil {
		return []error{err}
	}
	if len(rows) == 0 {
		return []error{fmt.Errorf("## Limits table has no data rows")}
	}
	var errs []error
	for _, row := range rows {
		trimmedConst := strings.Trim(row.constant, "`")
		if trimmedConst == "-" || trimmedConst == "none" {
			if !adrRefPattern.MatchString(row.value) && !adrRefPattern.MatchString(row.behavior) {
				errs = append(errs, fmt.Errorf("row %q names no constant and cites no ADR rule", row.limit))
			}
			continue
		}
		m := constCellPattern.FindStringSubmatch(row.constant)
		if m == nil {
			errs = append(errs, fmt.Errorf("row %q has malformed Constant cell %q; expected `` `name` (`path.go`) `` or `-`", row.limit, row.constant))
			continue
		}
		constName, relPath := m[1], m[2]
		if strings.HasSuffix(relPath, "_test.go") {
			errs = append(errs, fmt.Errorf("row %q references %q; Constant must name a production Go file", row.limit, relPath))
			continue
		}
		wantVal, err := parseDocLimitValue(row.value)
		if err != nil {
			errs = append(errs, fmt.Errorf("row %q: %w", row.limit, err))
			continue
		}
		gotVal, err := readGoConstValue(filepath.Join(baseDir, filepath.FromSlash(relPath)), constName)
		if err != nil {
			errs = append(errs, fmt.Errorf("row %q: %w", row.limit, err))
			continue
		}
		if gotVal != wantVal {
			errs = append(errs, fmt.Errorf("row %q: %s in %s = %s, README table says %s", row.limit, constName, relPath, gotVal, wantVal))
		}
	}
	return errs
}

type limitRow struct {
	limit    string
	value    string
	constant string
	behavior string
}

func parseLimitsTable(md string) ([]limitRow, error) {
	lines := strings.Split(md, "\n")
	inLimits := false
	inTable := false
	headerSeen := false
	var rows []limitRow

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "## ") {
			if inLimits {
				break
			}
			if line == "## Limits" {
				inLimits = true
			}
			continue
		}
		if !inLimits {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			if inTable {
				break
			}
			continue
		}
		cells := splitTableRow(line)
		if len(cells) < 4 {
			return nil, fmt.Errorf("## Limits table row %q has %d columns, want 4", line, len(cells))
		}
		if !headerSeen {
			headerSeen = true
			continue
		}
		if !inTable {
			inTable = true
			continue
		}
		rows = append(rows, limitRow{
			limit:    cells[0],
			value:    cells[1],
			constant: cells[2],
			behavior: cells[3],
		})
	}
	if !inLimits {
		return nil, fmt.Errorf("missing ## Limits section in README.md")
	}
	return rows, nil
}

func splitTableRow(line string) []string {
	trimmed := strings.Trim(line, "|")
	parts := strings.Split(trimmed, "|")
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = strings.TrimSpace(p)
	}
	return out
}

func parseDocLimitValue(cell string) (limitValue, error) {
	s := strings.TrimSpace(strings.Trim(cell, "`"))
	fields := strings.Fields(s)
	if len(fields) == 1 {
		if n, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
			return limitValue{integer: n}, nil
		}
		if d, err := time.ParseDuration(fields[0]); err == nil {
			return limitValue{isDuration: true, duration: d}, nil
		}
		return limitValue{}, fmt.Errorf("cannot parse documented limit value %q", cell)
	}
	if len(fields) == 2 {
		n, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return limitValue{}, fmt.Errorf("cannot parse documented limit value %q", cell)
		}
		switch fields[1] {
		case "byte", "bytes", "characters", "levels":
			return limitValue{integer: n}, nil
		case "KiB":
			return limitValue{integer: n << 10}, nil
		case "MiB":
			return limitValue{integer: n << 20}, nil
		}
	}
	return limitValue{}, fmt.Errorf("unsupported documented limit value format %q", cell)
}

func readGoConstValue(path, name string) (limitValue, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return limitValue{}, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, ident := range vs.Names {
				if ident.Name != name {
					continue
				}
				if i >= len(vs.Values) {
					return limitValue{}, fmt.Errorf("constant %s in %s has no explicit expression", name, path)
				}
				return evalConstExpr(vs.Values[i])
			}
		}
	}
	return limitValue{}, fmt.Errorf("constant %s not found in %s", name, path)
}

func evalConstExpr(expr ast.Expr) (limitValue, error) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalConstExpr(e.X)
	case *ast.BasicLit:
		if e.Kind != token.INT {
			return limitValue{}, fmt.Errorf("unsupported literal kind %s", e.Kind)
		}
		n, err := strconv.ParseInt(e.Value, 0, 64)
		if err != nil {
			return limitValue{}, fmt.Errorf("parse int %q: %w", e.Value, err)
		}
		return limitValue{integer: n}, nil
	case *ast.SelectorExpr:
		pkg, ok := e.X.(*ast.Ident)
		if !ok || pkg.Name != "time" {
			return limitValue{}, fmt.Errorf("unsupported selector %v.%s", e.X, e.Sel.Name)
		}
		switch e.Sel.Name {
		case "Nanosecond":
			return limitValue{isDuration: true, duration: time.Nanosecond}, nil
		case "Microsecond":
			return limitValue{isDuration: true, duration: time.Microsecond}, nil
		case "Millisecond":
			return limitValue{isDuration: true, duration: time.Millisecond}, nil
		case "Second":
			return limitValue{isDuration: true, duration: time.Second}, nil
		case "Minute":
			return limitValue{isDuration: true, duration: time.Minute}, nil
		case "Hour":
			return limitValue{isDuration: true, duration: time.Hour}, nil
		default:
			return limitValue{}, fmt.Errorf("unsupported time constant time.%s", e.Sel.Name)
		}
	case *ast.BinaryExpr:
		left, err := evalConstExpr(e.X)
		if err != nil {
			return limitValue{}, err
		}
		right, err := evalConstExpr(e.Y)
		if err != nil {
			return limitValue{}, err
		}
		switch e.Op {
		case token.MUL:
			switch {
			case !left.isDuration && right.isDuration:
				return limitValue{isDuration: true, duration: time.Duration(left.integer) * right.duration}, nil
			case left.isDuration && !right.isDuration:
				return limitValue{isDuration: true, duration: left.duration * time.Duration(right.integer)}, nil
			case !left.isDuration && !right.isDuration:
				return limitValue{integer: left.integer * right.integer}, nil
			}
		case token.SHL:
			if !left.isDuration && !right.isDuration {
				return limitValue{integer: left.integer << right.integer}, nil
			}
		case token.ADD:
			if left.isDuration && right.isDuration {
				return limitValue{isDuration: true, duration: left.duration + right.duration}, nil
			}
			if !left.isDuration && !right.isDuration {
				return limitValue{integer: left.integer + right.integer}, nil
			}
		}
		return limitValue{}, fmt.Errorf("unsupported binary expression %s %s %s", left, e.Op, right)
	default:
		return limitValue{}, fmt.Errorf("unsupported constant expression %T", expr)
	}
}
