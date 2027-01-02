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

// Package suitecheck makes a testify suite binary fail a run in which no test
// of the suite ran without skipping. A Go test binary exits 0 when its
// -test.run pattern selects no test, and when every test it selects skips; a
// suite binary that uses this package exits 1 instead, with a hint that names
// the pattern.
//
// The suite embeds [Suite] in place of suite.Suite, and the TestMain of its
// package calls [Main]. TestMain belongs in the file that only the suite's own
// build includes, such as one behind a build tag, because a run of the
// package's other tests alone checks no test of the suite and fails too.
package suitecheck

import (
	"flag"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/suite"
)

// troubleshooting is the page section that says where each stand sets the
// -test.run pattern of a suite and what to do about a test that skips.
const troubleshooting = "https://github.com/Netcracker/qubership-authz-agent/blob/main/docs/local-integration-tests.md#8-troubleshooting"

// Names are the words of a suite that the hint of [Main] uses.
type Names struct {
	// Suite is the test function that runs the suite, such as TestRuntimeSuite.
	Suite string
	// Unit is what the suite calls a test that [Suite] records, a subtest or
	// a method without subtests, such as step or case.
	Unit string
}

// checks is the count every [Suite] of the binary records and [Main] reads.
var checks count

// count counts the tests of a suite that ran without skipping and the ones
// that skipped.
type count struct {
	ran     int
	skipped int
	// firstSkipped is the full name of the first test that skipped.
	firstSkipped string
}

func (c *count) record(t *testing.T) {
	if t.Skipped() {
		c.skipped++
		if c.firstSkipped == "" {
			c.firstSkipped = t.Name()
		}
		return
	}
	c.ran++
}

// Suite is embedded in a testify suite in place of suite.Suite and records
// each test of the suite that called no Run of its own: a subtest, or a method
// without subtests. A method that runs subtests is not recorded itself, and
// neither is a subtest that -test.run filters out, since it never runs.
//
// A suite that defines AfterTest of its own has to call the embedded Suite's,
// which it otherwise hides from testify. The suite runs its tests one at a
// time, which the unguarded state relies on.
type Suite struct {
	suite.Suite
	// runCaller is the test that called Run last, set back to a Run's caller
	// when that Run's subtest ends; a test that ends while runCaller is another
	// test called no Run of its own.
	runCaller *testing.T
}

// Run runs subtest as a subtest named name, as [suite.Suite.Run] does, and
// records it when subtest calls no Run of its own.
func (s *Suite) Run(name string, subtest func()) bool {
	parent := s.T()
	s.runCaller = parent
	return s.Suite.Run(name, func() {
		// Deferred, so that a subtest that skips or fails, which ends its
		// goroutine, is recorded too.
		defer func() {
			if s.runCaller != s.T() {
				checks.record(s.T())
			}
			// parent called this Run, so it is not recorded itself.
			s.runCaller = parent
		}()
		subtest()
	})
}

// AfterTest implements [suite.AfterTest] and records the method when it called
// no Run. Testify calls it after every method, including one that skipped or
// failed in SetupTest before the method ran.
func (s *Suite) AfterTest(_, _ string) {
	if s.runCaller != s.T() {
		checks.record(s.T())
	}
}

// Main runs the tests of m and exits with their exit code. Where the tests
// passed and no test of a [Suite] ran without skipping, it prints to standard
// error a hint in the words of names and exits 1. A run with -test.list, which
// lists the tests and runs none, exits with the code of m.Run.
func Main(m *testing.M, names Names) {
	// checks is read only after m.Run has recorded into it.
	code := m.Run()
	if flag.Lookup("test.list").Value.(flag.Getter).Get() != "" {
		os.Exit(code)
	}
	code, hint := verdict(code, checks, names,
		flag.Lookup("test.run").Value.String(), flag.Lookup("test.skip").Value.String())
	_, _ = os.Stderr.WriteString(hint)
	os.Exit(code)
}

// verdict returns the exit code of the binary and the hint to print before it
// exits. code is the exit code of m.Run, and run and skip are the values of
// -test.run and -test.skip. Where code is 0 and c holds no test that ran
// without skipping, exit is 1 and hint names the pattern, the number of tests
// that skipped and the first of them, and the page that says what to do. Otherwise exit is code and hint
// is empty.
func verdict(code int, c count, n Names, run, skip string) (exit int, hint string) {
	if code != 0 || c.ran > 0 {
		return code, ""
	}
	selection := fmt.Sprintf(`-test.run "%s"`, run)
	if skip != "" {
		selection += fmt.Sprintf(` with -test.skip "%s"`, skip)
	}
	hint = fmt.Sprintf("%s checked nothing: %s selected no %s that ran without skipping", n.Suite, selection, n.Unit)
	if c.skipped > 0 {
		hint += fmt.Sprintf(" (%d skipped, the first being %s)", c.skipped, c.firstSkipped)
	}
	return 1, hint + ".\nHow to fix it: " + troubleshooting + "\n"
}
