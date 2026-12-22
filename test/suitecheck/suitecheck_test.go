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

package suitecheck

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/suite"
)

// TestMain applies Main only in the processes the TestMain_ tests start, since
// a run of this package's own tests checks no test of fixtureSuite.
func TestMain(m *testing.M) {
	if os.Getenv(fixtureEnv) != "true" {
		os.Exit(m.Run())
	}
	Main(m, Names{Suite: "TestCheckedSuiteFixture", Unit: "step"})
}

// fixtureEnv names the variable that makes TestCheckedSuiteFixture run its
// suite.
const fixtureEnv = "SUITE_CHECKS_FIXTURE"

type fixtureSuite struct {
	Suite
}

// SetupSuite calls Run before any method, as a suite may do to prepare a
// shared state, and the patterns of the TestMain_ tests filter the subtest
// out. The first method then still has to be recorded, which the row "a method
// without steps passes" checks.
func (s *fixtureSuite) SetupSuite() {
	s.Run("setup", func() {})
}

// SetupTest skips TestSkipsInSetupTest before testify calls the method.
func (s *fixtureSuite) SetupTest() {
	if strings.HasSuffix(s.T().Name(), "/TestSkipsInSetupTest") {
		s.T().Skip("fixture setup")
	}
}

func (s *fixtureSuite) TestOneStepRuns() {
	s.Run("runs", func() {})
}

func (s *fixtureSuite) TestOneStepSkips() {
	s.Run("skips", func() { s.T().Skip("fixture step") })
}

func (s *fixtureSuite) TestNoSteps() {}

func (s *fixtureSuite) TestSkipsWithoutSteps() {
	s.T().Skip("fixture method")
}

func (s *fixtureSuite) TestSkipsInSetupTest() {}

func (s *fixtureSuite) TestNestedSteps() {
	s.Run("outer", func() {
		s.Run("inner", func() {})
	})
}

func (s *fixtureSuite) TestFailsOutsideSteps() {
	s.Run("runs", func() {})
	s.T().Fatal("fixture method")
}

// TestCheckedSuiteFixture runs fixtureSuite in the processes that the
// TestMain_ tests start.
func TestCheckedSuiteFixture(t *testing.T) {
	if os.Getenv(fixtureEnv) != "true" {
		t.Skip(fixtureEnv + " is not true; the TestMain_ tests set it for the processes they start")
	}
	suite.Run(t, new(fixtureSuite))
}

// runFixture runs this test binary with args and SUITE_CHECKS_FIXTURE=true,
// and returns its exit code and standard error.
func runFixture(t *testing.T, args []string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), fixtureEnv+"=true")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stderr.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stderr.String()
	default:
		t.Fatalf("run %s %q: %v", os.Args[0], args, err)
		return 0, ""
	}
}

// Every hint starts with hintStart and ends with hintTail.
const (
	hintStart = "TestCheckedSuiteFixture checked nothing:"
	hintTail  = "How to fix it: https://github.com/Netcracker/qubership-authz-agent/blob/main/docs/local-integration-tests.md#8-troubleshooting\n"
)

func TestMain_PrintsNoHint(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{
			name: "a step that runs passes",
			args: []string{"-test.run", "^TestCheckedSuiteFixture$/^TestOneStepRuns$"},
			want: 0,
		},
		{
			name: "a method without steps passes",
			args: []string{"-test.run", "^TestCheckedSuiteFixture$/^TestNoSteps$"},
			want: 0,
		},
		{
			name: "a nested step passes",
			args: []string{"-test.run", "^TestCheckedSuiteFixture$/^TestNestedSteps$"},
			want: 0,
		},
		{
			name: "a step that runs beside one that skips passes",
			args: []string{"-test.run", "^TestCheckedSuiteFixture$/^(TestOneStepRuns|TestOneStepSkips)$"},
			want: 0,
		},
		{
			name: "a listing passes",
			args: []string{"-test.list", "."},
			want: 0,
		},
		{
			name: "a failed method whose steps the pattern filters out keeps its failure",
			args: []string{"-test.run", "^TestCheckedSuiteFixture$/^TestFailsOutsideSteps$/^typo$"},
			want: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, stderr := runFixture(t, tc.args)

			if got != tc.want {
				t.Errorf("exit code of %q = %d, want %d; stderr:\n%s", tc.args, got, tc.want, stderr)
			}
			if strings.Contains(stderr, hintStart) {
				t.Errorf("stderr of %q =\n%s\nwant no %q in it", tc.args, stderr, hintStart)
			}
		})
	}
}

func TestMain_FailsWithAHint(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		// wantLine is the line of the hint that names the pattern.
		wantLine string
	}{
		{
			name:     "a pattern that selects no test",
			args:     []string{"-test.run", "^TestCheckedSuiteFixtur$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixtur$" selected no step that ran without skipping.`,
		},
		{
			name:     "a method whose steps the pattern filters out",
			args:     []string{"-test.run", "^TestCheckedSuiteFixture$/^TestOneStepRuns$/^typo$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixture$/^TestOneStepRuns$/^typo$" selected no step that ran without skipping.`,
		},
		{
			name:     "a step whose nested steps the pattern filters out",
			args:     []string{"-test.run", "^TestCheckedSuiteFixture$/^TestNestedSteps$/^outer$/^typo$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixture$/^TestNestedSteps$/^outer$/^typo$" selected no step that ran without skipping.`,
		},
		{
			name: "a step that -test.skip filters out",
			args: []string{"-test.run", "^TestCheckedSuiteFixture$/^TestOneStepRuns$",
				"-test.skip", "^TestCheckedSuiteFixture$/^TestOneStepRuns$/^runs$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixture$/^TestOneStepRuns$" with -test.skip "^TestCheckedSuiteFixture$/^TestOneStepRuns$/^runs$" selected no step that ran without skipping.`,
		},
		{
			name:     "a step that skips",
			args:     []string{"-test.run", "^TestCheckedSuiteFixture$/^TestOneStepSkips$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixture$/^TestOneStepSkips$" selected no step that ran without skipping (1 skipped, the first being TestCheckedSuiteFixture/TestOneStepSkips/skips).`,
		},
		{
			name:     "a step and a method without steps that skip",
			args:     []string{"-test.run", "^TestCheckedSuiteFixture$/^(TestOneStepSkips|TestSkipsWithoutSteps)$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixture$/^(TestOneStepSkips|TestSkipsWithoutSteps)$" selected no step that ran without skipping (2 skipped, the first being TestCheckedSuiteFixture/TestOneStepSkips/skips).`,
		},
		{
			name:     "a method whose steps the pattern filters out beside a method without steps that skips",
			args:     []string{"-test.run", "^TestCheckedSuiteFixture$/^(TestOneStepRuns|TestSkipsWithoutSteps)$/^typo$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixture$/^(TestOneStepRuns|TestSkipsWithoutSteps)$/^typo$" selected no step that ran without skipping (1 skipped, the first being TestCheckedSuiteFixture/TestSkipsWithoutSteps).`,
		},
		{
			name:     "a pattern that selects only tests outside the suite",
			args:     []string{"-test.run", "^TestVerdict_UsesTheNamesOfTheSuite$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestVerdict_UsesTheNamesOfTheSuite$" selected no step that ran without skipping.`,
		},
		{
			// Testify runs the methods in name order, so TestOneStepRuns
			// comes first.
			name:     "a method that skips in SetupTest after a method whose steps the pattern filters out",
			args:     []string{"-test.run", "^TestCheckedSuiteFixture$/^(TestOneStepRuns|TestSkipsInSetupTest)$/^typo$"},
			wantLine: `TestCheckedSuiteFixture checked nothing: -test.run "^TestCheckedSuiteFixture$/^(TestOneStepRuns|TestSkipsInSetupTest)$/^typo$" selected no step that ran without skipping (1 skipped, the first being TestCheckedSuiteFixture/TestSkipsInSetupTest).`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, stderr := runFixture(t, tc.args)

			if got != 1 {
				t.Errorf("exit code of %q = %d, want 1; stderr:\n%s", tc.args, got, stderr)
			}
			if !strings.Contains(stderr, tc.wantLine+"\n") {
				t.Errorf("stderr of %q =\n%s\nwant it to contain\n%s", tc.args, stderr, tc.wantLine)
			}
			if !strings.HasSuffix(stderr, hintTail) {
				t.Errorf("stderr of %q =\n%s\nwant it to end with\n%s", tc.args, stderr, hintTail)
			}
		})
	}
}

func TestVerdict_UsesTheNamesOfTheSuite(t *testing.T) {
	names := Names{Suite: "TestParitySuite", Unit: "case"}
	for _, tc := range []struct {
		name   string
		checks count
		want   string
	}{
		{
			name:   "no case selected",
			checks: count{},
			want: `TestParitySuite checked nothing: -test.run "^TestParitySuite$/^typo$" selected no case that ran without skipping.` + "\n" +
				"How to fix it: https://github.com/Netcracker/qubership-authz-agent/blob/main/docs/local-integration-tests.md#8-troubleshooting\n",
		},
		{
			name:   "every case selected skipped",
			checks: count{skipped: 2, firstSkipped: "TestParitySuite/TestRow02/a"},
			want: `TestParitySuite checked nothing: -test.run "^TestParitySuite$/^typo$" selected no case that ran without skipping (2 skipped, the first being TestParitySuite/TestRow02/a).` + "\n" +
				"How to fix it: https://github.com/Netcracker/qubership-authz-agent/blob/main/docs/local-integration-tests.md#8-troubleshooting\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exit, hint := verdict(0, tc.checks, names, "^TestParitySuite$/^typo$", "")

			if exit != 1 || hint != tc.want {
				t.Errorf("verdict(0, %+v, %+v, ...) = %d,\n%s\nwant 1,\n%s", tc.checks, names, exit, hint, tc.want)
			}
		})
	}
}
