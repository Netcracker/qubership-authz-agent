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

package pgtest

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// installFakeDocker installs a shell script named docker into a temporary
// directory prepended to PATH, returning the path of the log file where each
// invocation appends its arguments on one line.
func installFakeDocker(t *testing.T, scriptBody string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "docker.log")
	dockerPath := filepath.Join(dir, "docker")
	script := "#!/bin/sh\n" +
		`printf '%s\n' "$*" >> "` + logPath + `"` + "\n" +
		scriptBody + "\n"
	if err := os.WriteFile(dockerPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func readDockerLog(t *testing.T, logPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read docker log: %v", err)
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func TestStart_PassesEphemeralPostgresFlags(t *testing.T) {
	logPath := installFakeDocker(t, `
case "$1" in
  run) echo "fake-cid-run"; exit 0 ;;
  port) exit 1 ;;
esac
`)

	id, _, err := start()
	if err == nil {
		t.Fatal("start() error = nil, want docker port error")
	}
	if id != "fake-cid-run" {
		t.Errorf("start() id = %q, want %q", id, "fake-cid-run")
	}
	lines := readDockerLog(t, logPath)
	if len(lines) < 1 {
		t.Fatalf("docker log = %v, want docker run invocation", lines)
	}
	runLine := lines[0]
	for _, want := range []string{
		"-c log_statement=all",
		"-c fsync=off",
		"-c synchronous_commit=off",
		"-c full_page_writes=off",
	} {
		if !strings.Contains(runLine, want) {
			t.Errorf("docker run args = %q, missing %q", runLine, want)
		}
	}
}

func TestRemoveOrphans_RemovesDeadPIDWithVolumesAndKeepsLive(t *testing.T) {
	// Spawn and wait for a trivial subprocess to obtain a guaranteed dead PID.
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	deadPID := cmd.Process.Pid
	if err := syscall.Kill(deadPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected dead PID %d to report ESRCH, got %v", deadPID, err)
	}
	livePID := os.Getpid()

	logPath := installFakeDocker(t, `
case "$1" in
  ps)
    printf 'dead-cid %s\n' "`+strconv.Itoa(deadPID)+`"
    printf 'live-cid %s\n' "`+strconv.Itoa(livePID)+`"
    exit 0
    ;;
  rm) exit 0 ;;
esac
`)

	removeOrphans()

	lines := readDockerLog(t, logPath)
	if !slices.Contains(lines, "rm -fv dead-cid") {
		t.Errorf("docker log = %v, want %q", lines, "rm -fv dead-cid")
	}
	for _, line := range lines {
		if strings.Contains(line, "live-cid") {
			t.Errorf("removeOrphans removed live container: %q", line)
		}
	}
}

func TestRunMain_RemovesContainerWithVolumesOnNormalExitAndStartupFailure(t *testing.T) {
	t.Run("normal exit removes container and preserves exit code", func(t *testing.T) {
		logPath := installFakeDocker(t, `
case "$1" in
  ps) exit 0 ;;
  rm) exit 0 ;;
esac
`)
		prevURL := adminURL
		t.Cleanup(func() { adminURL = prevURL })

		var ranTests bool
		code := runMain(
			func() int {
				ranTests = true
				if got := readDockerLog(t, logPath); slices.Contains(got, "rm -fv cid-normal") {
					t.Errorf("container removed before tests finished: %v", got)
				}
				return 7
			},
			func() (string, string, error) {
				got := readDockerLog(t, logPath)
				if len(got) == 0 || !strings.HasPrefix(got[0], "ps ") {
					t.Errorf("removeOrphans did not run before startFn: docker log = %v", got)
				}
				return "cid-normal", "postgres://postgres:test@127.0.0.1:5432/postgres?sslmode=disable", nil
			},
		)
		if !ranTests {
			t.Fatal("runTests was not called")
		}
		if code != 7 {
			t.Errorf("runMain exit code = %d, want 7", code)
		}
		lines := readDockerLog(t, logPath)
		if !slices.Contains(lines, "rm -fv cid-normal") {
			t.Errorf("docker log = %v, want %q", lines, "rm -fv cid-normal")
		}
	})

	t.Run("startup failure with container id removes container and returns 1", func(t *testing.T) {
		logPath := installFakeDocker(t, `
case "$1" in
  ps) exit 0 ;;
  run) echo "cid-fail"; exit 0 ;;
  port) exit 1 ;;
  rm) exit 0 ;;
esac
`)
		code := runMain(
			func() int {
				t.Error("runTests must not run on startup failure")
				return 0
			},
			start,
		)
		if code != 1 {
			t.Errorf("runMain exit code = %d, want 1", code)
		}
		lines := readDockerLog(t, logPath)
		if !slices.Contains(lines, "rm -fv cid-fail") {
			t.Errorf("docker log = %v, want %q", lines, "rm -fv cid-fail")
		}
	})

	t.Run("startup failure without container id skips docker rm and returns 1", func(t *testing.T) {
		logPath := installFakeDocker(t, `
case "$1" in
  ps) exit 0 ;;
  run) exit 1 ;;
esac
`)
		code := runMain(
			func() int {
				t.Error("runTests must not run on startup failure")
				return 0
			},
			start,
		)
		if code != 1 {
			t.Errorf("runMain exit code = %d, want 1", code)
		}
		for _, line := range readDockerLog(t, logPath) {
			if strings.HasPrefix(line, "rm ") {
				t.Errorf("unexpected docker rm with empty id: %q", line)
			}
		}
	})
}

func TestMain_SubprocessExits1AndRemovesContainerOnStartupFailure(t *testing.T) {
	if os.Getenv("PGTEST_MAIN_HELPER") == "1" {
		Main(&testing.M{})
		return
	}
	logPath := installFakeDocker(t, `
case "$1" in
  ps) exit 0 ;;
  run) echo "cid-subproc"; exit 0 ;;
  port) exit 1 ;;
  rm) exit 0 ;;
esac
`)
	cmd := exec.Command(os.Args[0], "-test.run=^TestMain_SubprocessExits1AndRemovesContainerOnStartupFailure$")
	cmd.Env = append(os.Environ(), "PGTEST_MAIN_HELPER=1")
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Main subprocess err = %v, want exit code 1", err)
	}
	lines := readDockerLog(t, logPath)
	if !slices.Contains(lines, "rm -fv cid-subproc") {
		t.Errorf("docker log = %v, want %q", lines, "rm -fv cid-subproc")
	}
}
