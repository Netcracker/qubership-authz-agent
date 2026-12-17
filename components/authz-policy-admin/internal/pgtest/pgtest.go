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

// Package pgtest runs a PostgreSQL container for the tests of a package and
// gives each test an empty database in it. Only tests import it.
package pgtest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Image is the PostgreSQL image the tests run.
const Image = "postgres:16-alpine"

const containerLabel = "authz-policy-admin-test-pid"

var (
	adminURL  string
	databases atomic.Int64
)

// Main starts the container, runs the tests of m, removes the container and
// its anonymous volumes, and exits with the tests' code. It first removes the
// containers of test processes that no longer run, such as one a timeout
// killed. Without Docker it exits 1 with a message that names what is missing.
func Main(m *testing.M) {
	os.Exit(runMain(m.Run, start))
}

func runMain(runTests func() int, startFn func() (string, string, error)) int {
	removeOrphans()
	id, url, err := startFn()
	if err != nil {
		fmt.Fprintf(os.Stderr, "these tests need Docker and the image %s: %v\n", Image, err)
		if id != "" {
			removeContainer(id)
		}
		return 1
	}
	adminURL = url
	code := runTests()
	removeContainer(id)
	return code
}

func removeContainer(id string) {
	_ = exec.Command("docker", "rm", "-fv", id).Run()
}

func removeOrphans() {
	out, err := exec.Command("docker", "ps", "-a", "--filter", "label="+containerLabel,
		"--format", `{{.ID}} {{.Label "`+containerLabel+`"}}`).Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		id, pid, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(pid); err == nil && syscall.Kill(n, 0) == syscall.ESRCH {
			removeContainer(id)
		}
	}
}

func start() (id, url string, err error) {
	out, err := exec.Command("docker", "run", "-d", "--label", containerLabel+"="+strconv.Itoa(os.Getpid()),
		"-e", "POSTGRES_PASSWORD=test", "-p", "127.0.0.1::5432", Image,
		"-c", "log_statement=all",
		"-c", "fsync=off",
		"-c", "synchronous_commit=off",
		"-c", "full_page_writes=off").Output()
	if err != nil {
		return "", "", fmt.Errorf("docker run: %w", err)
	}
	id = strings.TrimSpace(string(out))
	out, err = exec.Command("docker", "port", id, "5432/tcp").Output()
	if err != nil {
		return id, "", fmt.Errorf("docker port: %w", err)
	}
	addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	url = "postgres://postgres:test@" + addr + "/postgres?sslmode=disable"
	deadline := time.Now().Add(60 * time.Second)
	for {
		conn, err := pgx.Connect(context.Background(), url)
		if err == nil {
			_, err = conn.Exec(context.Background(), "SELECT 1")
			_ = conn.Close(context.Background())
			if err == nil {
				return id, url, nil
			}
		}
		if time.Now().After(deadline) {
			return id, "", fmt.Errorf("postgres did not accept connections within 60s: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Database creates an empty database and returns its connection
// configuration, with application_name naming the database.
func Database(t *testing.T) *pgx.ConnConfig {
	t.Helper()
	name := "t" + strconv.FormatInt(databases.Add(1), 10)
	if _, err := Admin(t).Exec(context.Background(), "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}
	config, err := pgx.ParseConfig(strings.Replace(adminURL, "/postgres?", "/"+name+"?", 1))
	if err != nil {
		t.Fatalf("parse the address of database %s: %v", name, err)
	}
	config.RuntimeParams["application_name"] = "test-" + name
	return config
}

// Admin returns a connection to the postgres database of the container as its
// superuser, closed when t ends.
func Admin(t *testing.T) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), adminURL)
	if err != nil {
		t.Fatalf("connect to the admin database: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// Connect returns a connection to the database of config, closed when t
// ends.
func Connect(t *testing.T, config *pgx.ConnConfig) *pgx.Conn {
	t.Helper()
	conn, err := pgx.ConnectConfig(context.Background(), config)
	if err != nil {
		t.Fatalf("connect to database %s: %v", config.Database, err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}
