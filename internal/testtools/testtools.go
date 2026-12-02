// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package testtools lets tests that compare with external tools skip if
// they're missing, unless RequireEnv is set (as in CI), so that they fail
// instead of passing without having checked anything.
package testtools

import (
	"os"
	"os/exec"
	"testing"
)

// RequireEnv is the environment variable that, set to anything but empty,
// makes missing tools fail the tests instead of skipping them.
const RequireEnv = "FATFS_REQUIRE_TOOLS"

func required() bool { return os.Getenv(RequireEnv) != "" }

// missing skips the test, or fails it if tools are required.
func missing(t testing.TB, what string) {
	t.Helper()
	if required() {
		t.Fatalf("%s not found, but %s is set", what, RequireEnv)
	}
	t.Skipf("%s not found", what)
}

// Need skips the test unless the commands are installed, or fails it if
// tools are required.
func Need(t testing.TB, commands ...string) {
	t.Helper()
	for _, c := range commands {
		if _, err := exec.LookPath(c); err != nil {
			missing(t, c)
		}
	}
}

// NeedFile skips the test unless the files exist (as of tools that aren't
// commands), or fails it if tools are required.
func NeedFile(t testing.TB, files ...string) {
	t.Helper()
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			missing(t, f)
		}
	}
}

// Have returns whether the command is installed, for checks that are left
// out without it, but fails the test if tools are required.
func Have(t testing.TB, command string) bool {
	t.Helper()
	if _, err := exec.LookPath(command); err != nil {
		if required() {
			t.Fatalf("%s not found, but %s is set", command, RequireEnv)
		}
		return false
	}
	return true
}
