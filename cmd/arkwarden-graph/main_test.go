// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestRunPrintsTheVersion(t *testing.T) {
	for _, args := range [][]string{nil, {"version"}, {"--version"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%q) = %d, want 0 (stderr: %s)", args, code, stderr.String())
		}
		if got := stdout.String(); !strings.HasPrefix(got, "arkwarden-graph ") || !strings.HasSuffix(got, "\n") {
			t.Errorf("run(%q) printed %q, want \"arkwarden-graph <version>\"", args, got)
		}
	}
}

func TestRunRejectsAnUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"frobnicate"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run(frobnicate) = %d, want 2", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "unknown command") {
		t.Errorf("stdout %q, stderr %q: want an error on stderr only", stdout.String(), stderr.String())
	}
}

// Every flag a command takes is in the usage text, so `help` is enough to find
// how to chain snapshots, fix a build time or bound a hung store.
func TestUsageNamesEveryFlag(t *testing.T) {
	flagLine := regexp.MustCompile(`(?m)^  -(\S+)`)
	for _, cmd := range [][]string{
		{"snapshot", "build"}, {"snapshot", "verify"}, {"snapshot", "sign"}, {"query"}, {"verify"},
		{"diff"}, {"serve-mcp"}, {"export", "graph"},
	} {
		_, _, errs := exec(t, append(slices.Clone(cmd), "-h")...)
		names := flagLine.FindAllStringSubmatch(errs, -1)
		if len(names) == 0 {
			t.Errorf("%v: no flags found in %q", cmd, errs)
		}
		for _, m := range names {
			if !strings.Contains(usage, "-"+m[1]) {
				t.Errorf("%s: the usage does not name the flag -%s", strings.Join(cmd, " "), m[1])
			}
		}
	}
}
