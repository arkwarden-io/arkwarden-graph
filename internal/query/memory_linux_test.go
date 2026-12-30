// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noduckdb && !race

package query

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Strings built by nested replace are outside the engine's memory limit. The
// query fails with an error, well before the gigabytes it would take. It runs
// in a process of its own, so that its peak size can be read.
func TestStringGrowthIsBounded(t *testing.T) {
	if os.Getenv("ARKWARDEN_GRAPH_GROWTH") == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStringGrowthIsBounded$", "-test.v")
		cmd.Env = append(os.Environ(), "ARKWARDEN_GRAPH_GROWTH=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	s := open(t, estate, ModeROAttach)
	expr := "'aaaaaaaaaaaaaaaa'"
	for range 7 {
		expr = "replace(" + expr + ",'a','aaaaaaaaaaaaaaaa')"
	}
	_, err := s.Query(context.Background(), "SELECT length("+expr+")", Caps{Timeout: time.Minute})
	if err == nil || !strings.Contains(err.Error(), "Out of Memory") {
		t.Fatalf("got %v, want an out of memory error", err)
	}
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	if peak := ru.Maxrss / 1024; peak > 1800 {
		t.Errorf("peak %d MB", peak)
	}
	// The limit is off again and the session still works.
	query(t, s, "SELECT count(*) FROM nodes", Caps{})
}
