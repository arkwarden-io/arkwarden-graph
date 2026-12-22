// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package query

import (
	"strings"
	"testing"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// An answer's limits are compared as the JSON the answer carries them in, so a list that is empty,
// nil or missing is one thing, and an answer written before the check still verifies.
func TestLimitsDifferences(t *testing.T) {
	covered := func(accounts ...string) *snapshot.AnswerCovered {
		return &snapshot.AnswerCovered{Clouds: []string{"aws"}, Accounts: accounts, TypesRead: 4}
	}
	base := snapshot.AnswerLimits{OldestSource: "2026-11-25T09:05:00Z", Status: "ok", Covered: covered("1"), Note: "n"}

	same := base
	same.UncoveredTypes = []string{}
	same.Failed = []snapshot.FailedSource{}
	if d := limitsDifferences(base, same); len(d) != 0 {
		t.Errorf("empty and missing lists differ: %v", d)
	}

	for _, c := range []struct {
		name string
		edit func(*snapshot.AnswerLimits)
		want string
	}{
		{"oldest source", func(l *snapshot.AnswerLimits) { l.OldestSource = "2026-12-01T00:00:00Z" }, "limits.oldest_source"},
		{"failed sources", func(l *snapshot.AnswerLimits) { l.FailedSources = 2 }, "limits.failed_sources"},
		{"status", func(l *snapshot.AnswerLimits) { l.Status = "partial" }, "limits.status"},
		{"failed list", func(l *snapshot.AnswerLimits) {
			l.Failed = []snapshot.FailedSource{{SourceID: "s", Status: "failed", Reason: "r"}}
		}, "limits.failed "},
		{"covered", func(l *snapshot.AnswerLimits) { l.Covered = covered("1", "2") }, "limits.covered"},
		{"covered removed", func(l *snapshot.AnswerLimits) { l.Covered = nil }, "limits.covered"},
		{"note", func(l *snapshot.AnswerLimits) { l.Note = "" }, "limits.note"},
	} {
		edited := base
		c.edit(&edited)
		d := limitsDifferences(edited, base)
		if len(d) != 1 || !strings.HasPrefix(d[0], c.want) {
			t.Errorf("%s: got %v, want one difference starting %q", c.name, d, c.want)
		}
	}
}
