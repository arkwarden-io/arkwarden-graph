// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package snapshot

import (
	"strings"
	"testing"
	"time"
)

func TestAgeProblem(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name, created string
		max           time.Duration
		want          string // a part of the problem, "" for none
	}{
		{"no limit", "2020-01-01T00:00:00Z", 0, ""},
		{"inside the limit", "2026-12-10T00:00:00Z", 24 * time.Hour, ""},
		{"exactly the limit", "2026-12-09T12:00:00Z", 24 * time.Hour, ""},
		{"older than the limit", "2026-12-09T11:59:59Z", 24 * time.Hour, "older than the --max-age of 24h0m0s"},
		{"not a time", "yesterday", time.Hour, "not RFC 3339"},
	}
	for _, c := range cases {
		got := AgeProblem(c.created, c.max, now)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
