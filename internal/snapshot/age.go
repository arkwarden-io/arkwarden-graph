// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package snapshot

import (
	"fmt"
	"time"
)

// AgeProblem says what is wrong with the age of a snapshot made at createdAt
// (the manifest's created_at), or "" if it is no older than limit. A limit of zero
// asks for no check. A signature proves who made a snapshot, not when: a
// genuine one from before an exposure was fixed verifies just the same, so
// recency is a separate check against the clock.
func AgeProblem(createdAt string, limit time.Duration, now time.Time) string {
	if limit <= 0 {
		return ""
	}
	t, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return fmt.Sprintf("created_at %q is not RFC 3339, so its age cannot be checked", createdAt)
	}
	if age := now.Sub(t); age > limit {
		return fmt.Sprintf("the snapshot was made at %s, %s ago, which is older than the --max-age of %s", createdAt, age.Round(time.Second), limit)
	}
	return ""
}
