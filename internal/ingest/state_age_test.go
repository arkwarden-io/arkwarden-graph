// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// lastWritten is when the stores below say the states were last written:
// long before opts.CollectedAt.
var lastWritten = time.Date(2026, 3, 2, 8, 15, 0, 0, time.FixedZone("CET", 3600))

// A state's source has the time its store says the state was last written,
// so that oldest_source dates the state and not the build. A state whose
// store gives no time keeps the time it was read, and limits counts it.
func TestStateSourceHasTheTimeItWasLastWritten(t *testing.T) {
	reads := fixtureReads(t)
	for i := range reads {
		if reads[i].Location != netRoot {
			reads[i].Docs[0].ModifiedAt = lastWritten.Add(time.Duration(i) * time.Hour)
		}
	}
	res := build(t, reads)
	times := map[string]string{}
	for _, s := range res.Tables.Sources {
		times[s.Location] = s.CollectedAt
	}
	if got, want := times[appRoot], "2026-03-02T08:15:00Z"; got != want {
		t.Errorf("a state with a time: %s, want %s", got, want)
	}
	if got, want := times[netRoot], "2026-11-25T12:00:00Z"; got != want {
		t.Errorf("a state without a time: %s, want the read time %s", got, want)
	}
	if !strings.Contains(res.Limits, stateAgeWritten) || !strings.Contains(res.Limits, fmt.Sprintf(stateAgeSomeUnknown, 1, 5)) ||
		strings.Contains(res.Limits, stateAgeUnknown) {
		t.Errorf("limits: %s", res.Limits)
	}
	s, err := snapshot.Build(res.Tables, snapshot.BuildOptions{CreatedAt: opts.CollectedAt, Limits: res.Limits})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s.Manifest.SourcesSummary.OldestCollectedAt, "2026-03-02T08:15:00Z"; got != want {
		t.Errorf("oldest source %s, want %s", got, want)
	}

	// Every state with a time: limits says what the time is, and no more.
	for i := range reads {
		reads[i].Docs[0].ModifiedAt = lastWritten
	}
	res = build(t, reads)
	if !strings.Contains(res.Limits, stateAgeWritten) || strings.Contains(res.Limits, "have no such time") || strings.Contains(res.Limits, stateAgeUnknown) {
		t.Errorf("limits with every state dated: %s", res.Limits)
	}
}

// A state file read from disk is dated by the reading, not by its modification
// time (a checkout or a copy resets that, so an old state would look fresh),
// and limits says the age is not known. Nothing of the state's values comes
// with it.
func TestLocalStateIsDatedByTheReadingAndHasNoValues(t *testing.T) {
	const planted = "planted-secret-7f3a9c"
	state := `{"version": 4, "serial": 3, "lineage": "l-1", "resources": [{"mode": "managed", "type": "aws_db_instance", "name": "db",
		"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
		"instances": [{"attributes": {"id": "db-1", "password": "` + planted + `", "endpoint": "` + planted + `.example"}}]}],
		"outputs": {"pw": {"value": "` + planted + `", "sensitive": true}}}`
	path := filepath.Join(t.TempDir(), "db.tfstate")
	if err := os.WriteFile(path, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, lastWritten, lastWritten); err != nil {
		t.Fatal(err)
	}
	reads := ReadAll(t.Context(), []string{path}, Stores())
	if reads[0].Err != nil {
		t.Fatal(reads[0].Err)
	}
	res := build(t, reads)
	const readAt = "2026-11-25T12:00:00Z"
	if len(res.Tables.Sources) != 1 || res.Tables.Sources[0].CollectedAt != readAt {
		t.Errorf("sources: %+v, want the read time %s", res.Tables.Sources, readAt)
	}
	if !strings.Contains(res.Limits, stateAgeUnknown) || strings.Contains(res.Limits, stateAgeWritten) {
		t.Errorf("limits: %s", res.Limits)
	}
	s, err := snapshot.Build(res.Tables, snapshot.BuildOptions{CreatedAt: opts.CollectedAt, Limits: res.Limits})
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(struct {
		Tables   snapshot.Tables
		Manifest snapshot.Manifest
	}{res.Tables, s.Manifest})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), planted) {
		t.Error("an attribute or output value is in the snapshot")
	}
	if got := s.Manifest.SourcesSummary.OldestCollectedAt; got != readAt {
		t.Errorf("oldest source %s", got)
	}
}
