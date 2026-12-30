// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package snapshot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A manifest whose id matches its content still does not verify if its text
// is not what this package writes.
func TestVerifyRefusesManifestText(t *testing.T) {
	cases := map[string]func(*Manifest){
		"status":     func(m *Manifest) { m.Status = "ok). marker. (x" },
		"created_at": func(m *Manifest) { m.CreatedAt = "2026.\n\nmarker" },
		"oldest":     func(m *Manifest) { m.SourcesSummary.OldestCollectedAt = "2026.\n\nmarker" },
		"newest":     func(m *Manifest) { m.SourcesSummary.NewestCollectedAt = "marker" },
		"limits":     func(m *Manifest) { m.Limits = "marker\U000E0041" },
		"tool":       func(m *Manifest) { m.Tool.Version = "marker\u202e" },
		"coverage":   func(m *Manifest) { m.Coverage.Accounts = []string{"marker\n"} },
		"redaction":  func(m *Manifest) { m.Redaction.TagKeysDropped = []string{"marker\x1b"} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writtenEstate(t)
			p := filepath.Join(dir, ManifestFile)
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var m Manifest
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			change(&m)
			unsigned, err := marshalManifest(m)
			if err != nil {
				t.Fatal(err)
			}
			if m.SnapshotID, err = ManifestID(unsigned); err != nil {
				t.Fatal(err)
			}
			if raw, err = marshalManifest(m); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			res := Verify(dir)
			if res.OK() {
				t.Fatal("it verifies")
			}
			if strings.Contains(res.Error(), "marker") {
				t.Errorf("the problem repeats the value: %s", res.Error())
			}
		})
	}
}

// What the writer is given with such characters is written without them, so
// that its own snapshots verify.
func TestBuildWritesPrintableManifestText(t *testing.T) {
	o := estateOptions()
	o.Limits = "one\ntwo\U000E0041"
	o.Redaction.TagKeysDropped = []string{"team\u200dkey"}
	dir := mustWrite(t, mustBuild(t, estate(), o), t.TempDir())
	if res := Verify(dir); !res.OK() {
		t.Fatal(res.Error())
	}
}
