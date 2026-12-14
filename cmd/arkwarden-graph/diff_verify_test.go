// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arkwarden-io/arkwarden-graph/internal/signing/signingtest"
	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// diff checks the signature of both snapshots and the age of the newer one, as
// query and export graph check the one they read: a diff can be what a
// pipeline acts on, so a snapshot that is not the one trusted is not compared.
func TestDiffChecksTheSignatureOfBothSnapshotsAndTheAgeOfTheNewer(t *testing.T) {
	_, signed := build(t)
	_, unsigned := build(t)
	keys := signingtest.NewKeys(t, "p256")
	other := signingtest.NewKeys(t, "p256")
	if code, _, errs := exec(t, "snapshot", "sign", "--key", keys.Private, signed); code != 0 {
		t.Fatalf("sign: %d %s", code, errs)
	}

	if code, out, errs := exec(t, "diff", "--key", keys.Public, signed, signed); code != 0 || !strings.Contains(out, "no changes") {
		t.Errorf("both signed with the key: exit %d: %s%s", code, out, errs)
	}
	// Either side unsigned, with a key to trust: refused, naming the folder.
	for name, args := range map[string][]string{"from": {unsigned, signed}, "to": {signed, unsigned}} {
		code, out, errs := exec(t, append([]string{"diff", "--key", keys.Public}, args...)...)
		if code != exitVerifyFailed || !strings.Contains(errs, "no signature that verifies") || !strings.Contains(errs, unsigned) || out != "" {
			t.Errorf("%s unsigned: exit %d: %s%s", name, code, out, errs)
		}
	}
	if code, _, errs := exec(t, "diff", "--key", other.Public, signed, signed); code != exitVerifyFailed || !strings.Contains(errs, "manifest.sig.json") {
		t.Errorf("another key: exit %d: %s", code, errs)
	}
	// Without a key an unsigned snapshot is compared, as before.
	if code, _, errs := exec(t, "diff", unsigned, signed); code != 0 {
		t.Errorf("no key: exit %d: %s", code, errs)
	}

	// The estate was made on 25 Nov 2026: a day is too short for the newer
	// snapshot, a century is long enough.
	if code, _, errs := exec(t, "diff", "--max-age", "24h", unsigned, signed); code != exitVerifyFailed || !strings.Contains(errs, "older than the --max-age of 24h0m0s") {
		t.Errorf("--max-age 24h: exit %d: %s", code, errs)
	}
	if code, _, errs := exec(t, "diff", "--max-age", "876000h", unsigned, signed); code != 0 {
		t.Errorf("--max-age 876000h: exit %d: %s", code, errs)
	}
	if code, _, errs := exec(t, "diff", "--require-signature", unsigned, signed); code != exitUsage || !strings.Contains(errs, "--require-signature needs") {
		t.Errorf("--require-signature alone: exit %d: %s", code, errs)
	}
}

// The baseline of a diff is old by design, so --max-age must not apply to it:
// a short age is useful only when it bounds the newer snapshot.
func TestDiffMaxAgeIgnoresTheBaseline(t *testing.T) {
	_, old := build(t)
	_, fresh := build(t)
	setCreatedAt(t, fresh, time.Now().UTC().Add(-time.Minute))

	if code, out, errs := exec(t, "diff", "--max-age", "24h", old, fresh); code != 0 {
		t.Errorf("old baseline, fresh newer: exit %d: %s%s", code, out, errs)
	}
	if code, _, errs := exec(t, "diff", "--max-age", "24h", fresh, old); code != exitVerifyFailed || !strings.Contains(errs, "older than the --max-age of 24h0m0s") {
		t.Errorf("fresh baseline, old newer: exit %d: %s", code, errs)
	}
}

// setCreatedAt rewrites the manifest of an unsigned snapshot so it was made at
// t, and re-hashes it, so the snapshot still verifies.
func setCreatedAt(t *testing.T, dir string, at time.Time) {
	t.Helper()
	path := filepath.Join(dir, "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["created_at"] = at.Format(time.RFC3339)
	doc["snapshot_id"] = ""
	edited, _ := json.Marshal(doc)
	id, err := snapshot.ManifestID(edited)
	if err != nil {
		t.Fatal(err)
	}
	doc["snapshot_id"] = id
	edited, _ = json.Marshal(doc)
	if err := os.WriteFile(path, edited, 0o644); err != nil {
		t.Fatal(err)
	}
}
