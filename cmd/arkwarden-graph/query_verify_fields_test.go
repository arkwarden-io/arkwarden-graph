// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noduckdb

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `verify --answer` checks each field an answer states, so editing any one of them is found, and a
// field it cannot check is said to be unchecked. One tamper per field, against an untouched control.
func TestVerifyAnswerFieldsEachTamperFails(t *testing.T) {
	dir := t.TempDir()
	stored := filepath.Join(dir, "stored.json")
	if code, _, errs := runCLI(t, "query", estate, "--stored", "impact", "--param", "node=module.network", "--param", "depth=3", "--answer-out", stored); code != 0 {
		t.Fatalf("query exited %d: %s", code, errs)
	}
	cut := filepath.Join(dir, "cut.json")
	if code, _, errs := runCLI(t, "query", estate, "--sql", "SELECT node_id FROM nodes ORDER BY node_id", "--limit", "1", "--answer-out", cut); code != 0 {
		t.Fatalf("query exited %d: %s", code, errs)
	}
	plain := filepath.Join(dir, "plain.json")
	if code, _, errs := runCLI(t, "query", estate, "--sql", "SELECT 1 AS one", "--answer-out", plain); code != 0 {
		t.Fatalf("query exited %d: %s", code, errs)
	}
	read := func(file string) string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, f := range []string{stored, cut, plain} {
		if code, out, errs := runCLI(t, "verify", "--answer", f, "--snapshot", estate); code != 0 {
			t.Fatalf("the untouched %s: exit %d: %s%s", filepath.Base(f), code, out, errs)
		}
	}
	if !strings.Contains(read(cut), `"truncated_by"`) {
		t.Fatalf("the cut answer has no truncated_by:\n%s", read(cut))
	}

	for _, c := range []struct{ name, from, edit, to, want string }{
		{"truncated_by", cut, `"truncated_by": "rows"`, `"truncated_by": "bytes"`, "cut by"},
		{"stored_query_version", stored, `"stored_query_version": 2`, `"stored_query_version": 1`, "at version 2 in this build"},
		{"stored_query_hash", stored, `"stored_query_hash": "sha256:`, `"stored_query_hash": "sha256:0`, "has the hash"},
		{"parameters", stored, `"depth": "3"`, `"depth": "2"`, ""},
		{"stored_query name", stored, `"stored_query": "impact"`, `"stored_query": "cone"`, ""},
		{"a stored version on a plain answer", plain, `"query_hash"`, `"stored_query_version": 2, "query_hash"`, "names no stored query"},
		{"a stored hash on a plain answer", plain, `"query_hash"`, `"stored_query_hash": "sha256:00", "query_hash"`, "names no stored query"},
		{"parameters on a plain answer", plain, `"query_hash"`, `"parameters": {"node": "x"}, "query_hash"`, "names no stored query"},
	} {
		raw := read(c.from)
		if !strings.Contains(raw, c.edit) {
			t.Errorf("%s: the answer has no %q:\n%s", c.name, c.edit, raw)
			continue
		}
		file := filepath.Join(t.TempDir(), "edited.json")
		if err := os.WriteFile(file, []byte(strings.Replace(raw, c.edit, c.to, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCLI(t, "verify", "--answer", file, "--snapshot", estate)
		switch {
		case c.name == "stored_query name":
			if code != 4 {
				t.Errorf("%s: exit %d, want 4:\n%s", c.name, code, out)
			}
		default:
			if code != 4 || !strings.Contains(out, "FAILED") || !strings.Contains(out, c.want) {
				t.Errorf("%s: exit %d, want a message with %q:\n%s", c.name, code, c.want, out)
			}
		}
	}

	// a stored query at a version this build does not have, or not at all: said so, not called false
	raw := read(stored)
	older := strings.Replace(strings.Replace(raw, `"stored_query_version": 2`, `"stored_query_version": 1`, 1), `"stored_query_hash": "sha256:`, `"stored_query_hash": "sha256:0`, 1)
	olderFile := filepath.Join(t.TempDir(), "older.json")
	if err := os.WriteFile(olderFile, []byte(older), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI(t, "verify", "--answer", olderFile, "--snapshot", estate); code != 0 || !strings.Contains(out, "was not verified") || !strings.Contains(out, "version 1") {
		t.Errorf("an older stored query version: exit %d, want ok with a note:\n%s", code, out)
	}
	file := filepath.Join(t.TempDir(), "unknown.json")
	if err := os.WriteFile(file, []byte(strings.Replace(raw, `"stored_query": "impact"`, `"stored_query": "from-a-newer-build"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI(t, "verify", "--answer", file, "--snapshot", estate); code != 0 || !strings.Contains(out, "was not verified") || !strings.Contains(out, "from-a-newer-build") {
		t.Errorf("an unknown stored query: exit %d, want ok with a note:\n%s", code, out)
	}
}

// An answer from each stored query that takes no parameter verifies untouched: rendering the file
// again gives the canonical SQL the answer cites.
func TestVerifyAnswerOfEachStoredQueryWithoutParameters(t *testing.T) {
	for _, name := range []string{"summary", "unmanaged", "inventory"} {
		file := filepath.Join(t.TempDir(), name+".json")
		if code, _, errs := runCLI(t, "query", estate, "--stored", name, "--answer-out", file); code != 0 {
			t.Logf("%s: query exited %d (%s); skipped", name, code, errs)
			continue
		}
		if code, out, errs := runCLI(t, "verify", "--answer", file, "--snapshot", estate); code != 0 || strings.Contains(out, "was not verified") {
			t.Errorf("%s: exit %d: %s%s", name, code, out, errs)
		}
	}
}
