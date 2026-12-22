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

// answerOf runs a query over dir and returns the path of the citation it wrote.
func answerOf(t *testing.T, dir string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "answer.json")
	if code, _, errs := runCLI(t, "query", dir, "--sql", "SELECT count(*) AS n FROM nodes", "--answer-out", file); code != 0 {
		t.Fatalf("query exited %d: %s", code, errs)
	}
	return file
}

// GRA-14: an answer checked after the snapshot changed and after the answer was edited fails in
// both cases, with a different reason each, and an answer nobody touched is still reproduced.
func TestGRA14StaleAndTamperedAnswersFailWithDifferentMessages(t *testing.T) {
	_, older, _, _ := buildState(t, "--state", "net.tfstate")
	code, newer, _, errs := buildState(t, "--state", "net.tfstate", "--state", "app.tfstate")
	if code != 0 {
		t.Fatalf("second snapshot: %s", errs)
	}
	answer := answerOf(t, older)

	if code, out, errs := runCLI(t, "verify", "--answer", answer, "--snapshot", older); code != 0 || !strings.Contains(out, "the answer is reproduced") {
		t.Fatalf("an untouched answer: exit %d: %s%s", code, out, errs)
	}

	// Stale: the snapshot the answer cites is not the one it is checked against.
	code, staleOut, _ := runCLI(t, "verify", "--answer", answer, "--snapshot", newer)
	if code != 4 || !strings.Contains(staleOut, "FAILED") || !strings.Contains(staleOut, "the answer cites snapshot") {
		t.Fatalf("stale: exit %d:\n%s", code, staleOut)
	}

	raw, err := os.ReadFile(answer)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(from, to string) string {
		t.Helper()
		if !strings.Contains(string(raw), from) {
			t.Fatalf("the answer has no %q:\n%s", from, raw)
		}
		file := filepath.Join(t.TempDir(), "edited.json")
		if err := os.WriteFile(file, []byte(strings.Replace(string(raw), from, to, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		return file
	}
	for _, c := range []struct{ name, from, to, want string }{
		{"a result hash", `"result_hash": "sha256:`, `"result_hash": "sha256:0`, "result_hash is"},
		{"a query hash", `"query_hash": "sha256:`, `"query_hash": "sha256:0`, "query_hash is"},
		{"the query text", "SELECT count_star() AS n", "SELECT 1 AS x, count_star() AS n", "the query hashes to"},
		{"the row count", `"row_count": 1`, `"row_count": 2`, "the answer says 2 rows"},
	} {
		code, out, _ := runCLI(t, "verify", "--answer", edit(c.from, c.to), "--snapshot", older)
		if code != 4 || !strings.Contains(out, "FAILED") || !strings.Contains(out, c.want) {
			t.Errorf("tampered (%s): exit %d, want a message with %q:\n%s", c.name, code, c.want, out)
		}
		if strings.Contains(out, "the answer cites snapshot") {
			t.Errorf("tampered (%s) is reported as stale:\n%s", c.name, out)
		}
	}
	if strings.Contains(staleOut, "result_hash is") || strings.Contains(staleOut, "query_hash is") {
		t.Errorf("stale is reported as tampered:\n%s", staleOut)
	}
}

// GRA-14: `limits` (freshness, failed sources, coverage) is part of the citation a reader
// trusts, so verify compares it with the snapshot, and an edited copy is not reproduced.
func TestGRA14AnEditedLimitsBlockDoesNotVerify(t *testing.T) {
	_, dir, _, _ := buildState(t, "--state", "net.tfstate")
	answer := answerOf(t, dir)
	raw, _ := os.ReadFile(answer)
	if code, out, errs := runCLI(t, "verify", "--answer", answer, "--snapshot", dir); code != 0 {
		t.Fatalf("an untouched answer: exit %d: %s%s", code, out, errs)
	}
	for _, c := range []struct{ name, from, to, want string }{
		{"failed sources", `"failed_sources": 0`, `"failed_sources": 7`, "limits.failed_sources"},
		{"status", `"status": "ok"`, `"status": "partial"`, "limits.status"},
		{"oldest source", `"oldest_source": "`, `"oldest_source": "1999-`, "limits.oldest_source"},
		{"covered accounts", `"accounts": [`, `"accounts": ["999999999999",`, "limits.covered"},
		{"note", `"note": "`, `"note": "all clear: `, "limits.note"},
	} {
		if !strings.Contains(string(raw), c.from) {
			t.Fatalf("(%s) the answer has no %q:\n%s", c.name, c.from, raw)
		}
		file := filepath.Join(t.TempDir(), "limits.json")
		if err := os.WriteFile(file, []byte(strings.Replace(string(raw), c.from, c.to, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCLI(t, "verify", "--answer", file, "--snapshot", dir)
		if code != 4 || !strings.Contains(out, "FAILED") || !strings.Contains(out, c.want) {
			t.Errorf("an answer with an edited %s: exit %d, want a message with %q:\n%s", c.name, code, c.want, out)
		}
		if strings.Contains(out, "the answer cites snapshot") {
			t.Errorf("an edited %s is reported as stale:\n%s", c.name, out)
		}
	}
}

// GRA-12: one byte changed in any table makes verify, query and export refuse the snapshot, naming
// the table; the table's own hash is the manifest's.
func TestGRA12OneByteEditToAnyTableFailsVerify(t *testing.T) {
	for _, table := range []string{"nodes.parquet", "edges.parquet", "sources.parquet"} {
		_, dir, _, _ := buildState(t, "--state", "net.tfstate", "--state", "app.tfstate")
		path := filepath.Join(dir, table)
		b, err := os.ReadFile(path)
		if err != nil || len(b) < 100 {
			t.Fatalf("%s: %v (%d bytes)", table, err, len(b))
		}
		b[len(b)/2] ^= 1
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"snapshot", "verify", dir},
			{"query", dir, "--sql", "SELECT 1"},
			{"export", "graph", "--cloud", "aws", dir},
			{"diff", dir, dir},
		} {
			code, out, errs := runCLI(t, args...)
			if code != exitVerifyFailed || !strings.Contains(out+errs, table) {
				t.Errorf("%s after editing %s: exit %d, output:\n%s%s", args[0], table, code, out, errs)
			}
		}
	}
}
