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

// The rows of a query --json file are part of what verify --answer checks.
func TestVerifyChecksTheRowsOfAJSONAnswer(t *testing.T) {
	code, out, errs := runCLI(t, "query", estate, "--sql", "SELECT name, 9007199254740993 AS big, 1.5e21 AS f, {'a': 1} AS s FROM nodes ORDER BY node_id LIMIT 3", "--json")
	if code != 0 {
		t.Fatalf("query: exit %d: %s", code, errs)
	}
	verify := func(content string) (int, string) {
		f := filepath.Join(t.TempDir(), "full.json")
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runCLI(t, "verify", "--answer", f, "--snapshot", estate)
		return code, out + errs
	}
	if code, got := verify(out); code != 0 {
		t.Fatalf("an unchanged file: exit %d: %s", code, got)
	}
	for name, edited := range map[string]string{
		"a cell":          strings.Replace(out, "9007199254740993", "9007199254740992", 1),
		"a column":        strings.Replace(out, `"big"`, `"marker"`, 1),
		"no rows":         strings.Replace(out, `"rows":`, `"rows": null, "other":`, 1),
		"not a result":    strings.Replace(out, `"rows":`, `"rows": "marker", "other":`, 1),
		"a second casing": strings.Replace(out, `"rows":`, `"rows": [["marker"]], "Rows":`, 1),
	} {
		if edited == out {
			t.Fatalf("%s: nothing was edited", name)
		}
		if code, got := verify(edited); code != exitVerifyFailed {
			t.Errorf("%s: exit %d: %s", name, code, got)
		}
	}
}
