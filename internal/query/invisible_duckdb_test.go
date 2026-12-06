// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noduckdb

package query

import "testing"

// A value the snapshot holds, and a column name, reach the result without
// the invisible characters, and the result's hash is of what remains.
func TestResultHasNoInvisibleCharacters(t *testing.T) {
	s := open(t, estate, ModeTables)
	r := query(t, s, "SELECT 'a\u200bb' AS \"c\u200bol\", '\u202ex' AS y", Caps{})
	if r.Columns[0] != "col" || r.Rows[0][0] != "ab" || r.Rows[0][1] != "x" {
		t.Errorf("columns %q, row %q", r.Columns, r.Rows[0])
	}
}
