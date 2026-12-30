// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noduckdb

package mcpserver

import (
	"strings"
	"testing"
)

// An engine error quotes the value it could not convert: it is marked as
// untrusted and has its invisible characters taken out, as a result does.
func TestErrorTextIsMarkedAndStripped(t *testing.T) {
	cs := connect(t, Config{})
	_, res := call[QueryOut](t, cs, "query", map[string]any{
		"sql": "SELECT CAST('marker' || '\U000E0041\u202e' AS INTEGER) FROM nodes",
	})
	got := text(res)
	if !res.IsError || !strings.HasPrefix(got, DataNotice) || !strings.Contains(got, "marker") {
		t.Fatalf("error %v: %q", res.IsError, got)
	}
	if strings.ContainsAny(got, "\U000E0041\u202e") {
		t.Errorf("invisible characters in %q", got)
	}
}
