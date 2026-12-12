// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// The hash is the HMAC-SHA256 of the lower-cased word (RFC 4231 test case 2
// gives the vector), and the output pairs it with the word.
func TestHashLines(t *testing.T) {
	const want = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	if got := hash([]byte("Jefe"), "what do ya want for nothing?"); got != want {
		t.Fatalf("hash %s, want %s", got, want)
	}
	var out strings.Builder
	if err := hashLines([]byte("k"), strings.NewReader("Alpha\n\n  beta \n"), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || lines[0] != hash([]byte("k"), "alpha")+" alpha" || lines[1] != hash([]byte("k"), "beta")+" beta" {
		t.Errorf("output %q", out.String())
	}
}
