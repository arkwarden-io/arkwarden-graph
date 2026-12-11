// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"

	"github.com/arkwarden-io/arkwarden-graph/internal/signing/signingtest"
)

// diff checks the signature and the age of both snapshots, as query and
// export graph check the one they read: a diff can be what a pipeline acts
// on, so a snapshot that is not the one trusted is not compared.
func TestDiffChecksTheSignatureAndTheAgeOfBothSnapshots(t *testing.T) {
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

	// The estate was made on 25 Nov 2026: a day is too short, a century is long enough.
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
