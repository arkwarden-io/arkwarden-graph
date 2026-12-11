// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

// Command namehash prints the keyed hash of each word it reads, one a line,
// for scripts/check-names.sh: the HMAC-SHA256 of the word in lower case under
// the key in CHECK_NAMES_KEY, in hex, then a space and the word. The key is
// read from the environment only, so it is never on a command line.
//
// To list a word the repository keeps out, hash it with the key the names
// check runs under and put the first column in scripts/check-names.hashes:
//
//	printf '%s\n' WORD | go run ./scripts/namehash | cut -d' ' -f1
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	key := os.Getenv("CHECK_NAMES_KEY")
	if key == "" {
		fmt.Fprintln(os.Stderr, "namehash: CHECK_NAMES_KEY is not set")
		os.Exit(2)
	}
	if err := hashLines([]byte(key), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "namehash: %v\n", err)
		os.Exit(1)
	}
}

// hashLines writes "<hex hmac> <word>" for each non-empty line of in.
func hashLines(key []byte, in io.Reader, out io.Writer) error {
	w := bufio.NewWriter(out)
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		word := strings.ToLower(strings.TrimSpace(sc.Text()))
		if word == "" {
			continue
		}
		fmt.Fprintf(w, "%s %s\n", hash(key, word), word)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return w.Flush()
}

func hash(key []byte, word string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(word))
	return hex.EncodeToString(m.Sum(nil))
}
