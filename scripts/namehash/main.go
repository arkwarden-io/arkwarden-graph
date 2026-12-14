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
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// minWindow and maxWindow are the lengths, in letters, of the words the check
// looks for: nothing shorter is listed, and nothing longer is looked for.
const (
	minWindow = 6
	maxWindow = 40
)

func main() {
	match := flag.String("match", "", "read letter runs from standard input and print each listed word found inside one, as a whole or part of a longer run, given the file of hashes")
	flag.Parse()
	key := os.Getenv("CHECK_NAMES_KEY")
	if key == "" {
		fmt.Fprintln(os.Stderr, "namehash: CHECK_NAMES_KEY is not set")
		os.Exit(2)
	}
	var err error
	if *match != "" {
		err = matchRuns([]byte(key), *match, os.Stdin, os.Stdout)
	} else {
		err = hashLines([]byte(key), os.Stdin, os.Stdout)
	}
	if err != nil {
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

// matchRuns reads runs of letters, one a line, and writes each window of
// minWindow to maxWindow letters of a run whose hash is in the file of hashes
// (one in hex a line; blank lines and lines starting with # are ignored), once
// each. A listed word is found inside a longer token, such as one in camel
// case or joined to another word, not only when it stands alone.
func matchRuns(key []byte, hashesFile string, in io.Reader, out io.Writer) error {
	f, err := os.Open(hashesFile)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	listed := map[string]bool{}
	hs := bufio.NewScanner(f)
	for hs.Scan() {
		if line := strings.TrimSpace(hs.Text()); line != "" && !strings.HasPrefix(line, "#") {
			listed[line] = true
		}
	}
	if err := hs.Err(); err != nil {
		return err
	}
	m := hmac.New(sha256.New, key)
	seen := map[string]bool{}
	w := bufio.NewWriter(out)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		run := strings.ToLower(strings.TrimSpace(sc.Text()))
		for i := 0; i+minWindow <= len(run); i++ {
			for n := minWindow; n <= maxWindow && i+n <= len(run); n++ {
				word := run[i : i+n]
				m.Reset()
				m.Write([]byte(word))
				if listed[hex.EncodeToString(m.Sum(nil))] && !seen[word] {
					seen[word] = true
					fmt.Fprintln(w, word)
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return w.Flush()
}
