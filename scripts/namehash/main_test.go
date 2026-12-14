// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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

// A listed word is found inside a longer run of letters, at its start, middle
// or end, and in any case; a run without it, or one that holds only part of it,
// is not.
func TestMatchRuns(t *testing.T) {
	key := []byte("k")
	hashes := filepath.Join(t.TempDir(), "hashes")
	content := "# a comment\n\n" + hash(key, "zephyrine") + "\n" + hash(key, "quillbert") + "\n"
	if err := os.WriteFile(hashes, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	runs := strings.Join([]string{
		"zephyrine", "ZephyrineBucket", "myzephyrine", "xxxxxzephyrineyyyyy", "QUILLBERTTable",
		"zephyri", "quillber", "unrelatedwords", "abc",
		strings.Repeat("a", 5000), // a long run costs little and matches nothing
	}, "\n")
	var out strings.Builder
	if err := matchRuns(key, hashes, strings.NewReader(runs), &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(out.String()); !slices.Equal(got, []string{"zephyrine", "quillbert"}) {
		t.Errorf("found %q", got)
	}
}

// runCheck runs scripts/check-names.sh in a throwaway repository that holds one
// file, under the environment given, and returns its exit status and output.
func runCheck(t *testing.T, fileText string, env ...string) (int, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("check-names.sh is a bash script that CI runs on Linux; `bash` on a Windows PATH can be the WSL launcher")
	}
	for _, tool := range []string{"bash", "git", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	repo := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"check-names.sh", "namehash/main.go"} {
		b, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join("scripts", name), string(b))
	}
	write("go.mod", "module example.test/names\n\ngo 1.21\n")
	write("scripts/check-names.hashes", "# test\n"+hash([]byte("test-key"), "zephyrine")+"\n")
	write("doc.txt", fileText)
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}} {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	cmd := exec.CommandContext(t.Context(), "bash", "scripts/check-names.sh")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "CHECK_NAMES_KEY=", "CI=", "GITHUB_ACTIONS=")
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

// The check finds a listed word on its own and inside a longer token, in camel
// case or joined to another word, and passes text that has none.
func TestCheckNamesFindsAWordInsideATokenAndPassesCleanText(t *testing.T) {
	key := "CHECK_NAMES_KEY=test-key"
	for _, text := range []string{
		"a zephyrine here\n",
		"resource ZephyrineBucket {}\n",
		"var acmeZephyrineTable = 1\n",
		"clientzephyrinebucket\n",
		"x_ZEPHYRINES_y\n",
	} {
		if code, out := runCheck(t, text, key); code != 1 || !strings.Contains(out, "keeps out") {
			t.Errorf("%q: exit %d, want 1:\n%s", text, code, out)
		}
	}
	for _, text := range []string{"nothing to see\n", "zephyri and rine, zeph yrine\n"} {
		if code, out := runCheck(t, text, key); code != 0 || !strings.Contains(out, "No kept-out words") {
			t.Errorf("%q: exit %d, want 0:\n%s", text, code, out)
		}
	}
}

// Without the key the check skips with a notice, in CI too, where pull requests
// from forks and from Dependabot do not get the secret.
func TestCheckNamesSkipsWithoutTheKey(t *testing.T) {
	for _, env := range [][]string{nil, {"CI=true"}, {"CI=true", "GITHUB_ACTIONS=true"}} {
		code, out := runCheck(t, "a zephyrine here\n", env...)
		if code != 0 || !strings.Contains(out, "skipped") {
			t.Errorf("env %v: exit %d, want 0 with a notice:\n%s", env, code, out)
		}
	}
}
