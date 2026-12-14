#!/usr/bin/env bash
# Copyright 2026 Gabriel Ignat
# SPDX-License-Identifier: AGPL-3.0-only

# Fails when a tracked file uses a word this public repository keeps out of
# its code and documents. The words are listed in scripts/check-names.hashes
# only as HMAC-SHA256 hashes under a key kept in the CHECK_NAMES_KEY secret,
# so the check never spells them and the list cannot be checked against a
# dictionary without the key. scripts/namehash computes the hashes. The tests
# workflow runs it on every pull request.
#
# A word is found inside a longer token too (one in camel case, or joined to
# another word), not only on its own: every window of 6 to 40 letters in a run
# of letters is hashed.
#
# Without CHECK_NAMES_KEY the check is skipped with a notice, in CI too: pull
# requests from forks and from Dependabot do not get the secret.
#
# Usage: scripts/check-names.sh [<file>...]
#   <file>  check only these files, relative to the repository's root
#           (default: every tracked file)
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -z "${CHECK_NAMES_KEY:-}" ]; then
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::notice::The names check is skipped: CHECK_NAMES_KEY is not set (pull requests from forks and from Dependabot do not get the secret)."
  else
    echo "check-names: skipped: CHECK_NAMES_KEY is not set (the check runs in CI, where it is)." >&2
  fi
  exit 0
fi

hashes=$(grep -v -e '^#' -e '^[[:space:]]*$' scripts/check-names.hashes || true)
if [ -z "$hashes" ]; then
  echo "::error::scripts/check-names.hashes lists no hash: add them with scripts/namehash."
  exit 1
fi

pathspec=(.)
if [ $# -gt 0 ]; then
  pathspec=()
  for file in "$@"; do
    pathspec+=(":(literal)$file")
  done
fi

# Every run of letters is looked at, whatever its length: namehash hashes each
# window of 6 to 40 letters of it and prints the listed words it finds. A
# failure of the hashing stops the check rather than passing it. git grep
# exits 1 when it finds nothing.
runs=$(git grep -h -o -I -i -E '[a-z]+' -- "${pathspec[@]}") || [ $? -eq 1 ]
listed=$(printf '%s\n' "$runs" | tr '[:upper:]' '[:lower:]' | sort -u | go run ./scripts/namehash -match scripts/check-names.hashes)

found=0
while read -r word; do
  if [ -n "$word" ]; then
    git grep -n -I -i -F "$word" -- "${pathspec[@]}" || true
    found=1
  fi
done <<<"$listed"

if [ "$found" -ne 0 ]; then
  echo "::error::A tracked file uses a word this repository keeps out (see scripts/check-names.sh)."
  exit 1
fi
echo "No kept-out words found."
