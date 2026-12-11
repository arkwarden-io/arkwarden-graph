#!/usr/bin/env bash
# Copyright 2026 Gabriel Ignat
# SPDX-License-Identifier: AGPL-3.0-only

# Writes the notices the release archives ship for the code linked into the
# binaries: the licence text of the Go standard library and of every module the
# command builds from, in each build a release makes (the query engine and the
# pure-Go build, each with the state stores). The modules are read from the
# module cache, so run it after `go mod download`. It fails if a module has no
# licence file, so a dependency whose licence is unknown cannot ship unnoticed.
#
# Usage: scripts/third-party-notices.sh <output file>
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "usage: $0 <output file>" >&2
  exit 2
fi
out=$1
cd "$(dirname "$0")/.."
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac

list='{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}} {{.Module.Dir}}{{end}}{{end}}'
# The builds a release makes (see .github/workflows/build-release.yml): the
# query engine, which links a library for its platform, on four platforms, and
# the pure-Go build on every platform.
mods=$(
  {
    for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
      GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=1 go list -deps -tags s3,gcs,azblob,hcp -f "$list" ./cmd/arkwarden-graph
    done
    for t in linux/amd64 linux/arm64 linux/386 linux/arm linux/riscv64 linux/ppc64le linux/s390x linux/loong64 \
      freebsd/amd64 freebsd/arm64 openbsd/amd64 netbsd/amd64 windows/amd64 windows/arm64; do
      GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go list -deps -tags noduckdb,s3,gcs,azblob,hcp -f "$list" ./cmd/arkwarden-graph
    done
  } | LC_ALL=C sort -u
)
if [ -z "$mods" ]; then
  echo "third-party-notices: no modules found" >&2
  exit 1
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

{
  echo "Third-party notices for arkwarden-graph"
  echo
  echo "The binaries statically link the Go standard library and the modules below."
  echo "Each is under the licence whose text follows its name. Modules under the Mozilla"
  echo "Public License 2.0 are used unmodified; their source is at the module path shown."
  echo
  echo "================================================================================"
  echo "Go standard library"
  echo "================================================================================"
  echo
  cat "$(go env GOROOT)/LICENSE"
} >"$tmp"

missing=0
count=0
while read -r path version dir; do
  [ -n "$path" ] || continue
  files=$(find "$dir" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'PATENTS*' \) | LC_ALL=C sort)
  if [ -z "$files" ]; then
    echo "third-party-notices: $path $version has no licence file" >&2
    missing=1
    continue
  fi
  {
    echo
    echo "================================================================================"
    echo "$path $version"
    echo "================================================================================"
    while read -r f; do
      echo
      echo "--- $(basename "$f")"
      echo
      cat "$f"
    done <<<"$files"
  } >>"$tmp"
  count=$((count + 1))
done <<<"$mods"

if [ "$missing" -ne 0 ]; then
  exit 1
fi
install -m 0644 "$tmp" "$out"
echo "third-party-notices: the standard library and $count modules in $out"
