#!/usr/bin/env bash
# Copyright 2026 Gabriel Ignat
# SPDX-License-Identifier: AGPL-3.0-only

# Builds the Linux binary with the DuckDB engine inside the manylinux_2_28
# image (glibc 2.28, GCC 14), so it runs on glibc 2.28 and later. The engine
# needs cgo, and a cgo binary takes the version of every libc symbol from the
# machine that links it: linked on Ubuntu 24.04 it asks for glibc 2.38 and does
# not start on Amazon Linux 2023, Ubuntu 22.04, Debian 12 or RHEL 9. The images
# are pinned by digest; bump them on purpose and run scripts/check-glibc.sh.
#
# Needs Docker and Go on the machine: the Go toolchain is mounted into the
# container, and the engine's prebuilt libraries come from the module cache.
# The image runs natively, so build each architecture on a machine of its own.
#
# Usage: scripts/build-linux-glibc.sh <amd64|arm64> <output file> [<version>]
#   The version is the one the binary reports (v1.2.3).
#        scripts/build-linux-glibc.sh image <amd64|arm64>
#   Prints the pinned image, to run a binary on glibc 2.28.
set -euo pipefail

if [ "${1:-}" = image ]; then
  shift
  set -- "${1:-}" /dev/null
  print_image=1
else
  print_image=
fi
if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "usage: $0 <amd64|arm64> <output file> [<version>]" >&2
  echo "       $0 image <amd64|arm64>" >&2
  exit 2
fi
arch=$1
out=$(realpath -m "$2")
version=${3:-}

case "$arch" in
amd64) image=quay.io/pypa/manylinux_2_28_x86_64@sha256:d325f4e0a9735c2dd2f37e20ebd5e3c062ad21de0f33cdb8b932d094662f0c05 ;;
arm64) image=quay.io/pypa/manylinux_2_28_aarch64@sha256:30c76996869faa6f490fd7f77ba3f67a87618addce04f32e7c5ce0e012777b46 ;;
*)
  echo "build-linux-glibc: unknown architecture $arch" >&2
  exit 2
  ;;
esac
if [ -n "$print_image" ]; then
  echo "$image"
  exit 0
fi
if [ "$(go env GOOS)/$(go env GOARCH)" != "linux/$arch" ]; then
  echo "build-linux-glibc: this machine is $(go env GOOS)/$(go env GOARCH): build linux/$arch on a linux/$arch machine" >&2
  exit 1
fi

cd "$(dirname "$0")/.."
src=$PWD
mkdir -p "$(dirname "$out")"
gomod=$(go env GOMODCACHE)
mkdir -p "$gomod"

ldflags="-s -w"
if [ -n "$version" ]; then
  ldflags="$ldflags -X github.com/arkwarden-io/arkwarden-graph/internal/version.Version=$version"
fi

docker run --rm \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e GOTOOLCHAIN=local \
  -e GOMODCACHE=/gomod \
  -e GOCACHE=/tmp/gocache \
  -e GOFLAGS=-buildvcs=false \
  -e CGO_ENABLED=1 \
  -e GOMEMLIMIT="${GOMEMLIMIT:-4GiB}" \
  -e LDFLAGS="$ldflags" \
  -v "$(go env GOROOT):/goroot:ro" \
  -v "$gomod:/gomod" \
  -v "$src:/src:ro" \
  -v "$(dirname "$out"):/out" \
  -w /src \
  "$image" \
  bash -c 'export PATH=/goroot/bin:$PATH && go build -p=4 -trimpath -tags s3,gcs,azblob,hcp -ldflags "$LDFLAGS" -o "/out/$0" ./cmd/arkwarden-graph' "$(basename "$out")"
