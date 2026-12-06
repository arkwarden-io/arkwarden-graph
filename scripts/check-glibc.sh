#!/usr/bin/env bash
# Copyright 2026 Gabriel Ignat
# SPDX-License-Identifier: AGPL-3.0-only

# Fails if a Linux binary needs a newer glibc, libstdc++ or libgcc_s than the
# release targets: glibc 2.28 (RHEL 8, Debian 10 and later) and the libstdc++
# that goes with GCC 8 (GLIBCXX_3.4.25, CXXABI_1.3.11). The version of a
# symbol is bound when the binary is linked, so a binary linked on a newer
# distribution than that asks for the newer symbols (fmod@GLIBC_2.38 on Ubuntu
# 24.04) and does not start on an older one. The release builds link in the
# manylinux_2_28 image for this reason (scripts/build-linux-glibc.sh).
#
# Usage: scripts/check-glibc.sh <binary> [<max glibc> [<max GLIBCXX> [<max CXXABI>]]]
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 4 ]; then
  echo "usage: $0 <binary> [<max glibc> [<max GLIBCXX> [<max CXXABI>]]]" >&2
  exit 2
fi
bin=$1
max_glibc=${2:-2.28}
max_glibcxx=${3:-3.4.25}
max_cxxabi=${4:-1.3.11}

# Undefined symbols only: the ones the binary takes from a shared library.
imports=$(objdump -T "$bin" | awk '/\*UND\*/')

status=0
# Checks the newest version of one family among the symbols the binary imports.
check() {
  local family=$1 max=$2 newest
  newest=$(grep -oE "\(${family}_[0-9.]+\)" <<<"$imports" |
    tr -d '()' | sed "s/^${family}_//" | sort -V | tail -n 1 || true)
  if [ -z "$newest" ]; then
    echo "check-glibc: ${family}: no versioned symbols"
    return
  fi
  if [ "$(printf '%s\n%s\n' "$newest" "$max" | sort -V | tail -n 1)" != "$max" ]; then
    echo "check-glibc: the binary needs ${family}_${newest}; the limit is ${family}_${max}. It imports:" >&2
    grep -F "(${family}_${newest})" <<<"$imports" | awk '{print "  " $NF, $(NF-1)}' >&2
    status=1
  else
    echo "check-glibc: ${family}: newest is ${family}_${newest}, limit ${family}_${max}"
  fi
}

check GLIBC "$max_glibc"
check GLIBCXX "$max_glibcxx"
check CXXABI "$max_cxxabi"
exit "$status"
