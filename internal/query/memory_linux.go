// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noduckdb

package query

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// The engine's memory_limit does not count the strings a function builds, so
// a short query could take all the memory of the machine. While a query runs
// the kernel also holds the data of the process to what it was plus the
// headroom: an allocation past that fails, and the engine returns an error.
var bound struct {
	sync.Mutex
	queries int
	before  syscall.Rlimit
}

// boundMemory sets that limit and returns what takes it off again. Queries
// that overlap share the limit of the first. It only ever lowers a limit, and
// does nothing where the size of the process cannot be read.
func boundMemory(headroom uint64) (release func()) {
	bound.Lock()
	defer bound.Unlock()
	if bound.queries == 0 {
		used, ok := dataSize()
		if !ok || syscall.Getrlimit(syscall.RLIMIT_DATA, &bound.before) != nil {
			return func() {}
		}
		limit := bound.before
		limit.Cur = min(limit.Cur, used+headroom)
		if syscall.Setrlimit(syscall.RLIMIT_DATA, &limit) != nil {
			return func() {}
		}
	}
	bound.queries++
	return func() {
		bound.Lock()
		defer bound.Unlock()
		if bound.queries--; bound.queries == 0 {
			_ = syscall.Setrlimit(syscall.RLIMIT_DATA, &bound.before)
		}
	}
}

// dataSize is the size of the data the limit counts.
func dataSize() (uint64, bool) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	for s := bufio.NewScanner(f); s.Scan(); {
		if v, ok := strings.CutPrefix(s.Text(), "VmData:"); ok {
			fields := strings.Fields(v)
			if len(fields) != 2 {
				return 0, false
			}
			kb, err := strconv.ParseUint(fields[0], 10, 64)
			return kb << 10, err == nil
		}
	}
	return 0, false
}
