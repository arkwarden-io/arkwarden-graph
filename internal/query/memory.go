// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noduckdb

package query

import (
	"strconv"
	"strings"
)

// headroom is how much the process may grow while a query runs, for the
// engine's memory limit as it reports it ("488.2 MiB"): twice the limit and
// 512 MiB for what the process allocates beside the engine. A size it cannot
// read counts as 1 GiB.
func headroom(limit string) uint64 {
	const fallback = 1 << 30
	n := uint64(fallback)
	if f := strings.Fields(limit); len(f) == 2 {
		units := map[string]float64{"bytes": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}
		if v, err := strconv.ParseFloat(f[0], 64); err == nil && v > 0 && units[f[1]] > 0 {
			n = uint64(v * units[f[1]])
		}
	}
	return 2*n + 512<<20
}
