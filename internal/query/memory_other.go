// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noduckdb && !linux

package query

// boundMemory does nothing here: only Linux holds a process to a data limit,
// so the engine's memory_limit is the one bound.
func boundMemory(uint64) (release func()) { return func() {} }
