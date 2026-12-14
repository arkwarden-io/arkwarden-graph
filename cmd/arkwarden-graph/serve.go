// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/arkwarden-io/arkwarden-graph/internal/mcpserver"
	"github.com/arkwarden-io/arkwarden-graph/internal/query"
	"github.com/arkwarden-io/arkwarden-graph/internal/version"
)

// stdin is what serve-mcp reads requests from. A test replaces it.
var stdin io.Reader = os.Stdin

// nopWriteCloser lets the server write to stdout without closing it.
type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// runServeMCP is `serve-mcp`: an MCP server on stdio over one snapshot. Its
// standard output carries the protocol and nothing else; the audit log goes
// to standard error, as hashes only, unless --audit-log names a file.
func runServeMCP(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("serve-mcp", stderr)
	tools := fs.String("tools", "", "the tools to enable, comma-separated: "+strings.Join(mcpserver.ToolNames, ", ")+" (default: all)")
	auditLog := fs.String("audit-log", "", "append one JSON line for each tool call to this file, mode 0600, with the SQL of the queries (default: standard error, with hashes only and no SQL)")
	noAuditQueries := fs.Bool("no-audit-log-queries", false, "keep the SQL of the queries that ran out of the audit log, which then holds only hashes for them (by default it keeps their canonical SQL, bounded and on one line, so that what an agent asked can be reviewed)")
	memory := fs.String("memory", "512MB", "the engine's memory limit")
	vf := addVerifyFlags(fs)
	dirs, ok := parse(fs, args, 1, 1, stderr)
	if !ok {
		return exitUsage
	}
	enabled, err := mcpserver.ParseTools(*tools)
	if err != nil {
		fmt.Fprintf(stderr, "arkwarden-graph serve-mcp: --tools: %v\n", err)
		return exitUsage
	}
	v, err := vf.check()
	if err != nil {
		fmt.Fprintf(stderr, "arkwarden-graph serve-mcp: %v\n", err)
		return exitUsage
	}
	cfg := mcpserver.Config{Dir: dirs[0], MemoryLimit: *memory, Tools: enabled, Audit: stderr, NoAuditQueryText: *noAuditQueries, Version: version.Version, Signature: v, RequireSignature: vf.required(), MaxAge: *vf.maxAge}
	if *auditLog == "" {
		// Standard error is the client's to keep, in logs of its own: no SQL goes there.
		cfg.AuditHashesOnly = true
		fmt.Fprintln(stderr, "arkwarden-graph serve-mcp: the audit log on standard error holds hashes and counts only, no SQL; pass --audit-log FILE to keep the SQL of each query in a file readable by you alone")
	}
	if *auditLog != "" {
		// Append-only: the log is never truncated, and others cannot read it.
		f, err := os.OpenFile(*auditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "arkwarden-graph serve-mcp: %v\n", err)
			return exitFailed
		}
		defer func() { _ = f.Close() }()
		cfg.Audit = f
	}
	ctx, stop := signalContext()
	defer stop()
	err = mcpserver.Serve(ctx, cfg, &mcp.IOTransport{Reader: io.NopCloser(stdin), Writer: nopWriteCloser{stdout}})
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, mcpserver.ErrNotVerified):
		fmt.Fprintf(stderr, "arkwarden-graph serve-mcp: not serving: %v\n", err)
		return exitVerifyFailed
	case errors.Is(err, query.ErrUnavailable):
		fmt.Fprintf(stderr, "arkwarden-graph serve-mcp: unavailable: %v\nBuild the command without the noduckdb tag to serve a snapshot over MCP.\n", err)
		return exitFailed
	}
	fmt.Fprintf(stderr, "arkwarden-graph serve-mcp: %v\n", err)
	return exitFailed
}
