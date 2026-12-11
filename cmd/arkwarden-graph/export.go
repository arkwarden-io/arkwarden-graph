// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/arkwarden-io/arkwarden-graph/internal/export"
	"github.com/arkwarden-io/arkwarden-graph/internal/signing"
	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
	"github.com/arkwarden-io/arkwarden-graph/internal/version"
)

// runExport is `export`.
func runExport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "graph" {
		fmt.Fprint(stderr, "arkwarden-graph export: say what to write: graph\n\n"+usage)
		return exitUsage
	}
	fs := newFlags("export graph", stderr)
	out := fs.String("o", "", "write the document to this file (default: standard output)")
	fs.StringVar(out, "output", "", "same as -o")
	cloud := fs.String("cloud", "", "the cloud to export, aws, azure or google; needed when the snapshot has resources in more than one")
	vf := addVerifyFlags(fs)
	dirs, ok := parse(fs, args[1:], 1, 1, stderr)
	if !ok {
		return exitUsage
	}
	v, err := vf.check()
	if err != nil {
		fmt.Fprintf(stderr, "arkwarden-graph export graph: %v\n", err)
		return exitUsage
	}
	l, err := snapshot.Load(dirs[0])
	if err != nil {
		fmt.Fprintf(stderr, "arkwarden-graph export graph: %v\n", err)
		return exitVerifyFailed
	}
	// The signature is checked over the manifest bytes Load hashed.
	if problem := signatureProblem(signing.CheckBytes(dirs[0], l.ManifestRaw, v), vf.required()); problem != "" {
		fmt.Fprintf(stderr, "arkwarden-graph export graph: %s\n", printable(problem))
		return exitVerifyFailed
	}
	if problem := vf.ageProblem(l.Manifest.CreatedAt); problem != "" {
		fmt.Fprintf(stderr, "arkwarden-graph export graph: %s\n", printable(problem))
		return exitVerifyFailed
	}
	res, err := export.ToGraph(l, export.Options{Cloud: *cloud, Tool: snapshot.Tool{Name: "arkwarden-graph", Version: version.Version}})
	if err != nil {
		fmt.Fprintf(stderr, "arkwarden-graph export graph: %v\n", err)
		return exitFailed
	}
	raw, err := export.Marshal(res.Graph)
	if err != nil {
		fmt.Fprintf(stderr, "arkwarden-graph export graph: %v\n", err)
		return exitFailed
	}
	if *out == "" {
		_, _ = stdout.Write(raw)
	} else {
		if err := os.WriteFile(*out, raw, 0o644); err != nil { //nolint:gosec // a document meant to be shared
			fmt.Fprintf(stderr, "arkwarden-graph export graph: %v\n", err)
			return exitFailed
		}
		fmt.Fprintf(stdout, "%s: %d nodes, %d edges\n", printable(*out), len(res.Graph.Nodes), len(res.Graph.Edges))
	}
	if n, e := res.Dropped.Total(); n+e > 0 {
		fmt.Fprintf(stderr, "left out of graph/v1 (%s)\n", res.Dropped)
	}
	return exitOK
}
