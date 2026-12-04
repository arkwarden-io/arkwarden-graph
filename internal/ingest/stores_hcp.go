//go:build hcp

// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import "github.com/arkwarden-io/arkwarden-import/pkg/tfstate/stores/hcp"

func init() {
	stores.HCPTerraform = hcp.New
	linked = append(linked, BackendHCP)
}
