// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package export

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

func TestPrincipalCategory(t *testing.T) {
	ext := snapshot.KindExternal
	cases := []struct {
		name string
		node snapshot.Node
		want string
		ok   bool
	}{
		{"aws account", snapshot.Node{Kind: snapshot.KindAccount, Cloud: "aws", NativeID: "111122223333"}, "account", true},
		{"aws role", snapshot.Node{Kind: ext, Cloud: "aws", TFType: "aws_iam_role"}, "role", true},
		{"aws user", snapshot.Node{Kind: ext, Cloud: "aws", TFType: "aws_iam_user"}, "user", true},
		{"aws anyone", snapshot.Node{Kind: ext, Cloud: "aws", InventoryType: "any_principal", NativeID: "*"}, "public", true},
		{"aws service", snapshot.Node{Kind: ext, Cloud: "aws", InventoryType: "service_principal"}, "other", true},
		{"aws wildcard arn", snapshot.Node{Kind: ext, Cloud: "aws", InventoryType: "wildcard_principal"}, "other", true},
		{"gcp user", snapshot.Node{Kind: ext, Cloud: "gcp", InventoryType: "user"}, "user", true},
		{"gcp group", snapshot.Node{Kind: ext, Cloud: "gcp", InventoryType: "group"}, "group", true},
		{"gcp service account", snapshot.Node{Kind: ext, Cloud: "gcp", InventoryType: "service_account"}, "service_account", true},
		{"gcp domain", snapshot.Node{Kind: ext, Cloud: "gcp", InventoryType: "domain"}, "domain", true},
		{"gcp public", snapshot.Node{Kind: ext, Cloud: "gcp", InventoryType: "any_principal"}, "public", true},
		{"gcp workload set", snapshot.Node{Kind: ext, Cloud: "gcp", InventoryType: "workload_identity_pool"}, "other", true},
		{"gcp user by prefix", snapshot.Node{Kind: ext, Cloud: "google", NativeID: "user:a@example.com"}, "user", true},
		{"gcp group by prefix", snapshot.Node{Kind: ext, Cloud: "gcp", NativeID: "group:g@example.com"}, "group", true},
		{"gcp sa by prefix", snapshot.Node{Kind: ext, Cloud: "gcp", NativeID: "serviceAccount:s@p.iam.gserviceaccount.com"}, "service_account", true},
		{"gcp domain by prefix", snapshot.Node{Kind: ext, Cloud: "gcp", NativeID: "domain:example.com"}, "domain", true},
		{"gcp allUsers by prefix", snapshot.Node{Kind: ext, Cloud: "gcp", NativeID: "allUsers"}, "public", true},
		{"gcp allAuthenticatedUsers by prefix", snapshot.Node{Kind: ext, Cloud: "gcp", NativeID: "allAuthenticatedUsers"}, "public", true},
		{"gcp unknown prefix", snapshot.Node{Kind: ext, Cloud: "gcp", NativeID: "deleted:x"}, "other", true},
		{"azure user", snapshot.Node{Kind: ext, Cloud: "azure", InventoryType: "user"}, "user", true},
		{"azure group", snapshot.Node{Kind: ext, Cloud: "azure", InventoryType: "group"}, "group", true},
		{"azure service principal", snapshot.Node{Kind: ext, Cloud: "azure", InventoryType: "service_principal"}, "service_account", true},
		{"azure other principal", snapshot.Node{Kind: ext, Cloud: "azure", InventoryType: "principal"}, "other", true},
		{"a state location has no cloud", snapshot.Node{Kind: ext}, "", false},
		{"a resource is not a principal", snapshot.Node{Kind: snapshot.KindResource, Cloud: "aws"}, "", false},
	}
	for _, c := range cases {
		got, ok := principalCategory(c.node)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: category %q, %v; want %q, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestPersonalCategories(t *testing.T) {
	for cat, want := range map[string]bool{
		principalUser: true, principalGroup: true, principalDomain: true,
		principalAccount: false, principalRole: false, principalServiceAccount: false,
		principalPublic: false, principalOther: false,
	} {
		if personal(cat) != want {
			t.Errorf("personal(%s) = %v", cat, !want)
		}
	}
}

// The codes the export lets through are the schema's closed set, no more, no
// fewer, and the categories it writes are the schema's.
func TestVocabularyIsTheSchemas(t *testing.T) {
	raw, err := os.ReadFile("testdata/graph-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Defs struct {
			Edge struct {
				Properties struct {
					Kind  struct{ Enum []string } `json:"kind"`
					Basis struct{ Enum []string } `json:"basis"`
				} `json:"properties"`
			} `json:"edge"`
			Node struct {
				Properties struct {
					Principal struct{ Enum []string } `json:"principal"`
				} `json:"properties"`
			} `json:"node"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	var have []string
	for b := range accessBases {
		have = append(have, b)
	}
	slices.Sort(have)
	want := slices.Clone(s.Defs.Edge.Properties.Basis.Enum)
	slices.Sort(want)
	if !slices.Equal(have, want) {
		t.Errorf("bases: have %v, schema has %v", have, want)
	}
	for _, k := range accessKinds {
		if !slices.Contains(s.Defs.Edge.Properties.Kind.Enum, k) {
			t.Errorf("edge kind %s is not in the schema", k)
		}
	}
	for _, c := range []string{principalAccount, principalRole, principalUser, principalGroup, principalServiceAccount, principalDomain, principalPublic, principalOther} {
		if !slices.Contains(s.Defs.Node.Properties.Principal.Enum, c) {
			t.Errorf("principal category %s is not in the schema", c)
		}
	}
}
