// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package export_test

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/arkwarden-io/arkwarden-graph/internal/export"
	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// The ids of the nodes accessEstate adds.
const (
	nodeAccount = "n-account"
	nodeRole    = "n-role"
	nodeUser    = "n-user"
	nodePublic  = "n-public"
	nodeService = "n-service"
	nodeUnused  = "n-unused"
	nodeGone    = "n-gone"
)

const (
	userEmail = "alice@example.com"
	roleARN   = "arn:aws:iam::222222222222:role/deploy"
)

// accessEstate is the estate with principals and access edges added, and the
// node id of the bucket the edges reach, and an instance among its readers.
func accessEstate(t *testing.T) (l *snapshot.Loaded, bucket string) {
	t.Helper()
	l = loadEstate(t)
	l.Tables.Nodes = slices.Clone(l.Tables.Nodes)
	l.Tables.Edges = slices.Clone(l.Tables.Edges)
	var instance string
	for _, n := range l.Tables.Nodes {
		switch n.NativeID {
		case "acme-legacy-uploads":
			bucket = n.NodeID
		case "prod-i-0e3f":
			instance = n.NodeID
		}
	}
	if bucket == "" || instance == "" {
		t.Fatal("the estate lacks the bucket or the instance")
	}
	ext := func(id, tf, inv, native string) snapshot.Node {
		return snapshot.Node{
			NodeID: id, Kind: snapshot.KindExternal, Cloud: "aws", TFType: tf, InventoryType: inv,
			NativeID: native, Name: "name of " + native, ARNOrPath: native, Tags: map[string]string{"owner": "tag of " + native},
			ManagedStatus: snapshot.Unknown, Confidence: snapshot.Inferred, SourceID: "s",
		}
	}
	l.Tables.Nodes = append(l.Tables.Nodes,
		snapshot.Node{NodeID: nodeAccount, Kind: snapshot.KindAccount, Cloud: "aws", Account: "222222222222", NativeID: "222222222222",
			ManagedStatus: snapshot.Unknown, Confidence: snapshot.Computed, SourceID: "s"},
		ext(nodeRole, "aws_iam_role", "", roleARN),
		ext(nodeUser, "aws_iam_user", "", userEmail),
		ext(nodePublic, "", "any_principal", "*"),
		ext(nodeService, "", "service_principal", "lambda.amazonaws.com"),
		ext(nodeUnused, "aws_iam_role", "", "arn:aws:iam::333333333333:role/unused"),
		// Another cloud's principal is not in an AWS document.
		snapshot.Node{NodeID: nodeGone, Kind: snapshot.KindExternal, Cloud: "gcp", InventoryType: "user", NativeID: "user:bob@example.com",
			ManagedStatus: snapshot.Unknown, Confidence: snapshot.Inferred, SourceID: "s"},
	)
	edge := func(kind, from, to, basis, conf string) snapshot.Edge {
		return snapshot.Edge{EdgeID: kind + from + to, FromID: from, ToID: to, Kind: kind, Basis: basis, Confidence: conf, SourceID: "s"}
	}
	l.Tables.Edges = append(l.Tables.Edges,
		edge(snapshot.EdgeCanAssume, nodeAccount, nodeRole, "trust_policy_account", snapshot.Inferred),
		edge(snapshot.EdgeCanAssume, nodeService, nodeRole, "trust_policy", snapshot.Computed),
		edge(snapshot.EdgeCanRead, nodeUser, bucket, "iam_lens", snapshot.Computed),
		edge(snapshot.EdgeCanRead, nodePublic, bucket, "iam_lens_public", snapshot.Inferred),
		edge(snapshot.EdgeCanWrite, nodeRole, bucket, "iam_lens", snapshot.Computed),
		edge(snapshot.EdgeCanRead, instance, bucket, "iam_lens", snapshot.Computed), // a resource acting as one
	)
	return l, bucket
}

func principals(g *export.Graph) []export.Node {
	var out []export.Node
	for _, n := range g.Nodes {
		if n.Kind == "principal" {
			out = append(out, n)
		}
	}
	return out
}

func TestAccessEdgesAndPrincipalsAreKept(t *testing.T) {
	l, _ := accessEstate(t)
	raw, res := exportJSON(t, l, export.Options{})
	valid(t, raw)
	g := res.Graph

	var access []export.Edge
	for _, e := range g.Edges {
		if e.Kind != "" {
			access = append(access, e)
			if e.Basis == "" || e.Confidence == "" {
				t.Errorf("an access edge lacks its basis or confidence: %+v", e)
			}
		}
	}
	if len(access) != 6 {
		t.Fatalf("access edges = %d, want 6: %+v", len(access), access)
	}
	// Only the principals a kept edge uses, and after the resources.
	got := map[string]int{}
	for _, p := range principals(g) {
		got[p.Principal]++
	}
	want := map[string]int{"account": 1, "role": 1, "user": 1, "public": 1, "other": 1}
	if len(got) != len(want) {
		t.Fatalf("principals = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("principals = %v, want %v", got, want)
		}
	}
	for i, n := range g.Nodes {
		if n.Kind != "principal" && i >= len(g.Nodes)-len(principals(g)) {
			t.Errorf("node %d is not a principal, and is after them", i)
		}
	}
	// What a kept principal leaves out of the count: the unused role and the
	// other cloud's user remain.
	base := mustExport(t, loadEstate(t), export.Options{}).Dropped.Nodes
	if res.Dropped.Nodes["external"] != base["external"]+2 || res.Dropped.Nodes["account"] != base["account"] {
		t.Errorf("dropped %s", res.Dropped)
	}
	// Reference edges are as before.
	var plain int
	for _, e := range g.Edges {
		if e.Kind == "" {
			plain++
		}
	}
	if base := mustExport(t, loadEstate(t), export.Options{}); plain != len(base.Graph.Edges) {
		t.Errorf("reference edges = %d, want %d", plain, len(base.Graph.Edges))
	}
}

func TestPersonalIDsAreOmittedUnlessHashed(t *testing.T) {
	l, _ := accessEstate(t)
	raw, res := exportJSON(t, l, export.Options{})
	for _, p := range principals(res.Graph) {
		switch p.Principal {
		case "user":
			if p.ID != "" {
				t.Errorf("a %s's id is written without hashing: %q", p.Principal, p.ID)
			}
		case "other":
			// The only one is the service: its name is not personal data.
			if p.ID != "lambda.amazonaws.com" {
				t.Errorf("the service's id is %q, want its name", p.ID)
			}
		case "account", "role", "public":
			if p.ID == "" {
				t.Errorf("a %s has no id", p.Principal)
			}
		}
		if p.Account != "" || p.Type != "" || p.Address != "" {
			t.Errorf("a principal says more than its category and id: %+v", p)
		}
	}
	for _, s := range []string{userEmail, "name of", "tag of", "owner", "bob@example.com"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("the export has %q", s)
		}
	}
}

func TestPersonalIDsAreWrittenHashed(t *testing.T) {
	l, _ := accessEstate(t)
	l = hashed(l)
	l.Manifest.Redaction = snapshot.Redaction{HashAlgorithm: "hmac-sha256", IDsHashed: true}
	raw, res := exportJSON(t, l, export.Options{})
	valid(t, raw)
	var users int
	for _, p := range principals(res.Graph) {
		if p.ID == "" || len(p.ID) != 64 {
			t.Errorf("a %s has id %q, want a hash", p.Principal, p.ID)
		}
		if p.Principal == "user" {
			users++
		}
	}
	if users != 1 {
		t.Errorf("users = %d", users)
	}
	for _, s := range []string{userEmail, "name of", "tag of"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("a hashed export has %q", s)
		}
	}
}

func TestPlainPrincipalInAHashedSnapshotIsRefused(t *testing.T) {
	for _, node := range []string{nodeUser, nodeRole} {
		l, _ := accessEstate(t)
		h := hashed(l)
		h.Manifest.Redaction = snapshot.Redaction{HashAlgorithm: "hmac-sha256", IDsHashed: true}
		h.Tables.Nodes = slices.Clone(h.Tables.Nodes)
		for i, n := range h.Tables.Nodes {
			if n.NodeID == node {
				h.Tables.Nodes[i].NativeID = "plain"
			}
		}
		if _, err := export.ToGraph(h, export.Options{Tool: tool}); err == nil || !strings.Contains(err.Error(), "principal") {
			t.Errorf("%s: err = %v", node, err)
		}
	}
}

func TestAccessEdgeWithAnUnknownBasisIsDropped(t *testing.T) {
	l, bucket := accessEstate(t)
	l.Tables.Nodes = append(l.Tables.Nodes, snapshot.Node{NodeID: "n-only", Kind: snapshot.KindAccount, Cloud: "aws", Account: "444444444444", NativeID: "444444444444",
		ManagedStatus: snapshot.Unknown, Confidence: snapshot.Computed, SourceID: "s"})
	l.Tables.Edges = append(l.Tables.Edges,
		snapshot.Edge{EdgeID: "x1", FromID: "n-only", ToID: bucket, Kind: snapshot.EdgeCanRead, Basis: "made_up", Confidence: snapshot.Computed, SourceID: "s"},
		snapshot.Edge{EdgeID: "x2", FromID: nodeUser, ToID: bucket, Kind: snapshot.EdgeCanWrite, Basis: "iam_lens", Confidence: "guess", SourceID: "s"},
	)
	raw, res := exportJSON(t, l, export.Options{})
	valid(t, raw)
	if res.Dropped.Edges["unknown_basis"] != 1 || res.Dropped.Edges["unknown_confidence"] != 1 {
		t.Errorf("dropped %s", res.Dropped)
	}
	// The account only the dropped edge used has no node, and is counted; the
	// other account is in the document.
	if res.Dropped.Nodes["account"] != mustExport(t, loadEstate(t), export.Options{}).Dropped.Nodes["account"]+1 {
		t.Errorf("dropped %s", res.Dropped)
	}
	for _, e := range res.Graph.Edges {
		if e.Basis == "made_up" || e.Confidence == "guess" {
			t.Errorf("a bad edge was kept: %+v", e)
		}
	}
	if !strings.Contains(res.Dropped.String(), "unknown_basis 1") {
		t.Errorf("the report does not say it: %s", res.Dropped)
	}
}

func TestAccessEdgeWithAnEndOutsideTheDocumentIsCounted(t *testing.T) {
	l, bucket := accessEstate(t)
	l.Tables.Edges = append(l.Tables.Edges,
		snapshot.Edge{EdgeID: "y1", FromID: nodeGone, ToID: bucket, Kind: snapshot.EdgeCanRead, Basis: "gcp_iam_binding", Confidence: snapshot.Computed, SourceID: "s"},
		snapshot.Edge{EdgeID: "y2", FromID: nodeUser, ToID: "no-such-node", Kind: snapshot.EdgeCanRead, Basis: "iam_lens", Confidence: snapshot.Computed, SourceID: "s"},
	)
	raw, res := exportJSON(t, l, export.Options{})
	valid(t, raw)
	if res.Dropped.Edges["can_read"] != 2 {
		t.Errorf("dropped %s", res.Dropped)
	}
}

func TestAccessExportIsDeterministic(t *testing.T) {
	l, _ := accessEstate(t)
	first, _ := exportJSON(t, l, export.Options{})
	rng := rand.New(rand.NewPCG(1, 2))
	for range 5 {
		m := *l
		m.Tables.Nodes = slices.Clone(l.Tables.Nodes)
		m.Tables.Edges = slices.Clone(l.Tables.Edges)
		rng.Shuffle(len(m.Tables.Nodes), func(i, j int) { m.Tables.Nodes[i], m.Tables.Nodes[j] = m.Tables.Nodes[j], m.Tables.Nodes[i] })
		rng.Shuffle(len(m.Tables.Edges), func(i, j int) { m.Tables.Edges[i], m.Tables.Edges[j] = m.Tables.Edges[j], m.Tables.Edges[i] })
		got, _ := exportJSON(t, &m, export.Options{})
		if !bytes.Equal(got, first) {
			t.Fatal("the export depends on the order of the rows")
		}
	}
}

// A snapshot with no access edge gives the document it gave before: no
// principal, and no kind, basis or confidence on an edge.
func TestNoAccessEdgesMeansNoPrincipals(t *testing.T) {
	l, _ := accessEstate(t)
	l.Tables.Edges = slices.DeleteFunc(slices.Clone(l.Tables.Edges), func(e snapshot.Edge) bool {
		return e.Kind != snapshot.EdgeDependsOn && e.Kind != snapshot.EdgeContainedIn && e.Kind != snapshot.EdgeDefinedIn && e.Kind != snapshot.EdgeReadsStateOf
	})
	raw, res := exportJSON(t, l, export.Options{})
	valid(t, raw)
	if len(principals(res.Graph)) != 0 || bytes.Contains(raw, []byte(`"basis"`)) || bytes.Contains(raw, []byte(`"principal"`)) {
		t.Error("an export with no access edge has principals")
	}
}

// An AWS service principal is named by what it is (lambda.amazonaws.com is no
// person), so two services are two boxes with their names; a principal that
// only says it is a service, with a value that is not a service name, is not
// trusted to be one, and a wildcard ARN keeps no id.
func TestServicePrincipalsKeepTheirName(t *testing.T) {
	l, bucket := accessEstate(t)
	add := func(id, inv, native string) {
		l.Tables.Nodes = append(l.Tables.Nodes, snapshot.Node{
			NodeID: id, Kind: snapshot.KindExternal, Cloud: "aws", InventoryType: inv, NativeID: native,
			ManagedStatus: snapshot.Unknown, Confidence: snapshot.Inferred, SourceID: "s",
		})
		l.Tables.Edges = append(l.Tables.Edges, snapshot.Edge{EdgeID: "e" + id, FromID: id, ToID: bucket, Kind: snapshot.EdgeCanRead,
			Basis: "iam_lens", Confidence: snapshot.Computed, SourceID: "s"})
	}
	add("n-ec2", "service_principal", "ec2.amazonaws.com")
	add("n-lookalike", "service_principal", "alice@example.com")
	add("n-wild", "wildcard_principal", "arn:aws:iam::222222222222:user/alice*")
	raw, res := exportJSON(t, l, export.Options{})
	ids := map[string]bool{}
	for _, p := range principals(res.Graph) {
		if p.Principal == "other" && p.ID != "" {
			ids[p.ID] = true
		}
	}
	if !ids["lambda.amazonaws.com"] || !ids["ec2.amazonaws.com"] || len(ids) != 2 {
		t.Errorf("ids of other principals: %v", ids)
	}
	for _, s := range []string{"alice"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("the export has %q", s)
		}
	}
}
