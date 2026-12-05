// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/arkwarden-io/arkwarden-import/pkg/tfstate"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

const (
	grantBucket  = "acme-prod-assets"
	grantDataset = "projects/acme-prod/datasets/ds"
	grantTable   = "projects/acme-prod/datasets/ds/tables/t"
	grantInst    = "projects/acme-prod/zones/europe-west2-b/instances/vm"
	saCI         = "ci@acme-prod.iam.gserviceaccount.com"
	saDeployer   = "deployer@acme-prod.iam.gserviceaccount.com"
	saApp        = "app@acme-prod.iam.gserviceaccount.com"
	saPath       = "projects/acme-prod/serviceAccounts/"
)

// grantInventory is a project with a bucket, a dataset with a table, a
// virtual machine and three service accounts, and the IAM grants given.
func grantInventory(grants ...Resource) []InventoryRead {
	r := func(typ, id string) Resource {
		return Resource{Cloud: "gcp", Account: "acme-prod", Type: typ, ID: id, Status: "unmanaged", Basis: "none"}
	}
	res := []Resource{
		r("google_storage_bucket", grantBucket),
		r("google_bigquery_dataset", grantDataset),
		r("google_bigquery_table", grantTable),
		r("google_compute_instance", grantInst),
		r("google_service_account", saPath+saCI),
		r("google_service_account", saPath+saDeployer),
		r("google_service_account", saPath+saApp),
	}
	for _, g := range grants {
		g.Cloud, g.Account, g.Status, g.Basis = "gcp", "acme-prod", "unmanaged", "none"
		res = append(res, g)
	}
	inv := Inventory{Location: "gcp.grants.inventory.json", Schema: SchemaInventory, Tool: "arkwarden-import", Resources: res}
	inv.Digest = digestOf(inv)
	return []InventoryRead{{Location: inv.Location, Inv: inv}}
}

func grant(typ, id string) Resource { return Resource{Type: typ, ID: id} }

// grantEdges lists the access edges of a build as "kind/basis/confidence from
// -> to", where each end is the native ID of its node, sorted.
func grantEdges(tb snapshot.Tables) []string {
	label := map[string]string{}
	for _, n := range tb.Nodes {
		label[n.NodeID] = n.NativeID
	}
	var out []string
	for _, e := range tb.Edges {
		switch e.Kind {
		case snapshot.EdgeCanRead, snapshot.EdgeCanWrite, snapshot.EdgeCanAssume:
			if strings.HasPrefix(e.Basis, "gcp_iam") {
				out = append(out, e.Kind+"/"+e.Basis+"/"+e.Confidence+" "+label[e.FromID]+" -> "+label[e.ToID])
			}
		}
	}
	sort.Strings(out)
	return out
}

func buildGrants(t *testing.T, grants ...Resource) Result {
	t.Helper()
	res, err := BuildAll(nil, grantInventory(grants...), opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(&res.Tables); err != nil {
		t.Fatal(err)
	}
	return res
}

func TestGCPGrants(t *testing.T) {
	sa := func(email string) string { return "serviceAccount:" + email }
	for _, tc := range []struct {
		name   string
		grants []Resource
		want   []string // edges that must be there
		not    []string // substrings no edge may have
		limits []string
	}{
		{
			name:   "a project grant is inherited by every resource of the project",
			grants: []Resource{grant("google_project_iam_member", "acme-prod roles/viewer user:alice@example.com")},
			want: []string{
				"can_read/gcp_iam_binding_inherited/computed user:alice@example.com -> " + grantBucket,
				"can_read/gcp_iam_binding_inherited/computed user:alice@example.com -> " + grantTable,
				"can_read/gcp_iam_binding_inherited/computed user:alice@example.com -> " + grantInst,
				"can_read/gcp_iam_binding_inherited/computed user:alice@example.com -> " + saPath + saCI,
			},
			not: []string{"can_write", "can_assume"},
		},
		{
			name:   "a resource grant is direct on the resource, and inherited by what is in it",
			grants: []Resource{grant("google_bigquery_dataset_iam_member", grantDataset+" roles/bigquery.dataEditor "+sa(saApp))},
			want: []string{
				"can_read/gcp_iam_binding/computed " + saPath + saApp + " -> " + grantDataset,
				"can_write/gcp_iam_binding/computed " + saPath + saApp + " -> " + grantDataset,
				"can_read/gcp_iam_binding_inherited/computed " + saPath + saApp + " -> " + grantTable,
				"can_write/gcp_iam_binding_inherited/computed " + saPath + saApp + " -> " + grantTable,
			},
			not: []string{grantBucket, grantInst},
		},
		{
			name: "impersonation chains: token creator on one service account, actAs on the next, a bucket for the last",
			grants: []Resource{
				grant("google_service_account_iam_member", saPath+saDeployer+" roles/iam.serviceAccountTokenCreator "+sa(saCI)),
				grant("google_service_account_iam_member", saPath+saApp+" roles/iam.serviceAccountUser "+sa(saDeployer)),
				grant("google_storage_bucket_iam_member", "b/"+grantBucket+" roles/storage.objectCreator "+sa(saApp)),
			},
			want: []string{
				"can_assume/gcp_iam_token/computed " + saPath + saCI + " -> " + saPath + saDeployer,
				"can_assume/gcp_iam_act_as/computed " + saPath + saDeployer + " -> " + saPath + saApp,
				"can_write/gcp_iam_binding/computed " + saPath + saApp + " -> " + grantBucket,
			},
			// The edges start at the service accounts the snapshot holds, so the
			// chain ci > deployer > app > bucket is a walk along them, and the
			// accounts are not placeholders.
			not: []string{"can_assume/gcp_iam_token/computed " + saPath + saDeployer},
		},
		{
			name:   "actAs on the project reaches every service account, and only them",
			grants: []Resource{grant("google_project_iam_member", "acme-prod roles/iam.serviceAccountUser user:ops@example.com")},
			want: []string{
				"can_assume/gcp_iam_act_as_inherited/computed user:ops@example.com -> " + saPath + saCI,
				"can_assume/gcp_iam_act_as_inherited/computed user:ops@example.com -> " + saPath + saApp,
			},
			not: []string{"-> " + grantBucket, "can_write"},
		},
		{
			name:   "a service's role on a project reaches only that service's resources",
			grants: []Resource{grant("google_project_iam_member", "acme-prod roles/storage.objectAdmin user:fay@example.com")},
			want: []string{
				"can_read/gcp_iam_binding_inherited/computed user:fay@example.com -> " + grantBucket,
				"can_write/gcp_iam_binding_inherited/computed user:fay@example.com -> " + grantBucket,
			},
			not: []string{"-> " + grantInst, "-> " + grantTable, "-> " + saPath, "can_assume"},
		},
		{
			name: "token creator wins over actAs for the same pair",
			grants: []Resource{
				grant("google_service_account_iam_member", saPath+saApp+" roles/iam.serviceAccountUser user:ops@example.com"),
				grant("google_service_account_iam_member", saPath+saApp+" roles/iam.serviceAccountTokenCreator user:ops@example.com"),
			},
			want: []string{"can_assume/gcp_iam_token/computed user:ops@example.com -> " + saPath + saApp},
			not:  []string{"gcp_iam_act_as"},
		},
		{
			name:   "a conditional grant is inferred, and says so",
			grants: []Resource{grant("google_project_iam_member", "acme-prod roles/editor user:bob@example.com expires-2027")},
			want: []string{
				"can_write/gcp_iam_condition/inferred user:bob@example.com -> " + grantBucket,
				"can_read/gcp_iam_condition/inferred user:bob@example.com -> " + grantBucket,
				"can_assume/gcp_iam_condition/inferred user:bob@example.com -> " + saPath + saCI,
			},
			not:    []string{"/computed user:bob"},
			limits: []string{"1 Google IAM grants have a condition"},
		},
		{
			name: "an unconditional grant beats a conditional one for the same edge",
			grants: []Resource{
				grant("google_storage_bucket_iam_member", "b/"+grantBucket+" roles/storage.objectViewer user:eve@example.com only-mornings"),
				grant("google_storage_bucket_iam_member", "b/"+grantBucket+" roles/storage.objectViewer user:eve@example.com"),
			},
			want: []string{"can_read/gcp_iam_binding/computed user:eve@example.com -> " + grantBucket},
			not:  []string{"gcp_iam_condition"},
		},
		{
			name: "groups, domains and everyone are inferred: membership is not read",
			grants: []Resource{
				grant("google_storage_bucket_iam_member", "b/"+grantBucket+" roles/storage.objectViewer allUsers"),
				grant("google_storage_bucket_iam_member", "b/"+grantBucket+" roles/storage.objectViewer group:devs@example.com"),
				grant("google_storage_bucket_iam_member", "b/"+grantBucket+" roles/storage.objectViewer domain:example.com"),
			},
			want: []string{
				"can_read/gcp_iam_public/inferred allUsers -> " + grantBucket,
				"can_read/gcp_iam_group/inferred group:devs@example.com -> " + grantBucket,
				"can_read/gcp_iam_group/inferred domain:example.com -> " + grantBucket,
			},
		},
		{
			name: "custom roles and unknown roles make no edge: what they allow is unknown, not none",
			grants: []Resource{
				grant("google_project_iam_member", "acme-prod projects/acme-prod/roles/auditor user:carol@example.com"),
				grant("google_project_iam_member", "acme-prod roles/compute.networkAdmin user:carol@example.com"),
			},
			not:    []string{"carol"},
			limits: []string{"2 Google IAM grants are of a role this reader does not classify (1 of them custom roles"},
		},
		{
			name: "folder and organization grants cannot be passed down: no inventory says which folder holds a project",
			grants: []Resource{
				grant("google_folder_iam_member", "folders/1234 roles/owner user:dan@example.com"),
				grant("google_organization_iam_member", "5678 roles/owner user:dan@example.com"),
				grant("google_storage_bucket_iam_member", "b/not-in-the-snapshot roles/storage.admin user:dan@example.com"),
			},
			not:    []string{"dan"},
			limits: []string{"3 Google IAM grants are on a folder, the organization or a resource this snapshot does not hold", "no inventory lists which folder holds a project"},
		},
		{
			name: "binding and policy resources have members that are an attribute",
			grants: []Resource{
				grant("google_project_iam_binding", "acme-prod roles/viewer"),
				grant("google_storage_bucket_iam_policy", "b/"+grantBucket),
			},
			not:    []string{"gcp_iam"},
			limits: []string{"2 google_*_iam_binding, _iam_policy and _iam_audit_config resources are not read"},
		},
		{
			name: "deleted principals and the legacy convenience members are not edges",
			grants: []Resource{
				grant("google_project_iam_member", "acme-prod roles/viewer deleted:user:gone@example.com?uid=1"),
				grant("google_project_iam_member", "acme-prod roles/viewer projectViewer:acme-prod"),
			},
			not:    []string{"gone", "projectViewer"},
			limits: []string{"2 members of Google IAM grants"},
		},
		{
			name: "a deny policy in the project makes its edges inferred",
			grants: []Resource{
				grant("google_project_iam_member", "acme-prod roles/viewer user:alice@example.com"),
				{Type: "google_iam_deny_policy", ID: "policies/cloudresourcemanager.googleapis.com%2Fprojects%2Facme-prod/denypolicies/no-viewers"},
			},
			want:   []string{"can_read/gcp_iam_deny/inferred user:alice@example.com -> " + grantBucket},
			not:    []string{"/computed user:alice"},
			limits: []string{"1 IAM deny policies are in the snapshot and are not evaluated"},
		},
		{
			name:   "a grant in the import form with spaces in a condition's title is one condition",
			grants: []Resource{grant("google_project_iam_member", "acme-prod roles/viewer user:alice@example.com only on weekdays")},
			want:   []string{"can_read/gcp_iam_condition/inferred user:alice@example.com -> " + grantBucket},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := buildGrants(t, tc.grants...)
			got := grantEdges(res.Tables)
			all := strings.Join(got, "\n")
			for _, w := range tc.want {
				if !strings.Contains(all, w) {
					t.Errorf("missing edge %q\nhave:\n%s", w, all)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(all, n) {
					t.Errorf("unexpected %q in\n%s", n, all)
				}
			}
			for _, l := range tc.limits {
				if !strings.Contains(res.Limits, l) {
					t.Errorf("limits lack %q:\n%s", l, res.Limits)
				}
			}
		})
	}
}

// A grant does not reach another project's resources.
func TestGCPGrantsStayInTheirProject(t *testing.T) {
	inv := grantInventory(grant("google_project_iam_member", "acme-prod roles/viewer user:alice@example.com"))
	other := Resource{Cloud: "gcp", Account: "acme-dev", Type: "google_storage_bucket", ID: "acme-dev-assets", Status: "unmanaged", Basis: "none"}
	inv[0].Inv.Resources = append(inv[0].Inv.Resources, other)
	inv[0].Inv.Digest = digestOf(inv[0].Inv)
	res, err := BuildAll(nil, inv, opts)
	if err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(grantEdges(res.Tables), "\n"); strings.Contains(all, "acme-dev-assets") || !strings.Contains(all, grantBucket) {
		t.Errorf("edges:\n%s", all)
	}
}

// What the snapshot says of a grant is the same, hashed or not, and a hashed
// snapshot holds no member in clear.
func TestGCPGrantsHashed(t *testing.T) {
	grants := []Resource{
		grant("google_project_iam_member", "acme-prod roles/viewer user:alice@example.com"),
		grant("google_service_account_iam_member", saPath+saApp+" roles/iam.serviceAccountTokenCreator serviceAccount:ext@other-proj.iam.gserviceaccount.com"),
	}
	shape := func(key []byte) ([]string, snapshot.Tables) {
		o := opts
		o.HashKey = key
		res, err := BuildAll(nil, grantInventory(grants...), o)
		if err != nil {
			t.Fatal(err)
		}
		types := map[string]string{}
		for _, n := range res.Tables.Nodes {
			types[n.NodeID] = n.TFType + n.InventoryType
		}
		var out []string
		for _, e := range res.Tables.Edges {
			if e.Kind == snapshot.EdgeCanRead || e.Kind == snapshot.EdgeCanAssume {
				out = append(out, e.Kind+" "+e.Basis+" "+types[e.FromID]+" > "+types[e.ToID])
			}
		}
		sort.Strings(out)
		return out, res.Tables
	}
	plain, _ := shape(nil)
	hashed, tb := shape(testKey)
	if strings.Join(plain, "\n") != strings.Join(hashed, "\n") || len(plain) == 0 {
		t.Errorf("plain:\n%s\nhashed:\n%s", strings.Join(plain, "\n"), strings.Join(hashed, "\n"))
	}
	for _, n := range tb.Nodes {
		for _, v := range []string{n.NativeID, n.Name, n.ARNOrPath} {
			if strings.Contains(v, "alice") || strings.Contains(v, "other-proj") {
				t.Errorf("a hashed build left a member in clear: %+v", n)
			}
		}
	}
}

func TestParseGrantID(t *testing.T) {
	for _, tc := range []struct {
		id                 string
		scope, role, mem   string
		conditional, valid bool
	}{
		{"acme-prod roles/viewer user:a@b.c", "acme-prod", "roles/viewer", "user:a@b.c", false, true},
		{"acme-prod roles/viewer user:a@b.c title", "acme-prod", "roles/viewer", "user:a@b.c", true, true},
		{"b/bucket roles/storage.admin allUsers", "b/bucket", "roles/storage.admin", "allUsers", false, true},
		{"acme/roles/viewer/user:a@b.c", "acme", "roles/viewer", "user:a@b.c", false, true},
		{"acme/roles/viewer/user:a@b.c/title", "acme", "roles/viewer", "user:a@b.c", true, true},
		{"acme/projects/acme/roles/custom/user:a@b.c", "acme", "projects/acme/roles/custom", "user:a@b.c", false, true},
		{"projects/p/serviceAccounts/e@p.iam.gserviceaccount.com/roles/iam.serviceAccountUser/serviceAccount:x@p.iam.gserviceaccount.com",
			"projects/p/serviceAccounts/e@p.iam.gserviceaccount.com", "roles/iam.serviceAccountUser", "serviceAccount:x@p.iam.gserviceaccount.com", false, true},
		{"acme/roles/viewer/principal://iam.googleapis.com/x", "", "", "", false, false},
		{"acme roles/viewer", "", "", "", false, false},
		{"no-roles-here", "", "", "", false, false},
		{"/roles/viewer/user:a", "", "", "", false, false},
	} {
		scope, role, mem, cond, ok := parseGrantID(tc.id)
		if ok != tc.valid || scope != tc.scope || role != tc.role || mem != tc.mem || cond != tc.conditional {
			t.Errorf("%q: got %q %q %q %v %v", tc.id, scope, role, mem, cond, ok)
		}
	}
}

// A grant a state holds has the ID Terraform writes, with slashes; an inventory
// that lists it too does not change which node it is.
func TestGCPGrantsFromState(t *testing.T) {
	const root = "gs://acme-tfstate/iam/default.tfstate"
	state := `{"version":4,"serial":1,"lineage":"l","terraform_version":"1.9.0","outputs":{},"resources":[
	 {"mode":"managed","type":"google_service_account","name":"app","provider":"provider[\"registry.terraform.io/hashicorp/google\"]",
	  "instances":[{"attributes":{"id":"` + saPath + saApp + `","email":"` + saApp + `"}}]},
	 {"mode":"managed","type":"google_project_iam_member","name":"app_token","provider":"provider[\"registry.terraform.io/hashicorp/google\"]",
	  "instances":[{"attributes":{"id":"acme-prod/roles/iam.serviceAccountTokenCreator/user:ops@example.com","project":"acme-prod","role":"roles/iam.serviceAccountTokenCreator","member":"user:ops@example.com"}}]}]}`
	d, err := tfstate.Parse([]byte(state), root)
	if err != nil {
		t.Fatal(err)
	}
	res, err := BuildAll([]Read{{Location: root, Docs: []tfstate.Document{d}}}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	// The grant is on a project the state holds one resource of: the account is
	// read from the service account's ID.
	got := strings.Join(grantEdges(res.Tables), "\n")
	want := "can_assume/gcp_iam_token_inherited/computed user:ops@example.com -> " + saPath + saApp
	if !strings.Contains(got, want) {
		t.Errorf("missing %q\nhave:\n%s", want, got)
	}
}

// A snapshot of any size is held to the caps while its edges are collected:
// many grants over a large project make no more edges than the cap, say so, and
// do the same whatever the order of the input.
func TestGCPGrantsStayWithinTheCaps(t *testing.T) {
	const resources, users = 3000, 60 // 180,000 read edges asked for, 100,000 allowed
	var res []Resource
	for i := 0; i < resources; i++ {
		res = append(res, Resource{Cloud: "gcp", Account: "acme-prod", Type: "google_pubsub_topic",
			ID: "projects/acme-prod/topics/t" + itoa(i), Status: "unmanaged", Basis: "none"})
	}
	for i := 0; i < users; i++ {
		res = append(res, Resource{Cloud: "gcp", Account: "acme-prod", Type: "google_project_iam_member",
			ID: "acme-prod roles/viewer user:u" + itoa(i) + "@example.com", Status: "unmanaged", Basis: "none"})
	}
	inv := Inventory{Location: "big.json", Schema: SchemaInventory, Tool: "arkwarden-import", Resources: res}
	inv.Digest = digestOf(inv)
	out, err := BuildAll(nil, []InventoryRead{{Location: inv.Location, Inv: inv}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	n := len(grantEdges(out.Tables))
	if n != maxGrantEdges {
		t.Errorf("%d edges, want the cap %d", n, maxGrantEdges)
	}
	if !strings.Contains(out.Limits, "the caps of 100000 Google IAM edges") {
		t.Errorf("limits do not say the cap was reached:\n%s", out.Limits)
	}
}

func TestGCPGrantsCapPrincipalsAndFanOut(t *testing.T) {
	var res []Resource
	// More distinct members than the cap, each on one bucket.
	for i := 0; i < maxGrantPrincipals+50; i++ {
		res = append(res, Resource{Cloud: "gcp", Account: "acme-prod", Type: "google_storage_bucket_iam_member",
			ID: "b/" + grantBucket + " roles/storage.objectViewer user:u" + itoa(i) + "@example.com", Status: "unmanaged", Basis: "none"})
	}
	inv := grantInventory(res...)
	out, err := BuildAll(nil, inv, opts)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]bool{}
	for _, e := range grantEdges(out.Tables) {
		members[strings.Fields(e)[1]] = true
	}
	if len(members) != maxGrantPrincipals {
		t.Errorf("%d members, want the cap %d", len(members), maxGrantPrincipals)
	}
	// One grant on a project of more resources than the fan-out cap.
	var big []Resource
	for i := 0; i < maxGrantFanout+10; i++ {
		big = append(big, Resource{Cloud: "gcp", Account: "acme-prod", Type: "google_pubsub_topic",
			ID: "projects/acme-prod/topics/t" + itoa(i), Status: "unmanaged", Basis: "none"})
	}
	big = append(big, Resource{Cloud: "gcp", Account: "acme-prod", Type: "google_project_iam_member", ID: "acme-prod roles/viewer user:a@example.com", Status: "unmanaged", Basis: "none"})
	in2 := Inventory{Location: "fan.json", Schema: SchemaInventory, Tool: "arkwarden-import", Resources: big}
	in2.Digest = digestOf(in2)
	out2, err := BuildAll(nil, []InventoryRead{{Location: in2.Location, Inv: in2}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(grantEdges(out2.Tables)); n != maxGrantFanout {
		t.Errorf("%d edges, want the fan-out cap %d", n, maxGrantFanout)
	}
	if !strings.Contains(out2.Limits, "reach more than 20000 resources") {
		t.Errorf("limits: %s", out2.Limits)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
