// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/arkwarden-io/arkwarden-import/pkg/tfstate"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

const (
	azSub2      = "/subscriptions/66666666-2222-3333-4444-555555555555"
	azOtherRG   = azSub + "/resourceGroups/rg-other"
	azStorage   = azGroup + "/providers/Microsoft.Storage/storageAccounts/sa1"
	azStorage2  = azOtherRG + "/providers/Microsoft.Storage/storageAccounts/sa2"
	azStorage3  = azSub2 + "/resourceGroups/rg-x/providers/Microsoft.Storage/storageAccounts/sa3"
	azVault     = azGroup + "/providers/Microsoft.KeyVault/vaults/kv1"
	azIdentity  = azGroup + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/ua1"
	azMGRoot    = "/providers/Microsoft.Management/managementGroups/mg-root"
	azMGPlat    = "/providers/Microsoft.Management/managementGroups/mg-platform"
	azRoleDefs  = azSub + "/providers/Microsoft.Authorization/roleDefinitions/"
	azCustomID  = "cccccccc-0000-0000-0000-000000000001"
	azAlice     = "aaaaaaaa-0000-0000-0000-00000000000a"
	azBob       = "bbbbbbbb-0000-0000-0000-00000000000b"
	azCI        = "cccccccc-0000-0000-0000-0000000000ee"
	azTeam      = "dddddddd-0000-0000-0000-0000000000dd"
	azRoleBlobR = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1" // Storage Blob Data Reader
)

// azureInventory lists the resources the assignments are made over: two
// subscriptions, resource groups and a few resources of different types.
func azureInventory(extra ...Resource) []InventoryRead {
	r := func(sub, typ, id string) Resource {
		return Resource{Cloud: "azure", Account: sub, Type: typ, ID: id, Status: "unmanaged", Basis: "none"}
	}
	const s1, s2 = "11111111-2222-3333-4444-555555555555", "66666666-2222-3333-4444-555555555555"
	res := []Resource{
		r(s1, "azurerm_resource_group", azGroup),
		r(s1, "azurerm_resource_group", azOtherRG),
		r(s1, "azurerm_storage_account", azStorage),
		r(s1, "azurerm_storage_account", azStorage2),
		r(s1, "azurerm_key_vault", azVault),
		r(s1, "azurerm_linux_virtual_machine", azVM),
		r(s1, "azurerm_user_assigned_identity", azIdentity),
		r(s2, "azurerm_storage_account", azStorage3),
	}
	for _, e := range extra {
		e.Cloud, e.Status, e.Basis = "azure", "unmanaged", "none"
		if e.Account == "" {
			e.Account = s1
		}
		res = append(res, e)
	}
	inv := Inventory{Location: "azure.inventory.json", Schema: SchemaInventory, Tool: "arkwarden-import", Resources: res}
	inv.Digest = digestOf(inv)
	return []InventoryRead{{Location: inv.Location, Inv: inv}}
}

func azureInstance(typ, name, id string, a *tfstate.AzureRBAC) tfstate.Instance {
	return tfstate.Instance{
		Mode: "managed", Type: typ, Name: name, Address: typ + "." + name, ID: id, Azure: a,
		Provider: `provider["registry.terraform.io/hashicorp/azurerm"]`,
	}
}

// azureAssignment is an azurerm_role_assignment of a state. role is a role
// definition's name, or its ID where it starts with a slash.
func azureAssignment(name, scope, principal, ptype, role string, conditional bool) tfstate.Instance {
	a := &tfstate.AzureRBAC{PrincipalID: principal, PrincipalType: ptype, Scope: scope, Conditional: conditional}
	if strings.HasPrefix(role, "/") {
		a.RoleDefinitionID = role
	} else {
		a.RoleDefinitionName = role
	}
	return azureInstance("azurerm_role_assignment", name, scope+azRA+"00000000-0000-0000-0000-"+name+"000000000000"[:12-len(name)], a)
}

func azureCustomRole(perms ...tfstate.AzurePermissions) tfstate.Instance {
	return azureInstance("azurerm_role_definition", "custom", azRoleDefs+azCustomID+"|"+azSub, &tfstate.AzureRBAC{
		RoleID: azCustomID, RoleResourceID: azRoleDefs + azCustomID, RoleName: "custom", Permissions: perms, Scope: azSub,
	})
}

func azureBuild(t *testing.T, inv []InventoryRead, instances ...tfstate.Instance) Result {
	t.Helper()
	var reads []Read
	if len(instances) > 0 {
		reads = []Read{{Location: "terraform.tfstate", Docs: []tfstate.Document{{Source: "terraform.tfstate", Instances: instances}}}}
	}
	res, err := BuildAll(reads, inv, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(&res.Tables); err != nil {
		t.Fatal(err)
	}
	return res
}

// azureEdges lists the Azure access edges of a build as "kind/basis/confidence
// principal -> resource", each end by its native ID, sorted.
func azureEdges(tb snapshot.Tables) []string {
	label := map[string]string{}
	for _, n := range tb.Nodes {
		label[n.NodeID] = n.NativeID
	}
	var out []string
	for _, e := range tb.Edges {
		switch e.Kind {
		case snapshot.EdgeCanRead, snapshot.EdgeCanWrite, snapshot.EdgeCanAssume:
			if strings.HasPrefix(e.Basis, "azure_rbac") {
				out = append(out, e.Kind+"/"+e.Basis+"/"+e.Confidence+" "+label[e.FromID]+" -> "+label[e.ToID])
			}
		}
	}
	sort.Strings(out)
	return out
}

func lowerAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = strings.ToLower(s)
	}
	return out
}

func TestAzureGrants(t *testing.T) {
	blobPerms := tfstate.AzurePermissions{
		Actions:     []string{"Microsoft.Storage/*"},
		NotActions:  []string{"Microsoft.Storage/storageAccounts/write", "Microsoft.Storage/storageAccounts/delete"},
		DataActions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"},
	}
	for _, tc := range []struct {
		name      string
		instances []tfstate.Instance
		extra     []Resource
		want      []string // edges that must be there, exactly the ones for these resources
		wantOnly  bool     // no other edge
		not       []string // substrings no edge may have
		limits    []string
	}{
		{
			name:      "Reader at a subscription is inherited by every resource under it, and by none of another",
			instances: []tfstate.Instance{azureAssignment("1", azSub, azAlice, "User", "Reader", false)},
			want: []string{
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azStorage,
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azStorage2,
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azVM,
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azGroup,
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azIdentity,
			},
			not: []string{"can_write", "can_assume", azStorage3},
		},
		{
			name:      "Contributor at a resource group reaches only what is in the group; the group itself is direct",
			instances: []tfstate.Instance{azureAssignment("2", azGroup, azBob, "ServicePrincipal", "Contributor", false)},
			want: []string{
				"can_read/azure_rbac_assignment/computed " + azBob + " -> " + azGroup,
				"can_write/azure_rbac_assignment/computed " + azBob + " -> " + azGroup,
				"can_write/azure_rbac_inherited/computed " + azBob + " -> " + azStorage,
				"can_read/azure_rbac_inherited/computed " + azBob + " -> " + azVault,
				"can_assume/azure_rbac_assign_identity_inherited/computed " + azBob + " -> " + azIdentity,
			},
			not: []string{azStorage2, azOtherRG, azStorage3},
		},
		{
			name:      "an assignment at a resource is direct on it",
			instances: []tfstate.Instance{azureAssignment("3", azStorage, azAlice, "User", "Owner", false)},
			want: []string{
				"can_read/azure_rbac_assignment/computed " + azAlice + " -> " + azStorage,
				"can_write/azure_rbac_assignment/computed " + azAlice + " -> " + azStorage,
			},
			not: []string{azVM, azVault},
		},
		{
			name: "a management group reaches the subscriptions a state puts under it, through a group under it",
			instances: []tfstate.Instance{
				azureAssignment("4", azMGRoot, azAlice, "User", "Reader", false),
				azureInstance("azurerm_management_group", "platform", azMGPlat, &tfstate.AzureRBAC{ParentManagementGroupID: azMGRoot}),
				azureInstance("azurerm_management_group_subscription_association", "app", azMGPlat+"/subscriptions/x",
					&tfstate.AzureRBAC{ManagementGroupID: azMGPlat, SubscriptionID: azSub}),
				azureInstance("azurerm_management_group_subscription_association", "other", azMGRoot+"/subscriptions/y",
					&tfstate.AzureRBAC{ManagementGroupID: azMGRoot, SubscriptionID: "66666666-2222-3333-4444-555555555555"}),
			},
			want: []string{
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azStorage,
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azStorage3,
			},
		},
		{
			name: "a management group no state puts a subscription under is unplaced, and makes no edge",
			instances: []tfstate.Instance{
				azureAssignment("5", azMGPlat, azAlice, "User", "Owner", false),
				azureInstance("azurerm_management_group_subscription_association", "other", azMGRoot+"/subscriptions/y",
					&tfstate.AzureRBAC{ManagementGroupID: azMGRoot, SubscriptionID: azSub}),
			},
			wantOnly: true,
			limits:   []string{"1 Azure role assignments are at a scope the snapshot cannot place"},
		},
		{
			name: "a custom role: wildcards match and not_actions are taken out, so a storage account is read and not written",
			instances: []tfstate.Instance{
				azureCustomRole(blobPerms),
				azureAssignment("6", azSub, azAlice, "User", azRoleDefs+azCustomID, false),
			},
			want: []string{"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azStorage},
			not:  []string{"can_write", azVM, azVault, " -> " + azGroup + "\n"},
		},
		{
			name: "a custom role is found by name, whatever the case",
			instances: []tfstate.Instance{
				azureCustomRole(blobPerms),
				azureAssignment("7", azSub, azAlice, "User", "CUSTOM", false),
			},
			want: []string{"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azStorage},
		},
		{
			name: "a not_action is not a deny: a second block of the role allows what the first took out",
			instances: []tfstate.Instance{
				azureCustomRole(
					tfstate.AzurePermissions{Actions: []string{"*"}, NotActions: []string{"Microsoft.Storage/storageAccounts/write"}},
					tfstate.AzurePermissions{Actions: []string{"Microsoft.Storage/storageAccounts/write"}}),
				azureAssignment("8", azStorage, azAlice, "User", azRoleDefs+azCustomID, false),
			},
			want: []string{"can_write/azure_rbac_assignment/computed " + azAlice + " -> " + azStorage},
		},
		{
			name: "a not_action of the same block takes the action out, for the whole type",
			instances: []tfstate.Instance{
				azureCustomRole(tfstate.AzurePermissions{Actions: []string{"*"}, NotActions: []string{"Microsoft.Storage/*"}}),
				azureAssignment("9", azSub, azAlice, "User", azRoleDefs+azCustomID, false),
			},
			want: []string{"can_write/azure_rbac_inherited/computed " + azAlice + " -> " + azVM},
			not:  []string{azStorage, azStorage2},
		},
		{
			name:      "a built-in role of the table: Storage Blob Data Reader reads storage accounts through its data action, and nothing else",
			instances: []tfstate.Instance{azureAssignment("a", azSub, azCI, "ServicePrincipal", "Storage Blob Data Reader", false)},
			want: []string{
				"can_read/azure_rbac_inherited/computed " + azCI + " -> " + azStorage,
				"can_read/azure_rbac_inherited/computed " + azCI + " -> " + azStorage2,
			},
			not: []string{"can_write", azVM, azVault, azIdentity, " -> " + azGroup + "\n"},
		},
		{
			name:      "a built-in role named by ID",
			instances: []tfstate.Instance{azureAssignment("b", azSub, azCI, "ServicePrincipal", azRoleDefs+strings.ToUpper(azRoleBlobR), false)},
			want:      []string{"can_read/azure_rbac_inherited/computed " + azCI + " -> " + azStorage},
		},
		{
			name:      "Key Vault Secrets User reads a vault through an action named getSecret, and writes nothing",
			instances: []tfstate.Instance{azureAssignment("c", azVault, azCI, "ServicePrincipal", "Key Vault Secrets User", false)},
			want:      []string{"can_read/azure_rbac_assignment/computed " + azCI + " -> " + azVault},
			not:       []string{"can_write"},
		},
		{
			name: "a built-in role a state reads with a data source gives its permissions to a role the table lacks",
			instances: []tfstate.Instance{
				{Mode: "data", Type: "azurerm_role_definition", Name: "x", Address: "data.azurerm_role_definition.x", Provider: "azurerm",
					ID: azRoleDefs + "99999999-0000-0000-0000-000000000001", Azure: &tfstate.AzureRBAC{
						RoleID: "99999999-0000-0000-0000-000000000001", RoleName: "Some New Role", RoleType: "BuiltInRole",
						Permissions: []tfstate.AzurePermissions{{Actions: []string{"Microsoft.Compute/virtualMachines/read"}}}}},
				azureAssignment("d", azSub, azAlice, "User", "Some New Role", false),
			},
			want:     []string{"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azVM},
			wantOnly: true,
		},
		{
			name: "a condition makes the edges inferred, and says so in the basis",
			instances: []tfstate.Instance{
				azureAssignment("e", azStorage, azAlice, "User", "Storage Blob Data Reader", true),
			},
			want:     []string{"can_read/azure_rbac_condition/inferred " + azAlice + " -> " + azStorage},
			wantOnly: true,
			limits:   []string{"1 Azure role assignments have a condition"},
		},
		{
			name:      "a group's members are not in the snapshot: inferred",
			instances: []tfstate.Instance{azureAssignment("f", azStorage, azTeam, "Group", "Reader", false)},
			want:      []string{"can_read/azure_rbac_group/inferred " + azTeam + " -> " + azStorage},
			wantOnly:  true,
		},
		{
			name:      "a principal of no known type is treated as a group",
			instances: []tfstate.Instance{azureAssignment("g", azStorage, azTeam, "", "Reader", false)},
			want:      []string{"can_read/azure_rbac_group/inferred " + azTeam + " -> " + azStorage},
		},
		{
			name:      "Managed Identity Operator can assign an identity, which holds only under the looser reading of its wildcard: inferred",
			instances: []tfstate.Instance{azureAssignment("h", azSub, azBob, "User", "Managed Identity Operator", false)},
			want:      []string{"can_assume/azure_rbac_wildcard/inferred " + azBob + " -> " + azIdentity},
			not:       []string{"can_write"},
		},
		{
			name:      "a deny assignment at a resource group makes the edges under it inferred, and not those outside it",
			extra:     []Resource{{Type: "azapi_resource", ID: azGroup + "/providers/Microsoft.Authorization/denyAssignments/d1"}},
			instances: []tfstate.Instance{azureAssignment("i", azSub, azAlice, "User", "Reader", false)},
			want: []string{
				"can_read/azure_rbac_deny/inferred " + azAlice + " -> " + azStorage,
				"can_read/azure_rbac_deny/inferred " + azAlice + " -> " + azVM,
				"can_read/azure_rbac_inherited/computed " + azAlice + " -> " + azStorage2,
			},
			limits: []string{"1 Azure deny assignments are in the snapshot and are not evaluated"},
		},
		{
			name:      "a role no state defines and the table lacks is unknown: no edge, and counted",
			instances: []tfstate.Instance{azureAssignment("j", azSub, azAlice, "User", azRoleDefs+"12345678-0000-0000-0000-000000000000", false)},
			wantOnly:  true,
			limits:    []string{"1 Azure role assignments are of a role whose permissions are not known"},
		},
		{
			name: "a role definition with no permissions in the state is unknown too, not none",
			instances: []tfstate.Instance{
				azureCustomRole(),
				azureAssignment("k", azSub, azAlice, "User", azRoleDefs+azCustomID, false),
			},
			wantOnly: true,
			limits:   []string{"1 Azure role assignments are of a role whose permissions are not known"},
		},
		{
			name:      "a principal that is not an object ID has no edge",
			instances: []tfstate.Instance{azureAssignment("l", azSub, "not-a-guid", "User", "Reader", false)},
			wantOnly:  true,
			limits:    []string{"1 Azure role assignments have a principal ID that is not an object ID"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := azureBuild(t, azureInventory(tc.extra...), tc.instances...)
			got := azureEdges(res.Tables)
			joined := strings.Join(got, "\n") + "\n"
			// Azure IDs are lower case in a snapshot.
			for _, w := range lowerAll(tc.want) {
				if !strings.Contains(joined, w) {
					t.Errorf("missing %q in:\n%s", w, joined)
				}
			}
			for _, n := range lowerAll(tc.not) {
				if strings.Contains(joined, n) {
					t.Errorf("an edge has %q:\n%s", n, joined)
				}
			}
			if tc.wantOnly && len(got) != len(tc.want) {
				t.Errorf("%d edges, want %d:\n%s", len(got), len(tc.want), joined)
			}
			for _, l := range tc.limits {
				if !strings.Contains(res.Limits, l) {
					t.Errorf("limits lack %q:\n%s", l, res.Limits)
				}
			}
		})
	}
}

// An assignment an inventory lists and no state holds has no principal or
// role: no edge, and the limits count it by the level of its scope.
func TestAzureAssignmentsWithoutAttributesMakeNoEdge(t *testing.T) {
	r := func(id string) Resource { return Resource{Type: "azurerm_role_assignment", ID: id} }
	res := azureBuild(t, azureInventory(
		r("/providers/Microsoft.Management/managementGroups/mg-root"+azRA+"a1"),
		r(azSub+azRA+"a2"),
		r(azGroup+azRA+"a3"),
		r(azGroup+azRA+"a3b"),
		r(azVM+azRA+"a4"),
		Resource{Type: "azurerm_role_definition", ID: azSub + "/providers/Microsoft.Authorization/roleDefinitions/d1"},
	))
	if got := azureEdges(res.Tables); len(got) != 0 {
		t.Errorf("edges: %v", got)
	}
	for _, want := range []string{
		"can_read, can_write and can_assume edges for Azure come only from the role assignments a state holds the attributes of",
		"Deny assignments are not listed by ArkWarden Import",
		"5 Azure role assignments are in the snapshot, made at 1 management groups, 1 subscriptions, 2 resource groups and 1 resources (0 of a shape",
		"5 Azure role assignments have no principal or role in the snapshot",
		"1 Azure role definitions are in the snapshot.",
	} {
		if !strings.Contains(res.Limits, want) {
			t.Errorf("limits lack %q:\n%s", want, res.Limits)
		}
	}
}

// What the edges say does not depend on the order the state lists its
// resources in.
func TestAzureGrantsDoNotDependOnOrder(t *testing.T) {
	ins := []tfstate.Instance{
		azureCustomRole(tfstate.AzurePermissions{Actions: []string{"Microsoft.Storage/*"}, NotActions: []string{"Microsoft.Storage/storageAccounts/write"}}),
		azureAssignment("1", azSub, azAlice, "User", "Reader", false),
		azureAssignment("2", azGroup, azAlice, "User", azRoleDefs+azCustomID, false),
		azureAssignment("3", azSub, azBob, "Group", "Contributor", false),
		azureAssignment("4", azStorage, azAlice, "User", "Owner", true),
	}
	want := azureEdges(azureBuild(t, azureInventory(), ins...).Tables)
	if len(want) == 0 {
		t.Fatal("no edges")
	}
	rev := slicesReversed(ins)
	if got := azureEdges(azureBuild(t, azureInventory(), rev...).Tables); !reflect.DeepEqual(got, want) {
		t.Errorf("the edges depend on the order:\n%v\n%v", got, want)
	}
}

func slicesReversed(in []tfstate.Instance) []tfstate.Instance {
	out := make([]tfstate.Instance, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

// Where two assignments give the same edge, the stronger confidence and then
// the direct one is kept.
func TestAzureGrantsKeepTheStrongerEdge(t *testing.T) {
	res := azureBuild(t, azureInventory(),
		azureAssignment("1", azStorage, azAlice, "User", "Reader", true),
		azureAssignment("2", azSub, azAlice, "User", "Reader", false))
	got := strings.Join(azureEdges(res.Tables), "\n")
	if !strings.Contains(got, strings.ToLower("can_read/azure_rbac_inherited/computed "+azAlice+" -> "+azStorage)) || strings.Contains(got, "azure_rbac_condition") {
		t.Errorf("edges:\n%s", got)
	}
}

// A grant over more resources than the fan-out cap, and more edges than the
// edge cap, are held to the caps while the edges are collected.
func TestAzureGrantsStayWithinTheCaps(t *testing.T) {
	var res []Resource
	for i := 0; i < maxGrantFanout+10; i++ {
		res = append(res, Resource{Type: "azurerm_storage_account", ID: azGroup + "/providers/Microsoft.Storage/storageAccounts/s" + itoa(i)})
	}
	out := azureBuild(t, azureInventory(res...), azureAssignment("1", azSub, azAlice, "User", "Reader", false))
	reads := 0
	for _, e := range azureEdges(out.Tables) {
		if strings.Contains(e, "storageAccounts/s") {
			reads++
		}
	}
	if reads > maxGrantFanout {
		t.Errorf("%d edges to the new accounts, over the fan-out cap %d", reads, maxGrantFanout)
	}
	if !strings.Contains(out.Limits, "reach more than 20000 resources") {
		t.Errorf("limits: %s", out.Limits)
	}

	// 60 principals over 3000 resources is 180,000 edges asked for.
	res = res[:0]
	for i := 0; i < 3000; i++ {
		res = append(res, Resource{Type: "azurerm_storage_account", ID: azGroup + "/providers/Microsoft.Storage/storageAccounts/s" + itoa(i)})
	}
	var ins []tfstate.Instance
	for i := 0; i < 60; i++ {
		p := "aaaaaaaa-0000-0000-0000-" + strings.Repeat("0", 12-len(itoa(i))) + itoa(i)
		ins = append(ins, azureAssignment("a"+itoa(i), azSub, p, "User", "Reader", false))
	}
	out = azureBuild(t, azureInventory(res...), ins...)
	if n := len(azureEdges(out.Tables)); n != maxGrantEdges {
		t.Errorf("%d edges, want the cap %d", n, maxGrantEdges)
	}
	if !strings.Contains(out.Limits, "the caps of 100000 Azure edges") {
		t.Errorf("limits do not say the cap was reached:\n%s", out.Limits)
	}
}

// The wildcard and the type tests of the permission matcher.
func TestAzureRoleAccess(t *testing.T) {
	const sa, vm, vault = "microsoft.storage/storageaccounts", "microsoft.compute/virtualmachines", "microsoft.keyvault/vaults"
	for _, tc := range []struct {
		name  string
		perms []tfstate.AzurePermissions
		typ   string
		want  azureAccess
	}{
		{"everything", []tfstate.AzurePermissions{{Actions: []string{"*"}}}, vm, azureAccess{azureSure, azureSure, 0}},
		{"read of any type", []tfstate.AzurePermissions{{Actions: []string{"*/read"}}}, vm, azureAccess{azureSure, 0, 0}},
		{"a provider", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.Compute/*"}}}, vm, azureAccess{azureSure, azureSure, 0}},
		{"another provider", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.Compute/*"}}}, sa, azureAccess{}},
		{"an action on a child type counts for the resource it is under", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.Compute/virtualMachines/extensions/write"}}}, vm, azureAccess{write: azureSure}},
		{"a sibling type is not the type", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.Compute/virtualMachineScaleSets/write"}}}, vm, azureAccess{}},
		{"a child type's read is the type's data", []tfstate.AzurePermissions{{DataActions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"}}}, sa, azureAccess{read: azureSure}},
		{"a wildcard in the middle", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.KeyVault/vaults/*/read"}}}, vault, azureAccess{read: azureSure}},
		{"not_actions in the block", []tfstate.AzurePermissions{{Actions: []string{"*"}, NotActions: []string{"*/write", "*/delete"}}}, vm, azureAccess{read: azureSure}},
		{"not_data_actions in the block", []tfstate.AzurePermissions{{DataActions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"}, NotDataActions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"}}}, sa, azureAccess{read: azureSure}},
		{"not_actions are not data actions", []tfstate.AzurePermissions{{DataActions: []string{"Microsoft.Storage/*"}, NotActions: []string{"Microsoft.Storage/*"}}}, sa, azureAccess{azureSure, azureSure, 0}},
		{"an action that is neither a read nor a write", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.Compute/virtualMachines/restart/action"}}}, vm, azureAccess{}},
		{"an action that reads", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.Storage/storageAccounts/listKeys/action"}}}, sa, azureAccess{read: azureSure}},
		{"case is not matched", []tfstate.AzurePermissions{{Actions: []string{"MICROSOFT.COMPUTE/VIRTUALMACHINES/READ"}}}, vm, azureAccess{read: azureSure}},
		{"assigning an identity", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"}}}, azureIdentityType, azureAccess{assign: azureSure}},
		{"the same, by a wildcard of the looser kind", []tfstate.AzurePermissions{{Actions: []string{"Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action"}}}, azureIdentityType, azureAccess{assign: azureLoose}},
		{"no permissions", nil, vm, azureAccess{}},
	} {
		if got := newAzureRole(tc.perms).access(tc.typ); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestAzureMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "microsoft.compute/virtualmachines/read", true},
		{"*/read", "microsoft.compute/virtualmachines/read", true},
		{"*/read", "microsoft.compute/virtualmachines/write", false},
		{"microsoft.compute/*", "microsoft.compute/virtualmachines/read", true},
		{"microsoft.compute/*", "microsoft.storage/x/read", false},
		{"a/*/c", "a/b/c", true},
		{"a/*/c", "a/c", false},
		{"a/*/c/*/e", "a/b/c/d/e", true},
		{"a*", "a", true},
		{"*a", "a", true},
		{"a*a", "a", false},
		{"ab*ba", "aba", false},
		{"a?c", "abc", false}, // ? is not a wildcard
		{"a?c", "a?c", true},
	} {
		if got := azureMatch(tc.pattern, tc.name); got != tc.want {
			t.Errorf("azureMatch(%q, %q) = %v", tc.pattern, tc.name, got)
		}
	}
	if azureMatch("a/*/c", "a/c") || !azureMatchLoose("a/*/c", "a/c") {
		t.Error("the looser reading lets /*/ stand for /")
	}
}

func TestAzureResourceType(t *testing.T) {
	for id, want := range map[string]string{
		azSub:                               "microsoft.resources/subscriptions",
		azGroup:                             "microsoft.resources/subscriptions/resourcegroups",
		azStorage:                           "microsoft.storage/storageaccounts",
		azStorage + "/blobServices/default": "microsoft.storage/storageaccounts/blobservices",
		azStorage + "/providers/Microsoft.Authorization/locks/l": "microsoft.authorization/locks",
		azVM + "/extensions/x": "microsoft.compute/virtualmachines/extensions",
		azGroup + "/providers/Microsoft.Sql/servers/s/databases/d": "microsoft.sql/servers/databases",
		"/tenants/t": "",
	} {
		if got := azureResourceType(id); got != want {
			t.Errorf("azureResourceType(%q) = %q, want %q", id, got, want)
		}
	}
}

// Every role of the table has a GUID and a name, no two share either, and each
// reads as the permissions it was copied as.
func TestAzureBuiltinTable(t *testing.T) {
	ids, names := map[string]bool{}, map[string]bool{}
	for _, r := range azureBuiltinRoles {
		if !azureGUID.MatchString(r.id) || r.name == "" || len(r.permissions) == 0 {
			t.Errorf("%+v", r)
		}
		if ids[r.id] || names[strings.ToLower(r.name)] {
			t.Errorf("%s is twice in the table", r.name)
		}
		ids[r.id], names[strings.ToLower(r.name)] = true, true
	}
	// The three roles everyone knows, by their documented GUIDs.
	for name, id := range map[string]string{
		"owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c",
		"reader": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
	} {
		if r := azureBuiltinByName[name]; r == nil || r.id != id {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// With --hash-ids, the object ID of a principal and the IDs of what it reaches
// are hashed like every other ID: none is in the tables, and the edges stay.
func TestAzureGrantsAreHashedWithTheRest(t *testing.T) {
	o := opts
	o.HashKey = []byte("0123456789abcdef0123456789abcdef")
	reads := []Read{{Location: "terraform.tfstate", Docs: []tfstate.Document{{Source: "terraform.tfstate", Instances: []tfstate.Instance{
		azureAssignment("1", azSub, azAlice, "User", "Reader", false)}}}}}
	res, err := BuildAll(reads, azureInventory(), o)
	if err != nil {
		t.Fatal(err)
	}
	edges := 0
	for _, e := range res.Tables.Edges {
		if strings.HasPrefix(e.Basis, "azure_rbac") {
			edges++
		}
	}
	if edges == 0 {
		t.Fatal("no edges")
	}
	for _, n := range res.Tables.Nodes {
		for _, v := range []string{n.NativeID, n.Name, n.ARNOrPath} {
			if strings.Contains(strings.ToLower(v), azAlice) {
				t.Errorf("the principal is in node %+v", n)
			}
		}
	}
}

// A deny assignment whose ID has no scope this reader places may be anywhere:
// it makes every edge inferred and never panics, whatever the ID.
func TestAzureMalformedDenyAssignments(t *testing.T) {
	const marker = "/providers/Microsoft.Authorization/denyAssignments/d1"
	for _, id := range []string{
		"/subscriptions" + marker,
		"/subscriptions/" + marker,
		"/tenants/t1" + marker,
		"/providers/Microsoft.Management/managementGroups/unknown" + marker,
		marker,
		"x" + marker,
	} {
		res := azureBuild(t, azureInventory(Resource{Type: "azapi_resource", ID: id}),
			azureAssignment("1", azSub, azAlice, "User", "Reader", false))
		got := strings.Join(azureEdges(res.Tables), "\n")
		if !strings.Contains(got, "azure_rbac_deny/inferred") || strings.Contains(got, "azure_rbac_inherited/computed") {
			t.Errorf("%s: edges:\n%s", id, got)
		}
	}
}

func TestAzureUnderNeverPanics(t *testing.T) {
	x := &azureIndex{bySub: map[string][]azureTarget{}, mgSubs: map[string][]string{}}
	for _, scope := range []string{"", "/", "/subscriptions", "/subscriptions/", "subscriptions", "/x", "//"} {
		for _, level := range []string{"", "subscription", "resource_group", "resource", "management_group"} {
			work := 0
			if _, _, placed := x.under(scope, level, 10, &work); placed && level != "management_group" {
				t.Errorf("%q at %q is placed", scope, level)
			}
		}
	}
}

func FuzzAzureDenyScope(f *testing.F) {
	for _, s := range []string{"", "/subscriptions" + azRA, azSub + "/providers/Microsoft.Authorization/denyAssignments/d", "\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, id string) {
		scope, level := azureScopeBefore(id, azureDenyMarker)
		x := &azureIndex{bySub: map[string][]azureTarget{}, mgSubs: map[string][]string{}}
		work := 0
		x.under(scope, level, 10, &work)
	})
}

// azureLargeIndex is a subscription of n resources in a resource group no
// grant below looks at, and the few in the group that one does.
func azureLargeIndex(n int, matching int) *azureIndex {
	const sub = "00000000-0000-0000-0000-000000000001"
	var ts []azureTarget
	for i := 0; i < n; i++ {
		ts = append(ts, azureTarget{node: "other" + itoa(i), id: "/subscriptions/" + sub + "/resourcegroups/other/providers/microsoft.storage/storageaccounts/s" + itoa(i), typ: "microsoft.storage/storageaccounts"})
	}
	for i := 0; i < matching; i++ {
		ts = append(ts, azureTarget{node: "mine" + itoa(i), id: "/subscriptions/" + sub + "/resourcegroups/mine/providers/microsoft.storage/storageaccounts/m" + itoa(i), typ: "microsoft.storage/storageaccounts"})
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].id < ts[j].id })
	return &azureIndex{bySub: map[string][]azureTarget{sub: ts}, byID: map[string][]azureTarget{sub: ts}, mgSubs: map[string][]string{}}
}

// Resources a grant does not reach do not spend the budget of work: a scope
// of a few resources in a subscription of more than the budget is still read
// in full, however many grants are made at it.
func TestAzureUnderSpendsTheBudgetOnlyOnMatches(t *testing.T) {
	x := azureLargeIndex(maxGrantWork+50000, 3)
	scope := "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/mine"
	work := 0
	for i := 0; i < 500; i++ {
		ts, capped, placed := x.under(scope, "resource_group", maxGrantFanout, &work)
		if !placed || capped || len(ts) != 3 {
			t.Fatalf("grant %d: %d targets, capped %v, placed %v", i, len(ts), capped, placed)
		}
	}
	if work != 1500 {
		t.Errorf("work is %d, want 1500: 500 grants of 3 resources", work)
	}
}

// When the matches themselves use up the budget, the walk stops, says it was
// capped and the grant is counted under the budget and not the fan-out.
func TestAzureUnderStopsAtTheBudgetOfMatches(t *testing.T) {
	x := azureLargeIndex(10, maxGrantWork/2+10)
	scope := "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/mine"
	work := 0
	for i := 0; i < 2; i++ {
		ts, capped, _ := x.under(scope, "resource_group", maxGrantWork, &work)
		if i == 0 && (capped || len(ts) != maxGrantWork/2+10) {
			t.Fatalf("first: %d targets, capped %v", len(ts), capped)
		}
		if i == 1 && (!capped || len(ts) != maxGrantWork-(maxGrantWork/2+10)) {
			t.Fatalf("second: %d targets, capped %v", len(ts), capped)
		}
	}
	if work != maxGrantWork {
		t.Errorf("work is %d, want %d", work, maxGrantWork)
	}
}

// The edges of a grant over a few resources are made, and the manifest says
// nothing was left out, when most of the subscription is somewhere else.
func TestAzureGrantsOverASmallScopeInALargeSubscription(t *testing.T) {
	var res []Resource
	for i := 0; i < 30000; i++ {
		res = append(res, Resource{Type: "azurerm_storage_account", ID: azGroup + "/providers/Microsoft.Storage/storageAccounts/big" + itoa(i)})
	}
	other := azSub + "/resourceGroups/other"
	res = append(res, Resource{Type: "azurerm_storage_account", ID: other + "/providers/Microsoft.Storage/storageAccounts/mine"})
	out := azureBuild(t, azureInventory(res...), azureAssignment("1", other, azAlice, "User", "Reader", false))
	got := strings.Join(azureEdges(out.Tables), "\n")
	if !strings.Contains(got, strings.ToLower(azAlice+" -> "+other+"/providers/Microsoft.Storage/storageAccounts/mine")) {
		t.Errorf("edges:\n%s", got)
	}
	if strings.Contains(out.Limits, "caps of") {
		t.Errorf("limits say a cap was reached:\n%s", out.Limits)
	}
}
