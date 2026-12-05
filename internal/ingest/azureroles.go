// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"strings"

	"github.com/arkwarden-io/arkwarden-import/pkg/tfstate"
)

// azureBuiltin is a built-in role of Azure whose permissions Microsoft
// publishes: the GUID every tenant has it under, its name and its permissions
// blocks.
type azureBuiltin struct {
	id, name    string
	permissions []tfstate.AzurePermissions
}

// azureBuiltinRoles are the built-in roles this package knows, copied from the
// JSON Microsoft shows for each role on 2026-12-05 (the "actions",
// "notActions", "dataActions" and "notDataActions" of its "permissions", and
// its "name", the GUID). The URL of the page is above each role. The table is
// small on purpose: a role missing from it is "unknown", not "none", and an
// assignment of it makes no edge, unless the state reads the role with a
// data source (azurerm_role_definition), which gives its permissions. Microsoft
// changes a built-in role now and then; a role changed since the date above
// is judged by what it was.
var azureBuiltinRoles = []azureBuiltin{
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/privileged
	{id: "b24988ac-6180-42a0-ab88-20f7382dd24c", name: "Contributor", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"*"}, NotActions: []string{"Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write", "Microsoft.Authorization/elevateAccess/Action", "Microsoft.Blueprint/blueprintAssignments/write", "Microsoft.Blueprint/blueprintAssignments/delete", "Microsoft.Compute/galleries/share/action", "Microsoft.Purview/consents/write", "Microsoft.Purview/consents/delete", "Microsoft.Resources/deploymentStacks/manageDenySetting/action", "Microsoft.Subscription/cancel/action", "Microsoft.Subscription/enable/action"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security
	{id: "00482a5a-887f-4fb3-b363-3b7fe8e74483", name: "Key Vault Administrator", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.Resources/deployments/*", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Support/*", "Microsoft.KeyVault/checkNameAvailability/read", "Microsoft.KeyVault/deletedVaults/read", "Microsoft.KeyVault/locations/*/read", "Microsoft.KeyVault/vaults/*/read", "Microsoft.KeyVault/operations/read"}, DataActions: []string{"Microsoft.KeyVault/vaults/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security
	{id: "f25e0fa2-a7c8-4377-a976-54943a77a395", name: "Key Vault Contributor", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.KeyVault/*", "Microsoft.Resources/deployments/*", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Support/*"}, NotActions: []string{"Microsoft.KeyVault/locations/deletedVaults/purge/action", "Microsoft.KeyVault/hsmPools/*", "Microsoft.KeyVault/managedHsms/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security
	{id: "12338af0-0e69-4776-bea7-57ae8d297424", name: "Key Vault Crypto User", permissions: []tfstate.AzurePermissions{
		{DataActions: []string{"Microsoft.KeyVault/vaults/keys/read", "Microsoft.KeyVault/vaults/keys/update/action", "Microsoft.KeyVault/vaults/keys/backup/action", "Microsoft.KeyVault/vaults/keys/encrypt/action", "Microsoft.KeyVault/vaults/keys/decrypt/action", "Microsoft.KeyVault/vaults/keys/wrap/action", "Microsoft.KeyVault/vaults/keys/unwrap/action", "Microsoft.KeyVault/vaults/keys/sign/action", "Microsoft.KeyVault/vaults/keys/verify/action"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security
	{id: "21090545-7ca7-4776-b22c-e363652d74d2", name: "Key Vault Reader", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Support/*", "Microsoft.KeyVault/checkNameAvailability/read", "Microsoft.KeyVault/deletedVaults/read", "Microsoft.KeyVault/locations/*/read", "Microsoft.KeyVault/vaults/*/read", "Microsoft.KeyVault/operations/read"}, DataActions: []string{"Microsoft.KeyVault/vaults/*/read", "Microsoft.KeyVault/vaults/secrets/readMetadata/action"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security
	{id: "b86a8fe4-44ce-4948-aee5-eccb2c155cd7", name: "Key Vault Secrets Officer", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.Resources/deployments/*", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Support/*", "Microsoft.KeyVault/checkNameAvailability/read", "Microsoft.KeyVault/deletedVaults/read", "Microsoft.KeyVault/locations/*/read", "Microsoft.KeyVault/vaults/*/read", "Microsoft.KeyVault/operations/read"}, DataActions: []string{"Microsoft.KeyVault/vaults/secrets/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security
	{id: "4633458b-17de-408a-b874-0445c86b69e6", name: "Key Vault Secrets User", permissions: []tfstate.AzurePermissions{
		{DataActions: []string{"Microsoft.KeyVault/vaults/secrets/getSecret/action", "Microsoft.KeyVault/vaults/secrets/readMetadata/action"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/identity
	{id: "e40ec5ca-96e0-45a2-b4ff-59039f2c2b59", name: "Managed Identity Contributor", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.ManagedIdentity/userAssignedIdentities/read", "Microsoft.ManagedIdentity/userAssignedIdentities/write", "Microsoft.ManagedIdentity/userAssignedIdentities/delete", "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read", "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write", "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/delete", "Microsoft.ManagedIdentity/userAssignedIdentities/revokeTokens/action", "Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Resources/deployments/*", "Microsoft.Support/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/identity
	{id: "f1a07417-d97a-45cb-824c-7a7467783830", name: "Managed Identity Operator", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.ManagedIdentity/userAssignedIdentities/*/read", "Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action", "Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Resources/deployments/*", "Microsoft.Support/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/privileged
	{id: "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", name: "Owner", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general
	{id: "acdd72a7-3385-48ef-bd42-f606fba81ae7", name: "Reader", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"*/read"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/privileged
	{id: "f58310d9-a9f6-439a-9e8d-f62e7b41a168", name: "Role Based Access Control Administrator", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Authorization/roleAssignments/write", "Microsoft.Authorization/roleAssignments/delete", "*/read", "Microsoft.Support/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage
	{id: "17d1049b-9a84-46fb-8f53-869881c3d3ab", name: "Storage Account Contributor", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.Insights/diagnosticSettings/*", "Microsoft.Network/virtualNetworks/subnets/joinViaServiceEndpoint/action", "Microsoft.ResourceHealth/availabilityStatuses/read", "Microsoft.Resources/deployments/*", "Microsoft.Resources/subscriptions/resourceGroups/read", "Microsoft.Storage/storageAccounts/*", "Microsoft.Support/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage
	{id: "ba92f5b4-2d11-453d-a403-e96b0029c9fe", name: "Storage Blob Data Contributor", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/delete", "Microsoft.Storage/storageAccounts/blobServices/containers/read", "Microsoft.Storage/storageAccounts/blobServices/containers/write", "Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action"}, DataActions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/move/action", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage
	{id: "b7e6dc6d-f1e8-4753-8033-0f276bb0955b", name: "Storage Blob Data Owner", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/*", "Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action"}, DataActions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage
	{id: "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1", name: "Storage Blob Data Reader", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/read", "Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action"}, DataActions: []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"}}}},
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/privileged
	{id: "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", name: "User Access Administrator", permissions: []tfstate.AzurePermissions{
		{Actions: []string{"*/read", "Microsoft.Authorization/*", "Microsoft.Support/*"}}}},
}

// azureBuiltinByID and azureBuiltinByName index azureBuiltinRoles by GUID and
// by lower case name.
var azureBuiltinByID, azureBuiltinByName = func() (map[string]*azureBuiltin, map[string]*azureBuiltin) {
	byID, byName := map[string]*azureBuiltin{}, map[string]*azureBuiltin{}
	for i := range azureBuiltinRoles {
		r := &azureBuiltinRoles[i]
		byID[strings.ToLower(r.id)] = r
		byName[strings.ToLower(r.name)] = r
	}
	return byID, byName
}()
