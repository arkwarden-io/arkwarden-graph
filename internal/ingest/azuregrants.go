// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// azureAssignmentScope reads where an Azure role assignment is made from its
// resource ID, which is the scope followed by
// /providers/Microsoft.Authorization/roleAssignments/<guid>. It returns the
// scope and its level: management group, subscription, resource group or
// resource. An ID of another shape has no scope.
func azureAssignmentScope(id string) (scope, level string) {
	const marker = "/providers/microsoft.authorization/roleassignments/"
	if len(id) > maxGrantLen || !utf8.ValidString(id) || hasControl(id) {
		return "", ""
	}
	// Every index is taken on a string of the length of id: only ASCII letters
	// are folded, so a character whose lower case is longer cannot move them.
	lower := asciiLower(id)
	i := strings.LastIndex(lower, marker)
	if i <= 0 || strings.Contains(lower[i+len(marker):], "/") || i+len(marker) == len(lower) {
		return "", ""
	}
	scope = id[:i]
	parts := strings.Split(strings.Trim(lower[:i], "/"), "/")
	switch {
	case len(parts) == 4 && parts[0] == "providers" && parts[1] == "microsoft.management" && parts[2] == "managementgroups":
		return scope, "management_group"
	case len(parts) == 2 && parts[0] == "subscriptions":
		return scope, "subscription"
	case len(parts) == 4 && parts[0] == "subscriptions" && parts[2] == "resourcegroups":
		return scope, "resource_group"
	case len(parts) > 4 && parts[0] == "subscriptions" && parts[2] == "resourcegroups":
		return scope, "resource"
	}
	return "", ""
}

// asciiLower folds A-Z to lower case and leaves every other byte as it is, so
// the result has the length of s.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// addAzureGrants counts the role assignments and role definitions of Azure the
// snapshot holds, by the level of their scope. It makes no edge: who a role is
// assigned to (principal_id), which role (role_definition_id or its name), what
// the role allows (a role definition's actions and data actions) and any
// condition are attributes, and the ID of an assignment holds none of them. A
// principal that is not known is not made up, so there is no can_read,
// can_write or can_assume edge to make.
func (b *builder) addAzureGrants() {
	for _, n := range b.nodes {
		if n.Cloud != "azure" || n.Kind != snapshot.KindResource || isDataAddress(n.Address) {
			continue
		}
		switch n.TFType {
		case "azurerm_role_definition":
			b.grants.azureDefinitions++
		case "azurerm_role_assignment":
			b.grants.azureAssignments++
			_, level := azureAssignmentScope(n.NativeID)
			switch level {
			case "management_group":
				b.grants.azureMG++
			case "subscription":
				b.grants.azureSub++
			case "resource_group":
				b.grants.azureGroup++
			case "resource":
				b.grants.azureResource++
			default:
				b.grants.azureOdd++
			}
		}
	}
}

// azureGrantLimits says what the snapshot cannot say of Azure role
// assignments, for the manifest.
func (b *builder) azureGrantLimits() []string {
	g := b.grants
	if g.azureAssignments == 0 && g.azureDefinitions == 0 {
		return nil
	}
	s := []string{"Azure has no can_read, can_write or can_assume edges: a snapshot holds the ID of a role assignment, which names the scope it is made at and nothing else. Its principal (principal_id), its role (role_definition_id or role_definition_name), a role definition's actions and data actions, an assignment's condition and its delegation are attributes, and deny assignments are not listed, so who can do what at a scope is unknown and not guessed."}
	if g.azureAssignments > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments are in the snapshot, made at %d management groups, %d subscriptions, %d resource groups and %d resources (%d of a shape that is read as none of these); an assignment at a scope applies to what is under it, but to whom is not known.", g.azureAssignments, g.azureMG, g.azureSub, g.azureGroup, g.azureResource, g.azureOdd))
	}
	if g.azureDefinitions > 0 {
		s = append(s, fmt.Sprintf("%d Azure role definitions are in the snapshot, with no permissions: what a custom role allows is unknown.", g.azureDefinitions))
	}
	return s
}
