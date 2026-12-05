// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"strings"
	"testing"
)

const (
	azSub   = "/subscriptions/11111111-2222-3333-4444-555555555555"
	azGroup = azSub + "/resourceGroups/rg-app"
	azVM    = azGroup + "/providers/Microsoft.Compute/virtualMachines/vm1"
	azRA    = "/providers/Microsoft.Authorization/roleAssignments/"
)

func TestAzureAssignmentScope(t *testing.T) {
	for _, tc := range []struct{ id, scope, level string }{
		{"/providers/Microsoft.Management/managementGroups/mg-root" + azRA + "a1", "/providers/Microsoft.Management/managementGroups/mg-root", "management_group"},
		{azSub + azRA + "a2", azSub, "subscription"},
		{azGroup + azRA + "a3", azGroup, "resource_group"},
		{azVM + azRA + "a4", azVM, "resource"},
		{strings.ToLower(azGroup + azRA + "a5"), strings.ToLower(azGroup), "resource_group"},
		// Not a role assignment's ID, or a scope of no known level.
		{azGroup + "/providers/Microsoft.Authorization/roleDefinitions/d1", "", ""},
		{azRA + "a6", "", ""},
		{"/tenants/t1" + azRA + "a7", "", ""},
		{azSub + azRA, "", ""},
		{azSub + azRA + "a8/extra", "", ""},
		// Not UTF-8, a control character, too long: no scope. "İ" is a letter
		// whose lower case is longer, which moved the indexes of the first
		// version of this function past the end of the ID.
		{azSub + azRA + "a9\xff", "", ""},
		{azSub + azRA + "a\x00", "", ""},
		{azSub + "/resourceGroups/" + strings.Repeat("a", maxGrantLen) + azRA + "b", "", ""},
	} {
		scope, level := azureAssignmentScope(tc.id)
		if !strings.EqualFold(scope, tc.scope) || level != tc.level {
			t.Errorf("%s: %q %q, want %q %q", tc.id, scope, level, tc.scope, tc.level)
		}
	}
}

// Non-ASCII IDs never panic, and a scope is always a prefix of the ID.
func TestAzureAssignmentScopeNonASCII(t *testing.T) {
	for _, id := range []string{
		"/subscriptions/İİİİ" + azRA + "x",
		"İİİİİİİİİİ/providers/Microsoft.Authorization/roleAssignments/x",
		azGroup + "/providers/Microsoft.Compute/virtualMachines/vm-ſ-K" + azRA + "x",
		azSub + "/resourceGroups/rg-ß" + azRA + "x",
		"/subscriptions/\u212a/resourceGroups/\u212a" + azRA + "x",
	} {
		scope, level := azureAssignmentScope(id)
		if scope != "" && (!strings.HasPrefix(id, scope) || level == "") {
			t.Errorf("%q: scope %q level %q", id, scope, level)
		}
	}
}

func FuzzAzureAssignmentScope(f *testing.F) {
	for _, s := range []string{azSub + azRA + "a", azGroup + azRA + "a", "İ" + azRA + "a", "\xff" + azRA, ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, id string) {
		scope, level := azureAssignmentScope(id)
		if scope != "" && (!strings.HasPrefix(id, scope) || level == "") {
			t.Errorf("%q: scope %q level %q", id, scope, level)
		}
	})
}

// A snapshot with no Azure RBAC has no word about it.
func TestNoAzureRBACNoAzureLimits(t *testing.T) {
	res := buildGrants(t)
	if strings.Contains(res.Limits, "Azure") || strings.Contains(res.Limits, "can_assume edges for Google") {
		t.Errorf("limits: %s", res.Limits)
	}
}
