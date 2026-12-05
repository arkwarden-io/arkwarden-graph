// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"sort"
	"strings"

	"github.com/arkwarden-io/arkwarden-import/pkg/tfstate"
)

// What Azure RBAC says of permissions, and what this file does with it.
//
// A role's permissions are blocks of actions (the control plane: managing
// resources) and data actions (the data plane: reading a blob), each with the
// not-actions and not-data-actions that are taken out of them. Names are
// "<provider>/<resource type>[/<child type>...]/<operation>", such as
// Microsoft.Storage/storageAccounts/read, and a "*" in a name stands for any
// run of characters, "/" included, as in Reader's "*/read".
// https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions
//
// A not-action is not a deny: it only takes the name out of the block it is in,
// and another block, another role or another assignment may still allow it.
// Within a block, then, a name is allowed if an action matches it and no
// not-action does; across the blocks of a role, and the assignments of a
// principal, the allowed names are united.
// https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions#notactions
//
// An edge needs a yes or no for a resource, not a list of names, so a role is
// asked about a resource type (Microsoft.Storage/storageAccounts) by trying
// names of that type: "<type>/read", "<type>/write", "<type>/delete" and the
// names the role itself writes under the type, with each wildcard of the role
// filled in as an operation. An operation is read (read, and an action named
// get..., list... or read...: getSecret, listKeys), write (write and delete),
// or neither; an action such as restart is not classed. This is the same kind
// of class as iam-lens's: what the operation is, not what the data is.

// azureAccess says, for each class of access, how sure a role is to give it to
// a resource type: 0 not at all, azureLoose that only the looser reading of a
// wildcard (see azureMatchLoose) gives it, azureSure that the strict one does.
type azureAccess struct {
	read, write, assign uint8
}

const (
	azureLoose uint8 = 1
	azureSure  uint8 = 2
)

// azureIdentityType is the type of the resources a role may let a principal
// assign to something else (and so act as). The action is
// Microsoft.ManagedIdentity/userAssignedIdentities/assign/action, "RBAC action
// for assigning an existing user assigned identity to a resource".
// https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/identity
const azureIdentityType = "microsoft.managedidentity/userassignedidentities"

// azureRole is a role's permissions with every name in lower case, for
// matching.
type azureRole struct {
	blocks []azureBlock
	cache  map[string]azureAccess
}

// azureBlock is one permissions block: the control plane, then the data plane.
type azureBlock [2]struct{ allow, deny []string }

func newAzureRole(perms []tfstate.AzurePermissions) *azureRole {
	r := &azureRole{cache: map[string]azureAccess{}}
	lower := func(l []string) []string {
		out := make([]string, len(l))
		for i, s := range l {
			out[i] = strings.ToLower(s)
		}
		return out
	}
	for _, p := range perms {
		var b azureBlock
		b[0].allow, b[0].deny = lower(p.Actions), lower(p.NotActions)
		b[1].allow, b[1].deny = lower(p.DataActions), lower(p.NotDataActions)
		r.blocks = append(r.blocks, b)
	}
	return r
}

// azureMatch reports whether name, in lower case, matches pattern, in lower
// case, where "*" is any run of characters. It is the only wildcard Azure has.
func azureMatch(pattern, name string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == name
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(name, p)
		if i < 0 {
			return false
		}
		name = name[i+len(p):]
	}
	return strings.HasSuffix(name, last) && len(name) >= len(last)
}

// azureMatchLoose is azureMatch, and also a pattern whose "/*/" may stand for
// "/", no segment between: Managed Identity Operator is written with
// ".../userAssignedIdentities/*/assign/action" and Microsoft documents that it
// lets a principal assign an identity, whose action has no segment there
// (Microsoft.ManagedIdentity/userAssignedIdentities/assign/action). Microsoft
// does not say that this is how a wildcard matches, so what only it allows is
// inferred.
func azureMatchLoose(pattern, name string) bool {
	if azureMatch(pattern, name) {
		return true
	}
	return strings.Contains(pattern, "/*/") && azureMatch(strings.ReplaceAll(pattern, "/*/", "/"), name)
}

func anyMatch(patterns []string, name string, match func(p, n string) bool) bool {
	for _, p := range patterns {
		if match(p, name) {
			return true
		}
	}
	return false
}

// azureClass says what an operation is, by the last segments of its name.
func azureClass(name string) string {
	switch {
	case strings.HasSuffix(name, "/read"):
		return "read"
	case strings.HasSuffix(name, "/write"), strings.HasSuffix(name, "/delete"):
		return "write"
	case strings.HasSuffix(name, "/action"):
		verb := strings.TrimSuffix(name, "/action")
		verb = verb[strings.LastIndex(verb, "/")+1:]
		for _, p := range []string{"get", "list", "read"} {
			if strings.HasPrefix(verb, p) {
				return "read"
			}
		}
	}
	return ""
}

// azureCandidates are the names a role is asked about for a resource type t,
// in lower case: see the comment at the top of the file.
func (r *azureRole) candidates(t string) []string {
	tp := t + "/"
	set := map[string]struct{}{tp + "read": {}, tp + "write": {}, tp + "delete": {}}
	if t == azureIdentityType {
		set[tp+"assign/action"] = struct{}{}
	}
	add := func(s string) {
		if strings.HasPrefix(s, tp) {
			set[s] = struct{}{}
		}
	}
	for _, b := range r.blocks {
		for _, plane := range b {
			for _, p := range plane.allow {
				switch {
				case !strings.Contains(p, "*"):
					add(p)
				case strings.HasSuffix(p, "/*") && !strings.Contains(p[:len(p)-1], "*"):
					for _, op := range []string{"read", "write", "delete"} {
						add(p[:len(p)-1] + op)
					}
				default:
					add(strings.ReplaceAll(p, "*", "x"))
					add(strings.ReplaceAll(strings.ReplaceAll(p, "/*/", "/"), "*", "x"))
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// access says what the role gives on a resource type t, in lower case.
func (r *azureRole) access(t string) azureAccess {
	if a, ok := r.cache[t]; ok {
		return a
	}
	var a azureAccess
	bump := func(f *uint8, v uint8) {
		if v > *f {
			*f = v
		}
	}
	for _, name := range r.candidates(t) {
		class := azureClass(name)
		isAssign := t == azureIdentityType && name == t+"/assign/action"
		if class == "" && !isAssign {
			continue
		}
		var level uint8
		for _, b := range r.blocks {
			for _, plane := range b {
				strict := anyMatch(plane.allow, name, azureMatch) && !anyMatch(plane.deny, name, azureMatch)
				loose := anyMatch(plane.allow, name, azureMatchLoose) && !anyMatch(plane.deny, name, azureMatchLoose)
				switch {
				case strict && loose:
					level = azureSure
				case (strict || loose) && level < azureLoose:
					level = azureLoose
				}
			}
		}
		switch {
		case isAssign:
			bump(&a.assign, level)
		case class == "read":
			bump(&a.read, level)
		case class == "write":
			bump(&a.write, level)
		}
	}
	r.cache[t] = a
	return a
}

// azureResourceType returns the type of the Azure resource an ID names, in
// lower case, such as microsoft.storage/storageaccounts, or "" for an ID that
// is not one. A subscription and a resource group have the types the Resource
// Manager gives them.
func azureResourceType(id string) string {
	parts := strings.Split(strings.Trim(asciiLower(id), "/"), "/")
	if len(parts) < 2 || parts[0] != "subscriptions" {
		return ""
	}
	i := -1
	for j := len(parts) - 1; j >= 2; j-- {
		if parts[j] == "providers" {
			i = j
			break
		}
	}
	if i < 0 {
		switch {
		case len(parts) == 2:
			return "microsoft.resources/subscriptions"
		case len(parts) == 4 && parts[2] == "resourcegroups":
			return "microsoft.resources/subscriptions/resourcegroups"
		}
		return ""
	}
	rest := parts[i+2:]
	if len(rest) < 2 || len(rest)%2 != 0 || parts[i+1] == "" {
		return ""
	}
	t := parts[i+1]
	for j := 0; j < len(rest); j += 2 {
		if rest[j] == "" {
			return ""
		}
		t += "/" + rest[j]
	}
	return t
}
