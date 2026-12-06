// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/arkwarden-io/arkwarden-import/pkg/tfstate"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// azureAssignmentScope reads where an Azure role assignment is made from its
// resource ID, which is the scope followed by
// /providers/Microsoft.Authorization/roleAssignments/<guid>. It returns the
// scope and its level: management group, subscription, resource group or
// resource. An ID of another shape has no scope.
func azureAssignmentScope(id string) (scope, level string) {
	return azureScopeBefore(id, "/providers/microsoft.authorization/roleassignments/")
}

// azureScopeBefore is azureAssignmentScope for the resource ID of any
// extension resource: the scope before marker, the lower case path of its type
// and a name that is one segment.
func azureScopeBefore(id, marker string) (scope, level string) {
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
	if level = azureScopeLevel(scope); level == "" {
		return "", ""
	}
	return scope, level
}

// azureScopeLevel says what a scope is: a management group, a subscription, a
// resource group or a resource, and "" for a scope of any other shape.
func azureScopeLevel(scope string) string {
	parts := strings.Split(strings.Trim(asciiLower(scope), "/"), "/")
	switch {
	case len(parts) == 4 && parts[0] == "providers" && parts[1] == "microsoft.management" && parts[2] == "managementgroups":
		return "management_group"
	case len(parts) == 2 && parts[0] == "subscriptions":
		return "subscription"
	case len(parts) == 4 && parts[0] == "subscriptions" && parts[2] == "resourcegroups":
		return "resource_group"
	case len(parts) > 4 && parts[0] == "subscriptions" && parts[2] == "resourcegroups":
		return "resource"
	}
	return ""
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

// Edge bases written for the Azure role assignments. The first four say a role
// was assigned and why the edge has the confidence it has: they are computed
// from the attributes a state holds. The last four make the edge inferred and
// take the place of the others.
const (
	// BasisAzureAssignment: an assignment at the resource's own scope, of a
	// role whose permissions are known, with no condition, to a user or a
	// service principal.
	BasisAzureAssignment = "azure_rbac_assignment"
	// BasisAzureInherited: the assignment is at a scope above the resource (a
	// management group, a subscription, a resource group or a resource that
	// holds it) and is inherited.
	BasisAzureInherited = "azure_rbac_inherited"
	// BasisAzureAssignIdentity: the role allows assigning a user-assigned
	// identity to a resource, which is acting as it (can_assume);
	// ...Inherited is the same from a scope above the identity.
	BasisAzureAssignIdentity          = "azure_rbac_assign_identity"
	BasisAzureAssignIdentityInherited = "azure_rbac_assign_identity_inherited"
	// BasisAzureCondition: the assignment has a condition, which is neither
	// kept nor evaluated.
	BasisAzureCondition = "azure_rbac_condition"
	// BasisAzureGroup: the principal is a group, or its type is not known:
	// who is in a group is not in the snapshot.
	BasisAzureGroup = "azure_rbac_group"
	// BasisAzureDeny: a deny assignment is in the snapshot at or above the
	// resource, or at a scope the snapshot cannot place: it is not evaluated.
	BasisAzureDeny = "azure_rbac_deny"
	// BasisAzureWildcard: the role gives the access only if a wildcard of the
	// role is read more loosely than Microsoft documents (azureMatchLoose).
	BasisAzureWildcard = "azure_rbac_wildcard"
)

// Types of the placeholder nodes the Azure edges start at: the principal of an
// assignment, which no resource of the snapshot is (a state holds
// azurerm_user_assigned_identity, but not the principal ID it makes).
const (
	typeAzureUser             = "user"
	typeAzureGroup            = "group"
	typeAzureServicePrincipal = "service_principal"
	typeAzurePrincipal        = "principal"
)

// azureGUID is the shape of an object ID.
var azureGUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// azureState counts what the Azure role assignments held that no edge was made
// of, for the manifest's limits.
type azureState struct {
	assignments, definitions                           int
	mg, sub, group, resource, odd                      int // assignments, by the level of their scope
	noAttributes                                       int // assignments no state holds the attributes of
	unreadable                                         int // a principal ID that is not a GUID
	unknownRole                                        int // a role whose permissions are not known
	unplaced                                           int // a scope the snapshot cannot place
	conditional, groups                                int
	deny                                               int
	hashedResources                                    int
	cappedEdges, cappedPrinc, cappedFanout, cappedWork int
	edges                                              int
}

// azureTarget is a resource an assignment may reach.
type azureTarget struct {
	node string
	id   string // the resource ID in lower case
	typ  string // its type, in lower case (see azureResourceType)
}

// azureInfo is what the states say of Azure access: the attributes of each
// assignment, the roles they define or read, and the management group tree.
type azureInfo struct {
	assign     map[string]tfstate.AzureRBAC // by node ID
	roleByGUID map[string]*azureRole        // nil: a role whose permissions are not known
	roleByName map[string]*azureRole
	builtin    map[string]*azureRole
	mgParent   map[string]string // management group, lower case ID, to its parent's
	subMG      map[string]string // subscription GUID to its management group's ID
	mgSubs     map[string][]string
}

func lowerPath(s string) string { return strings.ToLower(strings.TrimRight(s, "/")) }

// lastSegment returns what is after the last "/" of s, in lower case.
func lastSegment(s string) string { return strings.ToLower(s[strings.LastIndex(s, "/")+1:]) }

// subscriptionGUID returns the GUID of "/subscriptions/<guid>" or of a bare
// GUID, in lower case.
func subscriptionGUID(s string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimRight(s, "/"), "/subscriptions/"))
}

// azureInfoOf reads the Azure attributes of the instances of the states, which
// are sorted, so that the first of two states that define a role wins.
func (b *builder) azureInfoOf(states []*docState) *azureInfo {
	x := &azureInfo{
		assign: map[string]tfstate.AzureRBAC{}, roleByGUID: map[string]*azureRole{}, roleByName: map[string]*azureRole{},
		builtin: map[string]*azureRole{}, mgParent: map[string]string{}, subMG: map[string]string{},
	}
	for _, s := range states {
		for _, in := range s.instances {
			if in.Azure == nil {
				continue
			}
			a := *in.Azure
			switch in.Type {
			case "azurerm_role_assignment":
				if in.Mode == "managed" {
					for _, id := range s.byAddress[in.Address] {
						x.assign[id] = a
					}
				}
			case "azurerm_role_definition":
				var role *azureRole
				if !a.PermissionsUnreadable && len(a.Permissions) > 0 {
					role = newAzureRole(a.Permissions)
				}
				guid := strings.ToLower(a.RoleID)
				if guid == "" && a.RoleResourceID != "" {
					guid = lastSegment(a.RoleResourceID)
				}
				if _, seen := x.roleByGUID[guid]; guid != "" && !seen {
					x.roleByGUID[guid] = role
				}
				if name := strings.ToLower(a.RoleName); name != "" {
					if _, seen := x.roleByName[name]; !seen {
						x.roleByName[name] = role
					}
				}
			case "azurerm_management_group":
				if in.ID != "" && a.ParentManagementGroupID != "" {
					x.mgParent[lowerPath(in.ID)] = lowerPath(a.ParentManagementGroupID)
				}
				for _, sub := range a.SubscriptionIDs {
					if _, seen := x.subMG[subscriptionGUID(sub)]; !seen && in.ID != "" {
						x.subMG[subscriptionGUID(sub)] = lowerPath(in.ID)
					}
				}
			case "azurerm_management_group_subscription_association":
				if a.ManagementGroupID != "" && a.SubscriptionID != "" {
					x.subMG[subscriptionGUID(a.SubscriptionID)] = lowerPath(a.ManagementGroupID)
				}
			}
		}
	}
	// The subscriptions under each management group: those it holds and those
	// of the groups under it, to a depth no real tree has.
	x.mgSubs = map[string][]string{}
	for sub, mg := range x.subMG {
		for depth := 0; mg != "" && depth < 32; depth++ {
			x.mgSubs[mg] = append(x.mgSubs[mg], sub)
			mg = x.mgParent[mg]
		}
	}
	for mg := range x.mgSubs {
		sort.Strings(x.mgSubs[mg])
	}
	return x
}

// role finds the permissions of the role an assignment names: a role the
// states define or read, by its ID and then by its name, and then the built-in
// roles of azureBuiltinRoles, by the same. It returns nil for a role whose
// permissions are not known.
func (x *azureInfo) role(a tfstate.AzureRBAC) *azureRole {
	if a.RoleDefinitionID != "" {
		guid := lastSegment(a.RoleDefinitionID)
		if r, ok := x.roleByGUID[guid]; ok {
			return r
		}
		if r := azureBuiltinByID[guid]; r != nil {
			return x.builtinRole(r)
		}
	}
	if a.RoleDefinitionName != "" {
		name := strings.ToLower(a.RoleDefinitionName)
		if r, ok := x.roleByName[name]; ok {
			return r
		}
		return x.builtinRole(azureBuiltinByName[name])
	}
	return nil
}

func (x *azureInfo) builtinRole(r *azureBuiltin) *azureRole {
	if r == nil {
		return nil
	}
	if role, ok := x.builtin[r.id]; ok {
		return role
	}
	role := newAzureRole(r.permissions)
	x.builtin[r.id] = role
	return role
}

// azureIndex is what an assignment's scope is resolved against: the resources
// of the snapshot, by subscription, and the subscriptions under each
// management group.
type azureIndex struct {
	bySub   map[string][]azureTarget
	byID    map[string][]azureTarget // the same, by subscription, in the order of the resource IDs
	mgSubs  map[string][]string
	denyAll bool
	denied  map[string]bool // node ID of a resource under a deny assignment
}

// under returns what is at a scope and below it, the first limit of it in the
// order of the resources' IDs, and whether the scope could be placed. A
// management group is placed only through the subscriptions a state puts
// under it. work counts the resources returned, against maxGrantWork: a
// resource looked at and not returned costs nothing, as the resources at a
// scope are found by their sorted IDs and not by walking the subscription.
// capped is true when the limit or the budget of work stopped the walk, and
// the list then ends at whichever was reached first.
func (x *azureIndex) under(scope, level string, limit int, work *int) (ts []azureTarget, capped, placed bool) {
	ls := lowerPath(scope)
	var subs []string
	if level == "management_group" {
		if subs = x.mgSubs[ls]; len(subs) == 0 {
			return nil, false, false
		}
	} else {
		parts := strings.Split(strings.TrimLeft(ls, "/"), "/")
		if len(parts) < 2 || parts[0] != "subscriptions" || parts[1] == "" {
			return nil, false, false
		}
		subs = []string{parts[1]}
	}
	take := func(t azureTarget) bool {
		if len(ts) >= limit || *work >= maxGrantWork {
			return false
		}
		*work++
		ts = append(ts, t)
		return true
	}
	for _, sub := range subs {
		all := x.byID[sub]
		if level == "management_group" {
			for _, t := range all {
				if !take(t) {
					return ts, true, true
				}
			}
			continue
		}
		// The resource at the scope itself, then what is under it: the IDs
		// that start with the scope and a slash are one run in the order.
		lo := sort.Search(len(all), func(i int) bool { return all[i].id >= ls })
		for ; lo < len(all) && all[lo].id == ls; lo++ {
			if !take(all[lo]) {
				return ts, true, true
			}
		}
		pre := ls + "/"
		lo = sort.Search(len(all), func(i int) bool { return all[i].id >= pre })
		for ; lo < len(all) && strings.HasPrefix(all[lo].id, pre); lo++ {
			if !take(all[lo]) {
				return ts, true, true
			}
		}
	}
	return ts, false, true
}

const azureDenyMarker = "/providers/microsoft.authorization/denyassignments/"

// azureGrant is one role assignment, read.
type azureGrant struct {
	node        snapshot.Node
	scope       string
	level       string
	principal   string // the object ID, in lower case
	ptype       string // the type of the placeholder node of the principal
	groupLike   bool
	role        *azureRole
	conditional bool
}

// addAzureGrants adds can_read, can_write and can_assume edges, from the
// principals of the azurerm_role_assignment resources the states hold to the
// resources their roles reach. It runs after the Google ones. It reads only
// what ArkWarden Import's state reader keeps of an assignment and of the roles
// and management groups (see tfstate.AzureRBAC): never a condition's text, and
// no call to Azure. An assignment is counted by the level of its scope whether
// or not an edge could be made of it.
func (b *builder) addAzureGrants(states []*docState) {
	ids := make([]string, 0, len(b.nodes))
	for id := range b.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	x := b.azureInfoOf(states)
	idx := &azureIndex{bySub: map[string][]azureTarget{}, mgSubs: x.mgSubs, denied: map[string]bool{}}
	var assignments []snapshot.Node
	var denies []snapshot.Node
	for _, id := range ids {
		n := b.nodes[id]
		if n.Cloud != "azure" || n.Kind != snapshot.KindResource || isDataAddress(n.Address) {
			continue
		}
		switch n.TFType {
		case "azurerm_role_definition":
			b.az.definitions++
			continue
		case "azurerm_role_assignment":
			b.az.assignments++
			_, level := azureAssignmentScope(n.NativeID)
			switch level {
			case "management_group":
				b.az.mg++
			case "subscription":
				b.az.sub++
			case "resource_group":
				b.az.group++
			case "resource":
				b.az.resource++
			default:
				b.az.odd++
			}
			assignments = append(assignments, n)
			continue
		}
		lower := asciiLower(n.NativeID)
		if strings.Contains(lower, azureDenyMarker) {
			denies = append(denies, n)
			b.az.deny++
			continue
		}
		if !strings.HasPrefix(lower, "/subscriptions/") {
			continue
		}
		if b.preHashed[id+"\x00native_id"] {
			b.az.hashedResources++
			continue
		}
		parts := strings.Split(lower, "/")
		idx.bySub[parts[2]] = append(idx.bySub[parts[2]], azureTarget{node: id, id: lowerPath(n.NativeID), typ: azureResourceType(n.NativeID)})
	}
	if b.az.assignments == 0 {
		return
	}
	idx.byID = make(map[string][]azureTarget, len(idx.bySub))
	for sub, ts := range idx.bySub {
		c := append([]azureTarget(nil), ts...)
		sort.SliceStable(c, func(i, j int) bool { return c[i].id < c[j].id })
		idx.byID[sub] = c
	}
	// A deny assignment takes away from what is at its scope and below, for
	// some principals or none: it is not evaluated, so every edge it may
	// touch is inferred. One whose scope the snapshot cannot place may touch
	// any.
	for _, d := range denies {
		scope, level := azureScopeBefore(d.NativeID, azureDenyMarker)
		if level == "" {
			// A deny assignment whose scope is not read may be anywhere.
			idx.denyAll = true
			continue
		}
		work := 0
		ts, _, placed := idx.under(scope, level, maxGrantWork, &work)
		if !placed {
			idx.denyAll = true
		}
		for _, t := range ts {
			idx.denied[t.node] = true
		}
	}
	var grants []azureGrant
	for _, n := range assignments {
		a, ok := x.assign[n.NodeID]
		if !ok {
			b.az.noAttributes++
			continue
		}
		scope, level := azureAssignmentScope(n.NativeID)
		if level == "" {
			if scope, level = a.Scope, azureScopeLevel(a.Scope); level == "" {
				b.az.unplaced++
				continue
			}
		}
		g := azureGrant{node: n, scope: scope, level: level, principal: strings.ToLower(a.PrincipalID), conditional: a.Conditional}
		if !azureGUID.MatchString(g.principal) {
			b.az.unreadable++
			continue
		}
		switch strings.ToLower(a.PrincipalType) {
		case "user":
			g.ptype = typeAzureUser
		case "serviceprincipal":
			g.ptype = typeAzureServicePrincipal
		case "group", "foreigngroup":
			g.ptype, g.groupLike = typeAzureGroup, true
		default:
			g.ptype, g.groupLike = typeAzurePrincipal, true
		}
		if g.role = x.role(a); g.role == nil {
			b.az.unknownRole++
			continue
		}
		grants = append(grants, g)
	}
	b.azureEdges(idx, grants)
}

func (b *builder) azureEdges(x *azureIndex, grants []azureGrant) {
	agg := map[grantKey]grantVal{}
	principals := map[string]string{} // object ID to the type of its node
	work := 0
	for _, g := range grants {
		// Past the budget of work, a grant is counted and not walked: what a
		// snapshot of any size may allocate here is bounded by the caps. The
		// budget is spent on the resources a grant reaches, and on no other.
		if work >= maxGrantWork {
			b.az.cappedWork++
			continue
		}
		ts, capped, placed := x.under(g.scope, g.level, maxGrantFanout, &work)
		if !placed {
			b.az.unplaced++
			continue
		}
		if capped {
			// The limit and the budget both end the walk: say which did.
			if len(ts) >= maxGrantFanout {
				b.az.cappedFanout++
			} else {
				b.az.cappedWork++
			}
		}
		if g.conditional {
			b.az.conditional++
		}
		if g.groupLike {
			b.az.groups++
		}
		ls := lowerPath(g.scope)
		for _, t := range ts {
			acc := g.role.access(t.typ)
			inh := t.id != ls
			put := func(kind string, level uint8, direct, inherited string) {
				basis := direct
				order := 0
				if inh {
					basis, order = inherited, 2
				}
				conf := snapshot.Computed
				denied := x.denyAll || x.denied[t.node]
				if g.conditional || g.groupLike || denied || level == azureLoose {
					conf = snapshot.Inferred
					switch {
					case denied:
						basis = BasisAzureDeny
					case g.conditional:
						basis = BasisAzureCondition
					case g.groupLike:
						basis = BasisAzureGroup
					default:
						basis = BasisAzureWildcard
					}
				}
				k := grantKey{kind, g.principal, t.node}
				v := grantVal{basis: basis, source: g.node.SourceID, conf: conf, order: order}
				old, seen := agg[k]
				switch {
				case seen:
					if v.better(old) {
						agg[k] = v
					}
				case principals[g.principal] == "" && len(principals) >= maxGrantPrincipals:
					b.az.cappedPrinc++
				case len(agg) >= maxGrantEdges:
					b.az.cappedEdges++
				default:
					if principals[g.principal] == "" {
						principals[g.principal] = g.ptype
					}
					agg[k] = v
				}
			}
			if acc.read > 0 {
				put(snapshot.EdgeCanRead, acc.read, BasisAzureAssignment, BasisAzureInherited)
			}
			if acc.write > 0 {
				put(snapshot.EdgeCanWrite, acc.write, BasisAzureAssignment, BasisAzureInherited)
			}
			if acc.assign > 0 {
				put(snapshot.EdgeCanAssume, acc.assign, BasisAzureAssignIdentity, BasisAzureAssignIdentityInherited)
			}
		}
	}
	keys := make([]grantKey, 0, len(agg))
	for k := range agg {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, c := keys[i], keys[j]
		if a.principal != c.principal {
			return a.principal < c.principal
		}
		if a.kind != c.kind {
			return a.kind < c.kind
		}
		return a.resource < c.resource
	})
	nodes := map[string]string{}
	for _, k := range keys {
		v := agg[k]
		id, ok := nodes[k.principal]
		if !ok {
			typ := principals[k.principal]
			id = b.nodeID(snapshot.KindExternal, "azure", "", "", typ, k.principal)
			b.addNode(snapshot.Node{
				NodeID: id, Kind: snapshot.KindExternal, Cloud: "azure", InventoryType: typ, NativeID: k.principal, Name: k.principal,
				ManagedStatus: snapshot.Unknown, Confidence: snapshot.Inferred, SourceID: v.source,
			})
			nodes[k.principal] = id
		}
		b.addEdge(k.kind, v.basis, v.conf, id, k.resource, v.source)
		b.az.edges++
	}
}

// azureGrantLimits says what the Azure role assignments leave unknown, for the
// manifest.
func (b *builder) azureGrantLimits() []string {
	g := b.az
	if g.assignments == 0 && g.definitions == 0 {
		return nil
	}
	s := []string{"can_read, can_write and can_assume edges for Azure come only from the role assignments a state holds the attributes of (the principal, the scope, the role and whether there is a condition, which ArkWarden Import's state reader keeps) and from the permissions of the role: those of a role the state defines or reads (azurerm_role_definition, a resource or a data source: actions, not_actions, data_actions and not_data_actions), or of a built-in role in a short list whose permissions Microsoft publishes. An assignment reaches every resource of the snapshot at its scope and below it, and a management group's the subscriptions a state puts under it (azurerm_management_group, azurerm_management_group_subscription_association). A role reaches a resource whose type it allows a read of (a read, or an action named get, list or read) or a write or delete of, with wildcards matched and not_actions taken out of the block they are in; a not_action is not a deny, and another role may still allow it. can_assume is the action that assigns a user-assigned identity to something (azure_rbac_assign_identity). An assignment with a condition, one to a group or a principal of a type not known (whose members are not read), one where a deny assignment is in the snapshot at or above the resource, and one that holds only if a wildcard is read more loosely than Microsoft documents, make inferred edges: conditions and deny assignments are not evaluated. Each edge is a class of action, not proof of access to the data. Deny assignments are not listed by ArkWarden Import, privileged identity management and ABAC conditions are not read, and an assignment that can grant roles is not followed."}
	if g.assignments > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments are in the snapshot, made at %d management groups, %d subscriptions, %d resource groups and %d resources (%d of a shape that is read as none of these).", g.assignments, g.mg, g.sub, g.group, g.resource, g.odd))
	}
	if g.noAttributes > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments have no principal or role in the snapshot (an inventory lists them, or no state holds them) and have no edge: who has them is unknown.", g.noAttributes))
	}
	if g.unreadable > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments have a principal ID that is not an object ID and have no edge.", g.unreadable))
	}
	if g.unknownRole > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments are of a role whose permissions are not known (a custom role no state defines, a built-in role this reader does not list and no state reads, or a role without permissions in the state) and have no edge: what they allow is unknown, not none.", g.unknownRole))
	}
	if g.unplaced > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments are at a scope the snapshot cannot place and have no edge: a management group no state puts a subscription under, or a scope of a shape not read.", g.unplaced))
	}
	if g.conditional > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments have a condition, which is not read or evaluated: their edges are inferred.", g.conditional))
	}
	if g.groups > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments are to a group or a principal of a type not known: their edges are inferred.", g.groups))
	}
	if g.deny > 0 {
		s = append(s, fmt.Sprintf("%d Azure deny assignments are in the snapshot and are not evaluated: edges at or below their scope, or all of them for one whose scope cannot be placed, are inferred.", g.deny))
	}
	if g.hashedResources > 0 {
		s = append(s, fmt.Sprintf("%d Azure resources are from an inventory written with --hash-ids, whose IDs are hashes: no assignment reaches them.", g.hashedResources))
	}
	if g.definitions > 0 {
		s = append(s, fmt.Sprintf("%d Azure role definitions are in the snapshot.", g.definitions))
	}
	if g.cappedEdges > 0 || g.cappedPrinc > 0 || g.cappedWork > 0 {
		s = append(s, fmt.Sprintf("the caps of %d Azure edges, %d principals and %d assignment-resource pairs were reached: %d edges or assignments are left out, the later ones in the order of the assignments' node IDs. The budget of %d pairs is spent only on the resources an assignment reaches.", maxGrantEdges, maxGrantPrincipals, maxGrantWork, g.cappedEdges+g.cappedPrinc+g.cappedWork, maxGrantWork))
	}
	if g.cappedFanout > 0 {
		s = append(s, fmt.Sprintf("%d Azure role assignments reach more than %d resources: only the first %d, in the order of the resources' IDs, have an edge.", g.cappedFanout, maxGrantFanout, maxGrantFanout))
	}
	return s
}
