// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// Edge bases written for the Google Cloud grants (google_*_iam_member
// resources). The first four say a role was granted and why the edge has the
// confidence it has; they are computed from identifiers alone. The last four
// make the edge inferred and take the place of the others.
const (
	// BasisGCPBinding: a binding on the resource itself, from a role this
	// package classifies, with no condition, for a principal that is one
	// identity.
	BasisGCPBinding = "gcp_iam_binding"
	// BasisGCPBindingInherited: the binding is on the project or on a resource
	// that holds the one the edge ends at, and is inherited by it.
	BasisGCPBindingInherited = "gcp_iam_binding_inherited"
	// BasisGCPMint: the role holds iam.serviceAccounts.getAccessToken, so the
	// principal can act as the service account itself; BasisGCPActAs: it holds
	// iam.serviceAccounts.actAs, so the principal can run things as it.
	BasisGCPMint  = "gcp_iam_token"
	BasisGCPActAs = "gcp_iam_act_as"
	// ...Inherited are the same, from a binding on the project or on a
	// resource above the service account.
	BasisGCPMintInherited  = "gcp_iam_token_inherited"
	BasisGCPActAsInherited = "gcp_iam_act_as_inherited"
	// BasisGCPCondition: the binding has a condition, whose expression is
	// neither kept nor evaluated.
	BasisGCPCondition = "gcp_iam_condition"
	// BasisGCPPublic: the member is allUsers or allAuthenticatedUsers.
	BasisGCPPublic = "gcp_iam_public"
	// BasisGCPGroup: the member is a group, a domain or a set of workload
	// identities, whose members this snapshot does not know.
	BasisGCPGroup = "gcp_iam_group"
	// BasisGCPDeny: an IAM deny policy is in the snapshot for the resource's
	// project, or with a parent the snapshot cannot tell: it is not evaluated.
	BasisGCPDeny = "gcp_iam_deny"
)

// Types of the placeholder nodes the Google edges start at, where the member
// is not a resource of the snapshot.
const (
	typeGCPServiceAccount = "service_account"
	typeGCPUser           = "user"
	typeGCPGroup          = "group"
	typeGCPDomain         = "domain"
	typeGCPWorkload       = "workload_identity_principal"
	typeGCPWorkloadSet    = "workload_identity_pool"
	typeGCPPublic         = "any_principal"
)

// What every grant of the snapshot may add. The caps are held while the edges
// are collected, so a snapshot of any size allocates no more than they allow:
// past a cap, a new edge is counted and left out. Grants are taken in the
// order of their node IDs, so the same snapshot gives the same edges whatever
// the order it was read in. maxGrantFanout is the most resources one grant
// reaches, and maxGrantWork the most (grant, resource) pairs looked at in all;
// a grant past either is counted.
const (
	maxGrantEdges      = 100000
	maxGrantPrincipals = 10000
	maxGrantFanout     = 20000
	maxGrantWork       = 1000000
	// maxGrantLen is the longest binding ID read.
	maxGrantLen = 4096
)

// roleAccess is what a role this package knows lets a principal do. A role
// that is not in the table is not guessed at: it makes no edge, and is counted.
type roleAccess struct {
	read, write, actAs, token bool
	// types are the Terraform types of the resources the role's permissions
	// are about: a service's role grants nothing on another service's
	// resources, so a project grant of it reaches only these. nil is every
	// resource (the basic roles).
	types []string
}

var (
	saTypes       = []string{"google_service_account"}
	bucketTypes   = []string{"google_storage_bucket"}
	bigqueryTypes = []string{"google_bigquery_dataset", "google_bigquery_table", "google_bigquery_routine"}
	pubsubTypes   = []string{"google_pubsub_topic", "google_pubsub_subscription", "google_pubsub_schema"}
	secretTypes   = []string{"google_secret_manager_secret", "google_secret_manager_regional_secret"}
	projectTypes  = []string{"google_project"}
)

// gcpRoles holds the roles whose permissions Google publishes and this package
// classes. read is any get, list or read-data permission; write any
// create, update, delete, publish or setIamPolicy one; actAs is
// iam.serviceAccounts.actAs and token iam.serviceAccounts.getAccessToken. Each
// group was checked against Google's per-service role pages on 2026-12-05 (the
// URL is above the group). The table is small on purpose: a role missing from
// it is "unknown", not "none". A custom role's permissions are an attribute of
// a google_project_iam_custom_role, which no snapshot holds.
var gcpRoles = map[string]roleAccess{
	// Basic roles. https://cloud.google.com/iam/docs/roles-overview describes
	// them only in words (viewer reads, editor adds changes to state, owner
	// adds roles and permissions); that actAs is in owner and editor, and
	// getAccessToken in neither, is from the permission rows of
	// https://cloud.google.com/iam/docs/roles-permissions/iam
	// (iam.serviceAccounts.actAs lists roles/owner and roles/editor;
	// getAccessToken lists only Token Creator, Workload Identity User and
	// service agents; viewer is in neither).
	"roles/viewer": {read: true},
	"roles/editor": {read: true, write: true, actAs: true},
	"roles/owner":  {read: true, write: true, actAs: true},

	// https://cloud.google.com/iam/docs/roles-permissions/iam
	// User: actAs, get, list. Token Creator: getAccessToken, signBlob, signJwt,
	// implicitDelegation, getOpenIdToken, get, list. Workload Identity User:
	// getAccessToken, getOpenIdToken, get, list (no actAs). Admin: create,
	// delete, update, get, list, getIamPolicy, setIamPolicy (no actAs, no
	// getAccessToken).
	"roles/iam.serviceAccountUser":         {read: true, actAs: true, types: saTypes},
	"roles/iam.serviceAccountTokenCreator": {read: true, token: true, types: saTypes},
	"roles/iam.workloadIdentityUser":       {read: true, token: true, types: saTypes},
	"roles/iam.serviceAccountAdmin":        {read: true, write: true, types: saTypes},

	// https://cloud.google.com/iam/docs/roles-permissions/resourcemanager
	// Project IAM Admin: projects get, getIamPolicy and setIamPolicy, policy
	// bindings; no actAs, no getAccessToken.
	"roles/resourcemanager.projectIamAdmin": {read: true, write: true, types: projectTypes},

	// https://cloud.google.com/iam/docs/roles-permissions/storage
	// objectViewer: objects get, list. objectCreator: objects create (no get).
	// objectAdmin and storage.admin: objects get, list, create, delete,
	// setIamPolicy; admin adds buckets create, delete, setIamPolicy.
	"roles/storage.objectViewer":  {read: true, types: bucketTypes},
	"roles/storage.objectCreator": {write: true, types: bucketTypes},
	"roles/storage.objectAdmin":   {read: true, write: true, types: bucketTypes},
	"roles/storage.admin":         {read: true, write: true, types: bucketTypes},

	// https://cloud.google.com/iam/docs/roles-permissions/bigquery
	// dataViewer: tables getData, get, list. dataEditor adds tables create,
	// update, updateData, delete.
	"roles/bigquery.dataViewer": {read: true, types: bigqueryTypes},
	"roles/bigquery.dataEditor": {read: true, write: true, types: bigqueryTypes},

	// https://cloud.google.com/iam/docs/roles-permissions/pubsub
	// viewer: get and list. subscriber: subscriptions.consume (pulls messages),
	// snapshots.seek. publisher: topics.publish only. editor: create, update,
	// delete, publish, consume, no setIamPolicy. admin: pubsub.* with
	// setIamPolicy.
	"roles/pubsub.viewer":     {read: true, types: pubsubTypes},
	"roles/pubsub.subscriber": {read: true, types: pubsubTypes},
	"roles/pubsub.publisher":  {write: true, types: pubsubTypes},
	"roles/pubsub.editor":     {read: true, write: true, types: pubsubTypes},
	"roles/pubsub.admin":      {read: true, write: true, types: pubsubTypes},

	// https://cloud.google.com/iam/docs/roles-permissions/secretmanager
	// secretAccessor: versions.access. viewer: get, list. secretVersionAdder:
	// versions.add, secrets.rotate. admin: secretmanager.*.
	"roles/secretmanager.secretAccessor":     {read: true, types: secretTypes},
	"roles/secretmanager.viewer":             {read: true, types: secretTypes},
	"roles/secretmanager.secretVersionAdder": {write: true, types: secretTypes},
	"roles/secretmanager.admin":              {read: true, write: true, types: secretTypes},
}

// grantState counts what the Google grants held that no edge was made of, for
// the manifest's limits.
type grantState struct {
	bindings     int // google_*_iam_member resources read
	unreadable   int // an ID of no shape this package reads
	hashed       int // IDs that are hashes, from an inventory written with --hash-ids
	members      int // google_*_iam_binding and _iam_policy: their members are an attribute
	unplaced     int // grants on a folder, the organization, or a resource the snapshot lacks
	unclassified int // a role the table does not know, custom roles included
	custom       int // of those, custom roles
	skipped      int // members that are not turned into edges
	conditional  int // grants with a condition
	deny         int // IAM deny policies in the snapshot
	cappedEdges  int
	cappedPrinc  int
	cappedFanout int // grants that reach more resources than the cap, and reach the first ones
	edges        int

	// Azure: role assignments and role definitions, which make no edge.
	azureAssignments, azureDefinitions                     int
	azureMG, azureSub, azureGroup, azureResource, azureOdd int
}

// gcpGrant is one google_*_iam_member resource, read.
type gcpGrant struct {
	node        snapshot.Node
	typ         string // the type of the resource the grant is on, google_storage_bucket
	scope       string
	role        string
	member      string
	conditional bool
}

// grantKind says a Terraform type is one of the IAM resources of Google
// Cloud, and which kind: member, binding (or policy, or audit config).
func grantKind(tfType string) (target, kind string) {
	if !strings.HasPrefix(tfType, "google_") {
		return "", ""
	}
	for _, k := range []string{"_iam_member", "_iam_binding", "_iam_policy", "_iam_audit_config"} {
		if base, ok := strings.CutSuffix(tfType, k); ok && base != "google" {
			return base, k[1:]
		}
	}
	return "", ""
}

// parseGrantID reads the import ID of a google_*_iam_member: the scope, the
// role and the member, with a condition's title after them, separated by
// spaces; or the ID a state holds, the same with slashes. It reports false for
// a shape it does not read. Nothing is guessed: the member of the slash form is
// found only from a known prefix.
func parseGrantID(id string) (scope, role, member string, conditional, ok bool) {
	if len(id) > maxGrantLen || hasControl(id) {
		return "", "", "", false, false
	}
	if strings.Contains(id, " ") {
		parts := strings.SplitN(id, " ", 4)
		if len(parts) < 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return "", "", "", false, false
		}
		return parts[0], parts[1], parts[2], len(parts) == 4 && parts[3] != "", true
	}
	// scope/role/member[/title]: the role starts at "roles/", or at
	// "projects/p/roles/" or "organizations/o/roles/" for a custom role.
	i := strings.Index(id, "/roles/")
	if i <= 0 {
		return "", "", "", false, false
	}
	rs := i + 1
	for _, p := range []string{"/projects/", "/organizations/"} {
		if j := strings.LastIndex(id[:i], p); j > 0 && !strings.Contains(id[j+len(p):i], "/") {
			rs = j + 1
		}
	}
	scope = id[:rs-1]
	nameStart := rs + strings.Index(id[rs:], "roles/") + len("roles/")
	name, tail, found := strings.Cut(id[nameStart:], "/")
	if !found || name == "" {
		return "", "", "", false, false
	}
	role = id[rs:nameStart] + name
	member, title, _ := strings.Cut(tail, "/")
	if member == "" || strings.Contains(tail, "://") {
		// A workload identity member holds slashes of its own: not read.
		return "", "", "", false, false
	}
	return scope, role, member, title != "", true
}

// grantEnd is how the edges of one grant end.
type grantEnd struct {
	ids       []string // the nodes the grant reaches
	inherited map[string]bool
	// all says every node of ids is reached through the project, not at it.
	all bool
	// capped says the grant reaches more nodes than the fan-out cap, and ids
	// holds the first ones.
	capped bool
}

// gcpIndex is what grants are resolved against: the Google resources of the
// snapshot.
type gcpIndex struct {
	byNative   map[string][]string // type + native ID, to nodes
	byProject  map[string][]string // account, to its resources (not grants)
	children   map[string][]string // contained_in, parent to children
	saByEmail  map[string]string
	denyAll    bool
	denyByProj map[string]bool
}

func isGrantNode(n snapshot.Node) bool {
	_, k := grantKind(n.TFType)
	return k != ""
}

func (b *builder) gcpIndex() gcpIndex {
	x := gcpIndex{
		byNative: map[string][]string{}, byProject: map[string][]string{},
		children: map[string][]string{}, saByEmail: map[string]string{},
		denyByProj: map[string]bool{},
	}
	ids := make([]string, 0, len(b.nodes))
	for id := range b.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		n := b.nodes[id]
		if n.Cloud != "gcp" || n.Kind != snapshot.KindResource || isDataAddress(n.Address) {
			continue
		}
		if n.TFType == "google_iam_deny_policy" {
			b.grants.deny++
			if n.Account == "" {
				x.denyAll = true
			}
			x.denyByProj[n.Account] = true
		}
		if isGrantNode(n) {
			continue
		}
		if n.NativeID != "" && n.TFType != "" {
			k := n.TFType + "|" + n.NativeID
			x.byNative[k] = append(x.byNative[k], id)
		}
		if n.Account != "" {
			x.byProject[n.Account] = append(x.byProject[n.Account], id)
		}
		if n.TFType == "google_service_account" {
			if _, email, ok := strings.Cut(n.NativeID, "/serviceAccounts/"); ok && email != "" {
				if old, ok := x.saByEmail[email]; !ok || arnRank(b.nodes[old]) > arnRank(n) {
					x.saByEmail[email] = id
				}
			}
		}
	}
	for k := range b.edges {
		if k.kind == snapshot.EdgeContainedIn && !isGrantNode(b.nodes[k.from]) {
			x.children[k.to] = append(x.children[k.to], k.from)
		}
	}
	for k := range x.children {
		sort.Strings(x.children[k])
	}
	return x
}

// target finds what a grant is on. A project's grant reaches every resource of
// the project, and a resource's grant the resource and what the snapshot has in
// it (a table in a dataset). It reports false for a scope the snapshot cannot
// place: a folder or the organization, which no inventory lists the projects of,
// or a resource the snapshot lacks.
func (x gcpIndex) target(g gcpGrant, limit int) (grantEnd, bool) {
	end := grantEnd{inherited: map[string]bool{}}
	switch g.typ {
	case "google_project":
		if !gcpProjectShape.MatchString(g.scope) && !gcpProjectNumber.MatchString(g.scope) {
			return end, false
		}
		ids := x.byProject[g.scope]
		if len(ids) == 0 {
			return end, false
		}
		// The project's own resources are reached through it, not at it.
		if len(ids) > limit {
			ids, end.capped = ids[:limit], true
		}
		end.ids, end.all = ids, true
		return end, true
	case "google_folder", "google_organization":
		return end, false
	}
	scope := g.scope
	switch g.typ {
	case "google_storage_bucket":
		scope = strings.TrimPrefix(scope, "b/")
	case "google_kms_key_ring", "google_kms_crypto_key":
		scope = kmsPath(scope)
	}
	roots := x.byNative[g.typ+"|"+scope]
	if len(roots) == 0 {
		return end, false
	}
	seen := map[string]bool{}
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		if seen[id] {
			return
		}
		if len(end.ids) >= limit {
			end.capped = true
			return
		}
		seen[id] = true
		end.ids = append(end.ids, id)
		if depth > 0 {
			end.inherited[id] = true
		}
		for _, c := range x.children[id] {
			walk(c, depth+1)
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	return end, true
}

// kmsPath turns the short form of a Cloud KMS grant's scope, project/location/ring
// or project/location/ring/key, to the path the resources have.
func kmsPath(scope string) string {
	if strings.HasPrefix(scope, "projects/") {
		return scope
	}
	p := strings.Split(scope, "/")
	switch len(p) {
	case 3:
		return "projects/" + p[0] + "/locations/" + p[1] + "/keyRings/" + p[2]
	case 4:
		return "projects/" + p[0] + "/locations/" + p[1] + "/keyRings/" + p[2] + "/cryptoKeys/" + p[3]
	}
	return scope
}

// gcpMember is where an edge for a member starts, and how sure that is.
type gcpMember struct {
	id string
}

type grantKey struct{ kind, principal, resource string }

// grantVal is one candidate for an edge: the better of those for the same edge
// is kept, whatever the order the grants came in.
type grantVal struct {
	basis, source string
	conf          string
	order         int // lower is stronger among equals
}

func (a grantVal) better(c grantVal) bool {
	if rank(a.conf) != rank(c.conf) {
		return rank(a.conf) > rank(c.conf)
	}
	if a.order != c.order {
		return a.order < c.order
	}
	if a.basis != c.basis {
		return a.basis < c.basis
	}
	return a.source < c.source
}

// addGrants adds can_read, can_write and can_assume edges, from the members of
// the google_*_iam_member resources the snapshot holds to what their roles
// reach. It runs after the trust edges and before the iam-lens ones. It reads
// only the import ID of each grant (its scope, role, member and whether it has
// a condition's title): no attribute value, and no call to Google Cloud.
func (b *builder) addGrants() {
	x := b.gcpIndex()
	var grants []gcpGrant
	ids := make([]string, 0, len(b.nodes))
	for id := range b.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		n := b.nodes[id]
		if n.Cloud != "gcp" || n.Kind != snapshot.KindResource || isDataAddress(n.Address) {
			continue
		}
		target, kind := grantKind(n.TFType)
		switch kind {
		case "":
			continue
		case "iam_binding", "iam_policy", "iam_audit_config":
			b.grants.members++
			continue
		}
		b.grants.bindings++
		if b.preHashed[id+"\x00native_id"] {
			b.grants.hashed++
			continue
		}
		scope, role, member, cond, ok := parseGrantID(n.NativeID)
		if !ok {
			b.grants.unreadable++
			continue
		}
		grants = append(grants, gcpGrant{node: n, typ: target, scope: scope, role: role, member: member, conditional: cond})
	}
	b.grantEdges(x, grants)
}

func (b *builder) grantEdges(x gcpIndex, grants []gcpGrant) {
	agg := map[grantKey]grantVal{}
	members := map[string]bool{}
	work := 0
	for _, g := range grants {
		// Past the budget of work, or with every edge and principal the caps
		// allow already held, a grant is counted and not walked: what a
		// snapshot of any size may allocate here is bounded by the caps.
		if work >= maxGrantWork {
			b.grants.cappedEdges++
			continue
		}
		end, ok := x.target(g, maxGrantFanout)
		if !ok {
			b.grants.unplaced++
			continue
		}
		if end.capped {
			b.grants.cappedFanout++
		}
		if g.conditional {
			b.grants.conditional++
		}
		acc, known := gcpRoles[g.role]
		if !known {
			b.grants.unclassified++
			if strings.Contains(g.role, "/roles/") {
				b.grants.custom++
			}
			continue
		}
		for _, to := range end.ids {
			work++
			t := b.nodes[to]
			if acc.types != nil && !slices.Contains(acc.types, t.TFType) {
				continue
			}
			inh := end.all || end.inherited[to]
			put := func(kind, basis string, order int) {
				conf := snapshot.Computed
				if g.conditional || x.denied(t) || memberInferred(g.member) {
					conf = snapshot.Inferred
					switch {
					case x.denied(t):
						basis = BasisGCPDeny
					case g.conditional:
						basis = BasisGCPCondition
					case isPublicMember(g.member):
						basis = BasisGCPPublic
					default:
						basis = BasisGCPGroup
					}
				}
				k := grantKey{kind, g.member, to}
				v := grantVal{basis: basis, source: g.node.SourceID, conf: conf, order: order}
				old, seen := agg[k]
				switch {
				case seen:
					if v.better(old) {
						agg[k] = v
					}
				case !members[g.member] && len(members) >= maxGrantPrincipals:
					b.grants.cappedPrinc++
				case len(agg) >= maxGrantEdges:
					b.grants.cappedEdges++
				default:
					members[g.member] = true
					agg[k] = v
				}
			}
			direct := BasisGCPBinding
			order := 0
			if inh {
				direct, order = BasisGCPBindingInherited, 2
			}
			if acc.read {
				put(snapshot.EdgeCanRead, direct, order)
			}
			if acc.write {
				put(snapshot.EdgeCanWrite, direct, order)
			}
			if t.TFType == "google_service_account" {
				if acc.token {
					bs := BasisGCPMint
					if inh {
						bs = BasisGCPMintInherited
					}
					put(snapshot.EdgeCanAssume, bs, order)
				}
				if acc.actAs {
					bs := BasisGCPActAs
					if inh {
						bs = BasisGCPActAsInherited
					}
					put(snapshot.EdgeCanAssume, bs, order+1)
				}
			}
		}
	}
	b.emitGrants(x, agg)
}

// emitGrants writes the edges collected, in the order of the members, so that
// the nodes of the members are made in the same order every time.
func (b *builder) emitGrants(x gcpIndex, agg map[grantKey]grantVal) {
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
	principals := map[string]gcpMember{}
	rejected := map[string]bool{}
	for _, k := range keys {
		v := agg[k]
		p, ok := principals[k.principal]
		if !ok && !rejected[k.principal] {
			p, ok = b.gcpPrincipal(x, k.principal, v.source)
			if !ok {
				rejected[k.principal] = true
				b.grants.skipped++
			} else {
				principals[k.principal] = p
			}
		}
		if rejected[k.principal] {
			continue
		}
		b.addEdge(k.kind, v.basis, v.conf, p.id, k.resource, v.source)
		b.grants.edges++
	}
}

// denied says an IAM deny policy may take away what a grant gives on a
// resource: one is in the snapshot for its project, or for a parent the
// snapshot cannot tell. Deny policies are not evaluated.
func (x gcpIndex) denied(n snapshot.Node) bool {
	return x.denyAll || (n.Account != "" && x.denyByProj[n.Account])
}

// isPublicMember says a member is anyone, or anyone who signed in.
func isPublicMember(m string) bool { return m == "allUsers" || m == "allAuthenticatedUsers" }

// memberInferred says a member names more than one identity, or none that is
// known: a group's or a domain's membership is not in the snapshot.
func memberInferred(m string) bool {
	return isPublicMember(m) || strings.HasPrefix(m, "group:") || strings.HasPrefix(m, "domain:") ||
		strings.HasPrefix(m, "principalSet:")
}

// gcpPrincipal finds or makes the node a member of a binding stands for. It
// reports false for a member that is not turned into an edge: one that was
// deleted, a convenience member of a project's legacy roles, or one of a shape
// that is not read.
func (b *builder) gcpPrincipal(x gcpIndex, member, source string) (gcpMember, bool) {
	if len(member) > maxPrincipalLen || hasControl(member) {
		return gcpMember{}, false
	}
	typ, value := "", ""
	switch {
	case isPublicMember(member):
		typ, value = typeGCPPublic, member
	case strings.HasPrefix(member, "serviceAccount:"):
		email := strings.TrimPrefix(member, "serviceAccount:")
		if id, ok := x.saByEmail[email]; ok {
			return gcpMember{id: id}, true
		}
		typ, value = typeGCPServiceAccount, member
	case strings.HasPrefix(member, "user:"):
		typ, value = typeGCPUser, member
	case strings.HasPrefix(member, "group:"):
		typ, value = typeGCPGroup, member
	case strings.HasPrefix(member, "domain:"):
		typ, value = typeGCPDomain, member
	case strings.HasPrefix(member, "principalSet:"):
		typ, value = typeGCPWorkloadSet, member
	case strings.HasPrefix(member, "principal:"):
		typ, value = typeGCPWorkload, member
	default:
		// deleted:..., projectOwner:..., and anything else.
		return gcpMember{}, false
	}
	if strings.HasSuffix(value, ":") {
		return gcpMember{}, false
	}
	id := b.nodeID(snapshot.KindExternal, "gcp", "", "", typ, value)
	b.addNode(snapshot.Node{
		NodeID: id, Kind: snapshot.KindExternal, Cloud: "gcp", InventoryType: typ, NativeID: value, Name: value,
		ManagedStatus: snapshot.Unknown, Confidence: snapshot.Inferred, SourceID: source,
	})
	return gcpMember{id: id}, true
}

// grantLimits is what the grant edges leave out, for the manifest.
func (b *builder) grantLimits() []string {
	g := b.grants
	var s []string
	if g.bindings+g.members > 0 || g.deny > 0 {
		s = append(s, "can_read, can_write and can_assume edges for Google Cloud come only from the IAM grants a snapshot holds as google_*_iam_member resources, read from their IDs (scope, role, member and whether a condition's title is there): a project's grant reaches the resources of the project, and a resource's the resources the snapshot holds in it. A role is classed only if it is one of a short list whose permissions Google fixes (the basic roles and a few predefined ones); any other role, a custom role included, makes no edge, since its permissions are not in the snapshot. A grant with a condition, one to a group, a domain, a set of workload identities, allUsers or allAuthenticatedUsers, and every grant where an IAM deny policy is in the snapshot make inferred edges: conditions and deny policies are not evaluated, and group membership is not read. can_assume edges are impersonation: iam.serviceAccounts.getAccessToken (gcp_iam_token) or actAs (gcp_iam_act_as) on a service account, and a chain of them is a walk along the edges. Folder and organization grants, organization policies, IAM deny rules and principal access boundaries are not applied.")
	}
	if g.hashed > 0 {
		s = append(s, fmt.Sprintf("%d Google IAM grants are from an inventory written with --hash-ids, whose IDs are hashes, and have no edge.", g.hashed))
	}
	if g.unreadable > 0 {
		s = append(s, fmt.Sprintf("%d Google IAM grants have an ID of a shape this reader does not read and have no edge.", g.unreadable))
	}
	if g.members > 0 {
		s = append(s, fmt.Sprintf("%d google_*_iam_binding, _iam_policy and _iam_audit_config resources are not read: their members are an attribute, which a snapshot does not hold.", g.members))
	}
	if g.unplaced > 0 {
		s = append(s, fmt.Sprintf("%d Google IAM grants are on a folder, the organization or a resource this snapshot does not hold, and have no edge: no inventory lists which folder holds a project, so a grant above a project cannot be passed down to it.", g.unplaced))
	}
	if g.unclassified > 0 {
		s = append(s, fmt.Sprintf("%d Google IAM grants are of a role this reader does not classify (%d of them custom roles, whose permissions are an attribute of the role, not in the snapshot) and have no edge: what they allow is unknown, not none.", g.unclassified, g.custom))
	}
	if g.conditional > 0 {
		s = append(s, fmt.Sprintf("%d Google IAM grants have a condition, which is not read or evaluated: their edges are inferred.", g.conditional))
	}
	if g.deny > 0 {
		s = append(s, fmt.Sprintf("%d IAM deny policies are in the snapshot and are not evaluated: edges for their project, or for any project where the policy's parent is not known, are inferred.", g.deny))
	}
	if g.skipped > 0 {
		s = append(s, fmt.Sprintf("%d members of Google IAM grants (deleted principals, the legacy projectOwner, projectEditor and projectViewer members, and others) are not turned into edges.", g.skipped))
	}
	if g.cappedEdges > 0 || g.cappedPrinc > 0 {
		s = append(s, fmt.Sprintf("the caps of %d Google IAM edges, %d principals and %d grant-resource pairs were reached: %d edges or grants are left out, the later ones in the order of the grants' node IDs.", maxGrantEdges, maxGrantPrincipals, maxGrantWork, g.cappedEdges+g.cappedPrinc))
	}
	if g.cappedFanout > 0 {
		s = append(s, fmt.Sprintf("%d Google IAM grants reach more than %d resources: only the first %d, in the order of the nodes' IDs, have an edge.", g.cappedFanout, maxGrantFanout, maxGrantFanout))
	}
	return s
}
