// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package export

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/arkwarden-io/arkwarden-graph/internal/snapshot"
)

// nodePrincipal is the kind of a graph/v1 node that is a principal: someone
// or something that may be allowed to assume, read or write, and that the
// snapshot holds no resource for.
const nodePrincipal = "principal"

// The categories of a principal node.
const (
	principalAccount        = "account"
	principalRole           = "role"
	principalUser           = "user"
	principalGroup          = "group"
	principalServiceAccount = "service_account"
	principalDomain         = "domain"
	principalPublic         = "public"
	principalOther          = "other"
)

// The edge kinds graph/v1 adds to a reference.
var accessKinds = []string{snapshot.EdgeCanAssume, snapshot.EdgeCanRead, snapshot.EdgeCanWrite}

func isAccessKind(kind string) bool { return slices.Contains(accessKinds, kind) }

// accessBases is the closed set of codes graph/v1 allows as the basis of an
// access edge (the basis enum of schemas/graph-v1.schema.json). An edge with
// another code is left out and counted: the schema would refuse the document.
var accessBases = map[string]bool{
	"trust_policy": true, "trust_policy_cross_account": true, "trust_policy_account": true,
	"trust_policy_condition": true, "trust_policy_deny": true, "trust_policy_wildcard": true,
	"iam_lens": true, "iam_lens_condition": true, "iam_lens_public": true,
	"iam_lens_public_condition": true, "iam_lens_cross_account": true,
	"iam_lens_unknown_account": true, "iam_lens_account": true, "iam_lens_partial": true,
	"gcp_iam_binding": true, "gcp_iam_binding_inherited": true, "gcp_iam_token": true,
	"gcp_iam_token_inherited": true, "gcp_iam_act_as": true, "gcp_iam_act_as_inherited": true,
	"gcp_iam_condition": true, "gcp_iam_public": true, "gcp_iam_group": true, "gcp_iam_deny": true,
	"azure_rbac_assignment": true, "azure_rbac_inherited": true, "azure_rbac_assign_identity": true,
	"azure_rbac_assign_identity_inherited": true, "azure_rbac_condition": true,
	"azure_rbac_group": true, "azure_rbac_deny": true, "azure_rbac_wildcard": true,
}

// What a rejected access edge is counted as, in Dropped.Edges.
const (
	droppedUnknownBasis      = "unknown_basis"
	droppedUnknownConfidence = "unknown_confidence"
)

// principalCategory is what kind of principal a node of the snapshot is, from
// what the snapshot says of it and not from its id, which a hashed snapshot
// has hashed. A Google member that has no inventory type is read from its
// prefix. ok is false for a node that is not a principal.
func principalCategory(n snapshot.Node) (category string, ok bool) {
	if n.Kind != snapshot.KindExternal && n.Kind != snapshot.KindAccount {
		return "", false
	}
	if n.Kind == snapshot.KindAccount {
		return principalAccount, true
	}
	switch cloudName(n.Cloud) {
	case "aws":
		switch {
		case n.TFType == "aws_iam_role":
			return principalRole, true
		case n.TFType == "aws_iam_user":
			return principalUser, true
		case n.InventoryType == "any_principal":
			return principalPublic, true
		}
		// A service, or an ARN with a wildcard in it.
		return principalOther, true
	case "azure":
		switch n.InventoryType {
		case "user":
			return principalUser, true
		case "group":
			return principalGroup, true
		case "service_principal":
			return principalServiceAccount, true
		}
		return principalOther, true
	case "google":
		switch n.InventoryType {
		case "user":
			return principalUser, true
		case "group":
			return principalGroup, true
		case "service_account":
			return principalServiceAccount, true
		case "domain":
			return principalDomain, true
		case "any_principal":
			return principalPublic, true
		case "":
			return gcpMemberCategory(n.NativeID), true
		}
		return principalOther, true
	}
	return "", false
}

// gcpMemberCategory is the category of a Google IAM member, from its prefix.
func gcpMemberCategory(member string) string {
	switch {
	case member == "allUsers" || member == "allAuthenticatedUsers":
		return principalPublic
	case strings.HasPrefix(member, "user:"):
		return principalUser
	case strings.HasPrefix(member, "group:"):
		return principalGroup
	case strings.HasPrefix(member, "serviceAccount:"):
		return principalServiceAccount
	case strings.HasPrefix(member, "domain:"):
		return principalDomain
	}
	return principalOther
}

// personal says whether the id of a principal of this category may be
// personal data: an email address, a domain, or for an other principal a
// subject that a federated identity or a wildcard ARN can name (such as
// principal://.../subject/alice or arn:aws:iam::1:user/alice*). It is
// written only hashed.
func personal(category string) bool {
	switch category {
	case principalUser, principalGroup, principalDomain, principalOther:
		return true
	}
	return false
}

// serviceName is the shape of an AWS service principal: a service name under
// the domain of a partition of AWS.
var serviceName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)*\.(amazonaws\.com(\.cn)?|c2s\.ic\.gov|sc2s\.sgov\.gov)$`)

// awsService says a node is an AWS service principal by what it says it is and
// by its name, which the node is not trusted to have the shape of: the name of
// a service is public and says nobody, unlike the other principals of the
// category, which may name a person.
func awsService(n snapshot.Node) bool {
	return cloudName(n.Cloud) == "aws" && n.InventoryType == "service_principal" && serviceName.MatchString(strings.ToLower(n.NativeID))
}

// accessState is what accessEdges settled for a snapshot edge.
type accessState uint8

const (
	accessNone    accessState = iota // not an access edge, or one an endpoint of which is not in the document
	accessKept                       // an access edge of the document
	accessDropped                    // an access edge left out, and already counted
)

// accessEdges decides which can_assume, can_read and can_write edges the
// document holds, and adds a principal node for each external or account node
// one of them uses. It runs before the nodes are put in order. An edge is
// kept when its basis is in graph/v1's closed set and both its ends are in the
// document: a resource or module call, or a principal of the cloud. The
// principals are only the ones a kept edge has at an end.
func (b *builder) accessEdges() error {
	b.access = make([]accessState, len(b.l.Tables.Edges))
	inDoc := make(map[string]bool, len(b.items))
	for _, it := range b.items {
		inDoc[it.id] = true
	}
	used := map[string]string{} // snapshot node_id to category
	// end says whether a node can be an end of an access edge.
	end := func(id string) bool {
		if inDoc[id] {
			return true
		}
		n, ok := b.byID[id]
		if !ok || cloudName(n.Cloud) != b.cloud {
			return false
		}
		_, ok = principalCategory(n)
		return ok
	}
	for i, e := range b.l.Tables.Edges {
		if !isAccessKind(e.Kind) {
			continue
		}
		switch {
		case !accessBases[e.Basis]:
			b.dropped.Edges[droppedUnknownBasis]++
			b.access[i] = accessDropped
			continue
		case e.Confidence != snapshot.Observed && e.Confidence != snapshot.Computed && e.Confidence != snapshot.Inferred:
			b.dropped.Edges[droppedUnknownConfidence]++
			b.access[i] = accessDropped
			continue
		case e.FromID == e.ToID || !end(e.FromID) || !end(e.ToID):
			continue // counted with the other edges that cannot be said
		}
		b.access[i] = accessKept
		for _, id := range []string{e.FromID, e.ToID} {
			if !inDoc[id] {
				n := b.byID[id]
				used[id], _ = principalCategory(n)
			}
		}
	}
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		n := b.byID[id]
		node, err := b.principalNode(n, used[id])
		if err != nil {
			return err
		}
		b.items = append(b.items, item{id: id, node: node})
		// The node is in the document, not left out.
		if b.dropped.Nodes[n.Kind]--; b.dropped.Nodes[n.Kind] <= 0 {
			delete(b.dropped.Nodes, n.Kind)
		}
	}
	return nil
}

// principalNode is the document's node for a principal: its category and its
// id, and nothing else, no name, tag, account or condition. The id of a user, a
// group or a domain is personal data and is written only if the snapshot hashed
// its ids; the others are written as a resource's id is, and in a hashed
// snapshot must be a hash.
func (b *builder) principalNode(n snapshot.Node, category string) (Node, error) {
	node := Node{Kind: nodePrincipal, Principal: category}
	switch {
	case n.NativeID == "":
	case b.hashed && !isHash(n.NativeID):
		return Node{}, errors.New("the snapshot says its ids are hashed, but the id of a principal is not: nothing is written")
	case personal(category) && !b.hashed && !awsService(n):
	default:
		node.ID = n.NativeID
	}
	return node, nil
}
