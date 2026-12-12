# Who can read or write a resource

`arkwarden-graph snapshot build --iam-lens FILE` adds `can_read` and `can_write` edges from the results of [iam-lens](https://github.com/act-security-labs/iam-lens), a separate tool that evaluates the IAM policies of an AWS estate that [iam-collect](https://github.com/act-security-labs/iam-collect) downloaded. arkwarden-graph never runs iam-lens, never reads the IAM data and calls no cloud API for this: it reads a file you made, and nothing else. iam-lens is AGPL-3.0 and a separate program; nothing of it is bundled or linked here.

**What `can_read` and `can_write` mean.** They mean only that iam-lens classes an action the principal is allowed as Read or List (`can_read`), or as Write, Tagging or Permissions management (`can_write`). They do not mean the principal can read or write the data in the resource: iam-lens's Read level includes metadata such as `s3:GetBucketLocation`, and its Write level includes `lambda:InvokeFunction`, `kms:Decrypt`, `sns:Publish`, `sqs:SendMessage` and `iam:PassRole`. The mapping is by access level alone, and the manifest's `limits` says so.

An edge reads from can read, or can write, to: `from` is a principal and `to` is a resource of the snapshot, so "who can reach this bucket" is a walk along the edges into it, as "who can assume this role" is for [`can_assume`](state.md#who-can-assume-a-role).

## Making the file

`iam-lens who-can` prints one JSON document (its `WhoCanResponse`) for one resource, and the document does not say which resource it was asked about. So each output is wrapped with the ARN it was asked about, as `{"resource": ARN, "result": the output}`:

```sh
while read -r arn; do
  iam-lens who-can --resource "$arn" | jq -c --arg r "$arn" '{resource: $r, result: .}'
done < arns.txt > who-can.jsonl

arkwarden-graph snapshot build \
  --state s3://acme-tfstate/prod/ \
  --iam-lens who-can.jsonl
```

A file holds one wrapped result, an array of them, or several one after another (JSON Lines). `--iam-lens` can be given as many times as you like and needs `--state` or `--inventory`: the edges end at the nodes those read. Without `--actions`, `who-can` checks every action that applies to the resource, which is what gives both `can_read` and `can_write` from one run.

A file that is not in this shape (the raw `who-can` output, for one) is a failed source: the snapshot is partial, exit code 3, and `sources` says so. The snapshot's `limits` says that the file was not read.

## What each entry becomes

Each entry of a result's `allowed` list is a principal, a service, an action and the action's access level, as iam-lens writes them.

| The entry | The edge |
| --- | --- |
| a level of `read` or `list` | `can_read` |
| a level of `write`, `tagging` or `permissions management` | `can_write` |
| any other level, and any `sts` action (assuming a role is [`can_assume`](state.md#who-can-assume-a-role)) | none, counted in `limits` |
| an entry for resource patterns (`allowedPatterns`, which a wildcard resource gives) | none, counted in `limits` |

| The principal | The edge starts at | Confidence and basis |
| --- | --- | --- |
| a role or user of the resource's account, the snapshot holds or not | that node, or an `external` placeholder built from the ARN, as for a trust policy | `computed`, `iam_lens` |
| a role or user of another account | the same | `inferred`, `iam_lens_cross_account` |
| a role or user, where the resource's account is not known (an S3 bucket's ARN names none, and its node may not either) | the same | `inferred`, `iam_lens_unknown_account` |
| a service (`delivery.logs.amazonaws.com`) | an `external` placeholder of type `service_principal` | `computed`, `iam_lens` |
| `anonymous` (unsigned access) or `*`: anyone | the `external` placeholder of type `any_principal` that `can_assume` uses | `inferred`, `iam_lens_public` |
| an account (`arn:aws:iam::123456789012:root`) | an `account` node | `inferred`, `iam_lens_account` |
| any of the above, where the result says its analysis was not whole (see below) | the same | `inferred`, `iam_lens_partial` |
| a session, an ARN of another service, a string that is not a principal | none, counted in `limits` | |

The confidences are those of `can_assume` for the same principals: the account of the principal is compared with the resource's, as a trust policy's is with the role's. An entry that has `conditions`, `ignoredConditions` or depends on the role session's name makes an `inferred` edge (`iam_lens_condition`, or `iam_lens_public_condition` for anyone, which stays apart from public access that has none): the condition is not evaluated here and is not kept, only that there was one. Where several entries, or several files, give the same edge, an entry without a condition wins over one with, and among equals the lowest source, so the order of the files and entries changes nothing. `*` and `anonymous` are one principal.

The resource must be an ARN of an AWS resource the snapshot holds, concrete (no `*` or `?`), and found by its ARN. A result for a resource the snapshot does not hold, or for a wildcard ARN, makes no edge and no node, and `limits` counts it. A result that says iam-lens found no collected data for an account, organization or principal the resource's policy names (`accountsNotFound` and the like) is counted too: who can reach the resource is then not all it lists. So is a result whose `allAccountsChecked` is false, which is a run that did not check every account (limited by a principal scope or to some accounts). Both are partial: the analysis may be missing a deny or a service control policy that would take an access away, so the edges of such a result are `inferred` with the basis `iam_lens_partial`, whoever the principal is and whether or not an entry has a condition (the basis takes the place of `iam_lens_public`, `iam_lens_cross_account` and the others). Where a whole result, in the same file or another, gives the same edge, that edge is kept. A location given twice with `--iam-lens` is read once and counted. If an inventory was written with `--hash-ids`, the ARNs of its AWS resources are hashes, which no result's resource can be matched to: `limits` says how many such resources there are, and that results counted as for a resource the snapshot does not hold may be for them.

## What it does not say

An edge says iam-lens judged the principal allowed on the IAM data it was given, when it ran: that data is not in the snapshot and may be older than the rest of it. ArkWarden Graph does not check the judgement, and the file is as trustworthy as the person who made it. A snapshot has no way to tell that a file was not edited.

## Caps

A file is read only up to 32 MiB, 10,000 results and 200,000 entries; a file past one is a failed source, and the rest of the snapshot is built. All the files together may hold 128 MiB and 500,000 entries: the files are read in the order of their locations, and one past the total is a failed source too, so the same files fail whatever the order they were given in. A snapshot takes at most 100,000 `can_read` and `can_write` edges and 10,000 distinct principals from all its files; what is past the caps is counted in `limits` and left out, in the order of the principals' ARNs, so the same files give the same snapshot.

## What is never in a snapshot

The reader names the members it keeps (`principal`, `service`, `action`, `level`, whether `conditions`, `ignoredConditions`, `dependsOnSessionName` or `allowedPatterns` are there, and whether the not-found lists are empty) and the decoder skips every other member. The conditions' keys and values, the grant details with their policy text, and the not-found principals and accounts are never kept; the service and action names choose the kind of edge, and are not written. The ARNs of the principals and of the resource are the identifiers of nodes, and are hashed with `--hash-ids` like the others; an account outside the estate that a principal names is hashed too, as in a trust policy. With `--hash-ids` the file's location and its digest are hashed, and the reason a file failed is not kept. `--drop-addresses` has nothing to drop from these edges.

# Google Cloud and Azure: grants a snapshot already holds

`--iam-lens` is AWS only. For Google Cloud and Azure no separate tool is run and no file is given: `snapshot build` reads what the state and the inventory already put in the snapshot, and adds edges of the same kinds. For Google Cloud that is the IDs of the IAM resources [ArkWarden Import](https://github.com/arkwarden-io/arkwarden-import) lists; for Azure it is what its state reader keeps of role assignments, which an ID does not hold (see below). It calls no cloud API, and what the data does not hold is unknown, not guessed.

## Google Cloud

A `google_*_iam_member` resource has an ID of the scope, the role and the member, and a condition's title if it has one (`b/acme-assets roles/storage.objectViewer user:a@example.com`; a state writes the same with slashes). The build reads that and nothing else, for the types ArkWarden Import lists (`google_project_iam_member`, and the `*_iam_member` of buckets, service accounts, KMS key rings and keys, Pub/Sub topics and subscriptions and Cloud Run services) and any other `google_*_iam_member` whose resource the snapshot holds.

| The grant | The edge |
| --- | --- |
| a role of the short list below, on a project | `can_read` or `can_write` from the member to every resource of the project the snapshot holds, `computed`, `gcp_iam_binding_inherited` |
| the same, on a resource | to that resource, `gcp_iam_binding`, and to what the snapshot holds in it (a table in a dataset, by its `contained_in` edges), `gcp_iam_binding_inherited` |
| `roles/iam.serviceAccountTokenCreator` or `roles/iam.workloadIdentityUser`, on a service account, or on a project, or on a resource that holds it | `can_assume` from the member to the service account: it can get its access token. `gcp_iam_token`, or `gcp_iam_token_inherited` |
| `roles/iam.serviceAccountUser` (and the basic roles `editor` and `owner`, which hold `actAs`), the same | `can_assume`: it can run things as the service account. `gcp_iam_act_as`, or `gcp_iam_act_as_inherited`. Where both apply to one pair, the token edge is kept |
| a grant with a condition's title | the same edges, `inferred`, `gcp_iam_condition`: the condition's expression is not in the ID, so it is not read or evaluated |
| a member of `group:`, `domain:` or `principalSet:`, `allUsers` or `allAuthenticatedUsers` | the same, `inferred`, `gcp_iam_group` or `gcp_iam_public`: who is in a group is not in the snapshot |
| any grant, where an IAM deny policy (`google_iam_deny_policy`) is in the snapshot for the project, or one whose parent is not known | the same, `inferred`, `gcp_iam_deny`: deny policies are not evaluated |

A member that is a service account the snapshot holds starts the edge at that node, so an impersonation chain (`ci` can get a token for `deployer`, which can act as `app`, which can write a bucket) is a walk along `can_assume`, `can_read` and `can_write` edges, as [`impact(..., true)`](sql-dialect.md) follows them. Any other member is an `external` placeholder (`service_account`, `user`, `group`, `domain`, `workload_identity_principal`, `workload_identity_pool` or `any_principal`) with the member as its native ID, hashed with `--hash-ids` like the others. Where two grants give one edge, the stronger confidence wins, then a direct grant over an inherited one.

A role reaches only the resources its permissions are about: a project grant of a Cloud Storage role reaches the buckets of the project, a service account role its service accounts, and the basic roles every resource. The roles that are classed are the basic roles (`viewer`, `editor`, `owner`), the four service account roles above and `roles/iam.serviceAccountAdmin`, `roles/resourcemanager.projectIamAdmin`, and a few data roles of Cloud Storage, Pub/Sub, BigQuery and Secret Manager, each checked against the permission lists in Google's IAM documentation (the table is `gcpRoles` in `internal/ingest/gcpgrants.go`, with the page of each group). The service account roles also hold `get` and `list` of service accounts, so they make `can_read` to them; `roles/iam.workloadIdentityUser` does not hold `actAs`, and `roles/iam.serviceAccountAdmin` holds neither `actAs` nor `getAccessToken`. `roles/editor` and `roles/owner` hold `actAs` and not `getAccessToken`. Their `can_read` and `can_write` mean what they mean for iam-lens above: a class of action, not access to the data.

**Unknown, not none.** These make no edge, and `limits` counts them:

- a role not in the list, and every custom role: what a custom role allows is the `permissions` of its `google_project_iam_custom_role`, an attribute that a snapshot never holds;
- `google_*_iam_binding`, `_iam_policy` and `_iam_audit_config`: their members are an attribute (the ID of a binding has the role and no member);
- a grant on a folder or the organization: no inventory says which folder holds a project, so it cannot be passed down to one (ArkWarden Import lists projects only), and a grant on a resource the snapshot does not hold;
- deleted principals, the legacy `projectOwner:`, `projectEditor:` and `projectViewer:` members, and an ID with a workload identity member that holds slashes;
- a grant from an inventory written with `--hash-ids`, whose IDs are hashes, and one whose ID is of a shape not read.

IAM deny policies, organization policies and principal access boundaries are not applied. The grants are as old as the state or inventory they came from. At most 100,000 edges and 10,000 distinct members are written, one grant reaches at most 20,000 resources and 1,000,000 grant and resource pairs are looked at in all; the caps are held while the edges are collected, the later grants (in the order of their node IDs) are left out, and what is left out is counted.

## Azure

Azure edges are made from what a **state** holds of role assignments, not from IDs alone: ArkWarden Import's state reader keeps, for an `azurerm_role_assignment`, its principal (`principal_id`, `principal_type`), scope, role (`role_definition_id` or `role_definition_name`) and whether it has a `condition` (the condition itself is never kept), and, for an `azurerm_role_definition` (a resource, or a data source, which is how a configuration reads a built-in role), its `actions`, `not_actions`, `data_actions` and `not_data_actions`. It keeps an `azurerm_management_group`'s parent and subscriptions and an `azurerm_management_group_subscription_association`, which place a subscription under a management group. An assignment that only an inventory lists has none of these and makes no edge. A state read before ArkWarden Import kept them has none of them either.

| The assignment | The edge |
| --- | --- |
| a role that allows a read, on a resource of the assignment's scope or under it | `can_read` from the principal, `computed`, `azure_rbac_assignment` at the scope itself and `azure_rbac_inherited` below it |
| a role that allows a write or delete, the same | `can_write`, the same bases |
| a role that allows `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action`, on an `azurerm_user_assigned_identity` | `can_assume`: the principal can assign the identity to something, so run as it. `azure_rbac_assign_identity`, or `azure_rbac_assign_identity_inherited` |
| a condition | the same edges, `inferred`, `azure_rbac_condition`: the condition is not evaluated |
| a principal of type `Group`, or of no type the state says | `inferred`, `azure_rbac_group`: who is in a group is not in the snapshot |
| a deny assignment in the snapshot (an inventory resource whose ID has `/providers/Microsoft.Authorization/denyAssignments/`) at or above the resource, or one whose scope cannot be placed | `inferred`, `azure_rbac_deny`: deny assignments are not evaluated |
| a role that gives the access only if a `/*/` in one of its patterns may stand for `/` | `inferred`, `azure_rbac_wildcard` (see below) |

**Scopes.** An assignment at a subscription, a resource group or a resource reaches every resource of the snapshot whose ID is at the scope or under it. One at a management group reaches the resources of the subscriptions a state puts under it, or under a management group under it, with `azurerm_management_group` or `azurerm_management_group_subscription_association`; ArkWarden Import does not list management groups, so these are there only where a root manages them. A management group no state puts a subscription under is unplaced: no edge, and `limits` counts it.

**What a role reaches.** A permission is a name like `Microsoft.Storage/storageAccounts/read`, and `*` in it is any run of characters. A role is asked about a resource by its type (`Microsoft.Storage/storageAccounts`): it reads the resource if it allows `<type>/read`, or a read-named action or data action under the type (a name ending in `/read`, or `/action` for one that starts with `get`, `list` or `read`, such as `getSecret` or `listKeys`), and writes it if it allows `<type>/write` or `<type>/delete` or one under the type, with wildcards matched and `not_actions` taken out of the permissions block they are in. A not-action is not a deny: another block or another assignment may still allow it, and the edges of the others stay. An action such as `restart` is neither a read nor a write here and is not classed. Data actions count for the resource their type is under (a blob read for the storage account), so `can_read` means a read of the resource, its data included, as `can_read` does for iam-lens.

**Built-in roles.** A role the state defines or reads with a data source has its permissions from the state. For the others there is a table (`azureBuiltinRoles` in `internal/ingest/azureroles.go`) of seventeen built-in roles, copied from the role pages on Learn (the URL is above each role, and the table is dated): Owner, Contributor, Reader, User Access Administrator, Role Based Access Control Administrator, Managed Identity Operator and Contributor, five Key Vault roles, three Storage Blob Data roles and Storage Account Contributor. A role not in it is unknown, not none.

**What Microsoft does not document.** Managed Identity Operator is written with `Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action`, and Microsoft documents that it lets a principal assign an identity, whose action has no segment there. So `/*/` may stand for `/`; Microsoft does not say that this is how a wildcard matches, and an edge that holds only under it is inferred.

**Unknown, not none.** These make no edge, and `limits` counts them:

- an assignment no state holds the attributes of, and one whose `principal_id` is not an object ID;
- a role whose permissions are not known: a custom role no state defines, a built-in role that is not in the table and no state reads, a role definition without permissions;
- a scope the snapshot cannot place;
- a resource of an inventory written with `--hash-ids`, whose IDs are hashes: no scope contains it.

Deny assignments are not listed by ArkWarden Import, and `azurerm` has no resource for them; they only matter here if some other source puts one in the snapshot. Privileged Identity Management eligible assignments, ABAC conditions, classic administrators, and what an assignment of a role that grants roles (Owner, User Access Administrator) lets the principal do next are not followed. Edges are as old as the state they came from. At most 100,000 edges and 10,000 distinct principals are written, one assignment reaches at most 20,000 resources and 1,000,000 assignment and resource pairs are looked at in all; the caps are held while the edges are collected, the later assignments (in the order of their node IDs) are left out, and what is left out is counted.
