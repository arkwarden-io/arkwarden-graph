<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-white.svg">
  <img alt="ArkWarden" src="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-black.svg" width="240">
</picture>

# ArkWarden Graph

An ontology of your cloud estate and Terraform, queried in cited, read-only SQL, for people and coding agents.

An ontology here is a typed model: named kinds of thing (resources, module calls, state roots, accounts) and named ways they relate (depends on, contained in, defined in, can read, can write, can assume), defined by the JSON Schemas under [`schemas/`](schemas/README.md). ArkWarden Graph writes one estate in that model, so questions about it have exact answers instead of a picture to read. Drawing it is ArkWarden Diagram's job; Graph answers.

ArkWarden Graph reads Terraform state (from any backend) and an inventory of what is live in your cloud, and writes a **snapshot**: a few Parquet files and a manifest that say what exists, what Terraform manages, what it doesn't, and what depends on what. You ask it questions in read-only SQL. Every answer carries the query, the snapshot it ran against and the age of its oldest data, so a person, an auditor or a coding agent can check it. Two of the questions it is built for: "what is in this account that no Terraform manages?" and "what breaks if I change this resource?"

It runs on your laptop or in your CI, with your own credentials. It holds no secret values, writes nothing to the cloud and needs no server.

## Status

**Early (below 1.0): it reads Terraform state from S3, Azure Blob Storage and Google Cloud Storage on real estates, tested on our own accounts. Reading state from HCP Terraform is written but not yet tested on a real workspace. Nothing here is stable yet.** The snapshot format is written: the JSON Schemas, a pure-Go Parquet writer with stable bytes and a content-addressed manifest, `snapshot verify` and `diff`, and an optional Sigstore signature over the manifest (`snapshot sign`, [docs/signing.md](docs/signing.md)). So is the query layer: read-only SQL over a snapshot with row caps and a cited answer (`query`, `verify --answer`). The MCP server (`serve-mcp`, [docs/mcp.md](docs/mcp.md)) is written too. So is a lossy export to ArkWarden Import's `graph/v1`, which ArkWarden Diagram draws (`export graph`, [docs/export.md](docs/export.md)). `snapshot build --state` reads Terraform state from files, S3, Cloud Storage, Azure Blob Storage and HCP Terraform into a snapshot ([docs/state.md](docs/state.md)); `snapshot build --inventory` reads ArkWarden Import's `inventory/v1` and `ocsf-inventory/v1` exports, joins them to the state and marks what no state holds as unmanaged ([docs/inventory.md](docs/inventory.md)); `--from-json` stays as a path for tests.

## What it does

- **Snapshot.** Read Terraform state and a live inventory into one typed snapshot: nodes, edges and sources, in open Parquet files with a content-addressed manifest. Anyone can query a snapshot with their own DuckDB. Both are read today: `arkwarden-graph snapshot build --state s3://bucket/prefix --state ./terraform.tfstate --inventory inventory.json` ([docs/state.md](docs/state.md), [docs/inventory.md](docs/inventory.md)). `--hash-ids` (with a key you hold, from `ARKWARDEN_GRAPH_KEY` or `--hash-key-file`) hashes IDs, names, addresses and state locations with HMAC-SHA256, the same hash as `arkwarden-import export --hash-ids`, so a hashed inventory still joins hashed state ([docs/state.md](docs/state.md#hashing-ids)). `--drop-addresses` leaves Terraform addresses, module paths and the Terraform names of resources and module calls out of the nodes, alone or with `--hash-ids` (without it the node IDs of module calls, data sources and resources without an ID are unkeyed hashes that can confirm a guessed address) ([docs/state.md](docs/state.md#dropping-addresses)). `--iam-lens FILE` adds `can_read` and `can_write` edges from the results of a separate iam-lens run, read from a file: they mean an action iam-lens classes as Read/List or Write/Tagging/Permissions management is allowed, not access to the data ([docs/access.md](docs/access.md)). For Google Cloud the snapshot also gets `can_read`, `can_write` and `can_assume` (service account impersonation) edges from the `google_*_iam_member` grants it already holds, inherited down a project and its resources, with conditions, groups and deny policies marked inferred and custom roles left unknown; for Azure the same edges come from the role assignments, role definitions and management groups a state holds (scope inheritance, wildcards and not-actions matched, a short table of built-in roles taken from Microsoft's pages, conditions, groups and deny assignments marked inferred, and unknown roles left out and counted) ([docs/access.md](docs/access.md#google-cloud-and-azure-grants-a-snapshot-already-holds)). Each is an edge of a class of action, not proof of access.
- **Cited, read-only SQL.** A restricted `SELECT` dialect with row caps ([docs/query.md](docs/query.md)). An answer is evidence, not a claim: it names its query, its snapshot, its caps and the age of its data, and `verify --answer` re-runs it.
- **MCP tools.** `arkwarden-graph serve-mcp <snapshot>` is a stdio server that gives coding agents the same answers: `inventory`, `change_impact`, a read-only `query` and `snapshot_info`, with an audit log of every call ([docs/mcp.md](docs/mcp.md), [SKILL.md](SKILL.md)). Written.
- **Export to a picture.** `arkwarden-graph export graph <snapshot>` writes the resources, module calls and references of a snapshot as an ArkWarden Import `graph/v1` document that ArkWarden Diagram draws. It is lossy, redaction carries over, and the same snapshot gives the same bytes ([docs/export.md](docs/export.md)).

See [docs/architecture.md](docs/architecture.md) for how the parts fit together.

## Red lines

- A snapshot keeps each resource's type, ID, ARN, name, Terraform address, account, region and tags (labels on Google Cloud), and how resources connect. It keeps no other resource settings and no output values. Tags that look like secrets are dropped, but this is pattern matching and cannot catch every secret.
- Read-only: it never writes to the cloud or to Terraform state.
- It uses your own credentials, from your environment, and never prints, stores or sends them.
- No network calls except to the backends you name. No telemetry.

## Install

Download an archive from the [releases page](https://github.com/arkwarden-io/arkwarden-graph/releases) and [check its signature](docs/install.md#check-the-download). There is nothing else to install on macOS and Windows. The full build, with the query engine (`query`, `verify --answer` and `serve-mcp`), is released for Linux (amd64, arm64) and macOS (Intel, Apple silicon). On Linux it links `libstdc++` at run time, so it needs glibc 2.28 or later with libstdc++ installed. Every other platform, Windows included, and images without glibc and libstdc++, get a smaller pure-Go `_noquery` archive that has no query engine. [docs/install.md](docs/install.md) says which archive to pick.

## Build

You need Go (the version in `go.mod`) and, for the query engine, cgo: a C and C++ compiler (`gcc` and `g++`, or the Xcode command line tools; Windows builds without the engine for now). `go build -tags noduckdb` builds without the engine, in pure Go; `query` then says so. A build with DuckDB is about 77 MB and links `libstdc++` at run time, so on Linux it needs a glibc distribution with libstdc++ installed.

```sh
make build        # builds ./arkwarden-graph
./arkwarden-graph version
make test

# a snapshot is a folder; these work offline
./arkwarden-graph snapshot verify <snapshot-folder>   # check a snapshot against its manifest, offline
./arkwarden-graph snapshot sign --key cosign.key <snapshot-folder>   # sign the manifest (Sigstore bundle); or --keyless in CI
./arkwarden-graph snapshot verify --key cosign.pub <snapshot-folder>  # ... and check the signature
./arkwarden-graph diff <a> <b>                       # what changed from snapshot a to snapshot b
./arkwarden-graph export graph <snapshot-folder> -o graph.json   # a graph/v1 document for ArkWarden Diagram (lossy)
./arkwarden-graph query <snapshot-folder> --stored unmanaged   # cited, read-only SQL (needs the engine)
./arkwarden-graph verify --answer answer.json        # re-run a cited answer against its snapshot
./arkwarden-graph serve-mcp <snapshot-folder> --audit-log audit.jsonl   # an MCP server on stdio (needs the engine)
```

## Documentation

The [guide on arkwarden.io](https://arkwarden.io/docs/graph?utm_source=github-readme&utm_campaign=graph) shows how to use it; the [product page](https://arkwarden.io/products/graph?utm_source=github-readme&utm_campaign=graph) says what it answers.

[Quickstart](docs/quickstart.md), [snapshot format](docs/snapshot-format.md), [SQL dialect](docs/sql-dialect.md), [MCP server](docs/mcp.md), [security](docs/security.md) and [permissions](docs/permissions.md), with the pages on [state](docs/state.md), [inventory](docs/inventory.md), [signing](docs/signing.md), [export](docs/export.md) and [architecture](docs/architecture.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions need a signed [CLA](CLA.md). Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) says.

## Licence

The code is licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). The JSON Schemas under [`schemas/`](schemas/) are licensed under [Apache-2.0](LICENSES/Apache-2.0.txt), so any tool can validate and generate types from them. The repository follows the [REUSE](https://reuse.software/) specification.

Commercial licence: if the AGPL does not fit your use, a commercial licence is available; contact [contact@arkwarden.io](mailto:contact@arkwarden.io).

## Trade marks

ArkWarden™ is a trade mark of ArkWarden Ltd. Terraform is a trademark of HashiCorp, Inc. Azure is a trademark of Microsoft Corporation. Google Cloud is a trademark of Google LLC. Other names are trademarks of their owners. ArkWarden is not affiliated with, endorsed by or sponsored by any of them; their names are used only to say what the software works with.
