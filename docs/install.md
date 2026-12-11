# Install

Download an archive from the [releases page](https://github.com/arkwarden-io/arkwarden-graph/releases), check it, and put `arkwarden-graph` (`arkwarden-graph.exe` on Windows) on your path. There is no installer, and the command makes no network call of its own. Each archive holds the binary, `LICENSE`, `README.md`, the texts of this project's licences under `LICENSES/` and `THIRD_PARTY_NOTICES.txt`, the licence texts and notices of the Go standard library and of every module linked into the binary.

## Which archive

The archives are named `arkwarden-graph_<version>_<os>_<arch>`, `.tar.gz` on Linux, macOS and the BSDs and `.zip` on Windows.

**With the query engine.** `query`, `verify --answer` and `serve-mcp` need the DuckDB engine, which needs cgo, so these are built natively on a runner of their own platform. DuckDB ships prebuilt libraries for five platforms. The release builds four of them, listed here; the fifth, Windows on x86-64, is not released with the engine (see below):

| Platform | Archive ends in |
| --- | --- |
| Linux, x86-64 | `_linux_amd64.tar.gz` |
| Linux, Arm64 | `_linux_arm64.tar.gz` |
| macOS, Intel | `_darwin_amd64.tar.gz` |
| macOS, Apple silicon | `_darwin_arm64.tar.gz` |

They are about 80 MB unpacked.

**Without the query engine.** Every other platform gets a pure-Go build, built with `-tags noduckdb`, whose name ends in `_noquery` before the extension: for example `_linux_386_noquery.tar.gz`, `_linux_riscv64_noquery.tar.gz`, `_freebsd_amd64_noquery.tar.gz` and `_windows_amd64_noquery.zip`. Windows has no build with the query engine yet: DuckDB's prebuilt Windows library does not link with the current MinGW-w64 toolchain. The Windows archives are cross-built without cgo on a Linux runner; CI builds them but does not run them, so the Windows binary has not been exercised on Windows. Linux on x86-64 and Arm64 also have a `_noquery` archive, for images that cannot run the full build (below). A `_noquery` binary is about 45 MB, with the four state stores and the Sigstore client that `snapshot sign` and signature checks use. `snapshot build`, `snapshot sign`, `snapshot verify` and `diff` work as usual; `query`, `verify --answer` and `serve-mcp` say that the build has no query engine and print the SQL to run with DuckDB on the snapshot folder.

## Which backends the archives read

The release archives read Terraform state from local files and from S3, Cloud Storage, Azure Blob Storage and HCP Terraform (`snapshot build --state`, see [state.md](state.md)). A build from source reads local files only unless you name the stores: `go build -tags s3,gcs,azblob,hcp ./cmd/arkwarden-graph`.

## What the full Linux build needs

The full Linux binaries need **glibc 2.28 or later** and the C++ runtime of GCC 8 or later (`libstdc++.so.6` with `GLIBCXX_3.4.25`). That is RHEL, Rocky and AlmaLinux 8 and 9, Amazon Linux 2023, Debian 10 and later, and Ubuntu 20.04 and later. The release builds them inside the `manylinux_2_28` image and fails if a binary asks for anything newer (`scripts/check-glibc.sh`), because a binary linked on a current distribution asks for that distribution's glibc and does not start on an older one. Amazon Linux 2 (glibc 2.26) is too old: use its `_noquery` archive.

They link the C++ runtime dynamically: `libstdc++.so.6` and `libgcc_s.so.1`, next to glibc (`libm`, `libc`): they need a distribution that has libstdc++ installed, and do not run on `scratch`, distroless-static or Alpine (musl). On Debian or Ubuntu, `libstdc++6` is almost always there already; if `ldd arkwarden-graph` says `not found`, install it:

```sh
apt-get install libstdc++6          # Debian, Ubuntu
dnf install libstdc++               # Fedora, RHEL, Amazon Linux
```

For a container that cannot carry glibc and libstdc++, use the `_noquery` archive, or a base image that has them (a Debian or Ubuntu slim image, or distroless `cc`, which carries libstdc++). macOS and Windows binaries link what the system provides and need nothing installed.

## Check the download

Each release holds the archives, a checksums file `arkwarden-graph_<version>_SHA256SUMS`, and its signature `arkwarden-graph_<version>_SHA256SUMS.sigstore.json`. The release workflow signs the checksums with [cosign](https://github.com/sigstore/cosign) without a key of ours: GitHub gives the workflow a short-lived identity token, Sigstore issues a certificate for that identity, and the signature is logged in a public transparency log. Each archive also has a GitHub [artifact attestation](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds) of its build provenance.

Use `<version>` without the `v` in file names and with it in the tag below. This example is for `v1.2.3`.

**1. The checksums file is signed by our release workflow.** This needs cosign 2 or later:

```sh
cosign verify-blob \
  --bundle arkwarden-graph_1.2.3_SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/arkwarden-io/arkwarden-graph/.github/workflows/release.yml@refs/tags/v1.2.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  arkwarden-graph_1.2.3_SHA256SUMS
```

It prints `Verified OK`. The identity names the workflow file and the tag it ran for, so a checksums file signed by anything else, or from another tag, fails.

**2. The archive is the one the checksums file lists.**

```sh
sha256sum --ignore-missing --check arkwarden-graph_1.2.3_SHA256SUMS     # Linux
grep arkwarden-graph_1.2.3_darwin_arm64.tar.gz arkwarden-graph_1.2.3_SHA256SUMS | shasum -a 256 -c   # macOS
```

On Windows, compare `(Get-FileHash .\arkwarden-graph_1.2.3_windows_amd64_noquery.zip).Hash` with the line in the checksums file.

**3. The archive was built by that workflow from this repository (optional).** With the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify arkwarden-graph_1.2.3_linux_amd64.tar.gz \
  --repo arkwarden-io/arkwarden-graph \
  --signer-workflow arkwarden-io/arkwarden-graph/.github/workflows/release.yml
```

Then unpack the archive and run `arkwarden-graph version`. It prints the release's version.

## How a release is built

Pushing a `v*` tag runs `.github/workflows/release.yml`. It builds each full binary on a runner of its own platform (`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-15-intel`, `macos-latest`), runs it, builds the `_noquery` binaries in pure Go, packs the archives with `scripts/package-release.sh` (sorted, with the commit's timestamp, so the same binaries give the same archives), signs and attests them, and creates a **draft** release. Nothing is published until a maintainer reviews the draft and publishes it. A pull request that touches the release files runs the same build as a trial (`release-check.yml`) and publishes nothing.

To build it yourself, see the [README](../README.md#build).
