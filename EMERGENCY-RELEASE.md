# Emergency release

How a security fix ships from this repository without waiting for the normal release cadence. Response targets and
how to report a vulnerability are in [SECURITY.md](SECURITY.md).

1. **Keep it private.** Open a draft security advisory for the report in this repository (**Security → Advisories →
   New draft security advisory**), and request a CVE from it if one applies. Prepare the fix in the advisory's
   temporary private fork. Actions don't run there, so run the tests locally.
2. **Fix PR.** When the fix is ready, open it against `main` as a `fix:` commit (`fix!:` if it changes behaviour
   users rely on). Every required check runs, as on any pull request; none is skipped. Merge it as soon as
   they pass, to keep the window between the public fix and the release short.
3. **Dependency cooldowns don't hold a fix back.** The cooldowns in `.github/dependabot.yml` delay only
   Dependabot's version updates. Dependabot security updates ignore them, and the fix PR can bump any
   dependency by hand.
4. **An upstream fix less than 24 hours old.** Go modules have no install-time age gate here. Take the upstream
   fix as an exact version in `go.mod`, check its `go.sum` hashes come from the module proxy, and that `govulncheck ./...` is clean, and say in
   the fix PR that the version is newer than the usual cooldown.
5. **Release.** Tag the merged commit on `main` with the next patch version and push the tag
   (`git tag vX.Y.Z && git push origin vX.Y.Z`). `release.yml` builds the archives on each platform, signs the
   checksums with cosign, attests the archives' build provenance and creates a draft release. It publishes
   nothing: review the draft and publish it.
6. **Check what shipped.** `gh attestation verify <archive> --repo arkwarden-io/arkwarden-graph` passes for the
   archives, and the signed checksums verify with cosign.
7. **Publish the advisory.** Publish the draft advisory, naming the fixed version and its commit SHA. Published advisories reach
   the GitHub Advisory Database, which drives Dependabot alerts for everyone who depends on this module.
8. **Tell users who pin.** Anyone who pins a binary to an exact version or hash keeps the old one: the advisory gives the new version and checksums.
