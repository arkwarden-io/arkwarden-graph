# Security policy

## Supported versions

Only the latest release gets security fixes: a fix comes in a new release, not as a patch to an older one. Prereleases and builds from `main` aren't supported. Upgrade to the latest release before reporting, if you can.

## Reporting a vulnerability

Please report vulnerabilities privately, and don't open a public issue. Use GitHub's private vulnerability reporting: [report a vulnerability](https://github.com/arkwarden-io/arkwarden-graph/security/advisories/new) (the repository's **Security → Report a vulnerability**), or email [security@arkwarden.io](mailto:security@arkwarden.io).

Include the affected version or commit, how to reproduce the issue, and its impact.

## What to expect

- **Acknowledgement** within 3 working days.
- **Triage and initial assessment** within 10 working days of the report.
- **Coordinated disclosure**: a fix in a new release and a GitHub security advisory, with a CVE where one
  applies, on a timeline agreed with you. Reporters are credited unless they ask not to be.

Once triaged, we aim to ship a fix within:

| Severity | Target |
| --- | --- |
| Critical: actively exploited, or exploitable without authentication | 7 days |
| High | 30 days |
| Medium | 90 days |
| Low | the next scheduled release |

These are targets from triage, not guarantees; if we are going to miss one, we tell you rather than let the
date pass quietly.

How a security fix is released without waiting for the normal cadence is in
[EMERGENCY-RELEASE.md](EMERGENCY-RELEASE.md).

## Safe harbour

If you make a good-faith effort to follow this policy while researching a vulnerability, we will not
pursue or support legal action against you, and we will work with you to understand and resolve the issue
quickly. Good faith means: only test against your own repositories, state files and cloud accounts, do
not access, modify or retain data that is not yours, give us reasonable time to fix before public
disclosure, and stop as soon as you have enough to write the report. If you are unsure whether something
is in bounds, ask first at <security@arkwarden.io>. Asking is always in bounds.

This is not a bug-bounty programme; we pay no monetary rewards.

## Scope

The tool's red lines are security properties, so a break of one is a vulnerability. In scope, for example:

- A secret value, an output value, or a resource setting other than identifiers and tags, reaching a snapshot, the logs or an answer.
- The tool writing to a cloud, a Terraform state or a backend, or holding, printing or sending anyone's credentials.
- A read-only query, or an MCP tool, changing a file, running a statement outside the restricted dialect, or exceeding its row cap.
- A network call to anything but a backend the user named, or any telemetry.
- The release artifacts: their signatures, checksums or provenance.

Not in scope: vulnerabilities in Terraform, OpenTofu, DuckDB or the clouds themselves (report those to their maintainers), and what someone does with the answers a snapshot gives.
