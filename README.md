<div align="center">

# Application delivery with GitOps

Select signed application releases for Kubernetes and trace each one back to its source.

**[Application manifests](kubernetes/websites/)** · [Acquisition receipt](docs/assurance/195-chart-acquisition-receipt.json) · [Validation](#validate-a-change) · [Rollback](#operation)

</div>

```mermaid
flowchart TD
    A[Application source] --> B[Signed chart and image]
    B --> C{Release verified?}
    C -->|Yes| D[Select immutable digests]
    C -->|Pending| E[Keep release suspended]
    D --> F[Platform can reconcile selection]
```

## Application composition

An application publishes its own artifacts. This repository records the
digests, verifies publisher identity and provenance, and pairs each chart
with a Helm release and a default-deny network policy.
[Platform](https://github.com/snaraj/platform) owns the namespaces,
controller permissions, Git sources and recovery procedures.

The [validator](scripts/validate.py) accepts an explicit set of applications.
An active application needs a matching receipt. A pending application stays
suspended with a placeholder digest until its release can be verified.
Storage and readiness require separate evidence, as the
[obsync decision](docs/decisions/2026-09-07-obsync-workload.md#amendment-physical-binding-and-readiness-2026-09-20) illustrates.

### MPX static Deployment inputs

MPX follows a [separate policy](docs/decisions/2026-12-25-mpx-deployment-only.md).
The [forward](mpx/0.4.0/) and [rollback](mpx/0.3.0/) inputs both forbid
pulls and carry a zero digest. Neither is selected here. Both stay outside
chart updates and acquisition receipts. An
[offline comparison](docs/decisions/2026-12-25-mpx-static-release-input.md)
can check a declaration without authorizing deployment. Independent
default deny remains required.

## Validate a change

Run `make check` for offline manifest checks, receipt binding and tests.
Run `make verify` to reproduce the receipt against public artifacts with
the [pinned tools](scripts/ci/install-tools.sh) and GitHub read access.
A valid manifest alone cannot establish artifact authenticity.

Scheduled checks repeat verification for selected versions, even when a
newer release exists. Package scans cover the selected
Linux arm64 images and depend
on current advisory data. Missing evidence fails the check. Package matches
alone cannot establish reachability or replace Rust source review.

## Propose application updates

`python3 -I -B scripts/updates.py check-latest` compares selected versions
with available releases. Review any `DRIFT` in the summary even when the
command succeeds. `UNKNOWN` means the comparison failed.
[Held applications](scripts/updates.py) keep their reviewed versions.

From a clean, current `main` checkout, an authorized maintainer can run
`python3 -I -B scripts/updates.py propose --worktree /absolute/new/worktree`.
Choose a new directory outside the checkout. For eligible updates this
command **pushes a signed branch and opens a draft** after validation. It rechecks unchanged selections as well as the new digests.
[Review and publication rules](AGENTS.md) apply to generated changes too.

## Operation

Merging changes the desired state. Whether the cluster consumes it depends
on the configured Git source and successful reconciliation. Check
[convergence and rollback](docs/runbooks/source-transition.md) before
changing sources. Report sensitive findings through the
[security policy](SECURITY.md).
