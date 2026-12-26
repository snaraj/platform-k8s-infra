# Contribution contract

This repository owns application GitOps composition for a single-owner homelab.
Its public source is consumed anonymously. Application repositories own images
and Helm charts; `platform` owns host and cluster lifecycle, namespace
prerequisites, controller authority, Git sources, reconciliation and recovery.

## Authority and publication

- Only the owner or a designated agent acting at the owner's direction for
  this work may merge a PR here. Use the existing trusted workstation
  workflow and the owner's GitHub session. The owner can direct that workflow
  from a paired phone. Authorship, pairing or session access alone grants no
  authority. Repository protections cannot prove the device or delegation.
- Author signed changes on isolated task branches and open agent-authored PRs
  as Draft. Never review or approve your own change. A distinct reviewer must
  approve the exact head. An independent coordinator may mark Ready only after
  checks pass and findings are resolved. Ready alone never authorizes a merge.
- Immediately before merging, verify the PR targets protected `main`, contains
  its current tip and is Ready. Confirm the head still matches the independently
  approved SHA, no findings remain open and all required checks passed for
  that head. Require the reviewed SHA as a condition of the merge request.
  Stop on any mismatch, missing evidence or bypass.
  A changed head requires fresh review, checks and Ready verification.
- Only the owner may push directly to `main`, force-push, rewrite history,
  manage tags or releases, or delete remote refs. Merge authority grants no
  other access or operations. Never bypass repository protections.
- A behind PR is re-cut on current `main`: a fresh branch and replacement PR,
  never a rebase or force-push of a published branch. A re-cut needs a fresh
  exact-head review; patch equality may narrow that review's scope to the
  delta, never replace its receipt.
- Security changes require focused negative tests and an independent security
  review. Documentation changes receive a proportionate review.
- Use the owner's verified noreply identity for both commit metadata fields and
  sign every outgoing commit with the owner-authorized signing key. Do not
  change shared Git identity settings or add co-author trailers.
- Keep credentials, inventory, private evidence and workstation details out of
  the repository, commits and PR bodies, and scan the exact outgoing history and
  tree for them before every push. Never bypass hooks, scans, checks or review.

## Application boundary

- Only chart application directories declared in two exact maps in
  `scripts/validate.py`, never a pattern, may contribute manifests; each holds
  one default-deny NetworkPolicy, OCIRepository and HelmRelease. `APPLICATIONS`
  is the ACTIVE set, with published releases, acquired artifacts and a receipt
  binding exactly it. `PENDING_APPLICATIONS` holds a workload whose publisher
  has cut no release: inventoried, byte-pinned, selecting ONLY the fail-closed
  sentinel digest, release suspended and not ready, no receipt record, no
  proposal writing its paths. Promotion moves an entry between the maps with its
  receipt record in one reviewed change; no place is reserved.
- The only static exception is the existing MPX Deployment. Keep exactly
  `mpx/0.4.0/` and `mpx/0.3.0/`, each with its reviewed zero-digest
  `library.yaml` and single-resource `kustomization.yaml`. Keep MPX out of
  both chart maps, acquisition receipts and automated proposals. No public
  selection, overlay, controller identity, grant or policy goes in this tree.
  A new version or byte change requires a reviewed threat-model decision,
  exact checks and independent security review.
- Preserve the complete application source/chart/image/publisher identity.
  Select immutable digests and independently verify acquisition evidence.
- Default-deny policies move with chart composition. MPX requires independent
  default deny before any private selection. Namespace creation,
  RBAC, controller installation and reconciliation definitions stay in platform.
- Never add credentials to Git or give Flux a Git credential or write access.
- Reject public Kubernetes entry points, host networking, storage activation,
  unknown resources, cross-namespace references and arbitrary Helm values.
- Production changes use the reviewed source and the existing reconcilers. A
  live source move requires reviewed platform changes with current convergence
  and rollback evidence; never introduce parallel application reconcilers.
- Adding a workload or expanding a trust boundary requires a new reviewed
  threat-model decision. Workloads are currently trusted and owner-operated.

## CI and evidence

PR jobs are secretless, read-only by default and GitHub-hosted, with pinned
actions and tools and no persisted checkout credential. Required checks validate
manifest boundaries, artifact identities, history and privacy; no source-release
publisher or cluster credential belongs here. Activating a source requires
current proof that acquisition verification, CI and protections pass. Repository
content alone never proves live reconciliation or workload health.

## Generated application proposals

`scripts/updates.py propose` may create signed Draft application updates from a
clean current protected checkout. Its generated commit uses the owner identity
and the final line `- Application update proposer`. Only chart selection fields
and the complete acquisition receipt may change. An application listed in that
script's `HELD` stays at its selected release, for the reason given there, until
its line is deleted. Generated proposals receive
independent exact-head review and the same required CI and coordinator Ready
check as authored changes; there is no machine-proof review exemption. Repair
helper or fixture defects in a normal authored PR, then regenerate from merged
protected code. Never patch a generated head into a mixed code/promotion PR.
