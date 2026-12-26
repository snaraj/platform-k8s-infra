# MPX deployment and rollback inputs

## Decision

Permit one public representation of the existing MPX Deployment at each
of two reviewed versions. This extends the [offline input decision](2026-12-25-mpx-static-release-input.md)
only for static composition. Neither directory activates a release. The
platform owns any future private selection, controller authority, enforcement
and recovery. A merge here changes no selector.

| Sparse directory | Use | Contents |
| --- | --- | --- |
| `mpx/0.4.0/` | Forward | Deployment and local resource list |
| `mpx/0.3.0/` | Rollback | Same files with both version annotations changed |

Each `library.yaml` contains only the second document of the corresponding
reviewed library render, including the document marker and source comment.
The sole image is `localhost/mpx@sha256:` followed by 64 zeros. The image
pull policy is `Never`. Each `kustomization.yaml` names only its adjacent
`library.yaml`. There is no parent resource list, overlay, remote base,
generator, patch or image selection. The fixed claim references are part of
the existing workload contract. No claim or storage provisioning is included.

## Trust and failure modes

- **Disclosure or unintended selection.** Keep the image choice, release
  evidence, source revisions, cluster inventory and controller identities
  private. Never apply the sentinel to a running Deployment. It cannot run
  a release and could interrupt the service. No Git write access is needed.
- **Extra authority.** The bundle must render exactly one existing named
  Deployment. No NetworkPolicy, Service, route, namespace, source, controller
  or RBAC belongs here. Keep default deny for ingress and egress independently
  enforced and outside the controller's ownership and pruning scope. Refuse
  selection if that protection or the workload prerequisites are unproven.
- **Unexpected inputs.** The existing composition and artifact jobs both
  validate the exact layout and bytes before considering chart selections.
  The publication scan checks each outgoing commit, including file modes,
  and the working tree. No version pattern is admitted. A new input requires
  review of its complete render and an explicit decision and test update.
  Both chart maps, the chart directory allowlist, receipt and automated update
  scope continue to exclude MPX.

## Private selection and rollback

1. Authenticate the reviewed source and image independently. Verify the
   archive, image, platform, rendered release and local availability. The
   public file checksums cover only sentinel bytes. They cannot validate a
   private release. An offline input match alone is insufficient.
2. Use a single sparse selection of one reviewed directory. The private
   controller must replace only the image digest through `spec.images`.
   Verify the final render against the authenticated Deployment for that
   version, including both annotations, all fields and the expected digest.
   Reject a remaining sentinel, any other difference or any extra resource.
   Never select the parent directory or run two reconciliations in parallel.
3. Limit reconciliation to the existing named Deployment. Do not add a
   controller health wait or a broad list or watch grant. Require separate
   rollout and application health evidence before accepting the change.
   A successful render or reconciliation alone cannot prove health.
4. If rollback is needed, stop forward changes and switch the same selection
   to the verified rollback directory and its corresponding authenticated
   image together. Repeat the render, isolation and health checks. Preserve
   the existing volumes and independent policy throughout. Before removing
   these inputs, ensure no active selection still depends on them.
