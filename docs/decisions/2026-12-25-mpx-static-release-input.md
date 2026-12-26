# Threat-model decision for MPX release inputs

The [Deployment-only decision](2026-12-25-mpx-deployment-only.md) supersedes
the directory exclusion below only for two static inputs. The comparison,
chart exclusions and private evidence requirements still apply.

Proposed on 2026-12-25 for independent security review. This change admits
only an offline comparison of two small JSON documents.

## Why MPX stays outside both application maps

MPX has a private source and uses a locally supplied Linux ARM64 OCI image.
Even a [pending application](2026-11-01-hospedajedonlolo-workload.md) needs
a real chart location and an exact publisher identity. A suspended release
and sentinel digest cannot supply either. MPX has no such publisher today.
Inventing those bindings would also invite a future promoter to treat a
local pin as a verified public selection.

`scripts/validate.py` refuses MPX as a slug, source repository name or
namespace, even with regenerated manifest pins. There is no MPX source,
release, reconciler path, acquisition record or update target here. The
publication allowlist still excludes an MPX manifest directory.

## Offline comparison

Use [scripts/mpx_input.py](../../scripts/mpx_input.py) outside CI. Supply an
independently reviewed copy of the four-field `deploy/library.json` object as
`MPX_LIBRARY_PIN` in the process environment. Supply the proposal on standard
input. Keep both inputs out of Git and logs. No credentials, repository access
or private checkout are required. With the variable already set, run

```sh
python3 -I -B scripts/mpx_input.py < proposal.json
```

Each input must be one UTF-8 JSON object of at most 4096 bytes. Duplicate,
missing and extra fields fail. The proposal consists of the fixed fields
below and one `release` object. That object's six string fields are exact.

| Proposal field inside `release` | Required value |
| --- | --- |
| `application` | `mpx` |
| `platform` | `linux/arm64` |
| `sourceSha` | Library `source`, the 40-digit source commit hash |
| `ociImageDigest` | The complete `sha256:<64 hex>` after the literal `localhost/mpx@` in library `image`. No tag or alternative repository is allowed. |
| `archiveSha256` | Library `archive`, the bare SHA-256 of the OCI archive |
| `helmManifestSha256` | Library `manifest`, the bare SHA-256 of the Helm manifest file |

Hashes use lowercase hexadecimal and must be nonzero. The three SHA-256
values must be distinct. The OCI image digest and the Helm file hash cover
different bytes. The acquisition receipt's `manifestDigest` describes a chart
manifest and has no role in this contract.

| Other top-level proposal fields | Required JSON value |
| --- | --- |
| `schema` | `"mpx-static-release-input/v1"` |
| `sourceVisibility` | `"private"` |
| `delivery` | `"local-oci"` |
| `imagePullPolicy` | `"Never"` |
| `ingress`, `egress` | `"deny-all"` for each |
| `service`, `routing`, `additionalRBAC`, `automountServiceAccountToken`, `deploymentReady` | Boolean `false` for each |

## Evidence and limits

The only results are `MPX_STATIC_INPUT=MATCH` (exit 0) and
`MPX_STATIC_INPUT=DENY` (exit 1). The checker emits no input, reads no
paths from either document and writes no files. `make check` uses synthetic
inputs including substitutions, ambiguous JSON and attempts to add authority.

A match establishes agreement with the supplied pin and the declared policy.
Anyone controlling both inputs could substitute a different release. The
checker cannot authenticate the pin, hash the underlying files, inspect the
image architecture, render Helm or prove policy enforcement on a cluster.
An operator must verify provenance and artifact bytes separately.

Admission requires a new reviewed supply-chain decision, verified artifacts
and a separate review of platform prerequisites and recovery. Preserve
default deny in both directions, no Service, no route and no additional RBAC.
Reverting this change removes an offline check and changes no running state.
