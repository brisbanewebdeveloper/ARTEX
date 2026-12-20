# Host security review of custom

**Deployment and publication remain blocked.** The [deployment hold](merge-review.md#deployment-hold) covers educational installation, updates and local startup even in a dedicated VM. The eight Compose inputs and the Helm chart retain the workload inventory for static review at zero replicas. These declarations provide no assurance about runtime behavior, running clusters or published binaries.

## Findings and release criteria

| Area | Evidence in this checkout | Evidence required before approval |
| --- | --- | --- |
| Host access | [Compose policy](../scripts/compose_policy.py) checks the shipped inventory. Existing deployments, local overrides and old images are outside this check. | Inspect the exact effective configuration and image digests. Deny runtime control sockets and equivalent APIs, privileged mode, host namespaces, devices and added capabilities. Deny host paths except for the [required read-only VM approval file](merge-review.md#deployment-hold). Verify guest isolation and approval independently. Verify non-root execution, read-only roots, bounded resources and writes confined to project-owned named volumes with no host-backed driver options. |
| Kubernetes | The chart grants no RBAC permissions and disables automatic API tokens. The [panel](../deploy/helm/artex/templates/panel.yaml), [runner](../deploy/helm/artex/templates/runner.yaml) and [database](../deploy/helm/artex/templates/postgres.yaml) specify non-root identities, drop all capabilities and forbid image pulls. Both init containers refuse startup without mounting volumes. | Keep Helm outside deployment approval. Review prior releases, external grants and cached image provenance. Independently verify effective identities, admission controls, denial of privileged workloads and inability to relax network restrictions. |
| Native execution | The [example service](examples/artex.service) has a VM check and a dedicated user. [Build](../build.sh) disables npm install scripts but invokes a repository-defined build script. [Development](../dev.sh) also runs project code. | Treat build and maintenance scripts as host code. Verify isolation on a disposable builder without personal credentials, production data, shared writable caches or host control interfaces. |
| Credentials and network | The [runner template](../deploy/helm/artex/templates/runner.yaml) reads a Kubernetes secret. The [update check](../server/update_check.go) queries GitHub release metadata when explicitly enabled, with a 24-hour cache. [Merge review](../merge.sh) uses Codex and can disclose repository content to the configured provider. | Use synthetic credentials. Verify denied access to host secrets, metadata endpoints and private networks, inspect logs and exports for disclosure, and require approval for outbound destinations and data. The update check covers one outbound path only. |
| Releases | On revisions containing the [publication hold](../.github/workflows/release.yml), version tags matching `v*` and manual dispatch reach one job that requests no token permissions and exits with an error before any build or publication. | Keep publication disabled pending independent approval. Separate untrusted builds from publication, verify provenance and artifact digests against the reviewed commit, limit publishing credentials to approved jobs and repeat checks after every update. |

Run `python3 -IB scripts/test-publication-hold.py -v` to check the exact workflow offline. The [CI Python job](../.github/workflows/ci.yml) runs this [regression test](../scripts/test-publication-hold.py) on relevant pull requests, pushes to `main` and manual CI runs. A passing test verifies the checked-out workflow only. It cannot enforce remote repository settings or protect other revisions.

Require independent runtime evidence from an isolated test environment before
lifting the hold. Use harmless fixtures to verify denied operations and verify
the intended benign functionality separately. Record the exact revision,
configuration, test results and residual risks. A clean scanner report cannot
establish absence of malicious behavior.

## Update boundary

The [merge guard](../scripts/merge_guard.py) stops automatic approval of changes
to deployment definitions, CI, scripts, host guards, selected native entry points,
credential handlers, update checks and common build manifests. This includes
additions, deletions and moves. Review the entire diff in a trusted environment
when this happens. Routine dependency updates may also require manual review.

This is a path-based check against the trusted custom commit. It cannot identify
every executable file, detect equivalent logic in unrelated source files, protect
direct pushes or evaluate a previously accepted baseline. It applies to the
custom candidate. The [normal fork sync](merge-review.md) happens earlier and
can change the fork's main even when candidate approval fails.

The [offline review assessment](offline-review-assessment.md) covers the standalone evidence verifier and its isolation tests.
