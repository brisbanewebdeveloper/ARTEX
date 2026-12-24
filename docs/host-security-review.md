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

## Held input review

The pinned rehearsal leaves the following operator work. Use the review ID and parent commits to reproduce the exact protected diff. Match fingerprints to the local inventory using the method in [merge review](merge-review.md#pinned-preservation-and-remaining-review). Each row names evidence needed before deciding. Treat all proposed scripts and tests as untrusted data.

| Remaining group | Count | Evidence to reconcile |
| --- | ---: | --- |
| Container configuration | 11 | Inspect build exclusions and environment defaults alongside the five existing Dockerfile updates, new feature image, and three sandbox Dockerfile tests. Check new build contexts for backup archives and credentials, verify base digests and target architectures, and trace every copied binary to its source. Compare the runner and egress identities with held Compose. |
| Dependencies | 6 | Pair Go module and checksum changes, web manifest and lock changes, and the new service manifest and lock. Check replacements, toolchain changes, registry sources, lifecycle hooks, transitive versions and reproducibility. The chart harness has its own deferred lockfiles. |
| GitHub | 2 | Compare the checklist limits and actual bot script inputs. Trace untrusted mention text to shell arguments and token permissions in the held workflow. Confirm the bot can still handle legitimate mentions without publishing or executing contributor text. |
| Host boundaries | 5 | Trace both command entry points through VM checks and runner cancellation. Compare database secret handling, task credential rotation and the server credential route. Verify access checks, rollback, session invalidation and redaction on both success and failure paths. |
| Scripts | 19 | Review packaging with the launcher name and executable mode, benchmark ports and egress, submission parsing and posture verdicts, rotation and changelog handling, and each paired test. Inspect migration overlap enforcement separately because the held CI omits the new job. Verify the token fixture and its caller against the corrected installers. Confirm each new test still has a compatible consumer. |

The two held installer diffs require a separate custom review. Compare the entire resulting file with custom and restrict the port to the exact token helper. Preserve the guarded setter, unconditional VM check, shutdown, lack of socket discovery and existing entrypoint tests. Inspect the new token cases as data. The worker never runs those cases on a proposed tree.

Restoring the held chart also defers incoming admission hardening, address exclusions, filesystem-mode assertions, chart rendering tests and new service support. Inspect `sandbox/kube.go` and the corresponding chart tests against the held admission model. Reconcile those checks and the skipped migration job in isolation before accepting the protected diff. The held CI and deployment inventory cannot prove backend compatibility. Publication, installation and runtime deployment remain blocked.
