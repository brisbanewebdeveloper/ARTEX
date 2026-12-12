# Reviewing an upstream merge

Run from a clean `custom` checkout. The script works on committed files in a
disposable clone. It never runs ARTEX, installs dependencies or runs proposed
project tests. Do not treat a passed static review as proof of safety or
functional compatibility.

Changes to host-sensitive files require manual review, including deployment,
workflow, script and dependency manifest changes. See the
[host security review](host-security-review.md) for scope and release criteria.

| Command | Effect |
| --- | --- |
| `./merge.sh --audit-only` | Check the current commit without fetching or applying fixes. |
| `./merge.sh --dry-run` | Fetch and review the proposed merge, including repairs, inside the disposable clone. Fail if the fork and upstream have diverged. |
| `./merge.sh` | Sync the GitHub fork, fast-forward local main and apply approved changes to local custom. |
| `./merge.sh --push` | Also publish a newly approved commit to origin/custom. |

**Normal mode stops before fork sync if the current custom scan has open findings.**
After a clean preflight, it changes the fork's main on GitHub before reviewing the incoming tree. A later
failure leaves that sync in place. The preview modes reject `--push`.
Dry runs use the configured `upstream` remote or BaaRai/ARTEX. Normal runs
use GitHub's parent for brisbanewebdeveloper/ARTEX. A preview does not
authorise a later run. Each run checks its own candidate.

## Deployment hold

Both `install.sh` and `update.sh` stop before choosing Docker or local
builds, changing secrets, contacting the engine or updating Git. The hold is
explicit and has no environment bypass. A clean report alone cannot lift it.
Changes to either script, the policy or its tests require manual review.
This branch retains application source for review. No Compose service starts
by default. Even with all profiles enabled, the inventory has zero replicas,
no builds, no pulls, no network, no mounts, no credentials and no executable
entrypoint. An inert project name separates it from previous deployments.
All six shipped Dockerfiles use scratch with an unprivileged numeric identity,
no payload and no build steps. Both build contexts exclude all local content.

Existing installations, old images, direct source execution, Helm and custom
overrides are outside this quarantine. No previous containers are stopped or
data migrated. Do not execute earlier instructions or assume a clean result
means those other paths are safe.

The offline and merge checks render all three standalone Compose files and
each reviewed overlay with the local base, including inactive profiles. They
use disposable settings, no daemon, no network and no real environment files.
Arbitrary combinations of overlays and site-specific settings remain unverified.
A missing input, failed renderer or unknown Compose file blocks approval.
The standalone static Compose v2 binary must be installed at
`/usr/libexec/docker/cli-plugins/docker-compose` (tested with v2.40.3).
Run `python3 -IB scripts/test-compose-policy.py` for policy regression tests.

| Rule | Required outcome |
| --- | --- |
| CP-001 | Only project-scoped named local volumes. No bind mounts, inherited storage, driver options or extra filesystem mounts. |
| CP-002 | No container engine socket, API socket injection or engine environment settings. |
| CP-003 | No host or shared namespaces, external networks or custom network drivers. |
| CP-004 | No privileged services, device grants, lifecycle hooks or privileged build settings. |
| CP-005 | Explicit positive numeric UID and GID. |
| CP-006 | Drop all capabilities, add none and enforce no new privileges. |
| CP-007 | Read-only container root filesystem. |
| CP-008 | Positive CPU, memory and process limits. |
| CP-009 | Only reviewed Compose inputs and service names. |
| CP-010 | Preserve the inert inventory, empty image recipes and excluded build contexts. |

These are release requirements. They include build-only profiles and reject
even read-only approval bind mounts. Inherited failures are counted once per
rule and service in each base configuration. Policy findings are unrated
blockers, separate from Trivy severity ratings. A configuration check cannot
prove that code never contacts an engine over the network.

### Scope of a clean result

The previous service definitions required host access. A clean result for
this branch confirms quarantine only. It gives no evidence that a functioning
ARTEX deployment would be safe. There is no active storage, database, worker,
host firewall, benchmark, proxy or panel in these Compose definitions.
The non-root defaults apply to empty images only. No runnable service has
been certified. A future release requires independent review of every
deployment input, an approved storage migration, VM isolation and runtime
validation. The automated merge process cannot lift this hold.

## Offline development checks

From the trusted checkout run `python3 -I scripts/merge_guard.py offline`
with Python 3.11+ and the scanner tools and caches below. This reads the
local HEAD directly from Git objects, excluding uncommitted files and Git
metadata. It needs no VM, Docker daemon, Codex account or GitHub credentials.
It performs no builds, repairs, merges or runtime tests. Exit 0 means no
open scanner findings, 1 means findings remain and 2 means an incomplete
check, including a blocked secrets check. Treat all nonzero exits as failures.

Both this command and the merge workflow now require unprivileged Linux
user namespaces, Bubblewrap at `/usr/bin/bwrap` with `--disable-userns`,
and standalone statically linked scanner binaries in trusted PATH directories.
Each scanner gets a separate network namespace, a clean environment, a
read-only snapshot, its own tool and required policy inputs, and temporary
storage. Host sockets, home directories and Git metadata are excluded.
Failure to create a sandbox stops the scan. The surrounding Git and Codex
workflow still needs its own permissions and network access. Deployment
continues to require a dedicated VM.

Run `python3 -I scripts/test-scanner-isolation.py` with Python 3.11+
and a C compiler with static libc to test the sandbox using synthetic data.

## Requirements

Use a trusted Bash, Git, Python 3.9+, and a signed-in Codex CLI with a model
supporting `xhigh` reasoning and `--output-schema`. Normal mode also requires authenticated GitHub
CLI access to sync the fork. Configure a Git name and email for creating
candidate commits. Codex can receive source code during review, including
in the preview modes. Use an account authorised for that code.

Install these tools on PATH from verified releases. Versions exercised on
a small fixture were Gitleaks 8.30.1, ShellCheck 0.12.0, Trivy 0.77.0 and
OSV-Scanner 2.7.1. The script never downloads tools or updates scanner databases.
Keep Trivy's checks and OSV's offline databases current separately. Prepare
the OSV cache from trusted manifests covering all ecosystems in the checkout
using `osv-scanner scan source --offline-vulnerabilities --download-offline-databases --x-plugins lockfile --recursive PATH`.
Preflight requires nonempty Go, npm and PyPI ZIP archives under
`$XDG_CACHE_HOME/osv-scalibr/<ecosystem>/all.zip` and Trivy policy metadata
and Rego checks under `$TRIVY_CACHE_DIR/policy`. Defaults use `~/.cache`
and its `trivy` directory. The maximum local age is seven days. File
modification times for OSV and the Trivy download timestamp indicate cache
age only. They cannot prove upstream freshness, authenticity or coverage of
every manifest. Refresh from trusted sources, including any new ecosystems.

Each run requests a short live response from Codex before cloning. Normal
mode also checks GitHub CLI authentication and runs scanners against the
trusted base before syncing. Tool errors and unreviewed secrets stop sync.
Ordinary scanner findings can still enter candidate review. The preflight
cannot guarantee later API availability or permission to sync.

## Decisions and limits

- Gitleaks scans the working files before Codex receives a candidate. New or
  unreviewed matches stop review. The trusted checkout's `REVIEWED_MATCHES`
  table in `scripts/merge_guard.py` covers specific test fixtures and a public
  Git revision. Each entry requires the exact path, SHA-256 of the whole file,
  rule, start and end coordinates, and a per-scan count limit. Any file change
  invalidates that file's exceptions. Reports count reviewed and blocked hits
  separately. Only update the table after manually confirming each match and
  reviewing the complete file. Never automatically refresh these hashes.
  Investigate and rotate actual credentials separately. This snapshot check
  does not clear secrets from Git history.
- ShellCheck checks shell scripts at error severity. Trivy checks high and
  critical misconfigurations. OSV checks supported lockfiles offline. All
  returned findings must clear before approval. Unrated OSV findings also block.
- Static checks cover Git connectivity, staged changes, shell syntax, changed
  Python and JSON syntax, and critical host entry points. Changes to the
  verification scripts require separate review. The workflow rejects symlinks
  and submodules. It never executes proposed code to test functionality.
- Earlier history rewrites left Git with a stale merge base. For a text
  conflict, the resolver compares the same path at pinned snapshots
  `475be4db` and `ba0b0fea`. Both must have identical regular-file contents
  and modes. If just one side changed, the resolver takes that side and
  verifies its staged identity. The rule stops applying once the old
  upstream snapshot is in custom history. Other text conflicts still go
  to Codex. All resolutions require the usual checks before applying.
- Codex runs read-only. Git applies narrowly scoped text patches in the
  disposable clone. A repairable finding triggers a new review after each fix.
  Existing issues can generate a separate repair commit even when main is
  already merged. Ambiguous fixes, structural conflicts, repeated trees or
  two consecutive attempts without progress stop the run.
- The default limit is five repairs. Use `--max-iterations 10` to change the
  limit (1–20). The overall timeout defaults to 3,600 seconds. Set
  `MERGE_TIMEOUT_SECONDS` to a value from 1 through 86,400 to override it.
- Approval requires two successful passes on the same commit, including fresh
  scanner runs and separate Codex invocations. A failed final check stops
  immediately. Neither pass is a guarantee that malicious code is absent.

## Reports

Every run creates a private JSON Lines file under the Git directory in
`merge-reports/`. The script prints its location. Reports include the commit
and tree IDs, fingerprints of changed paths, scanner rule IDs where safe,
severity, outstanding and resolved finding IDs, repair attempts, approvals
and the exit status. Each completed run, including a blocked review, writes
a sibling directory with `summary.md`, `findings.json`, `remediation.json`,
`regression.json` and `verification.json`. Exit 124 indicates a timeout.
A failed push can leave a reviewed local commit in place.

Codex must return a structured verdict for the exact candidate. The report
distinguishes the requested decision from the decision enforced by the
script. Open scanner findings override approval. Only a repair request with
verified tracked paths, eligible categories and preserved functionality
can advance to patch generation. Every modified file must appear in the
validated repair findings. Paths containing line breaks are rejected. The next pass checks the resulting tree.
The reports keep classifications, standard explanations, validated relative
paths, line numbers (zero means unknown) and three known Dockerfile names
for scanner results. Other scanner paths are hashed. Raw replies, notes,
patches and source excerpts stay out of the reports. Keep reports private.

## Docker review

The former panel, runner and firewall images defaulted to root. Trivy still
checks the tracked Dockerfiles. The independent quarantine checks also reject
a return to executable images, even images with non-root defaults. Storage
tests exercise the original host checks with synthetic dictionaries only.

The VM requirement applies to deployment. Isolated repository reviews
and static scans do not start services and remain available outside a VM.
Run `python3 -IB scripts/test-vm.py` for the guest policy fixtures and
`go test ./internal/hostguard` for the read-only mount checks.

Run `python3 scripts/test-host-mounts.py` with Docker Compose v2 to check
the rendered configurations and simulated storage and privilege changes.
Run `bash scripts/test-docker-sock.sh` for socket resolution tests.

Run `bash scripts/test-merge.sh` for isolated workflow tests with simulated
GitHub, Codex and scanner responses.
