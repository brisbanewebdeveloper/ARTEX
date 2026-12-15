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
| `./merge.sh --check-scanners` | Check dependencies, refresh missing or stale caches and start each scanner in isolation. No Codex, Git sync or repository scan. |
| `./merge.sh --check-codex` | Test only the live Codex preflight. No scanner, fetch, sync, commit or push. |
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

The former script-level hold is lifted for **educational purposes only**:
`install.sh` and `update.sh` run the full Docker or local flow again, and the
shipped Dockerfiles and Compose files are the upstream main definitions plus
this branch's host hardening (VM approval mounts, read-only engine socket,
resource caps, non-root build-only services). The deployment is not
production-approved: the criteria in this section, including independent
review of every deployment input, VM isolation and runtime validation, remain
the gate for production use.

Changes to the deployment files, the policy or its tests require manual
review. Existing deployments are untouched. Direct Docker commands, Helm,
third-party images and previously downloaded scripts are outside this
script-level control. Do not use them to bypass the remaining criteria.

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
| CP-001 | Require project-scoped named local volumes for storage. The only permitted bind is the VM approval file described below. Reject inherited storage, driver options and extra filesystem mounts. |
| CP-002 | No container engine socket, API socket injection or engine environment settings. |
| CP-003 | No host or shared namespaces, external networks or custom network drivers. |
| CP-004 | No privileged services, device grants, lifecycle hooks or privileged build settings. |
| CP-005 | Require an explicit positive numeric UID and GID. The panel must use a different UID and GID from the executor and worker, require sandboxing and preserve the reviewed startup settings. |
| CP-006 | Drop all capabilities, add none and enforce no new privileges. |
| CP-007 | Read-only container root filesystem. |
| CP-008 | Positive CPU, memory and process limits. |
| CP-009 | Only reviewed Compose inputs and service names. |

CP-005 checks the rendered Compose configuration. Both the default executor and the runtime worker use `10001:10001`, and a declared `artex-worker` identity adds a separate comparison even in the `build-only` profile. A matching UID or GID is enough to block the panel. The panel must declare `ARTEX_SANDBOX=required`, omit `ARTEX_ALLOW_UNISOLATED`, and inherit the image command and entrypoint. A pass covers the declarations only. Runtime identity, access to panel secrets and deployment eligibility require independent verification.

The panel, runner, PostgreSQL, Ghidra and egress guard each require exactly one read-only bind from `/etc/artex/isolated-vm` to `/run/artex-isolated-vm` when present. Use long syntax with `create_host_path: false`. No other service may use this exception. The release and installer checks require the rendered model to preserve the explicit Boolean `false`. Renderers that omit `bind` or `create_host_path` fail this check. The guest check must independently verify virtualization and the administrator-owned file. The panel and runner also check the mounted file at startup. A valid declaration alone cannot establish VM isolation or authorise deployment.

These release requirements include build-only profiles. Inherited failures are counted once per rule and service in each base configuration. Policy findings are unrated blockers, separate from Trivy severity ratings. A configuration check cannot prove that code never contacts an engine over the network.

### Resource limits

All reviewed Compose service definitions now cap processes at 256 per
container. The panel, worker, benchmark and Ghidra definitions use at most
2 CPUs and 4 GiB each. The database uses 1 CPU and 1 GiB. The runner, proxy
and firewall each use 0.5 CPU and 512 MiB. These ceilings need independent
load testing. Reaching them can throttle work, prevent new processes or
cause out-of-memory termination.

The worker and proxy build-only service definitions also require a non-root
identity, read-only root filesystems, no capabilities and no new privileges.
Compose settings do not constrain separate containers created via an engine
API, the build process itself, or services already running.

### Compatibility and migration review

The existing runner depends on the engine API and writable workspace and audit
paths. The optional firewall changes guest networking, and the benchmark uses
host networking. The VM approval file currently uses a bind mount. The desktop
overlay alone cannot resolve these conflicts. Keep the VM requirement intact.
The three root-image findings require separate remediation and verification
of identity separation, storage ownership and firewall privileges.

Before release, inventory and back up database, keys, application data, skills,
task and audit storage. Verify ownership, integrity, restoration and rollback
on disposable copies before any migration to named volumes. No data is moved
by the checks. Require clean scans and independent security and compatibility
tests inside a dedicated guest before a reviewed change lifts the hold.

## Offline development checks

From the trusted checkout run `python3 -I scripts/merge_guard.py offline`
with Python 3.11+ and the scanner tools and caches below. This reads the
local HEAD directly from Git objects, excluding uncommitted files and Git
metadata. It needs no VM, Docker daemon, Codex account or GitHub credentials.
It performs no builds, repairs, merges or runtime tests. Exit 0 means no
open scanner findings, 1 means findings remain and 2 means an incomplete
check, including a blocked secrets check. Treat all nonzero exits as failures.

### Scanner isolation

* Linux requires unprivileged user namespaces, Bubblewrap at
  `/usr/bin/bwrap` with `--disable-userns` and static scanner binaries.
  Each scanner runs in its own network namespace.
* macOS uses Apple's deprecated `/usr/bin/sandbox-exec` with a default-deny
  profile. Network operations are denied, the candidate is read-only, Git
  metadata is denied and filesystem writes are limited to private scratch
  storage and the null device. The profile allows the tool and system or
  Homebrew runtime libraries. No Docker socket or running daemon is needed.
  This backend is experimental. Native macOS isolation requires verification
  on your machine. If the profile or toolchain fails, use a supported Linux
  environment. There is no unsandboxed fallback.

Run `python3 -I scripts/test-scanner-isolation.py` with Python 3.11+ and a
C compiler (static libc on Linux) to test real file and network restrictions
with harmless fixtures. Run `python3 -I scripts/test-scanner-support.py` for
cache and simulated platform tests. A startup check alone does not verify
all restrictions or guarantee that a full scan will pass.

## Requirements

Use a trusted Bash, Git, Python 3.9+, and a signed-in Codex CLI with a model
supporting `xhigh` reasoning and `--output-schema`. Normal mode also requires authenticated GitHub
CLI access to sync the fork. Configure a Git name and email for creating
candidate commits. Codex can receive source code during review, including
in the preview modes. Use an account authorised for that code.

Install these tools on PATH from verified releases. Versions exercised on
a small fixture were Gitleaks 8.30.1, ShellCheck 0.12.0, Trivy 0.77.0 and
OSV-Scanner 2.7.1. Also provide the standalone Compose v2 executable.
On macOS, Homebrew packages include `shellcheck gitleaks trivy osv-scanner
docker-compose`. Ensure the binaries are on PATH. Tools are never installed
automatically.

### Troubleshooting scanner startup

Run `MERGE_OFFLINE_CACHE=1 ./merge.sh --check-scanners` to reuse valid
databases without downloading anything. On macOS, the check first launches
`/usr/bin/true` with the same restrictions and input paths as the Gitleaks
probe. If that fails, the scanner has not run. If it succeeds, the next
step runs `gitleaks version` inside the sandbox. A passing system probe
does not imply that a third-party tool can load its own libraries.

On macOS 27 the system loader can abort with SIGABRT if it cannot open
the root directory during startup. The profile grants read access to the
literal directory `/`, which can expose top-level names. Reading files
underneath still requires separate rules. See the
[macOS 27.2.1 reproduction](https://github.com/openai/codex/issues/65997).

The failure message includes the process status and a best-effort category.
Only fixed descriptions appear in the report. For a macOS startup failure,
share the category, status, `sw_vers -productVersion`, `uname -m` and
`brew list --versions gitleaks` if installed through Homebrew. Keep the
sandbox enabled.

### Scanner databases

Run `./merge.sh --check-scanners` before the first dry run. Normal, audit
and dry runs perform the same database preparation before the Codex probe.
A cold cache requires several hundred MiB and can take several minutes.
The individual scanners run offline. Only the separate preparation step
downloads scanner data. It uses fixed HTTPS OSV URLs for Go, npm and PyPI
and invokes Trivy on an empty directory to fetch checks. This step never
uses a candidate manifest. Trivy fallback to embedded checks alone fails
validation. Failed downloads stop the review.

* Linux defaults to `~/.cache`. macOS checks `~/Library/Caches` and
  `~/.cache`. An absolute `XDG_CACHE_HOME` selects the primary cache.
* OSV archives use `osv-scalibr/<ecosystem>/all.zip`. Trivy uses
  `trivy/policy` or `$TRIVY_CACHE_DIR/policy`. Refreshed copies go into a
  separate `artex-review` subdirectory of the primary cache and Trivy cache
  respectively. Valid managed copies take precedence over existing caches.
* Only use trusted cache locations. ZIP modification times and Trivy's
  download timestamp must be within seven days. Freshness cannot establish
  authenticity or complete coverage.
* `MERGE_OFFLINE_CACHE=1 ./merge.sh --check-scanners` prohibits refresh.
  The standalone Python `offline` command never downloads databases.
  Other merge stages still need GitHub and Codex connectivity.

## Troubleshooting Codex on macOS and Linux

Run `./merge.sh --check-codex` by itself from the trusted checkout. It sends
the same fixed READY request as the merge through stdin from a private
temporary directory. It uses the same read-only sandbox, ignored user
configuration, xhigh reasoning and last-message file. A successful CLI exit
and a single READY response are required. Surrounding spaces, tabs and
line endings are tolerated. A warning on stderr alone does not fail the test.

The diagnostic writes a report under `.git/merge-reports`. The script keeps
only a fixed failure category and CLI exit code for a failed probe. Raw CLI
logs and replies stay in the disposable directory. Categories are best-effort
interpretations of the CLI error, which can vary by version.

| Category | Check |
| --- | --- |
| `codex-auth` | Sign in again with `codex login` on the machine running the script. |
| `codex-options` | Compare `codex exec --help` with the options above and update the CLI if needed. |
| `codex-model`, `codex-access`, `codex-limit` | Check the default model, reasoning support, account permissions and quota. |
| `codex-network` | Check connectivity, proxy settings and trusted certificates. |
| `codex-storage`, `codex-output` | Check write access to Codex state, available temporary space and last-message support. |
| `codex-reply` | The reply contained unexpected data. Retry the check. |
| `codex-command` | The CLI failed without a recognised cause. Check `codex --version` and the recorded exit code. |

A successful probe does not authorise a merge or establish that scanner
or GitHub checks pass.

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

The three DS-0002 findings require separate compatibility checks. Keep them
open until the relevant isolation and permission checks pass.

- The panel uses root to switch child processes to a separate account in
  `server/execpriv.go`. Verify that children still run under a distinct UID
  and cannot access panel secrets before changing the image default.
- The runner drops capabilities and adds CHOWN. Verify storage ownership
  and daemon isolation separately. A read-only socket mount still permits
  Docker API requests. A non-root process with socket access can retain
  control over resources managed by that daemon.
- The optional egress guard uses host networking and NET_ADMIN. Validate
  firewall permissions and cleanup in a disposable VM before changing its
  user. Review the host networking requirement separately.

The installer and updater check the resolved Compose model across profiles
before build and before startup. They reject unverified runner privileges,
unexpected host mounts and conflicting Docker endpoints. The merge workflow
requires separate review for changes to the mount checker and its tests.
Direct Compose launches bypass the installer and updater checks. The
runner's read-only filesystem and socket mount still allow API operations.
Use a dedicated rootless daemon on an isolated VM with no sensitive files
or unrelated workloads. See [installation requirements](../INSTALL.md).

The VM requirement applies to deployment. Isolated repository reviews
and static scans do not start services and remain available outside a VM.
Run `python3 -IB scripts/test-vm.py` for the guest policy fixtures and
`go test ./internal/hostguard` for the read-only mount checks.

Run `python3 scripts/test-host-mounts.py` with Docker Compose v2 to check
the rendered configurations and simulated storage and privilege changes.
Run `bash scripts/test-docker-sock.sh` for socket resolution tests.

Run `bash scripts/test-merge.sh` for isolated workflow tests with simulated
GitHub, Codex and scanner responses.
