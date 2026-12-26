# Reviewing an upstream merge

Run from a clean `custom` checkout. The script works on committed files in a
disposable clone. It never runs ARTEX, installs dependencies or runs proposed
project tests. Do not treat a passed static review as proof of safety or
functional compatibility.

Outstanding host-sensitive files require manual review, including deployment,
workflow, script and dependency manifest changes. See the
[host security review](host-security-review.md) for scope and release criteria.

| Command | Effect |
| --- | --- |
| `./merge.sh --check-scanners` | Check dependencies, refresh missing or stale caches and start each scanner in isolation. No Codex, Git sync or repository scan. |
| `./merge.sh --check-codex` | Test only the live Codex preflight. No scanner, fetch, sync, commit or push. |
| `./merge.sh --audit-only` | Check the current commit without fetching or applying fixes. |
| `./merge.sh --dry-run` | Fetch and review the proposed merge, including repairs, inside the disposable clone. Fail if the fork and upstream have diverged. |
| `./merge.sh` | Recover eligible pinned work first. If no checkpoint exists, sync the fork and fast-forward local main. Apply only an approved result to local custom. |
| `./merge.sh --status` | Inspect the private checkpoint, pinned commits and preliminary host-sensitive changes without a sync, new report, scanner run or checkout. |
| `./merge.sh --inspect-host` | Open the saved candidate in a temporary private Git repository without checking it out. Inspect the exact diff in another terminal before pressing Enter. |
| `./merge.sh --continue --review-host REVIEW_ID` | Confirm an independently reviewed, eligible saved candidate at the terminal. Requires both pinned parents, an unchanged worker and an exact result. |
| `./merge.sh --resolve` | Retry an unresolved text merge from the saved parent commits. |
| `./merge.sh --continue` | Resume the last checkpoint, including fresh scans and reviews, without syncing the fork again. |
| `./merge.sh --restart` | After a separate reviewed commit advances local custom, rebuild against the same pinned main. Discard previous candidate work when the new incoming checkpoint is saved. |
| `./merge.sh --abort` | Discard only the private checkpoint. Leave all branches and reports intact. |
| `./merge.sh --push` | Also publish a newly approved commit to origin/custom. |

**Normal mode stops before fork sync if the current custom scan has open findings.**
After a clean preflight, a fresh run changes the fork's main on GitHub before reviewing the incoming tree. A later
failure leaves that sync in place. The preview modes reject `--push`.
Dry runs use the configured `upstream` remote or BaaRai/ARTEX. Normal runs
use GitHub's parent for brisbanewebdeveloper/ARTEX. A preview does not
authorise a later run. Each run checks its own candidate.

## Automatic repair and recovery

Run `./merge.sh` once. Git attempts the merge in a disposable clone. Eligible text conflicts go to the read-only resolver. The trusted worker checks the proposed edits, stages them and verifies the result. During review, an eligible defensive repair triggers a new verification round. Each round starts with fresh scans. The review and final passes must both approve the same commit. A final refusal, unsafe repair, repeated tree, lack of progress or exhausted budget stops the run.

The scanner wrapper retries timeouts and transient operating-system errors (`EAGAIN` and `ETXTBSY`) at most twice, waiting one then two seconds within the overall deadline. Each attempt uses the original scanner isolation. Permission failures and malformed results stop the review. The only extra Gitleaks scan for a finding is the [verified fixture check](#repeated-gitleaks-fixtures).

Normal mode saves one private checkpoint under the checkout’s Git directory at `artex-merge.pause`. Treat it as private source material. The `incoming` checkpoint pins both parents before the incoming scan. A `conflicts` checkpoint can also store edits within a group that passed validation and Gitleaks, plus binding refusal codes. It recreates the merge from both parents and validates the baseline tree and ordered path scope before replay. After the initial Git, shell and Gitleaks checks pass, the `candidate` checkpoint includes a Git bundle. Raw model replies and approvals stay out of checkpoints. An interruption can lose work since the last completed checkpoint. Audit and dry-run modes remain disposable.

When the command reports a pause, check the summary and run `./merge.sh --status`. After addressing the cause, run `./merge.sh` without flags. The worker checks the checkpoint's integrity and requires both local `main` and `origin/main` to match the saved tip.

- With the same `custom` commit, the worker resumes the pinned stage (`auto-continue`). It rechecks the incoming and conflicted snapshots, validates and rescans replayed edits, or restores the saved candidate as applicable. Each replay must still pass the final candidate checks and both reviews.
- A strict custom descendant can restart an incoming or conflict checkpoint automatically when the incoming tip remains outstanding and there is no terminal conflict decision. A saved refusal, uncertain request or terminal stop disables automatic restart. Explicit `--restart` requires a changed regular-file blob in every stopped scope. A numbered refusal requires that specific input. A worker edit, an empty commit or a mode change leaves the refusal binding.
- A descendant with only worker changes and optionally both exact executable installer helper ports can retain the verified runner evidence and interrupted request position. The guard compares the ordered conflict groups and complete staged tree after reversing only worker edits in a private index. Both installer conflict blobs and modes must still match the old baseline. A partial port or unrelated edit requires a fresh assessment subject to the saved refusal checks. A failed baseline reconstruction stops with the original checkpoint intact. All other groups, incoming checks, candidate scans and approvals start fresh.
- A changed base with a saved candidate, moved main refs, an invalid checkpoint or an unsafe checkout stops recovery. If only untracked entries block a plain retry, the worker reports a preliminary comparison of committed trees and stops before preflight or sync. It does not stash, stage, ignore or move those entries.

Recovery uses a fresh disposable clone and repeats the applicable checks, including remote custom history and both independent approvals. It still requires GitHub authentication and fetch access. It cannot sync the fork, push, or override manual review. Automatic selection runs only without flags. Use `./merge.sh --continue` to require an unchanged base. The worker checks the checkout, local custom and both main refs again before applying a reviewed result.

After reviewing a new local commit, run `./merge.sh` for an incoming or conflict checkpoint. Use `./merge.sh --restart` to explicitly discard a saved candidate and rebuild against the new base. The new base must be a strict descendant of the saved custom commit, with the pinned incoming tip still outstanding. Both main refs must match the saved tip. The script reruns preflight and the incoming scan before attempting a new merge. If main has changed, review the new history before discarding the checkpoint and starting a fresh sync.

Before committing a fresh candidate, the worker checks for secret matches and can normalize newly added lines of unprotected UTF-8 JSON files up to 1 MiB. This is limited to trailing horizontal whitespace and one extra comma before a closing bracket or brace when parsing then succeeds. It repeats Git, shell and secret checks.

If Git flags carriage returns as trailing whitespace, the worker checks each diagnostic against the pinned incoming bytes. Both parents must use consistent CRLF endings in the same regular, non-executable UTF-8 file. Only unprotected `.md`, `.py` and `.js` files up to 1 MiB qualify. The staged blob must exactly match the incoming version. The guard checks at most 32 files and 1 MiB of diagnostics.

For proven paths only, Git repeats its check with `cr-at-eol` for that process. The worker preserves the files and repository settings. The summary records `crlf-verified`, path fingerprints and counts. Mixed endings, actual trailing spaces or tabs, markers, explicit whitespace settings, unverified diagnostics and protected changes still require review.

Use `./merge.sh --abort` to retire a valid checkpoint before starting over. This does not undo a completed GitHub sync or a local fast-forward. If the checkpoint fails integrity or ownership checks, stop and inspect the private state. Successful local integration retires the checkpoint automatically.

### Repeated Gitleaks fixtures

When the incoming scan flags a previously approved Go test sample in a changed file, `./merge.sh` can recheck it automatically. A proven repeat needs no human reread of the file. Normal runs, dry runs and resumes use the same process.

1. The guard looks for a previously approved whole-file SHA-256 at the pinned custom base or in the last 16 changes to that path in the incoming history. It reads local Git blobs without fetching or executing them. For each file it uses one approved version. Only a single occurrence with the exact test path, rule, coordinates and byte-identical complete line qualifies. The check is limited to regular, non-executable UTF-8 `_test.go` files up to 1 MiB with LF line endings.
2. If any matches qualify, the guard asks Codex CLI for one structured decision per match in a separate temporary directory. The prompt contains the verification criteria, a fresh request ID, numbered items and known rule IDs. Two flags indicate whether earlier lines are identical and whether the file has other unproven hits. It omits source, values, paths, commit IDs and file hashes. Shell tools, web search and subagents are disabled for this call. A missing, malformed or stale reply grants nothing. More than 64 eligible matches stops automatic review.
3. A separate [investigation](#previously-unreviewed-matches) covers matches without repeat proof. The guard reserves two [pinned sources](#pinned-source-review) for a third request when their provenance checks pass. Each match gets at most one vote. The batch limit is 64 unreviewed matches across all stages.
4. If Codex confirms any eligible matches, the guard reruns isolated Gitleaks with the same rules. The entire set of rule IDs, paths, spans and counts must agree across scans. The guard also rechecks each confirmed file's new SHA-256. Unproven matches, changed samples, duplicates and uncertain decisions stay blocked, even in a file with confirmed repeats.
5. Only a clean incoming result can produce a receipt in private scratch. Subsequent conflict, candidate, review and final scans still run. They can recognize only the exact set of transferable matches with identical whole-file hashes in that run. The receipt excludes incoming-only decisions and is bound to the incoming commit and fresh scratch directory. It never enters a checkpoint, Git or the approval tables. A resume starts over.

Look for **Codex fixture review** in `summary.md`. The `rechecked` entries show the matches verified for this run. The Gitleaks result and `blocked_matches` in `blockers.json` show what still needs investigation. Resolve a new or changed credential separately before retrying. If the review failed, check the Codex CLI and local history. An inaccessible reference or failed rescan cannot clear a finding.

Run-only decisions do not apply to standalone offline checks or a later preflight on `custom`. Those checks can still block a changed fixture after integration. A permanent exception requires a separate reviewed policy change.

### Previously unreviewed matches

The second Codex CLI request receives numbered rule IDs and fixed evidence categories only. The guard can verify a new pair of redaction assertions appended to a previously approved Go test. It checks the original file prefix, two exact test rows using the same fixed sequential sample, the removal and replacement checks, the rule, both positions and the occurrence counts. Both votes must confirm the pair. This is a narrow proof for those synthetic assertions. A test filename, plausible placeholder or model verdict alone cannot establish provenance.

The other eligible case is a `shifted-line`. Removing a single insertion of complete lines above a unique sample must restore the entire previously approved file. The old and new findings must share the exact line bytes, rule, columns and count. The previous approval does not cover the new position. Codex must confirm the new evidence and the scanner must reproduce it.

The investigation records `paired-redaction`, `shifted-line`, `commit-restricted`, `unknown-source` or `insufficient-proof` in the summary and `blockers.json`. Only the first two categories can advance to the rescan. The final Gitleaks result controls whether review proceeds. A failed or malformed reply stops the run. No matched values or source snippets enter the prompt.

### Pinned source review

Only incoming commit `c3f4b554beed7679a46a202ab5ad573e5c8fdc35` qualifies. The guard verifies the exact path, non-executable Git blob, ancestor, whole-file digest, rule, span and single occurrence before requesting a fresh redacted Codex decision. It repeats those checks during the isolated rescan. A path fingerprint alone cannot qualify.

- `checkpoint-sentinel` covers a simulated command with a dummy marker and a test that checks the marker stays out of the checkpoint. The file must match the reviewed version from `3657df56`.
- `incoming-only` covers the identical environment fixture previously reviewed at `a313d6eb`. The upstream helper can log inherited values. It never enters the receipt and remains blocked in conflicted trees, candidates and standalone checks.

Look for **Codex source review** in the summary. Only a fresh `CONFIRM` can advance a proven source to the rescan. A refusal is final for that run.

Run `python3 -IB scripts/test-merge-fixtures.py` for synthetic regressions. The optional `--live-new` mode exercises the first two stages using isolated Gitleaks and two signed-in Codex CLI requests on a disposable synthetic repository. The original `--live` mode checks repeats alone.

Use `python3 -IB scripts/test-merge-fixtures.py --check-incoming FULL_MAIN_COMMIT` on the trusted checkout to check a local main snapshot with the same guard. Both local main refs must match the supplied ID. This can contact Codex for redacted review. It performs no GitHub sync, merge, checkout or checkpoint update. A block returns nonzero. The temporary evidence and any receipt are discarded.

## Deployment hold

**Deployment is blocked on `custom`, including educational use.** The installer, updater and local entrypoint stop even in an approved VM. The mount checker rejects deployment of a valid review model as well as rejecting altered or incomplete models. The separate [publication hold](host-security-review.md) remains in effect.

All eight Compose files are review inputs. Every service, including PostgreSQL and both services in the `build-only` profile, has a [default scale](https://docs.docker.com/reference/compose-file/services/#scale) of zero. The application definitions disable networking and grant no published ports, engine access or writable storage. Their only permitted bind is the approval file where required. The panel inherits the image command, uses `10002:10002` and requires isolation even if the caller specifies otherwise. Its identity differs from the worker and executor. The runner uses `10003:10003` and has no added capabilities.

The [Helm chart](../deploy/helm/artex/values.yaml) has a separate deployment hold. The panel, runner and bundled PostgreSQL request zero replicas. The chart omits the runner Role and RoleBinding and disables automatic API token mounts on all service accounts and pod templates. The runner lacks the permissions required to operate. The [chart tests](../sandbox/kube_chart_test.go) check this hold separately from the offline release scan.

For static review, use a non-default namespace, synthetic image tags or digests and a dummy Secret name. The chart fixes ARTEX repository names to the local Compose names, retains the PostgreSQL digest and requires `imagePullPolicy: Never`. It rejects registry overrides and pull credentials. The task admission rules also require `Never`. Trivy’s KSV-0125 check skips names without a registry prefix. A clean result provides no assurance about the provenance or contents of a locally cached image.

The panel, runner and database declare UID and GID pairs `10002:10002`, `10003:10003` and `10070:10070`. All containers drop every capability and have CPU and memory requests and limits. Both init containers only run `/bin/false` and have no volume mounts. The panel cannot switch users and the runner cannot change file ownership. The database identity differs from PostgreSQL Alpine’s `70:70`. The chart neither sets `fsGroup` nor migrates existing data.

**Do not apply these files to an existing project.** Zero replicas can stop existing services. A Helm upgrade could remove grants and change cluster-wide admission resources. Scaling to zero does not revoke external permissions or control direct Docker operations. Old binaries, previously downloaded images, custom overrides and direct builds remain outside the script hold. No files, keys, databases or existing volumes are migrated. Independent review of deployment inputs, VM isolation and runtime evidence is required before lifting either hold.

The offline and merge checks render all three standalone Compose files and
each reviewed overlay with the local base, including inactive profiles. They
use disposable settings, no daemon, no network and no real environment files.
Arbitrary combinations of overlays and site-specific settings remain unverified.
A missing input, failed renderer or unknown Compose file blocks approval.

Use [Docker Compose 5.8.0 for static verification](#compose-for-static-verification). The rendered JSON must preserve the explicit Boolean `create_host_path: false` on every required VM approval bind. A missing value still fails CP-001 even when the source YAML declares it.

Run `python3 -IB scripts/test-compose-policy.py` for the release rules and `python3 -IB scripts/test-host-mounts.py` for the full inventory, held service settings and negative cases. Neither command requires real credentials or a running engine.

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

These restrictions deliberately break the previous launch contract. The runner cannot control an engine, change ownership or share task and audit directories. The firewall cannot change network rules, and the benchmark has no host network or credential file. Ghidra has neither a project volume nor writable scratch mounts. The Desktop, SELinux and sandbox overlays must not restore storage or privileges. The PostgreSQL image, database and socket volume mappings remain unchanged. The three [image compatibility checks](#docker-review) remain open.

Before release, inventory and back up database, keys, application data, skills,
task and audit storage. Verify ownership, integrity, restoration and rollback
on disposable copies before any migration to named volumes. No data is moved
by the checks. Require clean scans and independent security and compatibility
tests inside a dedicated guest before a reviewed change lifts the hold.

## Recovery evidence and limits

Open the private review summary printed by the supervisor. The recovery entry
in the adjacent JSON report records the last stage, verified pins, outstanding
write, attempts and next action. An implicit shell failure records its source
line only. A timeout or interruption takes priority over earlier symptoms.
Check the private checkpoint separately using `./merge.sh --status`. Reports
are diagnostic history. A new invocation verifies the pinned inputs and reruns
the required checks before accepting any saved work.

An isolated scanner launch and a managed cache transfer have independent retry
budgets. The cache helper retries only a timeout, reset or truncated transport,
then validates the refreshed database. Offline mode still prohibits refresh.
The read-only CLI probe and static reviews can retry a verified transient
failure twice with one and two seconds of backoff. Their initial time limits
are 60 and 300 seconds respectively and grow within the overall deadline.
An exit of zero with a completely empty response and empty diagnostic log
also qualifies for these bounded reads. One byte of content, including a
truncated verdict or whitespace, disqualifies this recovery. Both attempts
and the final structured answer still pass through the original gates.
Refusal, partial replies, unsupported diagnostics and changed evidence stop
recovery. An optional read-only CLI investigation of an unclassified failure
receives only stage identifiers, pin-presence flags and counts. Its structured
response is advisory. It has no authority to apply a patch or approve a gate.

After an uncertain sync, fetch, integration or publication, compare the refs
listed in the report before proceeding. The supervisor reads back local refs
under its checkout lock. Matching refs alone cannot verify a clean index,
remote publication or completion of every step. The supervisor never repeats
a write to determine whether it succeeded.

Before sending a fork sync, the worker creates a private
`merge-upstream.pending` receipt in this checkout's Git directory and flushes
it to disk. If the reply or local main update was lost, the next fresh
invocation checks the authoritative upstream main and the fork main without
sending another sync request. A mismatch, changed custom pin or unavailable
ref holds the run for operator reconciliation. The verified fetch must
reproduce the observed tip before retiring the receipt.

The private `merge-recovery` directory charges each transport attempt before
dispatch. Interrupted reads spend their slot. Only a successful, independent
`./merge.sh --check-codex` readiness response supplies new service evidence
after exhaustion. Git reads independently probe the named reference with
`show-ref` before a fresh budget and full pin verification. The ledger stores
fingerprints and transport evidence. No saved reply can satisfy a new review.

The reviewed dependency input consists of the exact REA manifest and both
lockfiles. The runner and held-control proofs check their regular-file modes
and complete blob identities together. In a pinned, saved merge, OSV evidence
for a reviewed package at its old version can identify an exact lock rollback.
Both consumers must retain the custom manifests. A read-only investigation
may veto restoration. Only the reviewed bytes can enter the disposable index.
The full tree, parent list, target disappearance and strict scanner progress
must verify before a new checkpoint replaces the old one. Any other graph
change requires independent review. All host and publication holds apply.

During fresh normal preflight, an affected npm package at an exact old version
can also trigger a rehearsal before fork sync. The trusted worker derives the
replacement from the old inputs using reviewed versions and SHA-512 values.
Both the old and new complete Git blobs must match. A scratch-only scanner
rerun must remove every target with no new or outstanding finding. After
independent interactive review of the exact protected diff, the worker runs
both static reviews and the original gates in audit mode. A different proposal,
refusal, dirty checkout, paused checkpoint or changed parent stops the run.
Only the verified single-parent commit is eligible for local fast-forward.
The worker runs preflight again on that corrected commit before sync. This
local correction can survive a later failed merge. Audit, preview, recovery
and noninteractive holds cannot apply the preflight correction.

Run `python3 -IB scripts/test-merge-dependencies.py` for the consumer graph.
An optional directory containing one public registry archive per changed
package, named `PACKAGE.tgz`, adds SHA-512 and embedded manifest checks.
The test reads package metadata without extracting files or running scripts.

### Failure and exit coverage

The supervisor distinguishes explicit holds from implicit command exits,
invalid input, missing or inaccessible programs, deadlines, interruptions and
signals. The first source line is retained when Bash reports it. The stage
inventory in `scripts/test-merge-host.py` checks every declared worker stage
and standalone mode. A new stage needs a specific action in the recovery plan
and an inventory entry. An unclassified exit stops automatically.

The local rehearsal injects an unavailable probe, conflict, silent review
transport and two successive repairs in one invocation. It checks the attempt
order, fresh scans, two approvals for the same result, both parents, a clean
checkout and unchanged remote custom. Separate controls hold refusal,
ambiguous evidence, malformed verdicts and incomplete output.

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

Install the scanners on `PATH` from verified releases. Versions exercised on a small fixture were Gitleaks 8.30.1, ShellCheck 0.12.0, Trivy 0.77.0 and OSV-Scanner 2.7.1. On macOS, Homebrew packages include `shellcheck gitleaks trivy osv-scanner docker-compose`. Tools are never installed automatically.

### Compose for static verification

Offline and merge checks require the standalone **Docker Compose 5.8.0** executable. Linux requires a statically linked binary. This requirement applies only to static verification. The [deployment hold](#deployment-hold) and [publication hold](host-security-review.md) remain in force.

The [scanner](../scripts/scanner_support.py) checks known executable paths before searching `PATH`. `./merge.sh --check-scanners` checks the selected version in isolation. Offline and merge reviews run `version --short` in isolation before each render using the same resolved executable. A failed command, malformed output or any version other than `5.8.0` stops verification before `config` runs. Verify the origin of the binary separately.

The [host mount tests](../scripts/test-host-mounts.py) and the Go tests for [Ghidra](../ghidra/compose_test.go) and [sandbox isolation](../sandbox/compose_capture_net_test.go) use a [shared Python test renderer](../scripts/compose_fixture.py). It checks the preferred Linux plugin in a temporary home. If that file is absent, it checks `docker compose` in the same environment used for rendering. A version mismatch stops the test. The Go tests require `python3` and fail if the renderer is unavailable.

To diagnose a mismatch on Linux, check the preferred executable directly.

```bash
/usr/libexec/docker/cli-plugins/docker-compose version --short
```

Expect `5.8.0`. If the scanner selects another path, run `version --short` on that executable. The Docker CLI can select a different plugin depending on its configuration.

In the eight configurations reviewed at `3f30982b`, Compose 5.8.0 preserved `create_host_path: false` on all 23 approval mounts. Compose 2.40.3 omitted the field on all 23, producing eight grouped CP-001 findings. Compose 2.26.1 rejected the required `--no-env-resolution` option.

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

## Where a merge can stop

1. Once the incoming commit is pinned, the guard reads its committed files into a separate temporary directory without running checkout filters. It scans that snapshot with isolated Gitleaks before Git attempts the disposable merge. This step also applies to previews that bring in new history. An already integrated tip needs no incoming scan.
2. The guard checks for [repeated fixtures](#repeated-gitleaks-fixtures). Any remaining unreviewed incoming match stops the run before conflict resolution. An approval for a combined file applies only to that combined version. A different snapshot can produce a different count.
3. When Git reports conflicts, the guard inventories the unmerged index before attempting resolution. Structural conflicts, mode disagreements and unsupported paths require manual review. The conflicted working tree must pass Gitleaks before the resolver can propose edits.
4. The guard rescans the candidate after the merge or resolution, before committing it in the temporary clone. Protected changes still stop for separate manual review. The report identifies the candidate commit, tree and affected path fingerprints. Normal mode retains the last checkpoint on failure. There is no approval override.
5. Eligible candidates must still pass both independent reviews. A stopped run leaves local `custom` unchanged. Check the reported stage before retrying. A conflict in the temporary clone needs no `git merge --abort` in the source checkout.

## Decisions and limits

- The incoming scan of `a313d6eb` has one additional approval for the leading-equals fixture at `server/envseal_linux_test.go:57`. `INCOMING_ONLY` binds it to the full incoming commit, file digest, path, rule, coordinates and count. The upstream helper can log inherited values on failure. Its file version remains blocked in conflicted trees, resolved candidates and offline checks. Keep the isolated helper from `custom`. A different incoming commit requires fresh review.
- Gitleaks scans the working files before Codex receives a candidate. The
  earlier fixture vote receives redacted evidence only. Any unreviewed
  matches stop review. The trusted checkout's `REVIEWED_MATCHES`
  table in `scripts/merge_guard.py` covers specific test fixtures and a public
  Git revision. For a path already in that table, `REVIEWED_VERSIONS` can
  record another manually reviewed version without retiring the original.
  Only the matching version's entries apply. Versions never share spans or
  count limits. Each entry requires the exact path, SHA-256 of the whole file,
  rule, start and end coordinates, and a per-scan count limit. Any file change
  invalidates that file's exceptions. Reports count reviewed and blocked hits
  separately. Keep permanent table updates separate from automatic repeat
  checks. Verify the provenance and context of every new sample before any
  permanent change. Never automatically refresh these hashes.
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
`regression.json`, `verification.json` and `blockers.json`. Exit 124 indicates a timeout.
A failed push can leave a reviewed local commit in place.

Use `blockers.json` to identify the last stage and reason for a stop. The preliminary `incoming_paths` fingerprints compare the common ancestor with the incoming tip. The mandatory `protected_paths` check uses the actual candidate against custom. A previous match at the same path, rule and coordinates is labelled `prior-position` or `prior-incoming-position`. These hints never establish that a value is safe or that the file, commit or count is approved. Review every blocked match, including duplicates.

The `incoming_review` list groups protected changes by area and change type. Each entry compares Git object identities and modes at the same path. `matches-custom` means the incoming version already matches local custom. `incoming-only` means custom still matches the common ancestor. `both-changed` means both sides changed and still differ. These are preliminary comparisons. They cannot predict a conflict or authorize an edit. The `protected_review` list covers the actual candidate and every entry still requires manual review. Neither list includes source text or raw paths.

For a reproducible review, `incoming_refs` records the custom base, common ancestor and incoming commit. If protected changes block a candidate, `candidate_refs` identifies its exact commit and tree.

Codex must return a structured verdict for the exact candidate. The report
distinguishes the requested decision from the decision enforced by the
script. Open scanner findings override approval. Only a repair request with
verified tracked paths, eligible categories and preserved functionality
can advance to patch generation. Every modified file must appear in the
validated repair findings. Paths containing line breaks are rejected. The next pass checks the resulting tree.
The reports keep classifications, standard explanations, validated relative paths, line numbers (zero means unknown) and three known Dockerfile names for general scanner results. Keep reports private. Raw replies, notes, patches and source excerpts stay out of the reports.

For Gitleaks, `findings.json` records the stage, reviewed and blocked counts, and each blocked location. Coordinates are start line, start column, end line and end column when available. Only known rule IDs and trusted fixture or guard paths are shown directly. Other rule IDs are redacted and other paths are fingerprinted. Match values are never included. Compare a known relative path with its fingerprint using `printf '%s' 'relative/path' | sha256sum | cut -c1-20`.

Check `remediation.json` for conflict classifications and path fingerprints, `regression.json` for protected changes and `verification.json` for the failed stage. Scanner setup failures require fixing the reported tool or isolation issue. Do not disable checks or approve a file solely because its name matches a reviewed fixture.

### Conflict decisions

Look for **Conflict resolver** in `summary.md` or the `conflict-decision` event in `remediation.json`. A `declined` decision records the resolver’s stated category. Treat it as a lead for manual review. A file-specific refusal includes the same path fingerprint as the conflict inventory. A general refusal has no location.

After automatic baseline selections, the worker asks for one decision per remaining group. Helm files are reviewed together, and runner and sandbox files are reviewed together. Helm and Compose wait for any runner and sandbox conflicts. Each Compose file has its own decision so a known held file can retain its complete custom contents. Other text conflicts have one group per file. `blockers.json` records planned scopes, dependency stops and independent findings using path fingerprints.

For a file in the trusted Compose inventory, the resolver may explicitly return `KEEP_CUSTOM` when the complete custom file meets those requirements. Git restores the exact file from the pinned custom commit in the disposable clone and verifies its staged identity. This discards upstream changes to that file for this candidate. Review the `custom-preserved` fingerprint in the report. Other paths cannot use this decision. Unreviewed Compose files appear as preliminary CP-009 findings in `blockers.json` and remain subject to the release gate.

The resolver may decline with one line, such as `BLOCK host_mount 1` or `BLOCK incomplete all`. The number identifies the path in the current group's scope. The guard derives the fingerprint locally. A scoped refusal blocks its entire group and any dependent groups. Other groups can still report their results. A general refusal stops immediately. Free-form refusals, unknown categories, extra lines and invalid references after `BLOCK` stop with `unspecified` and no location.

The trusted worker numbers conflict regions in the original pinned files. It requests ordered JSON replacements and assembles the complete group locally. New model diffs can trigger correction after scope checks. Only trusted Git deltas from validated checkpoints can be replayed as patches. An exact Compose selection still restores and verifies the complete custom file.

Each request has a five-minute ceiling inside the overall merge timeout. A failure after 300 seconds alone cannot establish the cause. With no partial answer or refusal evidence, a confirmed deadline or transient outage permits two retries after one and two seconds. Two deadlines at the same scope narrow the next request to files, then individual regions when available. The worker retains the full group and prerequisite context, assembles all replacements together and checks the complete result. Three consecutive service failures pause recovery. Check connectivity and run `./merge.sh --check-codex` before resuming.

Authentication, quota and rate limits pause immediately. Inspect `./merge.sh --status` for the redacted reason and spent requests. Restore access or wait for the service limit to clear before resuming. Unknown failures, missed replies, oversized diagnostics or replies, partial output on failure and uncertain decisions require manual review. A new in-flight request interrupted before its outcome was saved is binding. Older workers also marked ordinary failed exits as `interrupted`. The worker retains the spent attempt for that legacy cursor after revalidation.

The worker allows three corrections per unit for malformed or incomplete structured edits, verified patch failures, markers, whitespace and supported syntax failures. Repeated responses or exhausted attempts narrow scope when available. A failing combined check can rebuild an earlier part. The limits are 128 planned units, one extra assembly pass, 24 calls per planned unit across the group and 2 MiB of replacement text per group.

The private conflict checkpoint records the pins, initial tree, prerequisites, spent attempts, failed response fingerprints and normalized partial replacement text. Partial text is untrusted and may contain private source. The next request sees the original conflicted inputs until the complete group passes scope, mode, marker, whitespace and syntax checks and the isolated candidate scan. Resume regenerates the group plan and rechecks completed groups and prerequisites. Legacy checkpoints retain their scoped refusals and validated results. Refusals, mixed refusal responses and out-of-scope edits stop that decision. Scanner failures stop the worker.

Use `resolver-failed`, `missing-reply`, `invalid-reply` and the group result to identify failed checks. A saved refusal requires independent human review and a correction to the affected custom input. Inspect `./merge.sh --status` first. Same-pin recovery retains saved decisions. Explicit `./merge.sh --restart` starts a fresh assessment after a relevant correction. A changed blob establishes scope only. It gives no approval. Preserve the private checkpoint while addressing a refusal.

### Runner and sandbox dependency review

Run `./merge.sh --diagnose-dependency` from the checkout that owns the checkpoint.
If that checkout still has the old worker, run the new trusted supervisor **from the paused custom checkout**
with `python3 -I -B /absolute/path/to/reviewed-worker/scripts/merge_guard.py run --diagnose-dependency`.
Replace the path with the reviewed local worker path. The current directory selects the private
Git state. The command validates the private header, both pins, group and file number before
reading local objects. It runs offline without resuming, writing progress or calling Codex.
For another scoped dependency it reports a redacted target and ancestor/parent object identities
for manual comparison. Missing objects, bad scope or ambiguous ancestry stop diagnosis.

For the legacy eight-complete, six-waiting refusal, compare the incoming cancellation method
at lines 99–106 with the insertion before the custom fake's Kill method at line 96. Verify the
printed **custom-only** digest independently. Git already merges that method cleanly. The
remaining marker covers Compose behavior. The saved refusal supplies only its category and
scope. A human must review the scoped change and commit it on custom before explicit
`./merge.sh --restart`. Never apply the eventual merged-test digest as a custom-only edit.
Check both main refs and review the fresh merge separately. The diagnosis grants no approval.

On a fresh, unrefused group with the reviewed ancestry, interface and policy, the worker
checks the common ancestor, both parent trees, cancellation consumers, bridge fixtures,
module imports, held manifests and exact staged marker blob. A reviewed custom-only cancellation
seed is also recognized. A separate ephemeral read-only CLI request receives only fixed-schema
flags and counts in an empty directory. The reply selects among alternative explanations.
Only a full match to independently recomputed obligations permits local assembly. The CLI
cannot supply code or paths. The worker saves a pending record before the single bounded
request and saves validated local evidence, hashes and state. A refusal, malformed reply,
timeout or interruption holds that scope. Inspect `--status`, review a correction to the
runner test and use explicit `--restart`. A scope change, policy drift or stale evidence stops
replay. Existing saved refusals always take precedence.

The host worker derives the reviewed custom insertion and merged test again from local objects.
It checks the file mode and exact bytes, including when both reviewed installer token helpers
are present. A different insertion or a changed proposal stops automatic control preservation.
The held fixture accepts short database volume entries and verifies the approval mounts on
the two held services independently. The config-only renderer uses fixture variables and
reads JSON from standard output alone. Diagnostics omit rendered values and CLI warnings.

The correction is confined to the scratch test. The four other runner files still require
group review. The complete delta goes through scope, whitespace, scan and replay checks.
The proposal keeps the incoming cancellation and bridge regressions, raw YAML checks and
config-only renderer. It checks the held manifests for denied sockets, disconnected networks,
zero scale and mandatory sandboxing. Missing Landlock and budget forwarding is accepted only
on a disconnected service explicitly held at zero. Present keys must forward exactly. Review
that deployment gap independently before any activation. Downstream policy, scanner findings,
human review and both final checks still apply. The investigation runs no candidate code.

At the offline pins, inspect incoming `sandbox/runner.go:24` and `sandbox/sandbox_test.go:99` together with the custom fake backend. The new backend contract needs cancellation of a single execution. Preserve worker lifetime, locking, missing-task and invalid-ID behavior and check the expectations in `sandbox/cancel_exec_test.go`. A fixture-only method that always returns success would lose evidence.

Review the separate Compose assertions in incoming `sandbox/sandbox_test.go:441–467` and `:527–530`. They expect a runner network and a configurable engine socket. The held policy rejects engine access under CP-002 and requires disconnected services. Retain denial regressions, read-only roots, the VM restriction and zero scale. Inspect the exact conflict regions and non-conflicting surrounding edits. These are compatibility findings. The saved refusal alone cannot identify its cause.

The runner group gates Helm and each Compose group. A checkpoint with eight completed groups and six waiting groups still needs runner review. Do not split, replay a refused request, discard the checkpoint or restore an upstream socket to advance it. After an independent review, commit the correction in the refused test on custom and check both main refs against the saved tip. Use explicit `./merge.sh --restart` for that new input only. Rebuild every group and recheck the chart, overlays and runner contract together. A fresh refusal stops again.

The summary groups retries by strategy, unit, attempt and file fingerprint. `./merge.sh --status` displays saved progress and preliminary staged counts when available. Compare the protected changes against the eventual exact commit and tree. Check both parents and the staged blob before attributing whitespace diagnostics to CRLF. Review unlisted Compose overlays against CP-009 and the release holds. These previews grant no approval. The actual candidate still needs validation, scanning and both independent reviews.

## Bounded scanner corrections

In normal merge review, isolated scanners can identify an exact regression before host confirmation. The guard checks both pinned histories, regular-file modes, committed objects, clean index and complete working bytes in the disposable clone. CP-007 can restore the benchmark service’s read-only root. DS-0002 can restore the runner image’s numeric non-root final user. Every unrelated byte must already match the reviewed input. Ambiguous locations and other changes stay open. With no exact option, the worker records the remaining work without a model call and allows a later rescan.

For eligible inputs the guard saves a private pending marker before one bounded read-only Codex CLI call. Only fixed categories and counts enter an empty directory with shell tools disabled. A refusal, ambiguous response, manual decision, interruption or evidence change stops the transaction. Use `./merge.sh --status` and `./merge.sh --inspect-host` to inspect the retained candidate. Automatic resume cannot resend the request. Review a corrected custom descendant before an explicit restart. The response cannot supply code, dismiss a finding or authorize a merge.

The worker reconstructs the allowlisted corrections independently, verifies the entire resulting Git tree and amends only the disposable candidate with both original parents. It repeats Git, syntax, secret and isolated scanner checks before publishing a new private checkpoint. Every target must disappear and the remaining report must be a strict subset. Stalled or new findings preserve the prior checkpoint. A verified correction consumes a repair round and invalidates the old ID. The ordinary review and final passes both restart on the new commit. Fixed controls, all other findings, independent confirmation for the remaining protected diff and publication holds remain binding.

## Resolving protected changes

Compare the candidate references with the checkpoint. The terminal groups changes by area. Each fingerprint in `blockers.json` has an action. The guard runs isolated scanners even while host review is pending. It keeps their findings alongside the host decisions. A failed scanner launch, malformed report or unresolved credential still blocks progress. Fix the installation or finding before retrying. Never copy candidate code into the trusted worker.

1. Run `./merge.sh --inspect-host` on the trusted checkout for a saved candidate. In a separate private terminal, use the displayed Git command. Inspect the complete base-to-candidate diff including modes and removals. Compare both parents and the effective dependency locks. Treat all diff text as untrusted and keep it local. Press Enter to discard the inspection clone.
2. For **preserve-control**, keep the deployment and publication holds. Check startup refusals, enforcement code, Helm replicas, admission rules, workflow permissions and the exact held inputs. These changes cannot use an interactive confirmation. Prepare a separately reviewed correction on a descendant of the pinned custom base and run `./merge.sh --restart` after checking both main refs. A restart rebuilds the candidate and discards saved candidate edits when it saves the new pins.
3. For **manual-diff**, review host permissions and network access, dependency sources, CI permissions and credential flows. Only when the fixed controls and scanners are clear can a human confirm the displayed ID with `./merge.sh --continue --review-host REVIEW_ID` and type `REVIEWED`. This command resumes a local merge and can fast-forward custom after all checks pass. No approval is loaded from a report, model response, proposed file or checkpoint. The ID binds both parents, candidate commit and tree, and trusted worker and policy bytes. Edits and new pins invalidate it. A later run requires fresh confirmation. Both independent reviews and all release holds still apply.

### Pinned preservation and remaining review

The only verified editorial normalization is the exact CRLF-only pull request form under the existing single-consumer proof. The incoming checklist also removes size limits. It requires review. Test scripts can run tools, extract proposed code or consume credentials, so the protected list grants no exemption for a test suffix.

For the reviewed incoming tree and verified custom ancestry, the trusted worker compares staged Git modes and objects with both inputs and a small set of reviewed merge results. A different resolution outside the held group leaves that proof available. A changed dependent input, unrecognized control or unverified mode keeps the gate closed. The worker checks the complete resulting tree against the calculated substitutions in the disposable index. Inspect `controls-preserved` in `blockers.json` for identities, counts and deferred work. The pinned replay exercises 21 conflict inputs with simulated replies. It measures a hypothetical candidate even when the actual checkpoint is blocked earlier.

- **KEEP_CUSTOM** retains the blocked chart, coupled chart tests, CI and bot workflows and Unix socket regression suite. Review the upstream chart denial ranges, Landlock annotations, new chart checks and migration overlap job against the held configuration before adopting them separately. Preserve upstream test evidence via the recorded parent and original staged tree. The Windows pipe resolver assumes engine access. Keep it deferred with its test cases.
- **HOLD_FEATURE** omits only exact incoming additions coupled to the held chart, including its new service, fixtures, chart test harness and matching Go regression. Reconcile the corresponding backend and admission checks independently. Deployment stays blocked.
- **MERGE_SAFE** copies only the exact upstream malformed-token helper delta into the original held scripts. The prefix before the function and every byte after it, including the unconditional VM hold and exit, come from custom. The staged result retains both fixed gates. For independent correction, compare `git diff custom main -- install.sh update.sh`, port only the reviewed `ensure_runner_token` bodies in a separately authorized custom commit, and review the identical helpers alongside the original secret-file permissions and shutdown tails. Both scripts must match the derived regular executable blobs exactly.
- **REQUIRE_REVIEW** retains the full human diff and every changed fixed control. The original offline candidate measured 24 fixed and 44 manual inputs before control preservation, then two fixed installers and 43 manual paths. With both reviewed helpers already in custom, the fixture expects zero fixed differences and 43 manual paths after preservation. These are disposable Git comparisons. No resolution, approval or scanner result transfers to a live candidate.
- **ACCEPT_VERIFIED** covers only the editorial proof above. On these pins, no changed executable, test, dependency, credential handler or checklist qualifies.

Use the exact inspection clone for each remaining fingerprint. Compare both parents with `git diff --no-ext-diff --no-textconv --no-renames BASE HEAD -- PATH` and repeat with the incoming tip in place of BASE. Resolve the release obligations in the [host review](host-security-review.md#held-input-review) before confirming a candidate. Scanners and both independent reviews still run.

## Docker review

For the two pinned additions, the worker verifies the exact overlay blobs and modes, their absence on custom, the original review inputs, the publication hold and references from the staged tree. It examines JEPA with local and GHCR bases separately and OrbStack with the base and Desktop layers. It uses synthetic inputs and isolated static Compose rendering. Diagnostic `--no-consistency` output explains incompatible networking and unreviewed services. Only the two known additions can be removed from the disposable index and checkout. A complete tree comparison verifies the operation. Upstream retains both files. Their documentation and other source can still refer to the held features.

The release checks use strict rendering for every retained combination and the trusted host-mount validator. CP-010 covers held inventory, zero scale, disconnected application networking, identities, build sources, startup and storage. Unknown layers and services retain CP-009. A changed dependency, unsupported diagnostic option or incomplete rendering cannot authorize exclusion. Automatic preservation also restores the publication hold when the staged release workflow matches the exact reviewed upstream replacement. A different resolution requires review.

The final stages of the [panel](../Dockerfile), [runner](../Dockerfile.runner) and [egress guard](../egress-guard/Dockerfile) declare `USER 10002:10002`, `USER 10003:10003` and `USER 10005:10005` respectively. The [host mount tests](../scripts/test-host-mounts.py) compare these defaults with the held Compose services. Existing images, published digests and storage permissions are unchanged.

Trivy checks the image user declaration under `DS-0002`. Even when the static scan passes, keep all three compatibility reviews open until the relevant isolation and permission checks pass. Deployment and publication remain blocked.

- The panel previously relied on root to switch child processes to a separate account in `server/execpriv.go`. The non-root default cannot perform that switch. The entrypoint still refuses startup. Require independent evidence of distinct child identities and denial of access to panel secrets before any deployment approval.
- The old runner relied on `CHOWN` and a control socket. The held models grant neither. A read-only socket mount would still allow Docker API requests.
- The firewall image expected host networking and elevated privileges. The held overlay does not install any firewall rules. Do not rely on it for containment.

The [mount checker](../scripts/check-host-mounts.py) reads the resolved model without examining or creating application storage. Its command-line interface always exits with failure. A policy violation fails validation, and a conforming model reaches the deployment hold. Changes to this checker and its tests require separate review.

The VM requirement applies to deployment. Isolated repository reviews
and static scans do not start services and remain available outside a VM.
Run `python3 -IB scripts/test-vm.py` for the guest policy fixtures and
`go test ./internal/hostguard` for the read-only mount checks.

Run `bash scripts/test-start-sh.sh` to verify that the entrypoint refuses startup with both accepted and rejected VM fixtures. Run the legacy socket resolver tests only in a disposable copy because they write to a local environment file.

Run `bash scripts/test-merge.sh` for isolated workflow tests with simulated GitHub, Codex and scanner responses. Run `python3 -IB scripts/test-merge-recovery.py` for redaction, checkpoint inspection and protected-path comparisons.

Run `bash scripts/test-merge.sh --offline-pinned CUSTOM_COMMIT MAIN_COMMIT` with full local object IDs. The isolated test stages the 21-input conflict set with simulated resolver replies. It exercises the saved runner cursor across an exact installer pair, validates both executable installer blobs as data and checks the protected stop. All 23 findings on intentionally unsafe rendered models are injected negative controls. Only a completed scanner run on a particular tree can establish its actual count. The host fixtures run the trusted Compose policy and held mount checks on inert service data with offline tool responses. They exercise the real shell review, rescan, save and recovery path without invoking a live model or installer.

Use `bash scripts/test-merge.sh --compose-pinned CUSTOM_COMMIT MAIN_COMMIT` on a host with working scanner isolation for the three static diagnostic models and eight strict retained models. The local replay simulates conflict and secret replies. It checks the pinned Compose CLI and diagnostic flag in isolation. It performs no build, launch, network fetch, model request or source recovery. A missing or denied sandbox stops verification.

Use `bash scripts/test-merge.sh --pinned CUSTOM_COMMIT MAIN_COMMIT` for the separate authenticated refusal rehearsal with isolated scanning. This requires the CLI and its normal fixture review access.
