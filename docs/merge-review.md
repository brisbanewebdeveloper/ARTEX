# Reviewing an upstream merge

Run from a clean `custom` checkout. The script works on committed files in a
disposable clone. It never runs ARTEX, installs dependencies or runs proposed
project tests. Do not treat a passed static review as proof of safety or
functional compatibility.

| Command | Effect |
| --- | --- |
| `./merge.sh --audit-only` | Check the current commit without fetching or applying fixes. |
| `./merge.sh --dry-run` | Fetch and review the proposed merge, including repairs, inside the disposable clone. Fail if the fork and upstream have diverged. |
| `./merge.sh` | Sync the GitHub fork, fast-forward local main and apply approved changes to local custom. |
| `./merge.sh --push` | Also publish a newly approved commit to origin/custom. |

**Normal mode changes the fork's main on GitHub before review.** A later
failure leaves that sync in place. The preview modes reject `--push`.
Dry runs use the configured `upstream` remote or BaaRai/ARTEX. Normal runs
use GitHub's parent for brisbanewebdeveloper/ARTEX. A preview does not
authorise a later run. Each run checks its own candidate.

## Requirements

Use a trusted Bash, Git, Python 3.9+, and a signed-in Codex CLI with a model
supporting `xhigh` reasoning. Normal mode also requires authenticated GitHub
CLI access to sync the fork. Configure a Git name and email for creating
candidate commits. Codex can receive source code during review, including
in the preview modes. Use an account authorised for that code.

Install these tools on PATH from verified releases. Versions exercised on
a small fixture were Gitleaks 8.30.1, ShellCheck 0.12.0, Trivy 0.77.0 and
OSV-Scanner 2.7.1. The script never downloads tools or updates scanner databases.
Keep Trivy's checks and OSV's offline databases current separately. Prepare
the OSV cache from trusted manifests covering all ecosystems in the checkout
using `osv-scanner scan source --offline-vulnerabilities --download-offline-databases --x-plugins lockfile --recursive PATH`.
Missing databases, unavailable tools or invalid reports stop approval.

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
and the exit status. Reports omit raw patches, source, filenames, credentials
and model text. Use the last recorded phase or tool to narrow down failures.
Run the relevant trusted scanner separately for precise locations. Keep
reports private. Exit 124 indicates a timeout. A failed push can leave a
reviewed local commit in place. Check Git status before retrying.

Run `bash scripts/test-merge.sh` for isolated workflow tests with simulated
GitHub, Codex and scanner responses.
