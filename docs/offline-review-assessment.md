# Offline evidence review

The [offline viewer](offline-viewer.md) now implements local report viewing and JSON summary export. This assessment records the original design review.

**Decision — separate the evidence verifier first.** It can check an existing
ARTEX Markdown ZIP without a server, database, Docker daemon or cloud credentials.
It does not create reports or run tasks. Keep the [deployment hold](host-security-review.md)
in place for the full application.

## What can move independently

| Component | Assessment | Recommended boundary |
| --- | --- | --- |
| [Verifier](../evidence/exportverify/verify.go) and [CLI](../cmd/artex-evidence-verify/main.go) | The two production files and their two test files built in a separate module with only the Go standard library. | Reuse the verifier and its structured result. Keep the CLI as a compatibility reference. |
| [Report tab](../web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx) | Fetches a task report from the API. | Use an offline plain-text view of the selected report. Disable external resources, active links and embedded HTML. |
| [Report formatting](../report/findings.go) and [quality labels](../report/quality.go) | Import database types. Some formatting helpers work on strings. | Extract only pure formatting helpers after parity tests. Use a small data model with explicit fields. Treat missing information as unknown. |
| [Traffic export](../server/finding_traffic_export.go) and [archive storage](../archivestore/s3.go) | Depend on server data or network storage. | Exclude these packages. Export a local verification summary only on request, omitting raw traffic, credentials and archive paths. |

## Test evidence

From a reviewed checkout on a disposable Linux builder with Go 1.26.11,
Python 3 and Bubblewrap with user namespaces, run
`bash scripts/test-offline-verifier.sh`. The [test](../scripts/test-offline-verifier.sh)
copies four allowlisted files into a temporary module, disables Go downloads
and cgo, runs both test suites and builds the CLI. The build and Go tests run
on the builder. Only the CLI smoke tests run inside Bubblewrap with a fresh
network namespace, cleared environment, dropped capabilities and read-only
access to the executable and synthetic ZIP. All four cases passed on Linux amd64.

| Synthetic report with no traffic bindings | Exit | JSON outcome | Digest |
| --- | --- | --- | --- |
| Matching SHA-256 | 0 | no-bound-traffic | matched |
| Bindings required | 3 | no-bound-traffic | absent |
| Wrong SHA-256 | 1 | fail | mismatched |
| Expanded data over limit | 1 | refused | absent |

The input digest remained unchanged. The Go tests also exercise bound evidence,
altered attachments and malformed archives. This exercise covers the standalone
verifier only. It gives no runtime assurance for Compose, Helm or the full app.

## Before distributing an offline viewer

1. Accept one explicitly selected, size-limited input. The current CLI opens a
   path before checking file type and reads the file again after hashing it.
   Use one immutable snapshot for hashing, verification and display. Avoid
   following links or opening special files. Never extract entries to disk.
2. Display digest, binding coverage and errors separately. A matching digest
   establishes identity only when obtained independently from a trusted source.
   A report with zero bindings has no verified traffic. Archive consistency
   cannot establish the truth of a report or the safety of its contents.
3. Set resource budgets against measured workloads. The library defaults allow
   1 GiB compressed and 4 GiB expanded. Test memory, CPU, elapsed time, file
   counts and cancellation with benign fixtures before selecting release limits.
4. Ship only the reviewed files in a separately versioned build. Verify that
   updates preserve the dependency boundary and require explicit approval.
   Test denied host access, denied egress and rendering of untrusted text in
   the actual distribution. Keep personal credentials out of the builder.
