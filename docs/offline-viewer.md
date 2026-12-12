# ARTEX offline report viewer

The standalone [viewer](../cmd/artex-review) turns one ARTEX Markdown ZIP into
a self-contained HTML file. Open the result locally in a browser. Expand report
names to read them or use browser search within open sections. The viewer
displays Markdown as plain text without scripts, clickable links, images or
raw traffic attachments. The full application remains quarantined.

## Required Linux isolation

Use a non-root account with user namespaces enabled, /proc available and a
trusted Bubblewrap at `/usr/bin/bwrap`. The tested version is 0.12.0 and the
launcher requires `--ro-bind-fd` and `--as-pid-1`. Use the static build below.
Unsupported systems and failed sandbox setup stop before processing the ZIP.
There is no fallback mode.

The launcher passes the running executable by file descriptor to Bubblewrap.
The parser runs as PID 1 in a private PID namespace with a separate network,
a cleared environment, dropped capabilities and a read-only filesystem
containing only the executable. It checks the mounts, environment, network
interfaces and no-new-privileges state before parsing. Run the CLI from a
normal shell. Starting it directly as a container init is unsupported.

Standard input, output and error remain connected to the caller. Shell
redirection, the build and the browser you use to open HTML remain outside
this sandbox. The sandbox protects the host during archive processing.
It does not protect against a compromised launcher or system installation.

## Build and review

Use a trusted revision on a disposable Linux builder with Go 1.26.11.
The build uses the Go standard library and the local verification package.
Review updates to both before building. From the repository root, run

```sh
GOWORK=off GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 go build -buildvcs=false -trimpath -o artex-review ./cmd/artex-review
```

Choose a trusted local regular ZIP file and new output names in a private
directory. The shell opens the input and output. These Bash settings make new
files private and protect existing regular files from accidental replacement.

```bash
umask 077
set -o noclobber
./artex-review < findings.zip > review.html
./artex-review -summary < findings.zip > summary.json
```

When you have an independently supplied SHA-256, add `-sha256 HEX` before
the redirections, replacing HEX with that digest. A digest calculated from
the same untrusted download cannot establish its origin.

Only open HTML after a successful exit. A mismatch, refusal or failed binding
withholds the report. Output redirection may still leave an empty file.
The JSON mode reports the digest, outcome and coverage counts even for a
verification failure when available. Check the exit status. A report-only ZIP
can succeed with zero traffic checked. The viewer does not verify report claims.

**The HTML contains the report text and filenames.** Treat it as sensitive.
JSON omits both, but the archive digest can still identify the input.

## Limits and tests

The viewer reads one snapshot from stdin and never extracts files. It accepts
up to 16 MiB of ZIP data, 512 entries, 64 MiB expanded and 1 MiB per manifest.
HTML requires 1 to 100 UTF-8 Markdown files totalling at most 4 MiB.
The CLI has a 30-second timeout and a soft 192 MiB Go memory target. These
are application limits. Use OS-enforced limits for strict resource isolation.

Run `bash scripts/test-offline-verifier.sh` on a reviewed checkout with
Python 3 and Bubblewrap user namespaces. The script runs Go tests on the
builder and checks the compiled viewer in a read-only, network-isolated
sandbox with only the binary mounted and a synthetic ZIP on stdin.
The tests invoke the viewer directly and check that isolation failures leave input unread and produce no report.
