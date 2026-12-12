#!/usr/bin/env bash
# Run only on reviewed source. The build and Go tests execute on the builder.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/cmd/artex-evidence-verify" "$work/evidence/exportverify"
mkdir -p "$work/cmd/artex-review"
cp cmd/artex-review/{main.go,main_test.go,sandbox_linux.go,sandbox_other.go,viewer.html} "$work/cmd/artex-review/"
cp cmd/artex-evidence-verify/main{,_test}.go "$work/cmd/artex-evidence-verify/"
cp evidence/exportverify/verify{,_test}.go "$work/evidence/exportverify/"
cd "$work"
printf 'module github.com/Autumn-27/artex\n\ngo 1.26.11\n' > go.mod
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOENV=off GOFLAGS=
go test -count=1 ./...
go build -buildvcs=false -trimpath -o verify ./cmd/artex-evidence-verify
go build -buildvcs=false -trimpath -o viewer ./cmd/artex-review
python3 -I - <<'PY'
import hashlib
import json
import pathlib
import subprocess
import zipfile

sample = pathlib.Path("sample.zip")
with zipfile.ZipFile(sample, "w") as archive:
    archive.writestr("low_Report_only_3.md", "# Synthetic report\n")
digest = hashlib.sha256(sample.read_bytes()).hexdigest()
sandbox = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
           "--clearenv", "--cap-drop", "ALL", "--ro-bind", "./verify", "/verify",
           "--ro-bind", "./sample.zip", "/sample.zip", "--chdir", "/",
           "--remount-ro", "/", "/verify", "-json"]
for expected, outcome, pin, args in [
    (0, "no-bound-traffic", "matched", ["-sha256", digest]),
    (3, "no-bound-traffic", "absent", ["-require-bindings"]),
    (1, "fail", "mismatched", ["-sha256", "0" * 64]),
    (1, "refused", "absent", ["-max-expanded-bytes", "1"]),
]:
    run = subprocess.run([*sandbox, *args, "/sample.zip"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, timeout=10)
    result = json.loads(run.stdout or b"{}")
    if (run.returncode, result.get("outcome"), result.get("pin")) != (expected, outcome, pin):
        raise SystemExit(f"Unexpected verifier result for {args[0]} (exit {run.returncode})")
    print(f"{args[0]} returned expected exit {expected}")
# Run the shipped executable directly. Its launcher must ignore PATH and
# discard the caller's environment before entering the parsing process.
fake = pathlib.Path("bwrap")
fake.write_text("#!/bin/sh\nexit 77\n")
fake.chmod(0o700)
env = {"PATH": str(fake.parent.resolve()), "HOST_SENTINEL": "must be removed"}
for args in [[], ["-summary", "-sha256", digest]]:
    result = subprocess.run(["./viewer", *args], input=sample.read_bytes(), stdout=subprocess.PIPE,
                            env=env, check=True, timeout=10)
    if args:
        summary = json.loads(result.stdout)
        if summary["outcome"] != "no-bound-traffic" or summary["pin"] != "matched" or b"Synthetic" in result.stdout:
            raise SystemExit("Unexpected viewer summary")
    elif b"# Synthetic report" not in result.stdout or b"No traffic bindings" not in result.stdout:
        raise SystemExit("Unexpected viewer document")
print("Isolated viewer HTML and JSON passed")
wrong = subprocess.run(["./viewer", "-sha256", "0"*64], input=sample.read_bytes(),
                       capture_output=True, timeout=10)
if wrong.returncode != 1 or wrong.stdout or b"mismatch" not in wrong.stderr:
    raise SystemExit("Viewer failed to propagate a digest mismatch")

# With no host /usr or /proc the launcher must stop. Even a process started
# as PID 1 must refuse additional mounts or a writable root before reading.
base = sandbox[:sandbox.index("--ro-bind")] + ["--ro-bind", "./viewer", "/viewer", "--chdir", "/"]
for options, message in [
    ([], b"Cannot open running viewer"),
    (["--proc", "/proc"], b"Cannot run sandboxed viewer"),
    (["--as-pid-1", "--ro-bind", "./sample.zip", "/extra", "--remount-ro", "/"], b"expected only"),
    (["--as-pid-1"], b"read-only mounts"),
]:
    with sample.open("rb") as src:
        failed = subprocess.run([*base, *options, "/viewer"], stdin=src,
                                capture_output=True, timeout=10)
        if failed.returncode != 1 or failed.stdout or src.tell() or message not in failed.stderr:
            raise SystemExit(f"Fail-closed test failed: {failed.stderr!r}")
print("Viewer refused missing prerequisites, unexpected mounts and writable root")
if hashlib.sha256(sample.read_bytes()).hexdigest() != digest:
    raise SystemExit("Fixture changed")
PY
