"""Private recovery data for merge.sh. Never restore a checkout or an approval."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile


def require(condition: bool) -> None:
    if not condition:
        raise ValueError("Invalid checkpoint")


def digest(stream) -> bytes:
    return hashlib.file_digest(stream, "sha256").hexdigest().encode("ascii")


PINS_ONLY = ("incoming", "conflicts")
GROUP_PROGRESS = Path("conflict-progress.json")
MAX_GROUP_PROGRESS = 16 * 1024 * 1024


def read_preview() -> dict:
    """Keep only counts computed by the trusted conflict inventory."""
    source = Path("conflict-preview.json")
    if not source.exists():
        return {}
    counts = json.loads(source.read_bytes())
    require(isinstance(counts, dict) and set(counts) == {"compose", "protected", "diagnostics", "crlf", "incomplete"})
    require(all(type(n) is int and 0 <= n <= 10**9 for n in counts.values()))
    return counts


def check_restart(progress: bytes, base: str, tip: str, current: str, mode: str) -> bool:
    """Require fresh, explicitly reviewed inputs for each saved terminal decision."""
    resolver = runpy.run_path(str(Path(__file__).with_name("merge_conflicts.py")))
    saved = json.loads(progress, object_pairs_hook=resolver["fields"])
    require(isinstance(saved, dict) and type(saved.get("version")) is int and saved["version"] in (1, 2))
    if saved["version"] == 2:
        require(saved.get("pins") == [base, tip])
    groups, results = saved.get("groups"), saved.get("results")
    require(isinstance(groups, dict) and isinstance(results, dict) and set(results) <= set(groups))
    if "dependency" in saved:
        review = saved["dependency"]
        require(isinstance(review, dict) and review.get("pins") == [base, tip]
                and groups.get("runner-sandbox") == resolver["RUNNER_SCOPE"])
        if review.get("state") != "verified":
            if mode != "--restart" or not changed_blob(base, current, resolver["TEST"]):
                raise SystemExit("Dependency hold retained. Review and correct the runner test before explicit --restart.")
    held = False
    for group, result in results.items():
        require(isinstance(result, dict) and result.get("kind") in (
            "patch", "keep-custom", "recovery", "declined", "stopped"))
        if result["kind"] == "recovery":
            require(isinstance(result.get("data"), dict))
            if result["data"].get("reason") != "pending-request":
                continue
        elif result["kind"] not in ("declined", "stopped"):
            continue
        held = True
        scope = groups[group]
        require(isinstance(scope, list) and scope and all(isinstance(name, str) for name in scope))
        require(resolver["group_paths"](scope) == {group: scope})
        if result["kind"] == "declined":
            data = result.get("data")
            require(isinstance(data, list) and len(data) == 2 and type(data[1]) is int
                    and 0 <= data[1] <= len(scope))
            if data[1]:
                scope = [scope[data[1] - 1]]
        if mode != "--restart":
            raise SystemExit("Saved refusal retained. Review the affected inputs before explicit --restart.")
        if not any(changed_blob(base, current, name) for name in scope):
            raise SystemExit("Saved refusal retained. The refused inputs still match the checkpoint.")
    runner = resolver["RUNNER"]
    if (held or saved["version"] != 2 or saved.get("dependency", {}).get("state") != "verified"
            or results.get(runner, {}).get("kind") != "recovery"):
        return False

    def read(*args: str) -> bytes:
        return subprocess.check_output(["git", "--no-replace-objects", "--literal-pathspecs", *args],
                                       stderr=subprocess.DEVNULL)

    return resolver["worker_edits"](base, current, tip, read) is not None


def changed_blob(base: str, current: str, name: str) -> bool:
    """Require a regular, modified conflict input. Ignore renames and mode-only edits."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", name) or set(name.split("/")) & {".", ".."}:
        return False
    blobs = []
    for ref in (base, current):
        row = subprocess.check_output(["git", "--no-replace-objects", "--literal-pathspecs",
                                       "ls-tree", "-z", ref, "--", name], stderr=subprocess.DEVNULL)
        if not row.startswith((b"100644 blob ", b"100755 blob ")) or row.partition(b"\t")[2] != name.encode() + b"\0":
            return False
        blobs.append(row.split()[2])
    return blobs[0] != blobs[1]


def show_progress(progress: bytes) -> bool:
    """Display only bounded counts and allowlisted labels, even for edited state."""
    try:
        document = json.loads(progress)
    except RecursionError:
        raise ValueError("Invalid progress depth") from None
    require(isinstance(document, dict) and type(document.get("version")) is int and document["version"] in (1, 2))
    results = document.get("results")
    require(isinstance(results, dict))
    completed = sum(r.get("kind") in ("patch", "keep-custom") for r in results.values() if isinstance(r, dict))
    print("Groups to revalidate", completed)
    groups = document.get("groups")
    require(isinstance(groups, dict) and set(results) <= set(groups))
    if "dependency" in document:
        review = document["dependency"]
        require(isinstance(review, dict) and review.get("state") in ("pending", "blocked", "verified"))
        print("Runner dependency investigation", review["state"], "— subject to pinned revalidation.")
        if review["state"] != "verified":
            print("Automatic investigation stopped. Review sandbox/sandbox_test.go before explicit --restart.")
    for group, result in results.items():
        require(isinstance(result, dict))
        label = group if group in ("runner-sandbox", "helm") else "compose" if group.startswith("compose-") else "file"
        if result.get("kind") in ("declined", "stopped"):
            print(label, "requires manual review. Correct the refused input on custom before explicit --restart.")
            data = result.get("data")
            if (result["kind"] == "declined" and isinstance(data, list) and len(data) == 2
                    and data[0] == "dependency" and type(data[1]) is int and 0 < data[1] <= 128):
                print("Scoped dependency refusal, file", data[1], "— ./merge.sh --diagnose-dependency")
            if label == "runner-sandbox":
                waiting = sum(name == "helm" or name.startswith("compose-") for name in groups)
                print("Dependent groups waiting for runner review", waiting)
                print("Check Backend.CancelExec and fakeBackend separately from Compose isolation.")
                print("Keep socket denial and disconnected services. See docs/merge-review.md.")
        elif result.get("kind") == "recovery":
            cursor = result.get("data")
            require(isinstance(cursor, dict))
            level, unit, attempt = (cursor.get(k) for k in ("level", "unit", "attempt"))
            require(all(type(n) is int and 0 <= n <= 128 for n in (level, unit, attempt)) and level <= 2)
            print(label, "recovery level", level, "unit", unit + 1, "attempts spent", attempt)
            reason = cursor.get("reason")
            if isinstance(reason, str) and reason in ("resolver-auth", "resolver-rate", "resolver-quota",
                                                      "resolver-timeout", "resolver-transient",
                                                      "interrupted", "pending-request"):
                calls = cursor.get("calls", attempt)
                require(type(calls) is int and 0 <= calls <= 3072)
                print(label, reason, "requests spent", calls)
            if reason == "pending-request":
                print("Uncertain resolver outcome. Correct the affected inputs before explicit --restart.")
            elif level:
                print("Continue with ./merge.sh to resume the saved split decision.")
            if cursor.get("reason") in ("resolver-transient", "resolver-timeout"):
                print("Check connectivity and ./merge.sh --check-codex before resuming.")
    counts = document.get("preview", {})
    require(isinstance(counts, dict) and all(type(n) is int and 0 <= n <= 10**9 for n in counts.values()))
    if counts:
        require(set(counts) == {"compose", "protected", "diagnostics", "crlf", "incomplete"})
        print("Preliminary staged checks from the saved conflict inventory")
        print("CP-009 unreviewed Compose files", counts["compose"], "— review overlay policy separately.")
        print("Protected paths", counts["protected"], "— review the exact candidate commit and tree.")
        if counts["incomplete"]:
            print("Staged diagnostics incomplete. Review the full candidate during validation.")
        else:
            print("Git diagnostics", counts["diagnostics"], "including possible CRLF lines", counts["crlf"],
                  "— verify staged identity and both parents during validation.")
    return (document.get("dependency", {}).get("state") in ("blocked", "pending")
            or any(result.get("kind") in ("declined", "stopped") or
                   result.get("kind") == "recovery" and result["data"].get("reason") == "pending-request"
                   for result in results.values()))


def save(path: Path, base: str, tip: str, candidate: str, progress: bytes = b"", *, investigation: str = "") -> None:
    """Atomically replace the last checkpoint. Exclude both parents from the bundle."""
    require(not progress or (candidate == "conflicts" and len(progress) <= MAX_GROUP_PROGRESS))
    require(not investigation or (re.fullmatch("[a-f0-9]{40}", candidate)
                                  and re.fullmatch("[a-f0-9]{64}", investigation)))
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / "pending"
        with pending.open("w+b", buffering=0) as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(b"ARTEX1 " + b"0" * 64 + b"\n")
            marker = " " + investigation if investigation else ""
            stream.write(f"{base} {tip} {candidate}{marker}\n".encode("ascii"))
            stream.write(progress)
            if candidate not in PINS_ONLY:
                subprocess.run(["git", "-C", "candidate", "bundle", "create", "-", "HEAD",
                                "^" + base, "^" + tip], stdout=stream, check=True)
            stream.seek(72)
            checksum = digest(stream)
            stream.seek(7)
            stream.write(checksum)
            os.fsync(stream.fileno())
        pending.replace(path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)


def diagnose(progress: bytes, base: str, tip: str, *reasons: str) -> None:
    """Recompute the advisory from local objects only. No replay or state extraction."""
    resolver = runpy.run_path(str(Path(__file__).with_name("merge_conflicts.py")))
    saved = json.loads(progress, object_pairs_hook=resolver["fields"])
    require(isinstance(saved, dict) and type(saved.get("version")) is int and saved["version"] in (1, 2))
    if saved["version"] == 2:
        require(saved.get("pins") == [base, tip])
    groups = saved.get("groups")
    require(isinstance(groups, dict) and 1 <= len(groups) <= 128)
    require(all(isinstance(scope, list) and scope and all(isinstance(p, str) for p in scope)
                and resolver["group_paths"](scope) == {group: scope} for group, scope in groups.items()))
    require(isinstance(saved.get("baseline"), str) and re.fullmatch("[a-f0-9]{40}", saved["baseline"]))
    expected = dict(version=2, baseline=saved["baseline"], pins=[base, tip], groups=groups, results={}, preview={})
    results = resolver["load_results"](progress, expected, {"dependency", *reasons})["results"]
    declined = [(group, item["data"][1]) for group, item in results.items()
                if item["kind"] == "declined" and item["data"][0] == "dependency"]
    require(declined and all(number for _, number in declined))
    group, number = next(((key, num) for key, num in declined if key == resolver["RUNNER"]), declined[0])
    target = groups[group][number - 1]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", target)
            and not {".", "..", "secrets", ".git"} & set(target.split("/"))
            and not target.endswith((".env", ".pem", ".key")))

    def read(*args: str) -> bytes:
        return subprocess.check_output(
            ["/usr/bin/git", "--no-replace-objects", "--no-optional-locks", "--literal-pathspecs", *args],
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
            stderr=subprocess.DEVNULL)

    if (group != resolver["RUNNER"] or groups[group] != resolver["RUNNER_SCOPE"]
            or target != resolver["TEST"] or tip != resolver["REVIEWED_MAIN"]
            or base != resolver["REVIEWED_CUSTOM"]):
        ancestors = read("merge-base", "--all", base, tip).split()
        require(len(ancestors) == 1 and re.fullmatch(rb"[0-9a-f]{40}", ancestors[0]))
        objects = []
        for ref in (ancestors[0].decode(), base, tip):
            entry = read("ls-tree", "-z", ref, "--", target)
            require(entry.startswith((b"100644 blob ", b"100755 blob "))
                    and entry.partition(b"\t")[2] == target.encode() + b"\0")
            objects.append(entry.split()[2])
        print("Scoped dependency refusal retained. Review file number", number, "in", resolver["group_label"](group))
        print("Target fingerprint", resolver["path_id"](target))
        print("Ancestor, custom and main blob identities", *(oid.decode() for oid in objects))
        print("Both sides changed from the ancestor", objects[0] not in objects[1:])
        print("Compare the changed interface, implementations, consumers and regression tests with deployment holds.")
        print("No proven automatic correction. Independently review and commit the scoped correction before explicit --restart.")
        return
    proof, _ = resolver["runner_proof"](read, base, tip)
    show_progress(progress)
    print("Saved BLOCK dependency 5 retained. These are compatibility findings, not a model explanation.")
    print("Verified common ancestor", proof["ancestor"])
    print("Pinned custom", base, "and main", tip)
    print("Review sandbox/sandbox_test.go. Port only the incoming fakeBackend.CancelExec method before Kill.")
    print("The method already merges cleanly. This seed addresses the interface delta on custom.")
    print("A separate conflict spans Compose assertions. Preserve non-conflicting edits on both sides.")
    print("Compare incoming lines 99–106 with the insertion immediately before custom line 96.")
    print("Expected custom-only test SHA-256", proof["seed"])
    print("Check the reviewed snapshot with sha256sum sandbox/sandbox_test.go before committing.")
    print("Check locking, ErrNotFound, invalid IDs and worker survival against runner.go and cancel_exec_test.go.")
    print("For the eventual merge retain all three isolated bridge fixtures and docker_bridge_isolation_test.go.")
    print("Replace socket grants and runner network expectations with denial checks, zero scale and network_mode none.")
    print("Keep yaml.v3 for raw Landlock and budget tests and os/exec for config-only rendering.")
    print("Held files lack forwarding. Review base, GHCR and sandbox inputs separately before release.")
    print("Proposed merged test SHA-256", proof["proposal"])
    print("Review the custom-only correction independently, commit on custom, verify both main refs, then ./merge.sh --restart.")


def load(path: Path, action: str, *args: str) -> tuple[str, str, str] | None:
    """Check private ownership and integrity before extracting into new scratch space."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and info.st_mode & 0o077 == 0)
        header = stream.read(72)
        require(header == b"ARTEX1 " + digest(stream) + b"\n")
        stream.seek(72)
        fields = stream.readline(192)
        require(bool(re.fullmatch(rb"[0-9a-f]{40} [0-9a-f]{40} (incoming|conflicts|[0-9a-f]{40}(?: [0-9a-f]{64})?)\n", fields)))
        base, tip, candidate, *investigation = fields.decode("ascii").split()
        if action == "diagnose":
            require(candidate == "conflicts" and info.st_size - stream.tell() <= MAX_GROUP_PROGRESS)
            diagnose(stream.read(), base, tip, *args)
            return
        refused = False
        if candidate == "incoming":
            require(not stream.read(1))
        elif candidate == "conflicts":
            require(info.st_size - stream.tell() <= MAX_GROUP_PROGRESS)
            if action == "restart" and (progress := stream.read()):
                if check_restart(progress, base, tip, *args):
                    candidate = "carry"
            if action == "load" and (progress := stream.read()):
                with GROUP_PROGRESS.open("xb") as pending:
                    pending.write(progress)
            if action == "status" and (progress := stream.read()):
                refused = show_progress(progress)
        else:
            require(info.st_size > stream.tell())
        if action == "investigate":
            require((base, tip, candidate) == args and candidate not in PINS_ONLY)
            if investigation:
                raise SystemExit("Previous scanner investigation retained. Inspect the saved candidate before restarting.")
            return base, tip, candidate
        if investigation:
            if action == "status":
                refused = True
                print("Scanner investigation stopped or interrupted. Inspect the saved candidate.")
            if action == "load":
                raise SystemExit("Scanner investigation retained. Review the candidate and correct custom before --restart.")
        if action == "status":
            print("Paused stage", candidate if candidate in PINS_ONLY else "candidate")
            print("Pinned custom", base)
            print("Pinned main", tip)
            if candidate not in PINS_ONLY:
                print("Saved candidate", candidate)
            return base, tip, "refused" if refused else candidate
        if action == "abort":
            path.unlink()
            return
        if candidate not in PINS_ONLY and action in ("load", "inspect"):
            with Path("resume.bundle").open("xb") as bundle:
                while chunk := stream.read(1024 * 1024):
                    bundle.write(chunk)
        print(base, tip, candidate)


if __name__ == "__main__":
    try:
        state = Path(os.environ["MERGE_CHECKPOINT"])
        task, *args = sys.argv[1:]
        if task == "save":
            save(state, *args)
        elif task == "status" and not os.path.lexists(state):
            print("No paused merge.")
        elif task == "restart" and len(args) == 2:
            load(state, task, *args)
        elif task in ("load", "abort", "status", "pins"):
            load(state, task)
        else:
            raise ValueError("Unknown checkpoint task")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        sys.exit("Checkpoint unavailable or invalid. Inspect the private merge state.")
