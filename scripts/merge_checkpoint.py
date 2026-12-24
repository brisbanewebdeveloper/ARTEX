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


def check_restart(progress: bytes, base: str, tip: str, current: str, mode: str) -> None:
    """Require fresh, explicitly reviewed inputs for each saved terminal decision."""
    resolver = runpy.run_path(str(Path(__file__).with_name("merge_conflicts.py")))
    saved = json.loads(progress, object_pairs_hook=resolver["fields"])
    require(isinstance(saved, dict) and type(saved.get("version")) is int and saved["version"] in (1, 2))
    if saved["version"] == 2:
        require(saved.get("pins") == [base, tip])
    groups, results = saved.get("groups"), saved.get("results")
    require(isinstance(groups, dict) and isinstance(results, dict) and set(results) <= set(groups))
    for group, result in results.items():
        require(isinstance(result, dict) and result.get("kind") in (
            "patch", "keep-custom", "recovery", "declined", "stopped"))
        if result["kind"] not in ("declined", "stopped"):
            continue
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
    for group, result in results.items():
        require(isinstance(result, dict))
        label = group if group in ("runner-sandbox", "helm") else "compose" if group.startswith("compose-") else "file"
        if result.get("kind") in ("declined", "stopped"):
            print(label, "requires manual review. Correct the refused input on custom before explicit --restart.")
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
            if level:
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
    return any(result.get("kind") in ("declined", "stopped") for result in results.values())


def save(path: Path, base: str, tip: str, candidate: str, progress: bytes = b"") -> None:
    """Atomically replace the last checkpoint. Exclude both parents from the bundle."""
    require(not progress or (candidate == "conflicts" and len(progress) <= MAX_GROUP_PROGRESS))
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / "pending"
        with pending.open("w+b", buffering=0) as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(b"ARTEX1 " + b"0" * 64 + b"\n")
            stream.write(f"{base} {tip} {candidate}\n".encode("ascii"))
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


def load(path: Path, action: str, *args: str) -> tuple[str, str, str] | None:
    """Check private ownership and integrity before extracting into new scratch space."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and info.st_mode & 0o077 == 0)
        header = stream.read(72)
        require(header == b"ARTEX1 " + digest(stream) + b"\n")
        stream.seek(72)
        fields = stream.readline(128)
        require(bool(re.fullmatch(rb"[0-9a-f]{40} [0-9a-f]{40} (incoming|conflicts|[0-9a-f]{40})\n", fields)))
        base, tip, candidate = fields.decode("ascii").split()
        refused = False
        if candidate == "incoming":
            require(not stream.read(1))
        elif candidate == "conflicts":
            require(info.st_size - stream.tell() <= MAX_GROUP_PROGRESS)
            if action == "restart" and (progress := stream.read()):
                check_restart(progress, base, tip, *args)
            if action == "load" and (progress := stream.read()):
                with GROUP_PROGRESS.open("xb") as pending:
                    pending.write(progress)
            if action == "status" and (progress := stream.read()):
                refused = show_progress(progress)
        else:
            require(info.st_size > stream.tell())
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
        if candidate not in PINS_ONLY and action == "load":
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
