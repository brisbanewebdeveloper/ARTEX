"""Private recovery data for merge.sh. Never restore a checkout or an approval."""
import hashlib
import os
from pathlib import Path
import re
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


def load(path: Path, action: str) -> tuple[str, str, str] | None:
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
        if candidate == "incoming":
            require(not stream.read(1))
        elif candidate == "conflicts":
            require(info.st_size - stream.tell() <= MAX_GROUP_PROGRESS)
            if action == "load" and (progress := stream.read()):
                with GROUP_PROGRESS.open("xb") as pending:
                    pending.write(progress)
        else:
            require(info.st_size > stream.tell())
        if action == "status":
            print("Paused stage", candidate if candidate in PINS_ONLY else "candidate")
            print("Pinned custom", base)
            print("Pinned main", tip)
            if candidate not in PINS_ONLY:
                print("Saved candidate", candidate)
            return base, tip, candidate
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
        elif task in ("load", "abort", "status", "pins"):
            load(state, task)
        else:
            raise ValueError("Unknown checkpoint task")
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Checkpoint unavailable or invalid. Inspect the private merge state.")
