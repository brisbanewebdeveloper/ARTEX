"""Trusted preservation decisions. Never load approvals from the proposed tree."""
from collections.abc import Callable
from pathlib import Path
import subprocess
import os


CUSTOM = "c62c597c062ca7b953cc317d469560c3f667b774"
MAIN = "c3f4b554beed7679a46a202ab5ad573e5c8fdc35"
CUSTOM_TREE = "d07cd74f7267d0806e21a54a1e86a82344c17539"
MAIN_TREE = "89792d7107f8fc24fb57897e7750e4c9be2034be"
CONTROLS = {
    "merge.sh", "scripts/merge_guard.py", "scripts/merge_review.sh", "scripts/merge_host.py",
    "scripts/test-merge.sh", "scripts/test-merge-pinned.py", "scripts/test-merge-host.py",
    "scripts/test-merge-recovery.py", "scripts/scanner_support.py", "docs/merge-review.md",
    "docs/host-security-review.md",
}
JEPA = "docker-compose.jepa.yml"
ORB = "docker-compose.orbstack.yml"
DENIED = (JEPA, ORB)
TEMPLATE = ".github/pull_request_template.md"
RELEASE = ".github/workflows/release.yml"
HOLDS = {"install.sh", "update.sh", "start.sh", "scripts/check-host-mounts.py", "scripts/compose_policy.py",
         "scripts/test-publication-hold.py", "scripts/test-host-safety.sh", "scripts/test-host-mounts.py"}
IMMUTABLE = HOLDS | CONTROLS | {"scripts/merge_checkpoint.py", "scripts/merge_conflicts.py",
                               "scripts/merge_fixtures.py"}


def fixed_control(path: bytes) -> bool:
    """Keep release, deployment and enforcement changes outside routine review."""
    name = path.decode(errors="surrogateescape").lower()
    return (name in IMMUTABLE or name.startswith((".github/workflows/", "deploy/", "hardening/",
                                                 "internal/hostguard/", "scripts/merge_", "scripts/test-merge",
                                                 "docker-compose", "compose.", "cmd/artex-review/")))


def entries(read: Callable, revision: str) -> dict[bytes, bytes]:
    """Keep the raw Git names, object kinds and modes, including move sources."""
    result = {}
    for row in read("ls-tree", "-rz", revision).split(b"\0")[:-1]:
        meta, name = row.split(b"\t", 1)
        result[name] = meta
    return result


def trusted_custom(read: Callable, base: str, *, note: bool = False) -> bool:
    """Permit a trusted worker-only descendant of the reviewed custom history."""
    if base != CUSTOM:
        try:
            common = read("merge-base", CUSTOM, base).strip().decode()
        except subprocess.CalledProcessError:
            return False
        if common != CUSTOM:
            return False
        changed = read("diff", "--no-renames", "--name-only", "-z", CUSTOM, base).split(b"\0")[:-1]
        if note and TEMPLATE.encode() in changed:
            changed.remove(TEMPLATE.encode())
        if not {path.decode(errors="surrogateescape") for path in changed} <= CONTROLS:
            return False
        for raw in changed:
            worker = Path(__file__).resolve().parents[1] / raw.decode()
            if (worker.is_symlink() or not worker.is_file()
                    or not read("ls-tree", base, "--", raw.decode()).startswith(
                        b"100755 blob " if worker.stat().st_mode & 0o111 else b"100644 blob ")
                    or read("hash-object", "--no-filters", "--", str(worker)).strip()
                    != read("rev-parse", base + ":" + raw.decode()).strip()):
                return False
    if read("rev-parse", CUSTOM + "^{tree}").strip().decode() != CUSTOM_TREE:
        return False
    return True


def pinned(read: Callable, base: str, tip: str) -> bool:
    """Require both reviewed histories and the complete incoming tree."""
    return (tip == MAIN and read("rev-parse", MAIN + "^{tree}").strip().decode() == MAIN_TREE
            and trusted_custom(read, base))


def reviewed_note(read: Callable, base: str, tip: str, head: str, changed: list[bytes]) -> bool:
    """Only normalize CRLF to LF in the exact trusted PR form with all consumers held."""
    if (changed != [TEMPLATE.encode()] or not trusted_custom(read, base, note=True)
            or read("show", "-s", "--format=%P", head).split() != [base.encode(), tip.encode()]):
        return False
    # Only this one ordinary blob can differ in either input or the result.
    # A different CI definition, consumer, approval file or build dep invalidates it.
    if (read("show", "-s", "--format=%P", tip).split() != [base.encode()]
            or read("rev-parse", head + "^{tree}") != read("rev-parse", tip + "^{tree}")
            or read("diff", "--no-renames", "--name-only", "-z", base, head) != TEMPLATE.encode() + b"\0"):
        return False
    for ref in (base, tip, head):
        if not read("ls-tree", ref, "--", TEMPLATE).startswith(b"100644 blob "):
            return False
    original = read("cat-file", "blob", CUSTOM + ":" + TEMPLATE)
    current = read("cat-file", "blob", base + ":" + TEMPLATE)
    # Preserve every non-EOL byte, including Markdown hard breaks and all limits.
    return (current != original and current.replace(b"\r\n", b"\n") == original
            and read("cat-file", "blob", head + ":" + TEMPLATE) == original)


def preserve_release(read: Callable, base: str, tip: str, record: Callable) -> None:
    """Only replace exact upstream publication with the pinned denial-only job."""
    if not pinned(read, base, tip):
        return
    before = read("write-tree").decode().strip()
    held, incoming, candidate = (entries(read, ref) for ref in (base, tip, before))
    raw = RELEASE.encode()
    if (not held[raw].startswith(b"100644 blob ") or not incoming[raw].startswith(b"100644 blob ")
            or candidate.get(raw) != incoming[raw] or held[raw] == incoming[raw]):
        return
    path = Path("candidate", RELEASE)
    if (path.resolve() != path.absolute() or not path.is_file() or path.stat().st_nlink != 1
            or os.access(path, os.X_OK)
            or read("hash-object", "--no-filters", "--", RELEASE).strip()
            != read("rev-parse", tip + ":" + RELEASE).strip()):
        raise ValueError("Unverified staged publication input")
    read("--literal-pathspecs", "restore", "--source=" + base, "--staged", "--worktree", "--", RELEASE)
    after = read("write-tree").decode().strip()
    candidate[raw] = held[raw]
    if entries(read, after) != candidate:
        raise ValueError("Unexpected release hold result")
    record("release-preserved", base=base, tip=tip, before=before, after=after)


def held_inputs(read: Callable, base: str, tip: str, tree: str, policy: dict) -> bool:
    """Bind preservation to upstream, held inputs and trusted ancestry."""
    if not pinned(read, base, tip):
        return False
    local, incoming, candidate = (entries(read, ref) for ref in (base, tip, tree))
    dependencies = CONTROLS | set(policy["FILES"]) | {RELEASE, "start.sh", "scripts/check-host-mounts.py",
                                                      "scripts/compose_policy.py"}
    for path in dependencies:
        raw = path.encode()
        if candidate.get(raw) != local.get(raw):
            return False
    for name in DENIED:
        raw = name.encode()
        if (raw in local or not incoming.get(raw, b"").startswith(b"100644 blob ")
                or candidate.get(raw) != incoming[raw]):
            return False
    # Track all surviving mentions including build inputs and documentation.
    # The pinned Dockerfile and example contain comments only about the overlay.
    if candidate.get(b"Dockerfile.jepa") != incoming.get(b"Dockerfile.jepa"):
        return False
    mentions = read("grep", "-l", "-z", "-i", "-F", "-e", JEPA, "-e", ORB,
                    "--no-textconv", tree, "--").split(b"\0")[:-1]
    notes = {".env.example", "Dockerfile.jepa", "CHANGELOG.md", "README.id.md", "README.md",
             "docs/jepa.md", "jepa_service/README.md"}
    for row in mentions:
        name = row.partition(b":")[2].decode(errors="surrogateescape")
        if name in DENIED or name in CONTROLS:
            continue
        if name not in notes or not candidate[name.encode()].startswith(b"100644 blob "):
            return False
        if candidate[name.encode()] != incoming.get(name.encode()):
            # Merge conflicts can change prose. Only original upstream lines
            # may still refer to the omitted overlay.
            def references(revision: str) -> list[bytes]:
                return read("grep", "-h", "-i", "-F", "-e", JEPA, "-e", ORB, "--no-textconv",
                            revision, "--", name).splitlines()
            if references(tree) != references(tip):
                return False
    return True


def assess_denied(read: Callable, render: Callable, policy: dict, record: Callable,
                  base: str, tip: str, preflight: Callable) -> None:
    """Diagnose the exact incompatible additions before excluding either one."""
    if tip != MAIN:
        return
    tree = read("write-tree").decode().strip()
    if not held_inputs(read, base, tip, tree, policy):
        return
    for name in (*policy["FILES"], *DENIED):
        path = Path("candidate", name)
        if (not path.is_file() or path.resolve() != path.absolute() or path.stat().st_nlink != 1
                or path.stat().st_mode & 0o111
                or read("hash-object", "--no-filters", "--", name).strip()
                != read("rev-parse", tree + ":" + name).strip()):
            raise ValueError("Changed Compose input")
    preflight()
    combinations = ((policy["BASE"], JEPA), ("docker-compose.ghcr.yml", JEPA),
                    (policy["BASE"], "docker-compose.desktop.yml", ORB))
    for files in combinations:
        model = render(files, diagnostic=True)
        expected = {"jepa", "jepa-train", "jepa-fetch"} if files[-1] == JEPA else {"artex-data-init"}
        if set(model["services"]) - policy["SERVICES"] != expected:
            raise ValueError("Unexpected diagnostic inventory")
        issues = sorted({rule for rule, _ in policy["violations"](model)})
        if "CP-009" not in issues or not set(issues) <= set(policy["RULES"]):
            raise ValueError("Missing denied service evidence")
        record("held-overlay", inputs=files, rules=issues)
    # One Git operation, only in the disposable clone. Never modify the pins.
    if read("write-tree").decode().strip() != tree:
        raise ValueError("Staged inputs changed during assessment")
    read("--literal-pathspecs", "restore", "--source=" + base, "--staged", "--worktree", "--", *DENIED)
    result = read("write-tree").decode().strip()
    expected = entries(read, tree)
    for name in DENIED:
        del expected[name.encode()]
    if entries(read, result) != expected:
        raise ValueError("Unexpected preservation result")
    record("held-preserved", base=base, tip=tip, before=tree, after=result, excluded=list(DENIED))
