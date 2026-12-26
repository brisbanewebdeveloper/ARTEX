"""Trusted preservation decisions. Never load approvals from the proposed tree."""
from collections.abc import Callable
from pathlib import Path
import hashlib
import json
import os
import runpy
import subprocess


CUSTOM = "c62c597c062ca7b953cc317d469560c3f667b774"
MAIN = "c3f4b554beed7679a46a202ab5ad573e5c8fdc35"
CUSTOM_TREE = "d07cd74f7267d0806e21a54a1e86a82344c17539"
MAIN_TREE = "89792d7107f8fc24fb57897e7750e4c9be2034be"
CONTROLS = {
    "scripts/test-merge-dependencies.py",
    "scripts/test-scanner-support.py",
    "merge.sh", "scripts/merge_guard.py", "scripts/merge_review.sh", "scripts/merge_host.py",
    "scripts/test-merge.sh", "scripts/test-merge-pinned.py", "scripts/test-merge-host.py",
    "scripts/test-merge-recovery.py", "scripts/scanner_support.py", "docs/merge-review.md",
    "docs/host-security-review.md", "scripts/merge_checkpoint.py", "scripts/merge_conflicts.py",
}
# Only these three regular blobs may vary together from the reviewed custom
# parent. This is input provenance, never approval of a proposed merge tree.
LOCK_UPDATE = {
    "sandbox/rea/package-lock.json": "89904a5dfcd22eaf0bacff735a7c3ca829b35bb0",
    "sandbox/rea/package.json": "549badbef9b626b34c7c2477eab18f3715ca6e89",
    "web/package-lock.json": "b86b25f3df5190abea2427b41e4cda43835f9de8",
}
OLD_LOCKS = {
    "sandbox/rea/package-lock.json": "4397d461158a8bd80edf9ccb014ebce84ed76f76",
    "web/package-lock.json": "1775aee3d8924286529b5c79d18f126611f7d737",
}
LOCK_PACKAGES = {
    ("parse5", "8.0.1"): ("sandbox/rea/package-lock.json", "rea-lock"),
    ("plist", "5.0.0"): ("sandbox/rea/package-lock.json", "rea-lock"),
    ("es-toolkit", "1.49.0"): ("web/package-lock.json", "web-lock"),
}
REVIEWED_NPM = {
    "entities": ("9.0.0", "oJFNDJg3kTPwAD1cNn2+WmUq4wFoo09npc3Ydf1D7ED4smRiWrsKnaLxykrTWgyGEcusc87P5dxlAleol9kpkg=="),
    "parse5": ("8.1.1", "EcR/6WDcU7b2N3vQSxKALCk9lXGtUMQxXio008OEMBE0kavu/7JLfBEeFPzi43nMqVDSbEn3QCK+BMCc9zO//w=="),
    "plist": ("5.0.1", "glEmKqNrWpLJAf7VSUxAUTCQ1eh3R4lm6uOYyiSx/eLSlzh+X/Zw59cJCB5IXVTb7AAr3QKNHo1RF+ZK58MdtA=="),
    "es-toolkit": ("1.53.1", "VhMc6IXmexu8iYFfL2aaAww6IvJTdHlqBLruLoEUs33YD4IcP5DdZcLOybMsMmmLsiy1c8PsiLsrM0DdIuuRUA=="),
}


def lock_replacement(name: str, original: bytes) -> bytes:
    """Apply only reviewed data transforms, even on the original vulnerable checkout."""
    if name not in LOCK_UPDATE:
        raise ValueError("Unreviewed dependency input")
    if name == "sandbox/rea/package.json":
        needle = b'    "semver": "7.8.6",'
        data = original.replace(needle, b'    "parse5": "8.1.1",\n    "plist": "5.0.1",\n' + needle, 1)
    else:
        graph = json.loads(original)
        names = ("es-toolkit",) if name.startswith("web/") else ("parse5", "plist", "entities")
        for package in names:
            version, integrity = REVIEWED_NPM[package]
            locked = graph["packages"]["node_modules/" + package]
            locked.update(version=version, integrity="sha512-" + integrity,
                          resolved=f"https://registry.npmjs.org/{package}/-/{package}-{version}.tgz")
            if package == "parse5":
                locked["dependencies"]["entities"] = "^9.0.0"
        data = (json.dumps(graph, indent=2, ensure_ascii=False) + "\n").encode()
    if hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() != LOCK_UPDATE[name]:
        raise ValueError("Dependency correction failed the independent blob check")
    return data


def exact_lock_update(read: Callable, base: str, changed: list[bytes]) -> bool:
    """Reject partial, executable, substituted or nested dependency changes."""
    if not set(LOCK_UPDATE).intersection(map(os.fsdecode, changed)):
        return False
    return all(read("ls-tree", base, "--", name) == f"100644 blob {oid}\t{name}\n".encode()
               for name, oid in LOCK_UPDATE.items())


JEPA = "docker-compose.jepa.yml"
ORB = "docker-compose.orbstack.yml"
DENIED = (JEPA, ORB)
TEMPLATE = ".github/pull_request_template.md"
RELEASE = ".github/workflows/release.yml"
HOLDS = {"install.sh", "update.sh", "start.sh", "scripts/check-host-mounts.py", "scripts/compose_policy.py",
         "scripts/test-publication-hold.py", "scripts/test-host-safety.sh", "scripts/test-host-mounts.py"}
IMMUTABLE = HOLDS | CONTROLS | {"scripts/merge_fixtures.py"}
# Exact auto-merge or reviewed conflict results in addition to either pinned
# parent. Resolver output outside these files cannot authorize a substitution.
REVIEWED_MERGES = {
    ".github/workflows/ci.yml": b"100644 blob f939c7e22234d3f891432aa3e3c9c29fc59f2f2f",
    "deploy/helm/artex/templates/_helpers.tpl": b"100644 blob b46208990ef8e6fb0ba5d1591e8466731c797bd5",
    "deploy/helm/artex/templates/admission.yaml": b"100644 blob e172d02d6ec8938f332d3f7e9d1f238df99e0aee",
    "deploy/helm/artex/templates/networkpolicy.yaml": b"100644 blob c25a9dfdc63f540683e1e8398e69e33037abdb52",
    "deploy/helm/artex/templates/panel.yaml": b"100644 blob 6209a6548f3b3a401517ec38866295f9f21677f4",
    "deploy/helm/artex/templates/runner.yaml": b"100644 blob 5c2141615299d7f9e1e0989a73f4f317dfad52f8",
    "deploy/helm/artex/values.schema.json": b"100644 blob 53213e4008a3be5846e76a82f0e6444a58f433d9",
    "deploy/helm/artex/values.yaml": b"100644 blob ee3a4f411cdff5cc0e7905ed1736b6440f598df3",
    "install.sh": b"100755 blob afabd9aeba4d684facdf3d92d00a882c7a0515fa",
    "sandbox/kube_chart_test.go": b"100644 blob d7df3fb3f04f3049d5515b7adc351b133249a6af",
    "scripts/test-docker-sock.sh": b"100755 blob 288627f53ba6544d6023639427abd1195dd8ce5e",
    "update.sh": b"100755 blob 1a9593aa7f3a25631ec0ecec1edfa119d0ab4041",
}
CHART_TESTS = {"sandbox/kube_chart_test.go", "sandbox/never_chart_test.go"}
CI_INPUTS = {"scripts/test-runner-token.sh", "scripts/verify.sh", "scripts/check-migration-overlap.sh"}
INSTALLERS = {"install.sh", "update.sh"}
SOCKET_TEST = "scripts/test-docker-sock.sh"
HOST_SCRIPTS = INSTALLERS | {SOCKET_TEST}
WORKFLOWS = {".github/workflows/ci.yml", ".github/workflows/bot.yml"}
RUNNER_TEST = "sandbox/sandbox_test.go"
RUNNER_WORKER = Path(__file__).resolve().with_name("merge_conflicts.py")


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
    """Bind worker updates and check independent changes against each proof."""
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
        # Only non-consumer notes and a separately reviewed runner test correction
        # are independent of these holds. The editorial proof keeps every consumer.
        if not note:
            if exact_lock_update(read, base, changed):
                changed = [p for p in changed if os.fsdecode(p) not in LOCK_UPDATE]
            for script in INSTALLERS:
                if script.encode() in changed:
                    if read("ls-tree", base, "--", script).split(b"\t")[0] != token_port(read, script)[0]:
                        return False
                    changed.remove(script.encode())
            changed = [p for p in changed if p != RUNNER_TEST.encode() and
                       not (p.startswith(b"docs/") and p.count(b"/") == 1 and p.endswith(b".md")
                            and p.decode(errors="surrogateescape") not in CONTROLS)]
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


# The scanner location is necessary but insufficient. Each inverse has one
# reviewed byte sequence, including every build instruction and deployment hold.
DEFENSES = {
    ("compose", "CP-007", "docker-compose.bench.yml#artex-bench"):
        ("docker-compose.bench.yml", b"    read_only: true\n", b"    read_only: false\n", "readonly-root"),
    ("trivy", "DS-0002", "Dockerfile.runner"):
        ("Dockerfile.runner", b"USER 10003:10003\n", b"USER root\n", "runner-identity"),
}
LOCK_ACTIONS = {("osv", "exact-lock-rollback", lock): label for lock, label in LOCK_PACKAGES.values()}


def defensive_delta(read: Callable, base: str, tip: str, head: str, rule: tuple[str, str, str]) -> tuple | None:
    """Prove the complete before and after images, including modes, before modifying scratch."""
    if (rule not in DEFENSES and rule not in LOCK_ACTIONS) or not pinned(read, base, tip):
        return None
    if rule in LOCK_ACTIONS:
        # A complete pinned rollback is the only dependency correction. Require
        # both manifests to retain the exact graph consumers and overrides.
        name = rule[2]
        if not exact_lock_update(read, base, [name.encode()]):
            return None
        for manifest in ("web/package.json", "sandbox/rea/package.json"):
            if read("ls-tree", base, "--", manifest) != read("ls-tree", head, "--", manifest):
                return None
        damaged = read("ls-tree", head, "--", name)
        if damaged != f"100644 blob {OLD_LOCKS[name]}\t{name}\n".encode():
            return None
        path = Path("candidate", name)
        if (path.resolve() != path.absolute() or not path.is_file() or path.stat().st_nlink != 1
                or path.stat().st_mode & 0o111 or path.read_bytes() != read("cat-file", "blob", head + ":" + name)):
            return None
        return name, LOCK_ACTIONS[rule], read("cat-file", "blob", base + ":" + name)
    name, safe, unsafe, action = DEFENSES[rule]
    trusted = read("ls-tree", CUSTOM, "--", name)
    if (not trusted.startswith(b"100644 blob ") or read("ls-tree", base, "--", name) != trusted
            or not read("ls-tree", head, "--", name).startswith(b"100644 blob ")):
        return None
    original = read("cat-file", "blob", CUSTOM + ":" + name)
    if original.count(safe) != 1 or b"\n" + safe not in original:
        return None
    damaged = original.replace(safe, unsafe)
    path = Path("candidate", name)
    if (path.resolve() != path.absolute() or not path.is_file() or path.stat().st_nlink != 1
            or path.stat().st_mode & 0o111 or path.read_bytes() != damaged
            or read("cat-file", "blob", head + ":" + name) != damaged):
        return None
    return name, action, original


def dependencies(name: str) -> tuple[str, list[str]]:
    """Couple consumers to their evidence. Unknown paths still require inspection."""
    if name in INSTALLERS or name == "scripts/test-runner-token.sh":
        return "token-fixtures", ["install.sh", "update.sh", "scripts/verify.sh", ".github/workflows/ci.yml"]
    if name.startswith(("Dockerfile", ".docker", "sandbox/dockerfile_", "build.sh", "scripts/test-build")):
        return "build-and-runtime", ["build.sh", "Dockerfile.runner", "docker-compose.yml", "scripts/check-host-mounts.py"]
    if name.startswith("go."):
        return "go-checksums", ["go.mod", "go.sum", "Dockerfile"]
    if name.startswith("web/"):
        return "web-lock", ["web/package.json", "web/package-lock.json", "Dockerfile"]
    if name.startswith("jepa_service/"):
        return "service-lock", ["jepa_service/pyproject.toml", "jepa_service/uv.lock",
                                "jepa_service/requirements.lock", "Dockerfile.jepa"]
    if name.startswith(".github/") or "bot-mention" in name:
        return "untrusted-mentions", [".github/scripts/bot.sh", ".github/workflows/bot.yml"]
    if name.startswith(("db/", "server/", "scripts/rotate-", "scripts/test-rotate-")):
        return "credential-lifecycle", ["db/secrets.go", "db/task_credentials.go", "scripts/rotate-secrets.sh",
                                        "server/llm_credential_route.go"]
    if name.startswith("cmd/"):
        return "host-entrypoints", ["start.sh", "internal/hostguard/check.go", RUNNER_TEST]
    if name == "scripts/check-migration-overlap.sh":
        return "migration-overlap", [".github/workflows/ci.yml", "cmd/artex-migration-overlap/main.go"]
    if name == ".env.example":
        return "credential-defaults", ["install.sh", "update.sh", "docker-compose.yml"]
    if name.startswith(("scripts/benchmark/", "scripts/submission_review/", "scripts/posture_check")):
        return "external-inputs", ["scripts/verify.sh", "docker-compose.bench.yml", ".github/workflows/ci.yml"]
    if name.startswith(("scripts/extract-", "scripts/test-extract-")):
        return "changelog-consumers", [RELEASE, "scripts/verify.sh"]
    return "verification-coverage", [".github/workflows/ci.yml", "scripts/verify.sh", "scripts/test-verify.sh"]


def consumer_evidence(read: Callable, name: str, inputs: list[dict], tip: str, head: str,
                      fingerprint: Callable) -> dict:
    """Compare parent and consumer identity and flag disconnected checks."""
    group, consumers = dependencies(name)
    evidence = []
    for other in consumers:
        raw = other.encode()
        if other == name:
            continue
        old, upstream, current = [side.get(raw) for side in inputs]
        relation = ("missing" if current is None else
                    "mode-drift" if old and old.split()[0] != current.split()[0] else
                    "unchanged" if old == current == upstream else
                    "held-custom" if current == old else "incoming" if current == upstream else "combined")
        item = dict(location=fingerprint(other), relation=relation)
        if (upstream and current and upstream.startswith(b"100") and current.startswith(b"100")):
            # Check direct consumers, without treating comments as proof of execution.
            shell_consumer = name.endswith(".sh") and other in ("scripts/verify.sh", ".github/workflows/ci.yml", RELEASE)
            build_consumer = group in ("web-lock", "service-lock", "go-checksums") and other.startswith("Dockerfile")
            if shell_consumer or build_consumer:
                mentions = [name.encode() in read("cat-file", "blob", rev + ":" + other) for rev in (tip, head)]
                item["reference"] = "retained" if all(mentions) else "lost" if mentions[0] else "unproven"
            if other == "jepa_service/requirements.lock":
                exports = [b"uv export" in read("cat-file", "blob", rev + ":Dockerfile.jepa")
                           for rev in (tip, head) if inputs[1 if rev == tip else 2].get(b"Dockerfile.jepa", b"").startswith(b"100")]
                item["export"] = "recipe-mentioned" if exports == [True, True] else "verify-frozen-export"
        evidence.append(item)
    return dict(group=group, consumers=evidence)


def review_reason(name: str) -> str:
    """Name the outstanding evidence without disclosing proposed content."""
    if name in INSTALLERS:
        return "compare-exact-token-helper-port-and-unchanged-vm-hold"
    if name == "scripts/check-migration-overlap.sh":
        return "reinstate-migration-check-without-privileged-workflow"
    if name in ("scripts/test-runner-token.sh", "scripts/verify.sh"):
        return "reconcile-token-regressions-with-held-installers"
    if name.startswith(("db/", "server/", "scripts/rotate-", "scripts/test-rotate-")):
        return "credential-scope-rotation-and-redaction"
    if name.startswith("sandbox/dockerfile_"):
        return "check-build-architecture-copy-coverage-and-pins"
    if name.startswith("cmd/"):
        return "runner-api-and-host-isolation"
    if name.startswith(("Dockerfile", ".docker", "build.sh", "scripts/test-build")):
        return "build-context-image-pins-and-packaging"
    if name.startswith(("go.", "web/", "jepa_service/")):
        return "dependency-lock-provenance-and-install-hooks"
    if name.startswith(".github/"):
        return "review-checklist-or-bot-permissions"
    if name.startswith(".env"):
        return "inspect-default-credential-expansion-and-egress"
    if name.startswith(("scripts/benchmark/", "scripts/submission_review/")):
        return "inspect-network-targets-and-untrusted-responses"
    if name.startswith(("scripts/posture_check", "scripts/extract-", "scripts/test-extract-")):
        return "review-refusal-detection-and-release-text-boundaries"
    if name.startswith("scripts/test-"):
        return "verify-test-harness-and-extracted-code"
    if name.startswith("scripts/"):
        return "inspect-execution-inputs-and-test-consumers"
    return "unverified-host-input"


def token_port(read: Callable, name: str) -> tuple[bytes, bytes]:
    """Derive only the offline helper delta from the two trusted parent blobs."""
    original, upstream = (read("cat-file", "blob", ref + ":" + name) for ref in (CUSTOM, MAIN))
    marker = b"ensure_runner_token(){\n"

    def body(script: bytes) -> bytes:
        if script.count(marker) != 1:
            raise ValueError("Ambiguous token helper")
        start = script.index(marker)
        return script[start:script.index(b"\n}\n", start) + 3]

    old, new = body(original), body(upstream)
    prefix = marker + b"  [ -f .env ] || return 0\n"
    hold = b'python3 -I internal/hostguard/check-vm.py || die "Dedicated VM required"\nexit 1\n'
    if (not original.endswith(hold) or not old.startswith(prefix) or not new.startswith(prefix)
            or not new.endswith(old[len(prefix):]) or original.index(old) >= original.index(b'echo "====')):
        raise ValueError("Unexpected held entry point")
    result = original.replace(old, new, 1)
    oid = subprocess.check_output(["git", "hash-object", "--stdin"], input=result).strip()
    return b"100755 blob " + oid, result


def reviewed_runner(read: Callable, base: str, tip: str, staged: bytes | None) -> bool:
    """Require the reviewed custom insertion and its exact merged result, including mode."""
    if not staged or not staged.startswith(b"100644 blob "):
        return False
    resolver = runpy.run_path(str(RUNNER_WORKER))
    try:
        proof, proposal = resolver["runner_proof"](read, base, tip)
    except resolver["ConflictStop"]:
        return False
    return proof["corrected"] and read("cat-file", "blob", staged.split()[2].decode()) == proposal


def preserve_controls(read: Callable, base: str, tip: str, protected: Callable, record: Callable) -> None:
    """Rebuild only the reviewed chart, CI and blocked host group in scratch."""
    if not pinned(read, base, tip):
        return
    before = read("write-tree").decode().strip()
    local, incoming, staged = (entries(read, ref) for ref in (base, tip, before))
    paths = protected(base, before)
    fixed = {os.fsdecode(p) for p in paths if fixed_control(p)}
    chart = {os.fsdecode(p) for p in paths if p.startswith(b"deploy/helm/")}
    runner = RUNNER_TEST.encode()
    if (local.get(runner) != read("ls-tree", CUSTOM, "--", RUNNER_TEST).split(b"\t")[0]
            and not reviewed_runner(read, base, tip, staged.get(runner))):
        record("control-drift", base=base, tip=tip, tree=before)
        return
    if (not fixed.issubset(chart | WORKFLOWS | INSTALLERS)
            or any(staged.get(p.encode()) != local.get(p.encode()) for p in IMMUTABLE - INSTALLERS)
            or any(staged.get(p.encode()) != incoming.get(p.encode()) for p in CI_INPUTS)):
        return
    scope = {os.fsdecode(p) for p in local.keys() | incoming.keys() | staged.keys()
             if p.startswith((b"deploy/helm/", b".github/workflows/"))}
    scope |= HOST_SCRIPTS | CHART_TESTS
    ports = {name: token_port(read, name) for name in sorted(INSTALLERS)}
    expected = staged.copy()
    decisions = []
    for name in sorted(scope):
        raw = name.encode()
        old, proposed, current = local.get(raw), incoming.get(raw), staged.get(raw)
        if name == RELEASE:
            continue  # Independently verified above.
        target = ports[name][0] if name in ports else old
        if current == target or old == proposed == current:
            continue
        # Require a reviewed transition. Missing new files are already held.
        if (old == proposed or current is None or current not in (old, proposed, REVIEWED_MERGES.get(name))
                or not current.startswith((b"100644 blob ", b"100755 blob "))):
            record("control-drift", base=base, tip=tip, tree=before)
            return
        path = Path("candidate", name)
        if (not path.is_file() or path.resolve() != path.absolute() or path.stat().st_nlink != 1
                or bool(path.stat().st_mode & 0o111) != current.startswith(b"100755 ")
                or read("hash-object", "--no-filters", "--", name).strip() != current.split()[2]):
            raise ValueError("Unverified held control input")
        if target is None:
            del expected[raw]
        else:
            expected[raw] = target
        reason = ("held-chart-and-render-tests" if name.startswith("deploy/helm/") or name in CHART_TESTS else
                  "held-ci-permissions" if name in WORKFLOWS else "blocked-host-entrypoints")
        action = "MERGE_SAFE" if name in ports else "KEEP_CUSTOM" if old else "HOLD_FEATURE"
        decisions.append(dict(location=hashlib.sha256(raw).hexdigest()[:20], action=action, reason=reason,
                              custom=old.decode() if old else None, incoming=proposed.decode() if proposed else None,
                              staged=current.decode(), result=target.decode() if target else None))
    targets = sorted(os.fsdecode(p) for p in staged if staged[p] != expected.get(p))
    if not targets:
        return
    # One disposable checkout only. A failed or interrupted rewrite is never saved.
    read("--literal-pathspecs", "restore", "--source=" + base, "--staged", "--worktree", "--", *targets)
    for name in INSTALLERS.intersection(targets):
        Path("candidate", name).write_bytes(ports[name][1])
        read("--literal-pathspecs", "add", "--", name)
    after = read("write-tree").decode().strip()
    if entries(read, after) != expected or read("diff", "--name-only", "-z", "--", *targets):
        raise ValueError("Unexpected held control result")
    record("controls-preserved", base=base, tip=tip, before=before, after=after, decisions=decisions,
           counts={label: sum(d["action"] == label for d in decisions)
                   for label in ("KEEP_CUSTOM", "MERGE_SAFE", "HOLD_FEATURE")},
           obligations=["reconcile-admission-denials-and-chart-tests", "review-migration-overlap-and-action-pins",
                        "retain-socket-denial-and-token-regression-coverage"])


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
