"""Trusted side of merge.sh. Never import or execute modules from the candidate."""
import ast
from collections import Counter
from collections.abc import Callable
import contextlib
import errno
import fcntl
import zipfile
import hashlib
from io import StringIO
import json
import os
import re
from pathlib import Path
import runpy
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time


SUPPORT = runpy.run_path(str(Path(__file__).resolve().with_name("scanner_support.py")))
SetupError = SUPPORT["SetupError"]
POLICY = runpy.run_path(str(Path(__file__).resolve().with_name("compose_policy.py")))
MOUNTS = runpy.run_path(str(Path(__file__).resolve().with_name("check-host-mounts.py")))
HOST = runpy.run_path(str(Path(__file__).resolve().with_name("merge_host.py")))


def record(event, **fields):
    with open(os.environ["MERGE_LOG"], "a", encoding="utf-8") as stream:
        print(json.dumps(dict(time=int(time.time()), event=event, **fields)), file=stream)


def supervise(args):
    """Serialize worker runs for this checkout, including resume and abort."""
    git_dir = subprocess.check_output(["git", "rev-parse", "--absolute-git-dir"], text=True).strip()
    lock = os.open(git_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Another merge review is active in this checkout.")
        if args == ["--status"]:
            return paused_preview(Path(git_dir) / "artex-merge.pause", report=False)
        if args[:1] == ["--diagnose-dependency"]:
            if len(args) != 1:
                sys.exit("Use --diagnose-dependency alone.")
            helper = runpy.run_path(str(Path(__file__).with_name("merge_checkpoint.py")))
            try:
                helper["load"](Path(git_dir) / "artex-merge.pause", "diagnose", *REASONS)
            except (ValueError, TypeError, KeyError, RecursionError, OSError, subprocess.SubprocessError):
                sys.exit("No verified scoped dependency refusal. Check ./merge.sh --status and pinned Git objects.")
            return 0
        return run_worker(args, git_dir)
    finally:
        os.close(lock)


def retry_prefix(operation: str, inputs: bytes) -> Path:
    """Bind the budget to trusted code, operation and immutable request inputs."""
    digest = hashlib.sha256(Path(__file__).read_bytes())
    digest.update(operation.encode("ascii") + b"\0" + inputs)
    return Path(os.environ["MERGE_CHECKPOINT"]).parent / "merge-recovery" / digest.hexdigest()


def reserve_attempt(operation: str, inputs: bytes, maximum: int = 3) -> int:
    """Charge before dispatch. An interrupted operation consumes its slot."""
    prefix = retry_prefix(operation, inputs)
    directory = prefix.parent
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Invalid retry directory")
    stamp = prefix.name
    for attempt in range(maximum):
        path = directory / f"{stamp}.{attempt}"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as stream:
            stream.write(stamp.encode())
            stream.flush()
            os.fsync(stream.fileno())
        parent = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        return attempt
    return maximum


def finish_attempt(operation: str, inputs: bytes) -> None:
    """Reset only after verified transport completion. Never restore a prior reply."""
    prefix = retry_prefix(operation, inputs)
    for attempt in range(3):
        prefix.with_suffix(f".{attempt}").unlink(missing_ok=True)


def sync_receipt(action: str, base: str) -> int:
    """Durably claim a fork mutation. A previous ambiguous request is never replayed."""
    marker = Path(os.environ["MERGE_CHECKPOINT"]).with_name("merge-upstream.pending")
    if not re.fullmatch("[0-9a-f]{40}", base):
        raise ValueError("Invalid custom pin")
    if action == "claim":
        try:
            fd = os.open(marker, os.O_EXCL | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            if (marker.is_symlink() or not marker.is_file() or marker.stat().st_nlink != 1
                    or marker.stat().st_mode & 0o077 or marker.stat().st_uid != os.getuid()
                    or marker.stat().st_size != 40 or marker.read_bytes() != base.encode()):
                raise ValueError("Unverified sync receipt")
            print("pending")
            return 0
        with os.fdopen(fd, "wb") as stream:
            stream.write(base.encode())
            stream.flush()
            os.fsync(stream.fileno())
        print("claimed")
    elif action == "verified":
        if marker.is_symlink() or marker.read_bytes() != base.encode():
            raise ValueError("Sync receipt changed")
        marker.unlink()
    else:
        raise ValueError("Invalid receipt operation")
    directory = os.open(marker.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return 0


def read_git_pin(kind: str) -> int:
    """Only local immutable-object reads qualify for transport recovery."""
    refs = {"base": "HEAD", "main": "refs/heads/main", "fork": "refs/remotes/origin/main"}
    ref = refs[kind]
    scope = subprocess.check_output(["git", "symbolic-ref", "-q", "HEAD"], timeout=3)
    operation = "git-read-" + kind
    while True:
        attempt = reserve_attempt(operation, scope)
        if attempt == 3:
            # A fresh process can demonstrate availability independently after
            # exhaustion. Never accept the health check as the requested pin.
            probe = "refs/heads/custom" if ref == "HEAD" else ref
            oid = subprocess.check_output(["git", "show-ref", "--verify", "--hash", probe],
                                          timeout=3, stderr=subprocess.DEVNULL,
                                          env=dict(os.environ, GIT_NO_LAZY_FETCH="1"))
            if not re.fullmatch(rb"[a-f0-9]{40}\n", oid):
                raise ValueError("Unverified read availability")
            finish_attempt(operation, scope)
            record("recovery-attempt", operation="git-availability", ref=kind)
            attempt = reserve_attempt(operation, scope)
        try:
            value = subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "--verify", ref],
                                            env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
                                            stderr=subprocess.DEVNULL, timeout=3 * (attempt + 1))
        except (OSError, subprocess.TimeoutExpired) as error:
            if isinstance(error, OSError) and error.errno not in (errno.EAGAIN, errno.ETXTBSY):
                finish_attempt(operation, scope)
                raise
            if attempt == 2:
                raise
            record("recovery-attempt", operation="git-read", ref=kind, attempt=attempt + 1,
                   cause=type(error).__name__, delay=2 ** attempt)
            time.sleep(2 ** attempt)
            continue
        except subprocess.CalledProcessError:
            finish_attempt(operation, scope)
            raise
        if not re.fullmatch(rb"[0-9a-f]{40}\n", value):
            raise ValueError("Invalid pin")
        finish_attempt(operation, scope)
        print(value.decode().strip())
        return 0


def request_review(output: Path, options: list[str]) -> int:
    """Repeat a failed read only on positive transport evidence with no reply."""
    prompt = sys.stdin.buffer.read()
    worker = runpy.run_path(str(Path(__file__).with_name("merge_conflicts.py")))
    probe = output.name == "ready"
    command = ["codex", "exec", "--ephemeral", "--ignore-user-config", "--skip-git-repo-check",
               "-c", 'model_reasoning_effort="xhigh"', "--sandbox", "read-only",
               *options, "--output-last-message", str(output), "-"]
    deadline = float(os.environ["MERGE_DEADLINE"]) if "MERGE_DEADLINE" in os.environ else time.monotonic() + 900
    operation = "probe" if probe else "review-request"
    # Bind each budget to the input commits even when the prompt is constant.
    scope = hashlib.sha256(prompt)
    standalone = False
    for event in Path(os.environ["MERGE_LOG"]).read_text().splitlines():
        item = json.loads(event)
        if item["event"] == "mode" and item.get("value") == "check-codex":
            standalone = True
        if item["event"] in ("base", "incoming", "stage"):
            scope.update(item["value"].encode("ascii"))
    if standalone and probe:
        # The health check conveys no review authority. A verified answer
        # supplies new availability evidence for exhausted transport budgets.
        scope.update(os.fsencode(os.environ["MERGE_LOG"]))
    elif operation in ("probe", "review-request"):
        recovery = Path(os.environ["MERGE_CHECKPOINT"]).with_name("merge-recovery")
        health = recovery / "ready"
        if health.exists():
            info = health.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                    or info.st_nlink != 1 or info.st_size != 32):
                raise ValueError("Invalid availability evidence")
            scope.update(health.read_bytes())
    if not probe:
        # A remediation proposal must not be replayed against changed evidence.
        for name in ("findings", "scanner.json"):
            if Path(name).is_file():
                scope.update(hashlib.sha256(Path(name).read_bytes()).digest())
    while True:
        attempt = reserve_attempt(operation, scope.digest())
        if attempt >= 3:
            record("failure", value="read-budget-exhausted")
            return 1
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return 124
        timeout = min(remaining, (60 if probe else 300) * (attempt + 1))
        with Path("codex.log").open("wb") as log:
            try:
                status = subprocess.run(command, input=prompt, stdout=log, stderr=subprocess.STDOUT,
                                        timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                status = 124
        # Exit zero with a truly empty channel is distinct from a malformed
        # answer. Any partial byte or ambiguous CLI output keeps the hold.
        partial = output.is_symlink() or (output.exists() and (not output.is_file() or output.stat().st_size > 0))
        if not status and partial:
            finish_attempt(operation, scope.digest())
            if (standalone and probe and output.is_file() and output.stat().st_size <= 256
                    and output.read_bytes().strip(b" \t\r\n") == b"READY"):
                health = retry_prefix(operation, scope.digest()).parent / "ready"
                with tempfile.NamedTemporaryFile(dir=health.parent, delete=False) as temporary:
                    temporary.write(os.urandom(32))
                    temporary.flush()
                    os.fsync(temporary.fileno())
                os.replace(temporary.name, health)
            return 0
        empty = status == 0
        reason = worker["service_failure"](prompt, status == 124, partial)
        if empty and not Path("codex.log").stat().st_size:
            reason = "resolver-empty"
        # A local per-read deadline and a process reporting an empty channel
        # both count as failed reads. The supervisor owns the run deadline.
        plan = recovery_plan([dict(event="stage", value="preflight" if probe else "review"),
                              dict(event="failure", value=reason)], 1 if status in (0, 124) else status)
        if (plan["operation"] != "repeat-read" or partial or attempt == 2
                or time.monotonic() + 2 ** attempt + 1 >= deadline):
            record("failure", value=reason)
            if plan["operation"] != "repeat-read" or partial:
                finish_attempt(operation, scope.digest())
            # Keep the existing probe and verdict-specific missing-output
            # diagnostics, even when the process claimed success.
            return status
        record("recovery-attempt", operation="probe" if probe else "review-request",
               cause=reason, delay=2 ** attempt, attempt=attempt + 1)
        time.sleep(2 ** attempt)


def recovery_plan(events: list[dict], code: int) -> dict:
    """Derive next steps from trusted events. A diagnosis cannot authorize a write."""
    stage = "setup"
    pending = ""
    reason = "unknown"
    pins = {}
    attempts = []
    termination = {}
    for item in events:
        kind = item["event"]
        value = item.get("value", "")
        if kind == "stage":
            stage, reason = value, "unknown"
        elif kind == "mode" and value in ("check-codex", "check-scanners", "inspect-host"):
            stage = value
        elif kind in ("stop", "implicit") and not termination:
            # Keep only source positions. Nested ERR traps can fire more than once.
            termination = dict(origin=kind)
            if re.fullmatch(r"[0-9]{1,6}", str(value)):
                termination["line"] = int(value)
        elif kind in ("base", "incoming", "approved", "applied", "pushed"):
            pins[kind] = value
            if kind in ("applied", "pushed"):
                pending = ""
        elif kind == "write":
            pending = value if value in ("fork-sync", "main-fetch", "publish") else "integration"
        elif kind == "verified":
            pending = ""
        elif kind == "failure":
            reason = value
        elif kind == "conflict-decision" and value not in ("patch-validated", "custom-preserved"):
            reason = item.get("reason", value)
        elif kind == "running":
            reason = item["tool"]
        elif kind == "scanners":
            reason = "scanner-findings" if item["outstanding"] else "unknown"
        elif kind == "preflight" and value in ("codex-auth", "github-auth", "scanner-cache"):
            reason = value
        elif kind == "check-failed" and reason in ("unknown", "scanner-cache"):
            reason = item["stage"]
        elif kind == "validation" and value not in ("json-normalized", "crlf-verified"):
            reason = value
        elif kind == "host-review-required":
            reason = "host-review"
        elif kind == "gitleaks" and item["result"] == "blocked":
            reason = "credential-review"
        elif kind == "codex" and item["effective"] == "BLOCK":
            reason = "review-hold"
        elif kind in ("scanner-retry", "recovery-attempt", "scanner-progress", "repair-result"):
            attempts.append(item)
    if not code:
        return dict(stage=stage, category="verified", progress=pins, attempts=attempts)
    termination["status"] = code
    if not termination.get("origin"):
        termination["origin"] = "supervisor" if code in (124, 130) else "worker"
    transient = reason in ("resolver-transient", "resolver-timeout", "resolver-empty")
    if code in (124, 130):
        reason = "deadline" if code == 124 else "interrupted"
    elif code < 0 or code >= 128:
        reason = "signal"
    elif reason == "unknown" and code in (2, 126, 127):
        reason = {2: "invalid-input", 126: "execution-denied", 127: "missing-command"}[code]
    elif reason == "unknown" and termination["origin"] == "stop":
        reason = "explicit-hold"
    steps = {
        "setup": "Inspect merge options, trusted worker files and checkout availability before proceeding.",
        "check-codex": "Inspect the CLI probe category and verify ./merge.sh --check-codex after correction.",
        "check-scanners": "Check scanner isolation, tool versions and cache validity on the managing host.",
        "inspect-host": "Inspect ./merge.sh --status and verify the bundle from an interactive terminal.",
        "checkout": "Inspect git status --short --branch and pending Git operations. Preserve unrelated work.",
        "recovery": "Inspect ./merge.sh --status and verify both pins and the private checkpoint.",
        "preflight": "Run ./merge.sh --check-scanners and ./merge.sh --check-codex on the trusted host.",
        "preview": "Verify both remote histories and fork ancestry before repeating the preview.",
        "sync": "Compare fork and local main history and worktree registrations before proceeding.",
        "incoming": "Inspect incoming findings and exact credential evidence before resuming.",
        "merge": "Inspect merge ancestry and unsupported entries in the pinned inputs.",
        "conflicts": "Inspect ./merge.sh --status and the refused or unresolved group before resuming.",
        "validation": "Review the pinned delta for markers, whitespace, syntax and credential findings.",
        "restore": "Verify saved parents and bundle integrity with ./merge.sh --status.",
        "review": "Inspect blockers.json and the saved candidate. Resolve findings before approval.",
        "repair": "Inspect the last verified checkpoint and the scoped correction. Recheck all gates.",
        "final": "Inspect final evidence and resolve the hold before a fresh two-pass review.",
        "integration": "Compare HEAD, status, reviewed parents and both main refs before continuing.",
        "push": "Compare remote custom with the verified local commit before any publication.",
    }
    action = steps.get(stage, "Inspect the last verified stage and tool availability before retrying.")
    if reason == "read-budget-exhausted":
        action = "Inspect the previous transport attempts and verify CLI readiness on the trusted host."
    elif reason.startswith("codex-") or reason == "missing-codex":
        action = "Restore CLI access and verify ./merge.sh --check-codex."
    elif reason == "github-auth":
        action = "Verify gh auth status --active --hostname github.com before sync."
    elif reason == "host-review":
        action = "Inspect ./merge.sh --inspect-host and the nonwaivable controls in blockers.json."
    if pending:
        action = {
            "fork-sync": "Compare fork main with upstream main before repeating the sync request.",
            "main-fetch": "Compare local main and origin/main with fork main. Inspect worktree locks.",
            "integration": "Compare HEAD and git status with both the reviewed commit and original base.",
            "publish": "Compare git ls-remote origin refs/heads/custom with the applied commit before publishing again.",
        }[pending]
    operation = "stop"
    if pending:
        operation = "reconcile"
    elif transient and stage in ("preflight", "review") and 0 < code < 124:
        operation = "repeat-read"
    return dict(stage=stage, category=reason, uncertain_write=pending or None, operation=operation, exit=termination,
                action=action, progress=pins, attempts=attempts)


def investigate_stop(plan: dict, events: list[dict]) -> None:
    """Classify unknown worker stops with a constrained, advisory-only dependency vote."""
    groups = {
        "preview": ["transport", "ancestry"],
        "preflight": ["scanner-runtime", "cache", "clone", "identity"],
        "incoming": ["snapshot", "history", "static-policy"],
        "merge": ["history", "index", "compatibility"],
        "validation": ["syntax", "whitespace", "tracked-inputs"],
        "restore": ["bundle", "pin-drift", "index"],
        "integration": ["ref-movement", "dirty-index", "import"],
    }
    stage = plan["stage"]
    if (plan["category"] != "unknown" or stage not in groups or plan["uncertain_write"]
            or not any(e["event"] == "preflight" and e.get("value") == "codex-ready" for e in events)
            or any(e["event"] in ("failure", "codex", "conflict-decision", "check-failed",
                                  "host-review-required", "blocked", "scanner-investigation") for e in events)):
        return
    # No raw exception, refs, paths, stdout, finding text or candidate context.
    observations = dict(stage=stage, verified_base="base" in plan["progress"],
                        verified_incoming="incoming" in plan["progress"],
                        snapshots=sum(e["event"] == "snapshot" for e in events),
                        completed_scans=sum(e["event"] == "scanners" for e in events))
    choices = {"cause": groups[stage], "dependency": ["tool", "policy", "git", "input", "environment"]}
    prompt = b"""Read-only root cause investigation. No tools, commands, edits or approvals.
Identify the likely failing prerequisite and related dependency from these redacted lifecycle facts.
Return unknown for insufficient evidence. Select refuse to decline. Never propose changing a gate.
""" + json.dumps(observations, sort_keys=True).encode("ascii")
    worker = runpy.run_path(str(Path(__file__).with_name("merge_conflicts.py")))
    verdict = worker["classify"](prompt, choices)
    record("diagnosis", state="advisory" if verdict else "unresolved", evidence=observations,
           hypothesis=verdict)


def reconcile_write(plan: dict, events: list[dict]) -> None:
    """Read back local refs under the checkout lock. Never repeat a mutation."""
    operation = plan["uncertain_write"]
    evidence = "unverified"

    def resolve(ref: str) -> str:
        result = subprocess.run(["git", "--no-replace-objects", "rev-parse", "--verify", ref],
                                capture_output=True, timeout=3, env=dict(os.environ, GIT_NO_LAZY_FETCH="1"))
        if result.returncode or not re.fullmatch(rb"[0-9a-f]{40}\n", result.stdout):
            raise ValueError("Unreadable ref")
        return result.stdout.decode().strip()

    try:
        if operation == "integration":
            target = next(event["value"] for event in reversed(events) if event["event"] == "write")
            current = resolve("refs/heads/custom")
            if current == target:
                evidence = "target-ref-observed"
            elif current == plan["progress"].get("base"):
                evidence = "original-ref-observed"
            else:
                evidence = "different-ref"
        elif operation == "main-fetch":
            evidence = ("local-refs-agree" if resolve("refs/heads/main") == resolve("refs/remotes/origin/main")
                        else "local-refs-differ")
        else:
            evidence = "remote-verification-required"
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    record("reconciliation", operation=operation, evidence=evidence)


def run_worker(args: list[str], git_dir: str) -> int:
    # Keep the timer, cleanup and report outside the disposable clone.
    checkpoint = Path(git_dir) / "artex-merge.pause"
    reports = Path(git_dir) / "merge-reports"
    reports.mkdir(mode=0o700, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=reports, prefix=time.strftime("%Y%m%d-%H%M%S-"), suffix=".jsonl")
    os.close(fd)
    os.environ["MERGE_LOG"] = path
    print("Merge report", path, file=sys.stderr)
    raw = os.environ.get("MERGE_TIMEOUT_SECONDS", "3600")
    seconds = int(raw) if re.fullmatch("[0-9]{1,5}", raw) else 0
    if not 1 <= seconds <= 86400:
        record("failure", value="invalid-timeout")
        record("complete", result="stopped", exit_code=2)
        export_reports(path)
        print("Timeout must be 1–86400 seconds", file=sys.stderr)
        return 2
    record("start", timeout=seconds)
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    with tempfile.TemporaryDirectory(prefix="artex-merge-") as scratch:
        env = dict(os.environ, MERGE_SCRATCH=str(Path(scratch).resolve()),
                   MERGE_CHECKPOINT=str(checkpoint), MERGE_DEADLINE=str(time.monotonic() + seconds))
        script = """set -E
source ./merge.sh
trap 'event implicit "$LINENO"' ERR
main "$@"
"""
        proc = subprocess.Popen(["bash", "-c", script, "merge-worker", *args],
                                env=env, start_new_session=True)
        try:
            code = proc.wait(timeout=seconds)
        except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
            code = 124 if isinstance(exc, subprocess.TimeoutExpired) else 130
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            print("Merge timed out or interrupted", file=sys.stderr)
    if code and checkpoint.exists():
        record("checkpoint", value="paused")
        print("Private checkpoint retained. Inspect ./merge.sh --status before retrying.", file=sys.stderr)
    if code:
        events = [json.loads(line) for line in Path(path).read_text().splitlines()]
        plan = recovery_plan(events, code)
        if plan["operation"] == "reconcile":
            reconcile_write(plan, events)
        elif code > 0 and time.monotonic() + 90 < float(env["MERGE_DEADLINE"]):
            investigate_stop(plan, events)
    record("complete", result="passed" if code == 0 else "stopped", exit_code=code)
    export_reports(path)
    return code


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:20]


def git(*args):
    return subprocess.check_output(["git", "-C", "candidate", *args], stderr=subprocess.DEVNULL)


def array(value):
    if not isinstance(value, list):
        raise ValueError("Invalid scanner report")
    return value


def isolated_scanner(command):
    """Retry only transient launch failures, always inside the original boundary."""
    for delay in (1, 2, 0):
        try:
            return scanner_attempt(command)
        except (OSError, subprocess.TimeoutExpired) as error:
            if not delay or (isinstance(error, OSError) and error.errno not in (errno.EAGAIN, errno.ETXTBSY)):
                raise
            record("scanner-retry", tool=command[0], delay=delay)
            time.sleep(delay)


def scanner_attempt(command):
    """Expose only a static scanner, its inputs and private scratch space."""
    if os.geteuid() == 0:
        raise ValueError("Run offline checks as an unprivileged user")
    tool = command[0]
    executable = SUPPORT["executable"](tool)
    if not executable:
        if tool == "docker-compose":
            raise SetupError(SUPPORT["COMPOSE_REQUIREMENT"])
        raise SetupError("Missing scanner " + tool)
    binary = Path(executable).resolve()
    # Probe the same resolved executable inside the scanner boundary. A
    # separate startup check cannot vouch for a later review invocation.
    if tool == "docker-compose" and tuple(command) != SUPPORT["COMPOSE_PROBE"]:
        probe = _launch_isolated(list(SUPPORT["COMPOSE_PROBE"]), binary)
        SUPPORT["require_compose_version"](probe, isolated=True)
    return _launch_isolated(command, binary)


def _launch_isolated(command: list[str], binary: Path) -> subprocess.CompletedProcess:
    tool = command[0]
    if sys.platform == "darwin":
        return SUPPORT["mac_scanner"](command, binary)
    if sys.platform != "linux":
        raise SetupError("Unsupported scanner platform")
    argv = ["/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--new-session",
            "--die-with-parent", "--cap-drop", "ALL", "--clearenv",
            "--setenv", "HOME", "/tmp", "--setenv", "XDG_CACHE_HOME", "/cache",
            "--setenv", "PATH", "/bin", "--tmpfs", "/tmp", "--dev", "/dev",
            "--ro-bind", str(binary), "/bin/" + tool,
            "--ro-bind", "candidate", "/work/candidate", "--chdir", "/work"]
    if Path("candidate/.git").exists():
        argv += ["--tmpfs", "/work/candidate/.git"]
    if tool == "docker-compose":
        # Synthetic values only. Never load a developer's .env or Docker config.
        argv += ["--setenv", "POSTGRES_PASSWORD", "fixture",
                 "--setenv", "ARTEX_JEPA_TOKEN", "fixture",
                 "--setenv", "ARTEX_RUNNER_TOKEN", "fixture",
                 "--setenv", "ARTEX_DOCKER_SOCK", "/run/fixture.sock",
                 "--ro-bind", "empty.ignore", "/tmp/bench/.env"]
    elif tool == "gitleaks":
        for name in ("rules.toml", "empty.ignore"):
            argv += ["--ro-bind", name, "/work/" + name]
    elif tool == "trivy":
        argv += ["--ro-bind", str(SUPPORT["database"]("trivy")), "/cache/trivy/policy"]
    elif tool == "osv-scanner":
        argv += ["--ro-bind", "osv.toml", "/work/osv.toml"]
        for ecosystem in ("Go", "npm", "PyPI"):
            db = "osv-scalibr/" + ecosystem + "/all.zip"
            argv += ["--ro-bind", str(SUPPORT["database"](ecosystem)), "/cache/" + db]
    return subprocess.run([*argv, "--", *command], env={}, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=600)


def run(command, allowed=(0,)):
    record("running", tool=command[0])
    result = isolated_scanner(command)
    if result.returncode not in allowed:
        raise SUPPORT["scanner_error"](command[0], result)
    return result.returncode, json.loads(result.stdout)


# Initially reviewed at 19a343c2. This policy lives in the trusted checkout, never in
# the temporary tree being scanned. Bind each exception to the entire file,
# then to (rule, start line/column, end line/column) and a maximum multiplicity.
# The scanner sometimes reports the same encoded test key twice.
REVIEWED_MATCHES = {
    # Repeated hexadecimal test key for a temporary test database.
    "agent/agentic_guards_test.go": (
        "bd7631ff173ddecf14dbead0cab1711417b3b9f05a538de462bb4cfca5478ab9",
        {
            ("generic-api-key", 26, 14, 26, 98): 1,
        },
    ),
    # Outbound redaction examples and expected masked strings.
    "chatbridge/outbound_test.go": (
        "50b9a9c91bae2317273fbed84856483df77ae6629806321dc6a11cdb32555d26",
        {
            ("generic-api-key", 17, 5, 17, 72): 1,
            ("aws-access-token", 18, 9, 18, 28): 1,
            ("aws-access-token", 25, 131, 25, 150): 1,
            ("curl-auth-user", 60, 46, 62, 71): 1,
            ("github-pat", 63, 64, 63, 103): 1,
        },
    ),
    # Synthetic command used to test storage of tool secrets.
    "db/tools_secrets_test.go": (
        "3286d95dac7bcdb20286dbd62de0f7fb8244abac891c04a4d37af9aaa0265484",
        {
            ("curl-auth-header", 92, 23, 92, 53): 1,
        },
    ),
    # Fixed base64 test key for snapshot sealing.
    "evidence/testmain_test.go": (
        "2a70ca7220cda3fce638067214d209a082dd84b20fb5ece5d5fdc05bf6e48ea0",
        {
            ("generic-api-key", 38, 14, 38, 78): 2,
        },
    ),
    # Dummy authentication in a parser test.
    "intercept/target_test.go": (
        "ecf79a61ff2c7b078d8529f9e521efcd0aa0e8041214d7b27c5606400af0c0fc",
        {
            ("curl-auth-user", 273, 5, 273, 23): 1,
        },
    ),
    # Placeholder notification tokens for masking tests.
    "notify/mask_test.go": (
        "213da06f068cceda48c1158f8682e16c233fb08f196f7b5cb03ff454a93530b4",
        {
            ("generic-api-key", 10, 56, 10, 81): 1,
            ("generic-api-key", 44, 5, 44, 29): 1,
            ("generic-api-key", 74, 65, 74, 88): 1,
        },
    ),
    # Canary for notification redaction.
    "notify/redact_test.go": (
        "bcb9e8529d836c99b81aa27e5c9f7c021ab7d68d0297c19266f7c83a33edbaad",
        {
            ("generic-api-key", 76, 8, 76, 51): 1,
        },
    ),
    # Deterministic legacy key for a migration test.
    "server/auth_test.go": (
        "b9001f7ae2566a98fd9c9bebe54d382018f98418a01d1583722fd1025e5a2989",
        {
            ("generic-api-key", 60, 9, 60, 55): 1,
        },
    ),
    # Environment escaping test with leading equals signs.
    "server/envseal_linux_test.go": (
        "29962cf483e484692e5fc5d96f93919cf309f40c164889b098fcbec18be3e5df",
        {
            ("generic-api-key", 57, 5, 57, 41): 1,
        },
    ),
    # Placeholder secret for notification configuration tests.
    "server/notify_api_test.go": (
        "ef67b5893b34f306776bec45415df88497e73bf650ee1987dbd9d3b19c7c7e3d",
        {
            ("generic-api-key", 287, 104, 287, 129): 1,
        },
    ),
    # Fixed base64 key for the server test database.
    "server/testmain_test.go": (
        "e3d3decbdf22347ed1ed5b0de49d778c7ee061adad0b131a88d054fab372862a",
        {
            ("generic-api-key", 47, 15, 47, 79): 2,
        },
    ),
    # RFC 6455 example WebSocket nonce.
    "traffic/capture_trust_test.go": (
        "a6fdf98daa9e39971b6158781c9437c37f146140338b94875f978eacd15585df",
        {
            ("generic-api-key", 149, 153, 149, 198): 1,
        },
    ),
    # Unsigned x.payload.x local storage fixture for mocked APIs.
    "web/scripts/dnslog-browser.py": (
        "dcaa152c08bc3fcff7fab07ea9498738c1b2e429ebc4fb5bb33ab9bc0905fef1",
        {
            ("generic-api-key", 15, 57, 15, 103): 1,
        },
    ),
    # Unsigned x.payload.x local storage fixture for mocked APIs.
    "web/scripts/dreamer-facts-browser.py": (
        "4e97167b01a65fcd8d34d153edd603f4d94b85af457c7c405709f66b39bd3491",
        {
            ("generic-api-key", 16, 57, 16, 98): 1,
        },
    ),
    "web/scripts/dreamer-settings-browser.py": (
        "b340844f154f7f5fbc32df6faf2240e61295e22ee850ca6c377bee756de14b2d",
        {
            ("generic-api-key", 15, 57, 15, 98): 1,
        },
    ),
    # Unsigned x.payload.x local storage fixture for mocked APIs.
    "web/scripts/ssrf-verification-browser.py": (
        "8f379688aceae9ef24592d460f210cc6f9e85cf49ffcd1aebbbc48ff5af01ae6",
        {
            ("generic-api-key", 14, 57, 14, 101): 1,
        },
    ),
    # APILIST_REV is a Git revision embedded in a public source URL.
    "wordlists/fetch-seclists.sh": (
        "aa9c89f4f7a21a3d6e6d78811dcd5ee54a64054093672d624ddbf562e02b4675",
        {
            ("generic-api-key", 49, 2, 49, 55): 1,
        },
    ),
    # Reviewed against 95c5cea7. Architecture-specific artifact checksums.
    "Dockerfile.mcp-rea": (
        "1513fa3d0ca6b6f61f32f90d5cc223ed5daf66b1d7c1e5a92314a1d0372b3ce3",
        {
            ("generic-api-key", 55, 6, 55, 93): 1,
            ("generic-api-key", 56, 6, 56, 93): 1,
        },
    ),
    # Synthetic JWTs, a sentinel and a repeated test token in redaction tests.
    "agent/debrief_test.go": (
        "5586374489e50b9ad2d10ec5cbb3bd0e259f0bf22cc725f7e275170c3058dd09",
        {("jwt", 166, 15, 166, 75): 1},
    ),
    "agent/observation_blindspots_test.go": (
        "4a52e4f4a13a934c86777774fa214e5151e7b2f8b6b9d4dd1cb61e24fcef9bd3",
        {("generic-api-key", 298, 45, 298, 72): 1},
    ),
    "agent/passive_signals_test.go": (
        "d2ecb5308e256d78ec00577b5b260d920cff5f3f619929d05ebc815787861003",
        {
            ("stripe-access-token", 182, 62, 182, 88): 1,
            ("stripe-access-token", 191, 5, 191, 31): 1,
        },
    ),
    "agent/reassessment_test.go": (
        "3687a049dcd5d9e4ddb4bd9d8c6faab6d05df58c56b54d12f2712769f99fc438",
        {("jwt", 267, 75, 267, 136): 1},
    ),
    # Generated DEX and manifest samples, classifier cases and leakage checks.
    "android/dex_test.go": (
        "a87867d56061238d4bcaae71fd6455536d91ed07c3ed263910b7574b4ffca499",
        {("aws-access-token", 586, 30, 586, 49): 1},
    ),
    "android/staticfacts_test.go": (
        "9d6dfad0f0ac240d507c7c7f11cdf51d014dba06eda2e2acb0bed2b4bd0a9bad",
        {
            ("gcp-api-key", 66, 78, 66, 117): 1,
            ("gcp-api-key", 67, 71, 67, 110): 1,
            ("gcp-api-key", 211, 32, 211, 71): 1,
            ("gcp-api-key", 227, 41, 227, 80): 1,
            ("generic-api-key", 382, 6, 382, 45): 1,
            ("aws-access-token", 388, 30, 388, 49): 1,
        },
    ),
    "android/surface_test.go": (
        "47ca1b1cfd548bc9293ca444922ef208da4958ae5348ab497afc1e8cce99b4c3",
        {
            ("gcp-api-key", 92, 5, 92, 44): 1,
            ("gcp-api-key", 174, 41, 174, 80): 1,
        },
    ),
    # Fixed marker checked against validation errors.
    "jepa_service/tests/test_features.py": (
        "543b19a55b07505c1b5e29fcc75bbcaa94a0b6095326165c210674580c259869",
        {("generic-api-key", 9, 2, 9, 30): 1},
    ),
    # Synthetic response, source and route values used in disclosure checks.
    "server/passive_signals_test.go": (
        "8d419711324d3a6a03c858ce3926318cb800ea62143bc751ee8d175da5d69dae",
        {
            ("generic-api-key", 83, 3, 83, 37): 1,
            ("stripe-access-token", 86, 18, 86, 45): 1,
        },
    ),
    "sourceintel/extract_test.go": (
        "cb86f9840a5d532ba0ce0062f12581053849b32b13bb91921ea272cc2125a130",
        {("generic-api-key", 447, 3, 447, 47): 1},
    ),
    "traffic/signals_test.go": (
        "97de50a9879cb396e3e9a3c7f14d6cacb36375d648ccf131e16da0062d8df134",
        {
            ("gcp-api-key", 46, 17, 46, 56): 1,
            ("stripe-access-token", 192, 31, 192, 57): 1,
            ("stripe-access-token", 238, 71, 238, 97): 1,
            ("aws-access-token", 702, 14, 702, 33): 1,
            ("stripe-access-token", 709, 21, 709, 48): 1,
            ("aws-access-token", 710, 15, 710, 34): 1,
            ("github-pat", 711, 14, 711, 53): 1,
            ("stripe-access-token", 712, 18, 712, 46): 1,
            ("aws-access-token", 1046, 10, 1046, 29): 1,
            ("stripe-access-token", 1047, 10, 1047, 38): 1,
        },
    ),
    # Reviewed at a313d6eb. Sequential marker and its truncation check.
    "agent/causal_topology_envelope_test.go": (
        "7db26af60d293f66c577091cb498cd99e456f2147c18e0ee8fc47f65b4a1ef95",
        {
            ("stripe-access-token", 43, 13, 43, 33): 1,
            ("stripe-access-token", 49, 29, 49, 49): 1,
        },
    ),
    # Example route token in the input and the non-disclosure assertion.
    "agent/scoped_facts_compaction_test.go": (
        "c133b117fbe5518738087ee92a7caafff1d7957c13f726af2f45a26c4a5437c4",
        {
            ("stripe-access-token", 94, 102, 94, 125): 1,
            ("stripe-access-token", 95, 81, 95, 104): 1,
        },
    ),
    # Literal command strings for checkpoint parsing and redaction. Several
    # Gitleaks spans cross adjacent test cases or overlap another rule.
    "agent/wrapup_checkpoint_test.go": (
        "cd18b638b6d08e7ccbf63e2fa5e6802216e25b30864d3046f79f5fb127dcf009",
        {
            ("curl-auth-header", 10, 11, 10, 60): 1,
            ("curl-auth-header", 96, 6, 101, 56): 1,
            ("curl-auth-header", 103, 42, 108, 49): 1,
            ("curl-auth-header", 188, 35, 188, 78): 1,
            ("curl-auth-user", 10, 11, 13, 39): 1,
            ("curl-auth-user", 93, 6, 93, 33): 1,
            ("curl-auth-user", 94, 6, 94, 31): 1,
            ("curl-auth-user", 94, 67, 99, 34): 1,
            ("curl-auth-user", 101, 15, 106, 44): 1,
            ("curl-auth-user", 108, 6, 112, 55): 1,
            ("curl-auth-user", 115, 6, 115, 30): 1,
            ("curl-auth-user", 116, 6, 121, 44): 1,
            ("curl-auth-user", 122, 6, 122, 33): 1,
            ("curl-auth-user", 138, 6, 141, 39): 1,
            ("curl-auth-user", 141, 76, 146, 51): 1,
            ("curl-auth-user", 146, 103, 151, 29): 1,
            ("curl-auth-user", 159, 17, 159, 44): 1,
            ("curl-auth-user", 159, 95, 163, 74): 1,
            ("curl-auth-user", 241, 40, 241, 63): 1,
        },
    ),
    # Synthetic JWTs, header marker and truncation sample. The JSON property
    # at line 593 is the example from upstream PR 1817, discussion 4993932484.
    "traffic/causal_test.go": (
        "d32344da5b0f47847f84f8b653a10dc190fca8d33628e21d507c745907c5455c",
        {
            ("generic-api-key", 593, 4, 593, 32): 1,
            ("jwt", 687, 16, 687, 81): 1,
            ("generic-api-key", 690, 3, 690, 39): 1,
            ("stripe-access-token", 776, 14, 776, 44): 1,
            ("jwt", 797, 92, 797, 153): 1,
        },
    ),
    # Same example route token as the scoped facts test.
    "traffic/deception_test.go": (
        "371a9ac847a464ee3de840fa4cc53a1f2970803469243ae706f1413dcf657cda",
        {("stripe-access-token", 64, 90, 64, 113): 1},
    ),
}


# Additional manually reviewed versions of paths in REVIEWED_MATCHES.
# Each digest has its own complete set of spans and per-scan limits.
REVIEWED_VERSIONS = {
    # Same leading-equals test value, now checked inside the isolated helper.
    ("server/envseal_linux_test.go", "51112520ec5201d02a34bc09c7a8eed7ac3baa6afe445c01259651951bb7295d"): {
        ("generic-api-key", 23, 5, 23, 41): 1,
    },
    # Same reviewed fixture lines in the changed files at 95c5cea7.
    ("agent/agentic_guards_test.go", "7953df16db99c1d36a2f9a338e86e4c4da02a87d5acd0f08a6c96e156766821f"): {
        ("generic-api-key", 26, 14, 26, 98): 1,
    },
    ("intercept/target_test.go", "78011e36c952ec3463742fa102afa4222e56080f80ac85727d7bdf078b59fb87"): {
        ("curl-auth-user", 306, 5, 306, 23): 1,
    },
    ("notify/mask_test.go", "fd64983bd53b67c083d04680497456f7d8b674a7b9e04653d2629141dbe41039"): {
        ("generic-api-key", 11, 56, 11, 81): 1,
        ("generic-api-key", 67, 5, 67, 29): 1,
        ("generic-api-key", 97, 65, 97, 88): 1,
    },
    # Keep these paths and their SHA-256 checksums on separate lines.
    # Gitleaks otherwise interprets each pair as a credential assignment.
    (
        "server/auth_test.go",
        "95f5e67fc1f5bdfed4c30b2cf45bd21830f792d2cbbd3aaa441680e6edcaa2ff",
    ): {
        ("generic-api-key", 60, 9, 60, 55): 1,
    },
    (
        "server/notify_api_test.go",
        "9ed35b6854477210cfdc4bce1482b845c38c1dc518951d5e6eb6290e23bd66e4",
    ): {
        ("generic-api-key", 287, 104, 287, 129): 1,
    },
    # Only the isolated e04518ff helper with the five incoming lines from 95c5cea7.
    ("server/envseal_linux_test.go", "df8c6df736e5654bfd2bb5294f666a61f81b0514ad12dd19824228464bad4c40"): {
        ("generic-api-key", 23, 5, 23, 41): 1,
    },
    # a313d6eb retains the earlier samples and adds header and truncation cases.
    (
        "agent/debrief_test.go",
        "83c13ce093d0ee41852e3e9a1b49c834d07e412058dff6dc8320ba53acc5715a",
    ): {
        ("jwt", 166, 15, 166, 75): 1,
        ("curl-auth-header", 191, 6, 191, 49): 1,
    },
    (
        "agent/passive_signals_test.go",
        "0b993c1ae7a5d1a1448b4c45a0297de9e6b7075b5131b71232299ef78a462ecd",
    ): {
        ("stripe-access-token", 182, 62, 182, 88): 1,
        ("stripe-access-token", 191, 5, 191, 31): 1,
        ("stripe-access-token", 204, 14, 204, 42): 1,
        ("jwt", 206, 16, 206, 77): 1,
        ("generic-api-key", 230, 5, 230, 37): 1,
    },
}


# Only the pinned incoming snapshot may use this leading-equals fixture.
# The upstream helper can log inherited values. Never approve it in a candidate.
INCOMING_ONLY = {
    (
        "a313d6eb4d6d279fc755cdb57b88c462c732b201",
        "server/envseal_linux_test.go",
        "23ee2c35052a42525ab7519c1796f8fae7e84591dc420888f664d309476cc094",
    ): {
        ("generic-api-key", 57, 5, 57, 41): 1,
    },
}


class ReviewStop(ValueError):
    """Only fixed messages and validated counts may be shown to the operator."""


REPORT_RULES = {key[0] for _, entries in REVIEWED_MATCHES.values() for key in entries}


def leak_location(leak: dict) -> dict:
    """Never copy match text, arbitrary rule IDs or incoming filenames into reports."""
    name = leak["File"].removeprefix("candidate/")
    known = leak["File"] == "candidate/" + name and (name in REVIEWED_MATCHES or name == "scripts/merge_guard.py")
    rule = leak.get("RuleID")
    span = [leak.get(k) for k in ("StartLine", "StartColumn", "EndLine", "EndColumn")]
    return {
        "location": name if known else fingerprint(name),
        "rule": rule if isinstance(rule, str) and rule in REPORT_RULES else "redacted",
        "span": span if all(type(n) is int and n > 0 for n in span) else [],
    }


def unreviewed_count(leaks, *, findings: list | None = None, incoming_commit: str | None = None) -> int:
    remaining = {}
    blocked = 0
    for leak in leaks:
        path = leak["File"]
        name = path.removeprefix("candidate/")
        policy = REVIEWED_MATCHES.get(name)
        if not policy or path != "candidate/" + name:
            blocked += 1
            if findings is not None:
                findings.append(leak_location(leak))
            continue
        if name not in remaining:
            digest, entries = policy
            source = Path(path)
            if source.resolve() != Path.cwd() / source or not source.is_file():
                raise ValueError("Invalid fixture path")
            actual = hashlib.sha256(source.read_bytes()).hexdigest()
            if actual != digest:
                entries = REVIEWED_VERSIONS.get((name, actual), {})
                if not entries and incoming_commit is not None:
                    entries = INCOMING_ONLY.get((incoming_commit, name, actual), {})
            remaining[name] = entries.copy()
        span = (leak["StartLine"], leak["StartColumn"], leak["EndLine"], leak["EndColumn"])
        key = (leak["RuleID"], *span)
        if any(type(n) is not int for n in span) or not remaining[name].get(key):
            blocked += 1
            if findings is not None:
                findings.append(leak_location(leak))
        else:
            remaining[name][key] -= 1
    return blocked


def review_hint(hit: dict) -> str:
    """Compare only redacted coordinates. Never change a scanner decision."""
    name = hit["location"]
    key = (hit["rule"], *hit["span"])
    if name in REVIEWED_MATCHES and key in REVIEWED_MATCHES[name][1]:
        return "prior-position"
    if any(path == name and key in entries for (path, _), entries in REVIEWED_VERSIONS.items()):
        return "prior-position"
    if any(path == name and key in entries for (_, path, _), entries in INCOMING_ONLY.items()):
        return "prior-incoming-position"
    return "unclassified"


def gitleaks_scan() -> list[dict]:
    # Force built-in rules, even if the incoming checkout contains allowlists.
    Path("rules.toml").write_text("[extend]\nuseDefault = true\n")
    Path("empty.ignore").write_text("")
    code, leaks = run(["gitleaks", "dir", "--config", "rules.toml", "--redact",
                    "--gitleaks-ignore-path", "empty.ignore", "--ignore-gitleaks-allow",
                    "--report-format", "json", "--exit-code", "10", "--report-path", "-", "candidate"],
                     allowed=(0, 10))
    if bool(array(leaks)) != (code == 10):
        raise ValueError("Inconsistent Gitleaks result")
    return leaks


def scan_identity(leaks: list[dict]) -> Counter:
    """Reject drift between the original and repeat scans, including extra copies."""
    keys = Counter()
    for item in leaks:
        span = tuple(item[k] for k in ("StartLine", "StartColumn", "EndLine", "EndColumn"))
        if (not isinstance(item["File"], str) or not isinstance(item["RuleID"], str)
                or any(type(n) is not int or n < 1 for n in span)):
            raise ValueError("Invalid Gitleaks location")
        keys[(item["File"], item["RuleID"], *span)] += 1
    return keys


def incoming_fixtures(helper: dict, findings: list[dict], leaks: list[dict], tip: str,
                      base: str, read: Callable[..., bytes], investigate: bool = False) -> str:
    """Only trust locally proven occurrences agreed by Codex and independently rescanned."""
    discovered = {}
    try:
        proven = helper["prove"](findings, read, base, tip, REVIEWED_MATCHES, REVIEWED_VERSIONS,
                                 INCOMING_ONLY, discovered if investigate else None)
        sources = helper["source_evidence"](findings, leaks, read, tip, INCOMING_ONLY) if investigate else {}
        if sources.keys() & (proven.keys() | discovered.keys()):
            raise ValueError("Overlapping fixture proofs")
    except (KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError):
        record("fixture-review", result="reference-failed", eligible=0, confirmed=0)
        return ""
    if len(findings) > helper["MAX_VOTES"]:
        record("fixture-review", result="limit", eligible=len(proven), confirmed=0)
        return ""
    agreed = set()
    try:
        if proven:
            print(f"Gitleaks found {len(findings)} unreviewed. Asking Codex CLI to check "
                  f"{len(proven)} repeated fixture matches.", file=sys.stderr)
            agreed = helper["review"](findings, proven, unique_fields)
        if investigate and len(proven) + len(sources) < len(findings):
            # A refusal on an existing repeat is final. Never submit it for a second vote.
            restricted = {name for _, name, _ in INCOMING_ONLY}
            evidence = {}
            for i, hit in enumerate(findings):
                if i in proven or i in sources:
                    continue
                if i in discovered:
                    evidence[i] = discovered[i].evidence
                elif hit["location"] in restricted:
                    evidence[i] = "commit-restricted"
                elif hit["location"] not in REVIEWED_MATCHES:
                    evidence[i] = "unknown-source"
                else:
                    evidence[i] = "insufficient-proof"
            print(f"Codex CLI investigating {len(evidence)} additional redacted findings.", file=sys.stderr)
            votes = helper["review"](findings, discovered, unique_fields, investigation=evidence)
            # Both complementary assertions must agree. A model cannot expand eligibility.
            confirmed = {i for i in votes if evidence[i] == "shifted-line"}
            paired = {i for i in discovered if evidence[i] == "paired-redaction"}
            for name in {findings[i]["location"] for i in paired}:
                pair = {i for i in paired if findings[i]["location"] == name}
                if len(pair) == 2 and pair <= votes:
                    confirmed.update(pair)
            record("fixture-investigation", count=len(evidence), eligible=len(discovered),
                   confirmed=len(confirmed), decisions=[
                       dict(**findings[i], evidence=reason, decision="rescan" if i in confirmed else "hold")
                       for i, reason in evidence.items()])
            agreed.update(confirmed)
            proven.update(discovered)
        if sources:
            # Reserve these IDs for their own scope. Never re-submit a refusal.
            reasons = {i: proof.evidence for i, proof in sources.items()}
            print(f"Codex CLI checking {len(sources)} pinned source findings.", file=sys.stderr)
            votes = helper["review"](findings, sources, unique_fields, investigation=reasons, sources=True)
            record("fixture-investigation", stage="source", count=len(sources), eligible=len(sources),
                   confirmed=len(votes), decisions=[
                       dict(**findings[i], evidence=reason, decision="rescan" if i in votes else "hold")
                       for i, reason in reasons.items()])
            agreed.update(votes)
            proven.update(sources)
    except (KeyError, ValueError, TypeError, OSError, RecursionError, subprocess.SubprocessError) as error:
        reason = "codex-failed" if isinstance(error, (OSError, subprocess.SubprocessError)) else "invalid-vote"
        record("fixture-review", result=reason, eligible=len(proven), confirmed=0)
        print(f"Fixture review stopped ({reason}). No repeat exceptions granted.", file=sys.stderr)
        return ""
    if not agreed:
        record("fixture-review", result="declined", eligible=len(proven), confirmed=0)
        return ""
    # Keep the first scan's redacted locations available if the rescan fails or times out.
    record("fixture-review", result="rescan", eligible=len(proven), confirmed=len(agreed),
           pending=findings.copy())
    again = gitleaks_scan()
    checked = []
    unreviewed_count(again, findings=checked, incoming_commit=tip)
    accepted = [hit for i, hit in enumerate(findings) if i in agreed]
    # Never include the inherited-environment helper in the transferable receipt.
    transferable = {i: proven[i].digest for i in agreed if proven[i].evidence != "incoming-only"}
    stamp = helper["stamp"](tip, findings, transferable)
    later = [findings[i] for i in transferable]
    if (scan_identity(leaks) != scan_identity(again)
            or Counter(map(json.dumps, checked)) != Counter(map(json.dumps, findings))
            or (sources and helper["source_evidence"](findings, again, read, tip, INCOMING_ONLY) != sources)
            or (later and not helper["same_fixtures"](tip, stamp, later, REVIEWED_MATCHES, INCOMING_ONLY, again))):
        record("fixture-review", result="rescan-mismatch", eligible=len(proven), confirmed=0)
        raise ReviewStop("Gitleaks fixture rescan changed. No repeat exceptions granted.")
    record("fixture-review", result="rechecked", eligible=len(proven), confirmed=len(agreed),
           locations=accepted)
    findings[:] = [hit for i, hit in enumerate(findings) if i not in agreed]
    print(f"Isolated Gitleaks rescan verified {len(agreed)} fixture matches for this run. "
          f"{len(findings)} unreviewed remain.", file=sys.stderr)
    return tip + ":" + stamp if not findings and transferable else ""


def worker_receipt() -> str:
    """Only the supervisor's private scratch may contain this run's receipt."""
    source = Path("fixture-receipt")
    if os.environ.get("MERGE_SCRATCH") != str(Path.cwd()) or not source.exists():
        return ""
    info = source.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_size > 106):
        return ""
    return source.read_text("ascii").strip()


def secrets(phase: str = "candidate", *, incoming_commit: str | None = None,
            review: tuple[str, Callable[..., bytes]] | None = None, investigate: bool = False) -> str:
    leaks = gitleaks_scan()
    findings = []
    blocked = unreviewed_count(leaks, findings=findings,
                               incoming_commit=incoming_commit if phase == "incoming" else None)
    issued = ""
    receipt = ""
    if blocked and phase in ("conflicted", "candidate", "review", "final"):
        receipt = worker_receipt()
    if blocked and ((phase == "incoming" and review and incoming_commit) or receipt):
        helper = runpy.run_path(str(Path(__file__).resolve().with_name("merge_fixtures.py")))
        if phase == "incoming":
            issued = incoming_fixtures(helper, findings, leaks, incoming_commit, *review, investigate)
        elif re.fullmatch("[0-9a-f]{40}:[0-9a-f]{64}", receipt):
            tip, stamp = receipt.split(":")
            if helper["same_fixtures"](tip, stamp, findings, REVIEWED_MATCHES, INCOMING_ONLY, leaks):
                record("fixture-review", result="identical-" + phase, eligible=blocked, confirmed=blocked)
                findings.clear()
        blocked = len(findings)
    reviewed = len(leaks) - blocked
    if blocked:
        if phase == "incoming":
            for hit in findings:
                hit["hint"] = review_hint(hit)
        record("gitleaks", phase=phase, result="blocked", severity="CRITICAL",
               count=blocked, reviewed=reviewed, locations=findings)
        if phase == "offline":
            for hit in findings:
                print("Gitleaks", hit["rule"], hit["location"], *hit["span"], file=sys.stderr)
        raise ReviewStop(f"Gitleaks blocked {phase} with {blocked} unreviewed "
                         f"match{'es' if blocked != 1 else ''} ({reviewed} reviewed). "
                         "Review the redacted locations before retrying.")
    record("gitleaks", phase=phase, result="passed", count=0, reviewed=reviewed)
    return issued


def protected_paths(base: str, head: str, *, staged: bool = False, read: Callable = git) -> list[bytes]:
    """Use the same no-renames pathspec for previews and mandatory review."""
    protected = (".github", "deploy", "hardening", "docs/examples", "scripts",
                 "internal/hostguard", "cmd/artex-review", "evidence/exportverify",
                 "cmd/artex/main.go", "cmd/artex-runner/main.go",
                 "server/update_check.go", "db/secrets.go", "db/task_credentials.go",
                 "server/secrets_api.go", "server/task_credentials.go",
                 "server/llm_credential_route.go", "server/tools_secrets_api.go")
    protected += tuple(":(glob,icase)**/" + name for name in (
        "*.sh", "*.ps1", "*.bat", "*.cmd", "*.service", "*.timer", "Makefile",
        ".env*", ".npmrc", ".gitmodules", ".gitattributes", "go.mod", "go.sum",
        "go.work", "go.work.sum", "package.json", "package-lock.json",
        "npm-shrinkwrap.json", "requirements*.txt", "requirements*.lock",
        "pyproject.toml", "Dockerfile*", "*.dockerfile", "*.dockerignore"))
    revisions = ["--cached", base] if staged else [base, head]
    changed = read("diff", "--no-renames", "--no-ext-diff", "--no-textconv", "--name-only", "-z",
                   *revisions, "--", *protected)
    return changed.split(b"\0")[:-1]


def review_area(path: bytes) -> str:
    """Classify already protected paths for reporting only."""
    root, name = path.split(b"/", 1)[0], path.rsplit(b"/", 1)[-1].lower()
    if root == b".github":
        return "github"
    if root in (b"deploy", b"hardening") or path.startswith(b"docs/examples/"):
        return "deployment"
    if root in (b"internal", b"cmd", b"evidence", b"server", b"db"):
        return "host-boundary"
    if name.startswith((b"dockerfile", b".env")) or name.endswith((b".dockerfile", b".dockerignore")):
        return "container-config"
    if name.startswith((b"go.", b"package", b"npm-", b"requirements", b"pyproject")):
        return "dependencies"
    if root == b"scripts" or name.endswith((b".sh", b".bat", b".ps1", b".cmd")):
        return "scripts"
    return "host-config"


def review_details(base: str, head: str, paths: list[bytes], *, custom: str = "",
                   read: Callable = git) -> list[dict]:
    """Compare committed modes and object IDs only. Never grant an approval."""
    if not paths:
        return []
    wanted = set(paths)

    def entries(rev: str) -> dict[bytes, bytes]:
        result = {}
        for row in read("ls-tree", "-rz", rev).split(b"\0")[:-1]:
            meta, path = row.split(b"\t", 1)
            if path in wanted:
                result[path] = meta
        return result

    before, after = entries(base), entries(head)
    local = entries(custom) if custom else {}
    details = []
    for path in paths:
        old, new = before.get(path), after.get(path)
        if old == new:
            raise ValueError("Inconsistent protected path inventory")
        if old is None:
            change = "added"
        elif new is None:
            change = "deleted"
        elif old.split()[0] != new.split()[0]:
            change = "mode-or-type"
        else:
            change = "modified"
        item = dict(location=fingerprint(os.fsdecode(path)), area=review_area(path), change=change)
        if custom:
            current = local.get(path)
            item["comparison"] = ("matches-custom" if current == new else
                                  "incoming-only" if current == old else "both-changed")
        details.append(item)
    return details


def incoming_review(base: str, tip: str, *, read: Callable = git, report: bool = True) -> list[dict]:
    """Preview sensitive changes separately from the mandatory candidate comparison."""
    ancestor = read("merge-base", base, tip).decode().strip()
    paths = protected_paths(ancestor, tip, read=read)
    details = review_details(ancestor, tip, paths, custom=base, read=read)
    if report:
        record("host-review-preview", commit=tip, ancestor=ancestor, base=base,
               paths=[d["location"] for d in details], details=details)
    return details


def review_counts(details: list[dict], field: str) -> str:
    counts = Counter(d[field] for d in details)
    return ", ".join(f"{key} {counts[key]}" for key in sorted(counts))


def paused_preview(path: Path, *, report: bool) -> int:
    """Inspect local commit metadata without extracting a bundle or touching private files."""
    if not os.path.lexists(path):
        print("No paused merge.")
        return 0
    helper = runpy.run_path(str(Path(__file__).with_name("merge_checkpoint.py")))
    try:
        saved, tip, stage = helper["load"](path, "status")
    except (ValueError, OSError, subprocess.SubprocessError):
        print("Checkpoint unavailable or invalid. Inspect the private merge state.", file=sys.stderr)
        return 1

    def read(*args: str) -> bytes:
        return subprocess.check_output(
            ["/usr/bin/git", "--no-replace-objects", "--no-optional-locks", *args],
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
            stderr=subprocess.DEVNULL)

    try:
        def revision(ref: str) -> str:
            return read("rev-parse", "--verify", ref + "^{commit}").decode().strip()

        base = revision("refs/heads/custom")
        if tip != revision("refs/heads/main") or tip != revision("refs/remotes/origin/main"):
            print("Main refs differ from the checkpoint. Automatic recovery unavailable.")
            return 0
        if saved == base:
            if stage == "refused":
                print("Saved hold retained. Resume cannot repeat or clear a refused decision.")
            else:
                print("Eligible to resume the pinned stage after checkout checks.")
        else:
            print("Current custom", base)
            if stage == "refused":
                print("Saved refusal retained. Automatic restart unavailable.")
            elif stage not in helper["PINS_ONLY"] or read("merge-base", saved, base).strip() != saved.encode():
                print("Changed base requires manual review. Saved work retained.")
            elif read("merge-base", tip, base).strip() == tip.encode():
                print("Incoming commit already integrated. Automatic restart unavailable.")
            else:
                print("Eligible for an automatic restart after checkout checks.")
        details = incoming_review(base, tip, read=read, report=report)
        print("Preliminary protected paths", len(details))
        if details:
            print(review_counts(details, "area"))
            print(review_counts(details, "comparison"))
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Local comparison unavailable. Verify the pinned histories.", file=sys.stderr)
        return 1
    return 0


def crlf_blob(revision: str, name: str) -> tuple[bytes, bytes] | None:
    """Read a bounded regular UTF-8 blob with exclusively CRLF line endings."""
    meta, _, path = git("--literal-pathspecs", "ls-tree", "-lz", revision, "--", name).partition(b"\t")
    if path != name.encode() + b"\0":
        return None
    mode, kind, oid, size = meta.split()
    if mode != b"100644" or kind != b"blob" or int(size) > 1024 * 1024:
        return None
    data = git("cat-file", "blob", oid.decode("ascii"))
    rest = data.replace(b"\r\n", b"")
    if rest == data or b"\r" in rest or b"\n" in rest or b"\0" in rest:
        return None
    data.decode("utf-8")
    return oid, data


def check_crlf(base: str, tip: str) -> None:
    """Explain every Git diagnostic before accepting an inherited line ending."""
    report = Path("diff-check")
    if not 0 < report.stat().st_size <= 1024 * 1024:
        raise ReviewStop("Whitespace diagnostics require review.")
    rows = report.read_bytes().split(b"\n")
    if rows.pop() or not rows:
        raise ReviewStop("Unexpected Git diagnostic format.")
    problems = {}
    for index in range(0, len(rows), 2):
        match = re.fullmatch(rb"([A-Za-z0-9_./-]+):([1-9][0-9]{0,8}): (.+)", rows[index])
        if not match:
            raise ReviewStop("Unresolved whitespace or marker diagnostic.")
        name = match[1].decode("ascii")
        number = int(match[2])
        line = rows[index + 1] if index + 1 < len(rows) else b""
        if (match[3] != b"trailing whitespace." or not name.endswith((".md", ".py", ".js"))
                or not line.startswith(b"+") or not line.endswith(b"\r") or line.endswith((b" \r", b"\t\r"))):
            reason = {b"trailing whitespace.": "whitespace-review",
                      b"new blank line at EOF.": "blank-eof-review",
                      b"leftover conflict marker": "marker-review"}.get(match[3], "diff-review")
            record("validation", value=reason, location=fingerprint(name), line=number)
            raise ReviewStop("Unresolved whitespace or marker diagnostic.")
        problems.setdefault(name, []).append((number, line[1:]))
    if len(problems) > 32:
        raise ReviewStop("Too many files for automatic line-ending review.")
    if git("config", "--default", "", "--get", "core.whitespace").strip():
        raise ReviewStop("Custom whitespace rules require review.")
    protected = set(protected_paths(base, "", staged=True))
    for name, diagnostics in problems.items():
        raw = name.encode()
        old = crlf_blob(base, name)
        new = crlf_blob(tip, name)
        entry = git("--literal-pathspecs", "ls-files", "--stage", "-z", "--", name)
        attrs = git("check-attr", "--cached", "-z", "whitespace", "--", name)
        if (raw in protected or not old or not new or old[0] == new[0]
                or entry != b"100644 " + new[0] + b" 0\t" + raw + b"\0"
                or attrs != raw + b"\0whitespace\0unspecified\0"):
            record("validation", value="crlf-review", location=fingerprint(name))
            raise ReviewStop("Unverified line ending or staged identity.")
        lines = new[1].split(b"\n")
        if any(n > len(lines) or lines[n - 1] != line for n, line in diagnostics):
            raise ReviewStop("Whitespace evidence changed.")
        # This option applies only to one proven path in this subprocess. Git
        # still checks spaces before CR, conflict markers and blank lines at EOF.
        git("--literal-pathspecs", "-c", "core.whitespace=cr-at-eol", "diff",
            "--cached", "--check", "--no-color", base, "--", name)
    for name, diagnostics in problems.items():
        record("validation", value="crlf-verified", location=fingerprint(name), count=len(diagnostics))


def repair_json(text: str, added: set[int]) -> str:
    """Only remove insignificant whitespace and a single extra closing comma."""
    lines = text.split("\n")
    for number in added:
        if 0 < number <= len(lines):
            line = lines[number - 1]
            ending = "\r" if line.endswith("\r") else ""
            lines[number - 1] = line.removesuffix(ending).rstrip(" \t") + ending
    clean = "\n".join(lines)
    try:
        json.loads(clean, object_pairs_hook=unique_fields)
    except json.JSONDecodeError as error:
        # A parser-confirmed close following a value and comma. Do not infer
        # missing values, modify strings, or accept a second syntax error.
        prefix = clean[:error.pos].rstrip()
        if (clean[error.pos:error.pos + 1] not in ("]", "}") or not prefix.endswith(",")
                or prefix[:-1].rstrip().endswith(("[", "{"))
                or prefix.count("\n") + 1 not in added):
            raise
        clean = clean[:len(prefix) - 1].rstrip(" \t") + clean[len(prefix):]
        json.loads(clean, object_pairs_hook=unique_fields)
    return clean


def prepare_candidate(base: str) -> None:
    """Make bounded, deterministic fixes only in the fresh staged merge."""
    protected = set(protected_paths(base, "", staged=True))
    paths = git("diff", "--cached", "--no-renames", "--name-only", "-z", "--diff-filter=AM",
                base, "--", "*.json").split(b"\0")[:-1]
    for raw in paths:
        if raw in protected:
            continue
        name = os.fsdecode(raw)
        path = Path("candidate") / name
        if (not re.fullmatch(r"[A-Za-z0-9_./-]+", name) or not path.is_file()
                or path.resolve() != path.absolute() or path.stat().st_nlink != 1
                or path.stat().st_size > 1024 * 1024):
            continue
        delta = git("--literal-pathspecs", "diff", "--cached", "--no-ext-diff", "--no-textconv",
                    "--no-color", "--no-renames", "-U0", base, "--", name)
        added = set()
        for match in re.finditer(rb"^@@ -[0-9,]+ \+(\d+)(?:,(\d+))? @@", delta, re.M):
            start = int(match[1])
            added.update(range(start, start + int(match[2] or b"1")))
        try:
            original = path.read_bytes().decode("utf-8")
            corrected = repair_json(original, added)
        except (ValueError, RecursionError):
            record("validation", value="json-review", location=fingerprint(name))
            raise ReviewStop("JSON needs manual review. See the validation fingerprint.") from None
        if original != corrected:
            path.write_bytes(corrected.encode("utf-8"))
            git("--literal-pathspecs", "add", "--", name)
            record("validation", value="json-normalized", location=fingerprint(name))


def host_binding(base: str, tip: str, head: str, tree: str) -> str:
    """A review is specific to the exact inputs, worker, parents and result."""
    digest = hashlib.sha256()
    for name in ("merge_host.py", "merge_guard.py", "compose_policy.py", "scanner_support.py",
                 "merge_review.sh", "merge_checkpoint.py", "merge_conflicts.py", "merge_fixtures.py",
                 "check-host-mounts.py", "../merge.sh"):
        digest.update(hashlib.sha256((Path(__file__).resolve().parent / name).read_bytes()).digest())
    digest.update(json.dumps([base, tip, head, tree]).encode())
    return digest.hexdigest()


def inspect_host() -> None:
    """Expose the verified bundle to a local reviewer without a checkout."""
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ReviewStop("Inspection needs an interactive terminal.")
    checkpoint = runpy.run_path(str(Path(__file__).resolve().with_name("merge_checkpoint.py")))
    opened = StringIO()
    with contextlib.redirect_stdout(opened):
        checkpoint["load"](Path(os.environ["MERGE_CHECKPOINT"]), "inspect")
    base, tip, head = opened.getvalue().split()
    if head in checkpoint["PINS_ONLY"]:
        raise ReviewStop("No saved candidate to inspect. Check ./merge.sh --status.")
    root = Path(__file__).resolve().parents[1]
    subprocess.run(["git", "clone", "--no-local", "--no-checkout", "--template=", "--no-tags",
                    "--quiet", "--", str(root), "candidate"], check=True, stderr=subprocess.DEVNULL)
    git("bundle", "unbundle", "../resume.bundle")
    if git("show", "-s", "--format=%P", head).split() != [base.encode(), tip.encode()]:
        raise ReviewStop("Unexpected checkpoint ancestry.")
    tree = git("rev-parse", head + "^{tree}").decode().strip()
    print("Review ID", host_binding(base, tip, head, tree), file=sys.stderr)
    print("Inspect locally in another terminal. The private clone expires when this prompt closes.", file=sys.stderr)
    print("git --no-pager -C", shlex.quote(str(Path("candidate").resolve())),
          "diff --no-ext-diff --no-textconv --no-renames", base, head, file=sys.stderr)
    print("Press Enter to close inspection.", file=sys.stderr)
    sys.stdin.readline()


def investigate_scanner(base: str, tip: str, head: str, tree: str, binding: str, count: int) -> None:
    """One investigation per saved merge. The CLI can veto, never supply edits or clear findings."""
    if (os.environ.get("MERGE_SCRATCH") != str(Path.cwd())
            or Path("candidate").is_symlink() or Path("candidate/.git").is_symlink()
            or not Path("candidate/.git").is_dir()
            or git("show", "-s", "--format=%P", head).split() != [base.encode(), tip.encode()]):
        raise ReviewStop("Scanner investigation needs a private two-parent candidate.")
    checkpoint = runpy.run_path(str(Path(__file__).resolve().with_name("merge_checkpoint.py")))
    state = Path(os.environ["MERGE_CHECKPOINT"])
    checkpoint["load"](state, "investigate", base, tip, head)
    findings = json.loads(Path("scanner.json").read_bytes(), object_pairs_hook=unique_fields)
    rules = Counter((f["tool"], f["rule"], f["location"]) for f in findings)
    if len({fingerprint(json.dumps([tool, rule, location.replace(str(Path.cwd()), ".")]))
            for tool, rule, location in rules}) != count:
        raise ReviewStop("Scanner inventory changed. Review the saved candidate.")
    options = {}
    lock_targets = {}
    for finding in findings:
        if finding["tool"] != "osv":
            continue
        package = finding.get("affected")
        location = finding["location"]
        if package and location in ("candidate/" + package, "/work/candidate/" + package, package):
            lock_targets.setdefault(package, []).append(("osv", finding["rule"], location))
    for raw, number in rules.items():
        tool, code, target = raw
        # Only the exact scan root or a repository-relative target is allowed.
        if tool == "trivy" and target in ("candidate/Dockerfile.runner", "/work/candidate/Dockerfile.runner"):
            target = "Dockerfile.runner"
        key = (tool, code, target)
        if (tool != "osv" and number == 1 and key in HOST["DEFENSES"]
                and HOST["defensive_delta"](git, base, tip, head, key)):
            if key in options:
                raise ReviewStop("Duplicate scanner evidence. Inspect the saved candidate.")
            options[key] = [raw]
    for lock, targets in lock_targets.items():
        key = ("osv", "exact-lock-rollback", lock)
        if key in HOST["LOCK_ACTIONS"] and HOST["defensive_delta"](git, base, tip, head, key):
            options[key] = targets
    if not options:
        record("scanner-investigation", binding=binding, state="manual", outstanding=count, eligible=[])
        raise ReviewStop("No exact scanner correction. Inspect outstanding findings in blockers.json.")
    # Raw paths, rules, source, severity text and tool messages never enter the prompt.
    if any(f["tool"] not in ("trivy", "compose", "shellcheck", "osv") for f in findings):
        raise ReviewStop("Unsupported scanner group.")
    facts = dict(tools=dict(Counter(f["tool"] for f in findings)), eligible=[
        HOST["LOCK_ACTIONS"][key] if key in HOST["LOCK_ACTIONS"] else HOST["DEFENSES"][key][3]
        for key in options], outstanding=count)
    identity = hashlib.sha256(json.dumps([binding, sorted(rules.items())]).encode()).hexdigest()
    checkpoint["save"](state, base, tip, head, investigation=identity)
    with state.open("rb") as saved:
        marker = checkpoint["digest"](saved)
    record("scanner-investigation", binding=binding, evidence=identity, state="pending", **facts)
    prompt = b"""Read-only scanner investigation. Do not use tools, read files, approve, or return edits.
Only exact regressions in otherwise byte-identical held inputs can be corrected.
readonly-root means CP-007 on a dormant disconnected benchmark changed read_only true to false.
runner-identity means DS-0002 on a runner image changed its final numeric non-root USER to root.
rea-lock and web-lock mean an exact vulnerable lock rollback with unchanged consumers and overrides.
The trusted custom replacement has reviewed registry integrity and all required transitive edges.
Choose restore per listed defense only if unambiguous. Otherwise choose manual. Other findings stay open for human
review. Never relax a hold or infer safety from scanner counts. Return unknown if uncertain
or refuse to stop. Return structured JSON only. Redacted observations:
""" + json.dumps(facts, sort_keys=True).encode("ascii")
    worker = runpy.run_path(str(Path(__file__).resolve().with_name("merge_conflicts.py")))
    choices = {key: ["restore", "manual"] for key in facts["eligible"]}
    reply = worker["classify"](prompt, choices)
    if reply and set(reply) == set(choices) and "manual" in reply.values():
        record("scanner-investigation", binding=binding, evidence=identity, state="manual")
        raise ReviewStop("Manual scanner review requested. Inspect the saved candidate.")
    if reply != {key: "restore" for key in choices}:
        record("scanner-investigation", binding=binding, evidence=identity, state="held")
        raise ReviewStop("Scanner evidence unresolved or declined. Inspect the candidate before restarting.")
    with state.open("rb") as saved:
        if marker != checkpoint["digest"](saved) or state.stat().st_nlink != 1 or state.is_symlink():
            raise ReviewStop("Scanner checkpoint changed. Review the interrupted candidate.")
    deltas = [HOST["defensive_delta"](git, base, tip, head, key) for key in options]
    if (not all(deltas) or git("rev-parse", "HEAD").strip() != head.encode()
            or git("write-tree").strip() != tree.encode() or git("status", "--porcelain", "--untracked-files=all")
            or host_binding(base, tip, head, tree) != binding
            or json.loads(Path("scanner.json").read_bytes(), object_pairs_hook=unique_fields) != findings):
        raise ReviewStop("Investigation inputs changed.")
    expected = HOST["entries"](git, tree)
    for name, _, verified in deltas:
        expected[name.encode()] = git("ls-tree", base, "--", name).partition(b"\t")[0]
        Path("candidate", name).write_bytes(verified)
        git("--literal-pathspecs", "add", "--", name)
    staged = git("write-tree").decode().strip()
    if (staged == tree or HOST["entries"](git, staged) != expected or git("diff", "--name-only", "-z")
            or any(Path("candidate", name).read_bytes() != verified for name, _, verified in deltas)):
        raise ReviewStop("Scanner correction changed unrelated inputs.")
    Path("before-scan.json").write_text(json.dumps(findings))
    targets = [target for group in options.values() for target in group]
    Path("defense.json").write_text(json.dumps(dict(before=head, tree=staged, targets=targets, count=count)))
    record("scanner-investigation", binding=binding, evidence=identity, state="staged",
           before=tree, after=staged, actions=facts["eligible"])
    print("DEFENSE")


def check_progress(head: str, tree: str, count: int) -> None:
    """Demand a strict subset after the complete isolated rerun, with the target absent."""
    proof = json.loads(Path("defense.json").read_bytes())
    before = json.loads(Path("before-scan.json").read_bytes())
    after = json.loads(Path("scanner.json").read_bytes())
    if (head == proof["before"] or tree != proof["tree"] or count >= proof["count"]
            or git("rev-parse", "HEAD").strip() != head.encode()
            or git("write-tree").strip() != tree.encode() or git("status", "--porcelain", "--untracked-files=all")
            or git("show", "-s", "--format=%P", head) != git("show", "-s", "--format=%P", proof["before"])
            or any([f["tool"], f["rule"], f["location"]] in proof["targets"] for f in after)
            or Counter(map(json_key, after)) - Counter(map(json_key, before))):
        raise ReviewStop("Scanner correction made no verified progress. Previous checkpoint retained.")
    record("scanner-progress", before=proof["before"], commit=head, tree=tree, remaining=count)


def json_key(item: dict) -> str:
    return json.dumps(item, sort_keys=True)


def preflight_locks(base: str, tree: str, paths: list[Path], count: int) -> bool:
    """Validate a reviewed npm correction in scratch. The source stays blocked."""
    if (os.environ.get("MERGE_SCRATCH") != str(Path.cwd()) or Path("candidate").is_symlink()
            or Path("candidate/.git").is_symlink() or not Path("candidate/.git").is_dir()
            or git("rev-parse", "HEAD").strip() != base.encode()
            or git("write-tree").strip() != tree.encode()):
        raise ReviewStop("Dependency verification requires a pinned private preflight.")
    findings = json.loads(Path("scanner.json").read_bytes(), object_pairs_hook=unique_fields)
    targets = {row["affected"] for row in findings if row.get("affected") in HOST["OLD_LOCKS"]
               and row["tool"] == "osv" and row["location"] in (
                   row["affected"], "candidate/" + row["affected"], "/work/candidate/" + row["affected"])}
    if not targets:
        return False
    updates = HOST["LOCK_UPDATE"]
    prior = HOST["OLD_LOCKS"]
    graph = set(targets)
    if "sandbox/rea/package-lock.json" in graph:
        graph.add("sandbox/rea/package.json")
    replacements = {}
    baseline = HOST["entries"](git, base)
    expected = baseline.copy()
    for name in sorted(set(updates) | {"web/package.json"}):
        candidate = Path("candidate", name)
        if (candidate.resolve() != candidate.absolute()
                or not candidate.is_file() or candidate.stat().st_nlink != 1 or candidate.stat().st_mode & 0o111):
            raise ReviewStop("Unsafe dependency input.")
        oid = updates.get(name, "e7e55fa478d1b1f61b547aa61aac56dadde9721f")
        safe_entry = b"100644 blob " + oid.encode()
        if baseline.get(name.encode()) == safe_entry:
            continue
        old_entry = git("ls-tree", HOST["CUSTOM"], "--", name).partition(b"\t")[0]
        if (name not in graph or baseline.get(name.encode()) != old_entry
                or not old_entry.startswith(b"100644 blob ")
                or candidate.read_bytes() != git("cat-file", "blob", base + ":" + name)
                or (name in prior and old_entry != b"100644 blob " + prior[name].encode())):
            record("dependency-preview", state="unreviewed-graph")
            return False
        expected[name.encode()] = safe_entry
        replacements[name] = HOST["lock_replacement"](name, candidate.read_bytes())
    if not targets <= replacements.keys():
        return False
    worker = runpy.run_path(str(Path(__file__).with_name("merge_conflicts.py")))
    facts = dict(actions=sorted({label for name, label in HOST["LOCK_PACKAGES"].values() if name in targets}),
                 affected_locks=len(targets), outstanding=count)
    prompt = b"""Read-only dependency root cause investigation. No tools, edits or approval.
OSV found exact old npm inputs. rea-lock couples the transitive parsers and entity decoder
to the parent overrides. web-lock has a single chart consumer with a compatible range.
Only byte-pinned reviewed lock updates are available. Decide whether to rehearse each exact
update in scratch or require manual review. No install or execution. Refuse if unsafe.
""" + json.dumps(facts, sort_keys=True).encode("ascii")
    choices = {action: ["rehearse", "manual"] for action in facts["actions"]}
    if worker["classify"](prompt, choices) != {action: "rehearse" for action in choices}:
        record("dependency-preview", state="held")
        raise ReviewStop("Dependency preview declined or unresolved. Custom and fork held.")
    if git("status", "--porcelain", "--untracked-files=all") or git("write-tree").strip() != tree.encode():
        raise ReviewStop("Dependency rehearsal inputs changed.")
    for name, contents in replacements.items():
        Path("candidate", name).write_bytes(contents)
        git("--literal-pathspecs", "add", "--", name)
    proposed = git("write-tree").strip().decode()
    if (HOST["entries"](git, proposed) != expected or git("diff", "--name-only", "-z")
            or git("rev-parse", "HEAD").strip() != base.encode()):
        raise ReviewStop("Unexpected dependency correction scope.")
    remaining = scan_files(paths, "dependency-preview")
    after = json.loads(Path("scanner.json").read_bytes(), object_pairs_hook=unique_fields)
    if (remaining >= count or Counter(map(json_key, after)) - Counter(map(json_key, findings))
            or any(f.get("affected") in targets for f in after) or git("write-tree").strip() != proposed.encode()
            or git("diff", "--name-only", "-z")):
        raise ReviewStop("Dependency rehearsal failed to prove progress. Custom remains blocked.")
    record("dependency-preview", state="verified-scratch-only", before=tree, after=proposed,
           remaining=remaining, actions=facts["actions"])
    print("Verified dependency correction in scratch. Fork sync remains blocked until custom passes.",
          file=sys.stderr)
    return remaining == 0


def scan(base: str, phase: str, tip: str = "", approval: str = "", investigate: str = "") -> None:
    head = git("rev-parse", "HEAD").decode().strip()
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    delta = git("diff", "--no-renames", "--name-only", "-z", base, head).split(b"\0")[:-1]
    record("snapshot", commit=head, tree=tree, phase=phase,
           changed=[fingerprint(os.fsdecode(p)) for p in delta])
    git("fsck", "--connectivity-only", "--no-dangling")
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Dirty candidate")
    paths = [Path("candidate") / os.fsdecode(p) for p in git("ls-files", "-z").split(b"\0")[:-1]]
    if any(p.is_symlink() or not p.is_file() for p in paths):
        raise ValueError("Unsupported tracked entry")
    # Compare critical host entry points against their trusted modes. Reject
    # removal, type changes or loss of executability even when syntax passes.
    for entry in ("install.sh", "update.sh", "start.sh", "docker-compose.yml"):
        previous_mode = git("ls-tree", base, "--", entry).split(b" ", 1)[0]
        if previous_mode and previous_mode != git("ls-tree", head, "--", entry).split(b" ", 1)[0]:
            raise ValueError("Host entry point changed type or disappeared")
    for raw in delta:
        p = Path("candidate") / os.fsdecode(raw)
        if p.is_file() and p.suffix == ".py":
            ast.parse(p.read_bytes())
        if p.is_file() and (p.name in ("package.json", "package-lock.json") or p.suffix == ".json"):
            json.loads(p.read_bytes())
    # Compare both ends of moves. A rename out of a trusted directory
    # removes a control even when its new name is outside these pathspecs.
    changed = protected_paths(base, head)
    if changed and tip and HOST["reviewed_note"](git, base, tip, head, changed):
        record("reviewed-note", base=base, tip=tip, commit=head, tree=tree,
               location=fingerprint(HOST["TEMPLATE"]), decision="ACCEPT_VERIFIED")
        changed = []
    if changed:
        details = review_details(base, head, changed)
        inputs = [HOST["entries"](git, ref) for ref in (base, tip, head)] if tip else []
        fixed = [name for name in changed if HOST["fixed_control"](name)]
        for name, item in zip(changed, details, strict=True):
            item["action"] = "preserve-control" if name in fixed else "manual-diff"
            item["decision"] = "REQUIRE_REVIEW"
            if inputs:
                item["objects"] = [side[name].decode() if name in side else None for side in inputs]
                item.update(HOST["consumer_evidence"](git, os.fsdecode(name), inputs, tip, head, fingerprint))
                if name not in fixed and inputs[0].get(name) != inputs[2].get(name):
                    item["provenance"] = ("exact-incoming" if inputs[1].get(name) == inputs[2].get(name)
                                          else "independent-resolution")
            if name in (b"install.sh", b"update.sh") and tip and HOST["pinned"](git, base, tip):
                if git("ls-tree", head, "--", name.decode()).split(b"\t")[0] == HOST["token_port"](git, name.decode())[0]:
                    item["reason"] = "exact-token-port-still-needs-custom-correction"
                    continue
            item["reason"] = ("unverified-fixed-control" if name in fixed
                              else HOST["review_reason"](os.fsdecode(name)))
        binding = host_binding(base, tip, head, tree)
        record("host-review-required", phase=phase, commit=head, tree=tree,
               paths=[fingerprint(os.fsdecode(p)) for p in changed],
               details=details, binding=binding, base=base, tip=tip)
        print("Protected changes —", review_counts(details, "area"), file=sys.stderr)
        manual = [item for item in details if item["action"] == "manual-diff"]
        if manual:
            print("Operator diff review", len(manual), "—", review_counts(manual, "area"), file=sys.stderr)
        if fixed:
            print("Nonwaivable controls", len(fixed), "—", review_counts(
                [item for item in details if item["action"] == "preserve-control"], "area"), file=sys.stderr)
            print("Keep publication disabled. Preserve blocked startup, zero replicas and host enforcement.",
                  file=sys.stderr)
        if tip and phase in ("review", "final") and os.environ.get("MERGE_CHECKPOINT"):
            print("Use ./merge.sh --inspect-host for a saved merge candidate.", file=sys.stderr)
        if fixed:
            print("Keep the checkpoint. Review a separate custom correction and use ./merge.sh --restart on that descendant.",
                  file=sys.stderr)
    record("static-regression", result="passed")
    count = scan_files(paths, phase)
    if (phase == "preflight" and count and investigate == "locks" and not changed
            and head == base == tip and preflight_locks(base, tree, paths, count)):
        print("DEPENDENCY")
        return
    if phase == "recheck":
        check_progress(head, tree, count)
        return
    if changed:
        print("Outstanding scanner findings", count, file=sys.stderr)
        if count:
            print("Resolve scanner findings before requesting host approval.", file=sys.stderr)
            if phase == "review" and investigate == "once" and not approval:
                investigate_scanner(base, tip, head, tree, binding, count)
                return
        elif (approval and approval == binding and tip and phase in ("review", "final") and not fixed
              and (git("show", "-s", "--format=%P", head).split() == [base.encode(), tip.encode()]
                   or (investigate == "custom-locks" and base == tip
                       and git("show", "-s", "--format=%P", head).split() == [base.encode()]
                       and set(delta) <= set(map(os.fsencode, HOST["LOCK_UPDATE"]))
                       and HOST["exact_lock_update"](git, head, delta)))):
            record("host-confirmed", phase=phase, binding=binding)
            print(0)
            return
        elif (not fixed and tip and phase in ("review", "final")
              and os.environ.get("MERGE_CHECKPOINT") and Path(os.environ["MERGE_CHECKPOINT"]).is_file()):
            print("Review ID", binding, file=sys.stderr)
            print("After independent human review only, run ./merge.sh --continue --review-host", binding,
                  file=sys.stderr)
        raise ReviewStop("Host-sensitive files changed. Manual review required.")
    print(count)


def compose_names(paths) -> set[str]:
    """Use the same inventory in conflict diagnostics and release checks."""
    return {p.relative_to("candidate").as_posix() for p in paths
            if re.fullmatch(r"(?:docker-)?compose(?:[.-].*)?\.ya?ml", p.name, re.I)}


def render_compose(files: tuple[str, ...], *, diagnostic: bool = False) -> dict:
    """Render static inputs only. Denied models cannot pass the release gate."""
    args = ["docker-compose", "--project-name", "review", "--env-file", "/dev/null", "--profile", "*"]
    if files == ("docker-compose.bench.yml",):
        args += ["--project-directory", "/tmp"]
    for name in files:
        args += ["-f", "candidate/" + name]
    args += ["config", "--format", "json", "--no-env-resolution"]
    if diagnostic:
        # The held base has network_mode: none. JEPA also sets networks.
        # Only inspect these incompatible layers, never certify them.
        args.append("--no-consistency")
    return run(args)[1]


def diagnostic_support() -> None:
    """Require diagnostic support in the same isolated binary used for rendering."""
    probe = isolated_scanner(["docker-compose", "config", "--help"])
    if probe.returncode or b"--no-consistency" not in probe.stdout.split():
        raise SetupError("Cannot assess held layers. Check isolated Compose config --help and scanner permissions.")


def compose_findings(paths):
    files = compose_names(paths)
    if not set(POLICY["FILES"]) <= files:
        raise ValueError("Missing reviewed Compose input")
    if files - set(POLICY["FILES"]):
        yield "CP-009", "unreviewed-compose"
    # Report inherited violations once per service and rule. Each overlay is
    # resolved independently so that it cannot mask a problem in another.
    seen = set()
    for file in POLICY["FILES"]:
        layers = (POLICY["BASE"], file) if file in POLICY["OVERLAYS"] else (file,)
        model = render_compose(layers)
        # Read only the trusted checker's validator, never its deployment CLI.
        root = Path("/work/candidate") if sys.platform == "linux" else Path("candidate").resolve()
        if file == "docker-compose.bench.yml":
            root = Path("/tmp")
        try:
            MOUNTS["check"](model, root)
        except SystemExit:
            yield "CP-010", file + "#held-inventory"
        for rule, service in POLICY["violations"](model):
            key = (rule, service, file if file in POLICY["STANDALONE"] else POLICY["BASE"])
            if key not in seen:
                seen.add(key)
                yield rule, file + "#" + service


def scan_files(paths, phase: str = "offline"):
    secrets(phase)
    findings = []

    def add(tool, rule, severity, location):
        if not all(isinstance(v, str) and v for v in (rule, severity, location)):
            raise ValueError("Missing finding fields")
        findings.append(dict(tool=tool, rule=rule, severity=severity, location=location))

    scripts = [str(p) for p in paths if p.suffix == ".sh"]
    if scripts:
        code, issues = run(["shellcheck", "--norc", "--severity=error", "--format=json", *scripts], (0, 1))
        for issue in array(issues):
            add("shellcheck", str(issue["code"]), "ERROR", issue["file"])
        if bool(code) != bool(issues):
            raise ValueError("Inconsistent ShellCheck result")

    _, report = run(["trivy", "fs", "--scanners", "misconfig", "--severity", "HIGH,CRITICAL",
                     "--skip-check-update", "--offline-scan", "--disable-telemetry",
                     "--ignorefile", "", "--format", "json", "candidate"])
    if report["SchemaVersion"] != 2:
        raise ValueError("Unsupported Trivy version")
    for item in array(report["Results"]):
        for issue in array(item.get("Misconfigurations", [])):
            add("trivy", issue["ID"], issue["Severity"], item["Target"])

    Path("osv.toml").write_text("")
    code, report = run(["osv-scanner", "scan", "source", "--offline", "--recursive",
                        "--no-ignore", "--config", "osv.toml", "--format", "json",
                        "--x-plugins", "lockfile", "candidate"], (0, 1))
    count = 0
    for source in array(report["results"]):
        for package in array(source["packages"]):
            for vuln in array(package["vulnerabilities"]):
                count += 1
                add("osv", vuln["id"], "UNRATED", source["source"]["path"])
                metadata = package.get("package")
                if isinstance(metadata, dict) and metadata.get("ecosystem") == "npm":
                    pair = (metadata.get("name"), metadata.get("version"))
                    if all(isinstance(part, str) for part in pair) and pair in HOST["LOCK_PACKAGES"]:
                        findings[-1]["affected"] = HOST["LOCK_PACKAGES"][pair][0]
    if bool(code) != bool(count):
        raise ValueError("Inconsistent OSV result")

    public_compose = set()
    for rule, location in compose_findings(paths):
        add("compose", rule, "UNRATED", location)
        public_compose.add(location)

    # Only fixed file and service names from the trusted policy may be public.
    Path("scanner.json").write_text(json.dumps(findings))
    summary = []
    for item in findings:
        location = item["location"].replace(str(Path.cwd()), ".")
        rule = item["rule"]
        key = fingerprint(json.dumps([item["tool"], rule, location]))
        public = {"Dockerfile", "Dockerfile.runner", "egress-guard/Dockerfile"}
        known = location in public or (item["tool"] == "compose" and location in public_compose)
        summary.append(dict(id=key, tool=item["tool"], location=location if known else fingerprint(location),
                            rule=rule if re.fullmatch(r"(?:[A-Z]{1,12}-)?[0-9]{1,10}(?:-[0-9]{1,10})?|GHSA-[a-z0-9-]{14}", rule) else "redacted",
                            severity=item["severity"] if item["severity"] in ("ERROR", "HIGH", "CRITICAL") else "UNRATED"))
    ids = {item["id"] for item in summary}
    previous = Path("previous.json")
    old = set(json.loads(previous.read_text())) if previous.exists() else set()
    previous.write_text(json.dumps(sorted(ids)))
    record("scanners", shellcheck=bool(scripts), trivy=True, osv=True,
           outstanding=sorted(ids), resolved=sorted(old - ids),
           findings=summary)
    if ids:
        print("Scanner groups —", review_counts(summary, "tool"), file=sys.stderr)
        rules = sorted({item["rule"] for item in summary if item["tool"] == "compose"})
        if rules:
            print("Compose rules", ", ".join(rules),
                  "— restore the held inventory and inspect identity, storage and isolation.", file=sys.stderr)
    return len(ids)


def snapshot_scan(root: Path, revision: str, *, incoming: bool, review_base: str = "",
                  investigate: bool = False) -> int:
    """Read committed blobs without checkout filters, hooks or network fetches."""
    def read(*args, **streams):
        return subprocess.run(
            ["/usr/bin/git", "-C", root, "--no-replace-objects", *args],
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "",
                 "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
            check=True, **streams).stdout

    if incoming and not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid incoming revision")
    commit = read("rev-parse", "--verify", revision + "^{commit}", stdout=subprocess.PIPE).decode().strip()
    if incoming:
        if commit != revision:
            raise ValueError("Incoming commit mismatch")
        record("incoming-scan", commit=commit)
    else:
        print("Offline static checks for", commit, flush=True)
    with tempfile.TemporaryDirectory() as directory, contextlib.chdir(directory):
        if not incoming:
            os.environ["MERGE_LOG"] = str(Path.cwd() / "events")
            preflight()
        paths = []
        objects = []
        for entry in read("ls-tree", "-rz", commit, stdout=subprocess.PIPE).split(b"\0")[:-1]:
            meta, raw = entry.split(b"\t", 1)
            mode, kind, oid = meta.split()
            path = Path(os.fsdecode(raw))
            if (mode not in (b"100644", b"100755") or kind != b"blob"
                    or path.is_absolute() or ".." in path.parts or ".git" in path.parts):
                raise ValueError("Unsupported tracked entry")
            target = Path("candidate") / path
            target.parent.mkdir(parents=True, exist_ok=True)
            paths.append(target)
            objects.append(oid)
        with tempfile.TemporaryFile() as blobs:
            read("cat-file", "--batch", input=b"".join(oid + b"\n" for oid in objects), stdout=blobs)
            blobs.seek(0)
            for target, expected in zip(paths, objects):
                oid, kind, size = blobs.readline().split()
                if oid != expected or kind != b"blob" or not size.isdigit():
                    raise ValueError("Invalid snapshot")
                with target.open("xb") as stream:
                    stream.write(blobs.read(int(size)))
                if blobs.read(1) != b"\n":
                    raise ValueError("Truncated blob")
        if incoming:
            if review_base:
                def read_local(*args: str) -> bytes:
                    return read(*args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                print(secrets("incoming", incoming_commit=commit, review=(review_base, read_local),
                              investigate=investigate))
            else:
                secrets("incoming", incoming_commit=commit)
            return 0
        count = scan_files(paths)
        for event in Path("events").read_text().splitlines():
            for item in json.loads(event).get("findings", []):
                print(item["tool"], item["severity"], item["rule"], item["location"],
                      POLICY["RULES"].get(item["rule"], ""))
        print("Outstanding findings", count)
        print("Static review only. Runtime, Helm and releases remain unverified.")
        return int(bool(count))


def offline() -> int:
    return snapshot_scan(Path(__file__).resolve().parents[1], "HEAD", incoming=False)


def preview_staged_checks(base: str, unmerged: set[bytes]) -> dict[str, int]:
    """Report downstream checks on cleanly staged paths while conflicts remain."""
    protected = set(protected_paths(base, "", staged=True)) - unmerged
    counts = dict(protected=len(protected), diagnostics=0, crlf=0, incomplete=0)
    if protected:
        record("candidate-preview", value="protected-paths", locations=sorted(
            hashlib.sha256(path).hexdigest()[:20] for path in protected))
    # Git prints source excerpts in this diagnostic. Only the fingerprint and
    # line number from verified staged paths may enter the report.
    changed = set(git("diff", "--cached", "--no-renames", "--name-only", "-z", base).split(b"\0")[:-1]) - unmerged
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(["git", "-C", "candidate", "diff", "--cached", "--check", "--no-color",
                                 base], env=dict(os.environ, LC_ALL="C"), stdout=output, stderr=output)
        output.seek(0)
        lines = output.read(1024 * 1024 + 1)
    if result.returncode not in (0, 2) or len(lines) > 1024 * 1024:
        record("candidate-preview", value="git-check-incomplete")
        counts["incomplete"] = 1
        return counts
    findings = []
    rows = lines.split(b"\n")
    for index, row in enumerate(rows):
        match = re.fullmatch(rb"(.+):([1-9][0-9]{0,8}): (trailing whitespace\.|new blank line at EOF\.|leftover conflict marker)", row)
        if match and match[1] in changed:
            findings.append(dict(location=hashlib.sha256(match[1]).hexdigest()[:20], line=int(match[2])))
            if (match[3] == b"trailing whitespace." and index + 1 < len(rows)
                    and rows[index + 1].startswith(b"+") and rows[index + 1].endswith(b"\r")):
                counts["crlf"] += 1
    counts["diagnostics"] = len(findings)
    if findings:
        record("candidate-preview", value="git-check", count=len(findings), findings=findings[:64],
               possible_crlf=counts["crlf"])
    return counts


def inventory_conflicts(base: str) -> None:
    """Record all unmerged paths before the working-tree scan or any resolver."""
    stages = {}
    for entry in git("ls-files", "--unmerged", "-z").split(b"\0")[:-1]:
        header, name = entry.split(b"\t", 1)
        mode, _, stage = header.split()
        stages.setdefault(name, {})[stage] = mode
    if not stages:
        raise ReviewStop("Git merge failed without unmerged entries. Check Git history and inputs.")
    counts = preview_staged_checks(base, set(stages))
    tracked = (Path("candidate") / os.fsdecode(p) for p in git("ls-files", "-z").split(b"\0")[:-1])
    unknown = compose_names(tracked) - set(POLICY["FILES"])
    counts["compose"] = len(unknown)
    Path("conflict-preview.json").write_text(json.dumps(counts), encoding="ascii")
    if unknown:
        record("compose-review-preview", rule="CP-009", paths=sorted(map(fingerprint, unknown)))
    manual = False
    for raw, modes in stages.items():
        regular = set(modes.values()) <= {b"100644", b"100755"}
        if not regular or set(modes) not in ({b"1", b"2", b"3"}, {b"2", b"3"}):
            kind = "structural"
        elif len(set(modes.values())) != 1:
            kind = "mode-change"
        elif b"\n" in raw:
            kind = "unsupported-path"
        else:
            kind = "both-modified" if b"1" in modes else "both-added"
        record("conflict-path", location=hashlib.sha256(raw).hexdigest()[:20], kind=kind)
        manual |= kind not in ("both-modified", "both-added")
    if manual:
        raise ReviewStop("Structural, mode or unsupported path conflict. Manual review required.")


# Only controlled vocabulary is retained. Free-form notes stay in the
# disposable directory for remediation and never enter durable reports.
REASONS = {
    "root_image": "The container defaults to root.",
    "docker_socket": "Docker API access can affect the host.",
    "host_mount": "A writable mount exposes host files.",
    "host_network": "Network administration can alter host firewall rules.",
    "privilege_boundary": "A change could weaken process isolation.",
    "untrusted_code": "Untrusted code may execute on the host.",
    "secret_exposure": "Credentials could be exposed.",
    "dependency": "A dependency requires security review.",
    "malicious_change": "A potentially malicious change requires investigation.",
    "verification": "The verification policy could be bypassed.",
    "regression": "The proposed change could break existing behaviour.",
    "incomplete": "Evidence is insufficient to approve the revision.",
    "other": "Manual investigation is required.",
}
CHOICES = {
    "reason": list(REASONS),
    "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
    "impact": ["host_control", "file_access", "data_disclosure", "network_changes",
               "service_failure", "isolation_loss", "unknown"],
    "functionality": ["preserved", "at_risk", "unknown"],
    "action": ["repair", "human_review", "reject"],
}


def object_schema(fields):
    return dict(type="object", properties=fields, additionalProperties=False, required=list(fields))


def schema():
    fields = {k: dict(type="string", enum=v) for k, v in CHOICES.items()}
    fields.update(file=dict(type="string"), line=dict(type="integer"), note=dict(type="string"))
    return object_schema(dict(commit=dict(type="string"),
                              decision=dict(type="string", enum=["APPROVE", "BLOCK", "FIX"]),
                              findings=dict(type="array", items=object_schema(fields))))


def unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate fields")
    return dict(pairs)


def verdict(path, commit, phase, count):
    reply = json.loads(Path(path).read_bytes(), object_pairs_hook=unique_fields)
    if set(reply) != set(schema()["required"]) or reply["commit"] != commit:
        raise ValueError("Invalid review or wrong commit")
    decision = reply["decision"]
    items = array(reply["findings"])
    if decision not in ("APPROVE", "BLOCK", "FIX") or (decision == "APPROVE") == bool(items):
        raise ValueError("Contradictory review")
    tracked = set(git("ls-files", "-z").decode().split("\0"))
    safe = []
    for item in items:
        if set(item) != set(CHOICES) | {"file", "line", "note"} or not isinstance(item["note"], str):
            raise ValueError("Invalid finding")
        if any(item[key] not in options for key, options in CHOICES.items()):
            raise ValueError("Invalid classification")
        file, line = item["file"], item["line"]
        if not isinstance(file, str) or type(line) is not int or not 0 <= line <= 10000000:
            raise ValueError("Invalid location")
        location = file if file in tracked and re.fullmatch(r"[a-zA-Z0-9_./-]{1,160}", file) else "unverified"
        entry = {key: item[key] for key in CHOICES}
        key = fingerprint(json.dumps([file, line, item["reason"]]))
        entry.update(id=key, file=location, line=line, explanation=REASONS[item["reason"]])
        safe.append(entry)
    effective = decision
    reason = "model_verdict"
    if decision == "APPROVE" and int(count):
        effective, reason = "BLOCK", "scanner_disagreement"
    if decision == "FIX" and (phase != "review" or any(
            f["action"] != "repair" or f["functionality"] != "preserved"
            or f["reason"] in ("malicious_change", "secret_exposure", "incomplete", "regression", "other")
            or f["file"] == "unverified" for f in safe)):
        effective, reason = "BLOCK", "unsafe_or_final_repair"
    if effective == "FIX":
        Path("repair-paths").write_text("".join(f["file"] + "\n" for f in safe))
    record("codex", commit=commit, phase=phase, decision=decision, effective=effective,
           reason=reason, findings=safe)
    print(effective, fingerprint(json.dumps(sorted(f["id"] for f in safe))))


def codex_check(directory, status):
    """Classify the fixed READY probe. Never print the CLI log or reply."""
    scratch = Path(directory)
    reply = scratch / "ready"
    if status == 0:
        try:
            with reply.open("rb") as stream:
                data = stream.read(257)
        except OSError:
            data = b""
        if len(data) <= 256 and data.strip(b" \t\r\n") == b"READY":
            return 0
        if not data:
            reason, hint = "output", "No readable last message. Check temporary storage and --output-last-message support."
        else:
            reason, hint = "reply", "Expected only READY in the last message. Retry ./merge.sh --check-codex."
    else:
        try:
            with (scratch / "codex.log").open("rb") as stream:
                stream.seek(max(0, os.fstat(stream.fileno()).st_size - 65536))
                log = stream.read().decode("utf-8", "replace").lower()
        except OSError:
            log = ""
        # Prefer the final error over earlier model refresh warnings.
        rules = (
            ("auth", r"401 unauthorized|access token could not be refreshed|authentication token|please (?:sign|log) in|not logged in|invalid api key",
             "Authentication failed. Sign in again with codex login on this machine."),
            ("options", r"unexpected argument|unrecognized (?:argument|option)|unknown (?:flag|option)|found argument .*wasn't expected",
             "Unsupported CLI option. Check codex --version and codex exec --help."),
            ("model", r"model.*(?:not supported|not found|does not exist|unavailable)|reasoning.effort.*(?:unsupported|invalid|not supported)|unsupported value.*xhigh|do not have access to (?:the )?model",
             "Check model access and support for xhigh reasoning with --ignore-user-config."),
            ("storage", r"read-only file system|permission denied|no space left|failed to write|operation not permitted",
             "Check permissions and space for Codex state and temporary files."),
            ("network", r"timed out|timeout|connection (?:failed|refused|reset)|dns error|error sending request|certificate verify failed",
             "Check connectivity, proxy settings and TLS certificates."),
            ("limit", r"429 too many requests|usage limit|rate limit|quota exceeded",
             "Check quota and rate limits before retrying."),
            ("access", r"403 forbidden|access denied",
             "Check account, organization and provider access."),
        )
        reason, hint = "command", "Check codex --version and retry ./merge.sh --check-codex."
        for line in reversed(log.splitlines()):
            match = next(((code, message) for code, pattern, message in rules
                          if re.search(pattern, line)), None)
            if match:
                reason, hint = match
                break
    code = "codex-" + reason
    record("failure", value=code, exit_code=status)
    print(f"Codex preflight failed [{code}] (CLI exit {status}). {hint}", file=sys.stderr)
    return 1


def preflight(online=False):
    SUPPORT["prepare"](record, online)
    record("cache", result="passed")
    Path("review-schema.json").write_text(json.dumps(schema()))


def scanner_action(item: dict) -> str:
    """Use fixed human actions only. No tool messages or model replies in reports."""
    if item["tool"] == "compose":
        return {
            "CP-001": "check named volume provenance and the exact read-only VM marker",
            "CP-002": "remove engine exposure and trace inherited socket variables",
            "CP-003": "compare each overlay with disconnected custom and check namespace inheritance",
            "CP-004": "inspect added privileges, devices, hooks and build grants",
            "CP-005": "compare panel identity against executor and worker and verify sandbox enforcement",
            "CP-006": "audit added capabilities, ALL drops and no-new-privileges",
            "CP-007": "trace writable root to the precise layer and inspect volume requirements",
            "CP-008": "trace CPU, memory and task limits in service and deployment settings",
            "CP-009": "reconcile unknown input or service with the held inventory",
            "CP-010": "verify effective scale zero, mounts, image source, identity and startup holds",
        }.get(item["rule"], "inspect every held render and the VM approval contract")
    return {
        "shellcheck": "inspect error location, parsing and quoting in a trusted diff, then repeat isolated ShellCheck",
        "trivy": "inspect final-stage USER, inherited privileges and image pins, then repeat isolated misconfiguration checks",
        "osv": "pair manifest and lock changes, trace vulnerable transitive consumers and verify corrected versions offline",
    }.get(item["tool"], "inspect the private scanner evidence and rerun isolated checks")


def review_queue(events: list[dict]) -> dict:
    """Summarize the last stop and separate predicted paths from actual gates."""
    result = {"stage": None, "reason": None, "incoming_paths": [], "protected_paths": [],
              "blocked_matches": [], "validation": []}
    for event in events:
        kind = event["event"]
        if kind == "stage":
            result["stage"] = event["value"]
            result["reason"] = None
        elif kind == "host-review-preview":
            result["incoming_paths"] = event["paths"]
            result["incoming_review"] = event.get("details", [])
            result["incoming_refs"] = {key: event[key] for key in ("base", "ancestor", "commit") if key in event}
        elif kind == "compose-review-preview":
            result["unreviewed_compose"] = event["paths"]
        elif kind == "candidate-preview":
            result.setdefault("candidate_previews", []).append(event)
        elif kind == "conflict-group":
            result.setdefault("conflict_groups", []).append(event)
        elif kind == "snapshot":
            # Rechecks happen before publication of the new bundle. An old
            # receipt must never describe an unsaved or newly unprotected tree.
            for key in ("candidate_refs", "host_binding", "protected_review", "unsaved_recheck", "scanner_findings"):
                result.pop(key, None)
            result["protected_paths"] = []
            if event["phase"] == "recheck":
                result["unsaved_recheck"] = dict(commit=event["commit"], tree=event["tree"])
                result["reason"] = "unverified-repair"
            elif result["reason"] == "host-review":
                result["reason"] = None
        elif kind == "host-review-required":
            if event.get("phase") == "recheck":
                continue
            result.update(protected_paths=event["paths"], protected_review=event.get("details", []),
                          reason="host-review")
            result["candidate_refs"] = {key: event[key] for key in ("commit", "tree") if key in event}
            result["host_binding"] = event.get("binding")
        elif kind == "host-confirmed":
            result.update(protected_paths=[], protected_review=[], reason=None)
            result.pop("host_binding", None)
        elif kind == "checkpoint" and event["value"] == "candidate" and "unsaved_recheck" in result:
            result["candidate_refs"] = result.pop("unsaved_recheck")
            result["reason"] = "repeat-review"
        elif kind in ("scanner-investigation", "scanner-progress"):
            result.setdefault("investigations", []).append(event)
        elif kind == "scanners":
            result["scanner_findings"] = event["findings"]
        elif kind in ("held-overlay", "held-preserved", "reviewed-note", "release-preserved",
                      "controls-preserved", "control-drift"):
            result.setdefault("host_decisions", []).append(event)
        elif kind == "gitleaks":
            if event["result"] == "blocked":
                result.update(blocked_matches=event["locations"], reason="credential-review")
            else:
                result["blocked_matches"] = []
        elif kind == "fixture-investigation":
            result.setdefault("fixture_investigation", []).extend(event["decisions"])
        elif kind == "fixture-review":
            result.setdefault("fixture_reviews", []).append(event)
            if event["result"] == "rescan":
                result["blocked_matches"] = event["pending"]
        elif kind == "validation":
            result["validation"].append(event)
            if event["value"] not in ("json-normalized", "crlf-verified"):
                result["reason"] = event["value"]
        elif kind == "conflict-decision":
            result.setdefault("conflict_decisions", []).append(event)
            if event["value"] not in ("patch-validated", "custom-preserved"):
                result["reason"] = event.get("reason", event["value"])
        elif kind == "failure":
            result["reason"] = event["value"]
        elif kind == "check-failed" and not result["reason"]:
            result["reason"] = "check-incomplete"
        elif kind == "codex" and event["effective"] == "BLOCK":
            result["reason"] = event["reason"]
    if events[-1]["result"] == "passed":
        result.update(stage=None, reason=None)
    elif not result["reason"]:
        result["reason"] = "stopped"
    decisions = {}
    for item in result.get("protected_review", []):
        decisions.setdefault(item.get("group", "inspect-control"), []).append(item["location"])
    result["decisions"] = [dict(action="resolve-scanner", finding=item["id"], rule=item["rule"],
                                next_step=scanner_action(item)) for item in result.get("scanner_findings", [])]
    if result["blocked_matches"]:
        result["decisions"].insert(0, dict(action="review-redacted-credential-evidence"))
    for name, locations in sorted(decisions.items()):
        items = [item for item in result["protected_review"] if item["location"] in locations]
        fixed = any(item.get("action") == "preserve-control" for item in items)
        result["decisions"].append(dict(action="correct-custom" if fixed else "inspect-linked-diffs",
                                        group=name, locations=locations,
                                        evidence=sorted({item["reason"] for item in items})))
    return result


def export_reports(path):
    directory = Path(path).with_suffix("")
    directory.mkdir(mode=0o700)
    events = [json.loads(line) for line in Path(path).read_text().splitlines()]
    queue = review_queue(events)
    queue["recovery"] = recovery_plan(events, events[-1]["exit_code"])
    for event in events:
        if event["event"] in ("reconciliation", "diagnosis"):
            queue["recovery"][event["event"]] = event
    (directory / "blockers.json").write_text(json.dumps(queue, indent=2) + "\n")
    groups = {"findings": ["codex", "scanners", "gitleaks", "fixture-review", "fixture-investigation",
                           "scanner-investigation", "scanner-progress"],
              "remediation": ["repair", "conflict", "conflict-path", "conflict-decision", "conflict-group", "checkpoint",
                              "resolution", "snapshot", "applied", "pushed", "repair-result"],
              "regression": ["static-regression", "check-failed", "snapshot", "host-review-required",
                             "host-confirmed", "held-overlay", "held-preserved", "reviewed-note", "release-preserved",
                             "controls-preserved", "control-drift"],
              "verification": ["preflight", "cache", "checking-cache", "approved", "blocked",
                               "phase", "complete", "running", "scanner-retry", "check-failed", "failure", "incoming-scan"]}
    for name, types in groups.items():
        (directory / (name + ".json")).write_text(json.dumps(
            [e for e in events if e["event"] in types], indent=2) + "\n")
    lines = ["# ARTEX merge review", "", "Result **" + events[-1]["result"] + "**", ""]
    if queue["reason"]:
        lines.append(f"- Stopped during {queue['stage'] or 'setup'} — {queue['reason']}")
        lines.append("- " + queue["recovery"]["action"])
    if "unsaved_recheck" in queue:
        lines.append("- The last correction was not saved. Inspect the earlier checkpoint before restarting.")
    if queue["decisions"]:
        lines.append(f"- Pending actions in blockers.json — {len(queue['decisions'])}")
        for decision in queue["decisions"]:
            if "group" in decision:
                lines.append(f"  - {decision['group']} — {decision['action']} ({len(decision['locations'])})")
            elif "next_step" in decision:
                lines.append(f"  - {decision['finding']} — {decision['next_step']}")
    if queue["incoming_paths"]:
        lines.append(f"- Incoming protected paths for review — {len(queue['incoming_paths'])} "
                     "(preliminary, see blockers.json)")
        if queue["incoming_review"]:
            lines.append("- Incoming areas — " + review_counts(queue["incoming_review"], "area"))
            lines.append("- Compared with custom — " + review_counts(queue["incoming_review"], "comparison"))
    for event in events:
        kind = event["event"]
        if kind == "codex":
            lines.append("")
            lines.append(f"### {event['phase']} — {event['decision']} → {event['effective']} ({event['reason']})")
            for f in event["findings"]:
                lines.append(f"- **{f['severity']}** `{f['file']}:{f['line']}` {f['explanation']} "
                             f"Impact {f['impact']}. Functionality {f['functionality']}. Action {f['action']}.")
        elif kind == "scanners":
            lines.append(f"- Scanner findings still open — {len(event['outstanding'])}")
            for f in event["findings"]:
                lines.append(f"  - {f['tool']} {f['rule']} ({f['severity']}) at `{f['location']}`")
        elif kind == "scanner-retry":
            lines.append(f"- Retrying isolated {event['tool']} in {event['delay']}s")
        elif kind in ("mode", "base", "incoming", "conflict", "resolution", "phase", "failure", "preflight", "repair", "checkpoint",
                      "repair-result", "approved", "blocked", "applied", "pushed"):
            lines.append(f"- {kind} — {event['value']}")
        elif kind == "fixture-investigation":
            label = "Codex source review" if event.get("stage") == "source" else "Codex investigation"
            lines.append(f"- {label} — {event['count']} additional findings, "
                         f"{event['confirmed']} eligible for rescan")
            for hit in event["decisions"]:
                lines.append(f"  - {hit['location']} {hit['span']} — {hit['evidence']} — {hit['decision']}")
        elif kind == "fixture-review":
            lines.append(f"- Codex fixture review — {event['result']}, {event['confirmed']} of "
                         f"{event['eligible']} proven fixture matches (this run only)")
            for hit in event.get("locations", []):
                span = ":".join(map(str, hit["span"]))
                lines.append(f"  - Rechecked {hit['rule']} at `{hit['location']}` {span}")
        elif kind == "gitleaks":
            lines.append(f"- Gitleaks ({event['phase']}) — {event['result']}, "
                         f"{event['count']} unreviewed, {event['reviewed']} reviewed")
            for hit in event.get("locations", []):
                span = ":".join(map(str, hit["span"]))
                hint = f" ({hit['hint']}, review required)" if "hint" in hit else ""
                lines.append(f"  - {hit['rule']} at `{hit['location']}` {span}{hint}")
        elif kind == "validation":
            where = f" at `{event['location']}`" if "location" in event else ""
            if "line" in event:
                where += f" line {event['line']}"
            count = f" ({event['count']} lines)" if "count" in event else ""
            lines.append(f"- Validation — {event['value']}{where}{count}")
        elif kind == "conflict-path":
            lines.append(f"  - {event['kind']} at `{event['location']}`")
        elif kind == "compose-review-preview":
            lines.append(f"- Preliminary CP-009 — {len(event['paths'])} unreviewed Compose files. See blockers.json.")
            lines.append("  - Review overlay coverage and deployment holds before the Compose policy gate.")
        elif kind == "candidate-preview":
            count = event.get("count", len(event.get("locations", ())))
            lines.append(f"- Preliminary candidate {event['value']} — {count}. See blockers.json.")
            if event["value"] == "git-check":
                lines.append(f"  - Possible CRLF lines {event['possible_crlf']}. Verify both parents and staged identity.")
            elif event["value"] == "protected-paths":
                lines.append("  - Review protected changes against the exact candidate commit and tree.")
        elif kind == "conflict-group" and event["value"] != "planned":
            detail = event["value"]
            if "strategy" in event:
                detail += f" {event['strategy']} {event['unit']}/{event['total']} at `{event['target']}`"
                if event["region"]:
                    detail += f" region {event['region']}"
                if "attempt" in event:
                    detail += f" attempt {event['attempt']}"
                if "reason" in event:
                    detail += " " + event["reason"]
            if event["value"] == "dependency-blocked":
                detail += " — review " + ", ".join(event["dependencies"]) + " first"
            lines.append(f"- Conflict group {event['group']} — {detail}")
        elif kind == "conflict-decision":
            detail = event["value"]
            if detail == "declined":
                reason = event["reason"]
                detail += f" ({reason})"
                if event["location"]:
                    detail += f" at `{event['location']}`"
                detail += ". " + REASONS.get(reason, "No validated reason. Review conflicts manually.")
            elif event.get("location"):
                detail += " at " + event["location"]
            lines.append(f"- Conflict resolver — {detail}")
        elif kind == "controls-preserved":
            counts = Counter(item["action"] for item in event["decisions"])
            lines.append(f"- Held controls and coupled tests — {dict(counts)}. Review deferred inputs in blockers.json.")
            lines.append("- Review admission ranges, migration overlap, action upgrades, chart tests and socket regressions.")
        elif kind == "control-drift":
            lines.append("- Reviewed control inputs differ. Preservation unavailable.")
        elif kind == "release-preserved":
            lines.append("- Custom publication hold restored after verifying the incoming workflow.")
        elif kind == "reviewed-note":
            lines.append("- Exact editorial change verified in an otherwise identical tree.")
        elif kind == "held-overlay":
            lines.append("- Denied combination " + " + ".join(event["inputs"]) + " — " + ", ".join(event["rules"]))
        elif kind == "held-preserved":
            lines.append("- Held configuration preserved. Excluded only " + ", ".join(event["excluded"]))
        elif kind == "host-confirmed":
            lines.append("- Operator confirmed the exact protected diff for this pass.")
        elif kind == "host-review-required":
            lines.append(f"- Manual review required for protected paths ({len(event['paths'])}) "
                         f"at commit `{event['commit']}`, tree `{event['tree']}`.")
            if event.get("details"):
                lines.append("- Candidate areas — " + review_counts(event["details"], "area"))
                lines.append("- Candidate changes — " + review_counts(event["details"], "change"))
                controls = [item for item in event["details"] if item.get("action") == "preserve-control"]
                if controls:
                    lines.append("- Fixed holds — " + review_counts(controls, "area")
                                 + ". Restore held behavior in a reviewed custom correction before restarting.")
                lines.append("- Manual changes — " + review_counts(
                    [item for item in event["details"] if item.get("action") == "manual-diff"], "area"))
        elif kind == "check-failed":
            lines.append(f"- {event['stage']} stopped — {event['error']}")
        elif kind in ("static-regression", "cache", "checking-cache", "running"):
            lines.append(f"- {kind} — " + str(event.get("result") or event.get("database")
                                               or event.get("tool") or event.get("error") or event.get("stage")))
    (directory / "summary.md").write_text("\n".join(lines) + "\n")
    print("Review summary", directory / "summary.md", file=sys.stderr)


if __name__ == "__main__":
    task, *params = sys.argv[1:]
    if task == "offline":
        try:
            sys.exit(offline())
        except (SetupError, ReviewStop) as error:
            print(f"Offline check incomplete. {error}", file=sys.stderr)
            sys.exit(2)
        except (ValueError, TypeError, KeyError, OSError, zipfile.BadZipFile,
                subprocess.SubprocessError) as error:
            print("Offline check incomplete. Check scanner isolation, databases and inputs.",
                  type(error).__name__, file=sys.stderr)
            sys.exit(2)
    if task == "codex-check":
        sys.exit(codex_check(params[0], int(params[1])))
    if task == "request":
        sys.exit(request_review(Path(params[0]), params[1:]))
    if task == "lock-binding":
        base, head = params
        tree = git("rev-parse", head + "^{tree}").decode().strip()
        print(host_binding(base, base, head, tree))
        sys.exit(0)
    if task == "read-pin":
        try:
            sys.exit(read_git_pin(*params))
        except (ValueError, OSError, subprocess.SubprocessError):
            record("failure", value="git-read-incomplete")
            sys.exit("Unable to verify the requested local reference.")
    if task == "sync-receipt":
        try:
            sys.exit(sync_receipt(*params))
        except (ValueError, OSError, TypeError):
            record("failure", value="sync-receipt-invalid")
            sys.exit("Inspect the pending fork sync and original custom pin before proceeding.")
    if task == "run":
        sys.exit(supervise(params))
    try:
        if task in ("preflight", "check-scanners"):
            preflight(online=True)
            if task == "check-scanners":
                Path("candidate").mkdir()
                Path("empty.ignore").touch()
                Path("osv.toml").touch()
                Path("rules.toml").write_text("[extend]\nuseDefault = true\n")
                SUPPORT["check_startup"](isolated_scanner, record)
                print("Scanner caches and isolated tool startup checks passed. No repository scan or merge performed.")
        elif task == "inspect-host":
            inspect_host()
        elif task == "paused-preview":
            sys.exit(paused_preview(Path(os.environ["MERGE_CHECKPOINT"]), report=True))
        elif task == "verdict":
            verdict(*params)
        elif task in ("incoming", "incoming-review", "incoming-investigate", "incoming-sources"):
            if task != "incoming" and (len(params) != 2 or os.environ.get("MERGE_SCRATCH") != str(Path.cwd())):
                raise ValueError("Missing incoming review pins or worker")
            if len(params) == 2:
                tip, base = params
                if not all(re.fullmatch("[0-9a-f]{40}", oid) for oid in params):
                    raise ValueError("Invalid preview revisions")
                incoming_review(base, tip)
            snapshot_scan(Path.cwd() / "candidate", params[0], incoming=True,
                          review_base=params[1] if task != "incoming" else "",
                          investigate=task in ("incoming-investigate", "incoming-sources"))
        elif task == "conflicts":
            inventory_conflicts(params[0])
            secrets("conflicted")
        elif task == "check-crlf":
            check_crlf(*params)
        elif task == "prepare-candidate":
            base, tip = params
            prepare_candidate(base)
            HOST["preserve_release"](git, base, tip, record)
            HOST["assess_denied"](git, render_compose, POLICY, record, base, tip, diagnostic_support)
            HOST["preserve_controls"](git, base, tip, protected_paths, record)
        elif task == "resolve-groups":
            resolver = runpy.run_path(str(Path(__file__).resolve().with_name("merge_conflicts.py")))
            base, tip, mode, restored = params
            try:
                resolver["resolve"](base, tip, mode, restored == "conflicts", record, secrets,
                                    set(POLICY["FILES"]), set(REASONS))
            except resolver["ConflictStop"] as error:
                raise ReviewStop(str(error)) from None
        elif task == "secrets":
            secrets()
        elif task == "scan":
            scan(*params)
        else:
            raise ValueError("Unknown task")
    except (SetupError, ReviewStop) as error:
        record("check-failed", stage=task, error=str(error))
        sys.exit(f"Security or regression check failed. {error}")
    except (zipfile.BadZipFile, ValueError, KeyError, TypeError, OSError, SyntaxError, subprocess.SubprocessError) as error:
        record("check-failed", stage=task, error=type(error).__name__)
        sys.exit("Security or regression check failed. Verify the tools, reports and offline databases.")
