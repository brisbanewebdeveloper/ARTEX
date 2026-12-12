"""Trusted side of merge.sh. Never import or execute modules from the candidate."""
import ast
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def record(event, **fields):
    with open(os.environ["MERGE_LOG"], "a", encoding="utf-8") as stream:
        print(json.dumps(dict(time=int(time.time()), event=event, **fields)), file=stream)


def supervise(args):
    # Keep the timer, cleanup and report outside the disposable clone.
    git_dir = subprocess.check_output(["git", "rev-parse", "--absolute-git-dir"], text=True).strip()
    reports = Path(git_dir) / "merge-reports"
    reports.mkdir(mode=0o700, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=reports, prefix=time.strftime("%Y%m%d-%H%M%S-"), suffix=".jsonl")
    os.close(fd)
    os.environ["MERGE_LOG"] = path
    print("Merge report", path, file=sys.stderr)
    seconds = int(os.environ.get("MERGE_TIMEOUT_SECONDS", "3600"))
    if not 1 <= seconds <= 86400:
        raise SystemExit("Timeout must be 1–86400 seconds")
    record("start", timeout=seconds)
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    with tempfile.TemporaryDirectory(prefix="artex-merge-") as scratch:
        env = dict(os.environ, MERGE_SCRATCH=scratch)
        proc = subprocess.Popen(["bash", "-c", 'source ./merge.sh; main "$@"', "merge-worker", *args],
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
    record("complete", result="passed" if code == 0 else "stopped", exit_code=code)
    return code


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:20]


def git(*args):
    return subprocess.check_output(["git", "-C", "candidate", *args])


def array(value):
    if not isinstance(value, list):
        raise ValueError("Invalid scanner report")
    return value


def run(command, allowed=(0,), output=None):
    record("running", tool=command[0])
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode not in allowed:
        raise ValueError("Scanner failed")
    payload = Path(output).read_bytes() if output else result.stdout
    return result.returncode, json.loads(payload)


def secrets():
    # Force built-in rules, even if the incoming checkout contains allowlists.
    Path("rules.toml").write_text("[extend]\nuseDefault = true\n")
    Path("empty.ignore").write_text("")
    with tempfile.TemporaryDirectory(dir=".") as directory:
        report = str(Path(directory) / "secrets.json")
        code, leaks = run(["gitleaks", "dir", "--config", "rules.toml", "--redact",
                        "--gitleaks-ignore-path", "empty.ignore", "--ignore-gitleaks-allow",
                        "--report-format", "json", "--exit-code", "10", "--report-path", report, "candidate"],
                         allowed=(0, 10), output=report)
        if array(leaks) or code:
            record("gitleaks", result="blocked", severity="CRITICAL", count=len(leaks))
            raise ValueError("Possible secrets")
    record("gitleaks", result="clean")


def scan(base, phase):
    head = git("rev-parse", "HEAD").decode().strip()
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    delta = git("diff", "--name-only", "-z", base, head).split(b"\0")[:-1]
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
    # Protect the trusted entry points and existing host safety test coverage.
    protected = ("merge.sh", "scripts/merge_guard.py", "scripts/test-merge.sh",
                 "scripts/test-host-safety.sh")
    if git("diff", "--name-only", base, head, "--", *protected):
        raise ValueError("Manual review required for guard changes")
    record("static-regression", result="passed")
    secrets()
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
    if bool(code) != bool(count):
        raise ValueError("Inconsistent OSV result")

    # Only the disposable reviewer receives file locations. Never persist raw
    # scanner output, code excerpts, model replies, environment values or paths.
    Path("scanner.json").write_text(json.dumps(findings))
    summary = []
    for item in findings:
        location = item["location"].replace(str(Path.cwd()), ".")
        rule = item["rule"]
        key = fingerprint(json.dumps([item["tool"], rule, location]))
        summary.append(dict(id=key, tool=item["tool"], location=fingerprint(location),
                            rule=rule if re.fullmatch(r"(?:[A-Z]{1,12}-)?[0-9]{1,10}(?:-[0-9]{1,10})?|GHSA-[a-z0-9-]{14}", rule) else "redacted",
                            severity=item["severity"] if item["severity"] in ("ERROR", "HIGH", "CRITICAL") else "UNRATED"))
    ids = {item["id"] for item in summary}
    previous = Path("previous.json")
    old = set(json.loads(previous.read_text())) if previous.exists() else set()
    previous.write_text(json.dumps(sorted(ids)))
    record("scanners", shellcheck=bool(scripts), trivy=True, osv=True,
           outstanding=sorted(ids), resolved=sorted(old - ids),
           findings=summary)
    print(len(ids))


if __name__ == "__main__":
    task, *params = sys.argv[1:]
    if task == "run":
        sys.exit(supervise(params))
    try:
        if task == "secrets":
            secrets()
        elif task == "scan":
            scan(*params)
        else:
            raise ValueError("Unknown task")
    except (ValueError, KeyError, TypeError, OSError, SyntaxError, subprocess.SubprocessError) as error:
        record("check-failed", stage=task, error=type(error).__name__)
        sys.exit("Security or regression check failed. Verify the tools, reports and offline databases.")
