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


# Reviewed at 19a343c2. This policy lives in the trusted checkout, never in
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
        "f1ee673877b5f3a3da15d5052fc69edf5f0401d75257058df5c9634657184b56",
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
}


def unreviewed_count(leaks):
    remaining = {}
    blocked = 0
    for leak in leaks:
        path = leak["File"]
        name = path.removeprefix("candidate/")
        policy = REVIEWED_MATCHES.get(name)
        if not policy or path != "candidate/" + name:
            blocked += 1
            continue
        if name not in remaining:
            digest, entries = policy
            source = Path(path)
            if source.resolve() != Path.cwd() / source or not source.is_file():
                raise ValueError("Invalid fixture path")
            actual = hashlib.sha256(source.read_bytes()).hexdigest()
            remaining[name] = entries.copy() if actual == digest else {}
        span = (leak["StartLine"], leak["StartColumn"], leak["EndLine"], leak["EndColumn"])
        key = (leak["RuleID"], *span)
        if any(type(n) is not int for n in span) or not remaining[name].get(key):
            blocked += 1
        else:
            remaining[name][key] -= 1
    return blocked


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
        if bool(array(leaks)) != (code == 10):
            raise ValueError("Inconsistent Gitleaks result")
        blocked = unreviewed_count(leaks)
        reviewed = len(leaks) - blocked
        if blocked:
            record("gitleaks", result="blocked", severity="CRITICAL", count=blocked, reviewed=reviewed)
            raise ValueError("Possible secrets")
    record("gitleaks", result="passed", count=0, reviewed=reviewed)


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
                 "scripts/test-host-safety.sh", "scripts/test-merge-secrets.py")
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
