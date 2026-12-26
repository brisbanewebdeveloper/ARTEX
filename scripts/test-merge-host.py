"""Trusted host decisions with inert local models and Git objects only."""
from contextlib import chdir, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import pty
import re
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


GUARD = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))
HOST = GUARD["HOST"]
POLICY = GUARD["POLICY"]


class RecoveryChecks(unittest.TestCase):
    def test_fatal_exit_inventory_covers_all_worker_stages_and_both_review_passes(self) -> None:
        """Any new Bash stage must acquire an explicit recovery action and fixture."""
        root = Path(__file__).resolve().parents[1]
        sources = "\n".join((root / path).read_text() for path in ("merge.sh", "scripts/merge_review.sh"))
        stages = set(re.findall(r'\bevent stage (\S+)', sources))
        self.assertIn('"$phase"', stages)
        stages.remove('"$phase"')
        phases = re.findall(r"for phase in ([a-z ]+); do", sources)
        self.assertEqual(phases, ["review final"])
        stages.update(phases[0].split())
        self.assertEqual(stages, {"checkout", "recovery", "preflight", "preview", "sync", "incoming",
                                  "restore", "merge", "conflicts", "validation", "review", "final",
                                  "repair", "integration", "push"})
        modes = set(re.findall(r'\bevent mode ([a-z-]+)', sources))
        self.assertEqual(modes, {"inspect-host", "check-scanners", "check-codex"})
        plan = GUARD["recovery_plan"]
        fallback = plan([], 1)["action"]
        for stage in sorted(stages | modes):
            entry = dict(event="mode" if stage in modes else "stage", value=stage)
            for origin in ("stop", "implicit"):
                events = [entry, dict(event=origin, value="42"), dict(event="implicit", value="PRIVATE_CANARY")]
                for status, reason in ((1, "explicit-hold" if origin == "stop" else "unknown"),
                                       (2, "invalid-input"), (124, "deadline"), (126, "execution-denied"),
                                       (127, "missing-command"), (130, "interrupted"), (-9, "signal"), (143, "signal")):
                    with self.subTest(stage=stage, status=status, origin=origin):
                        result = plan(events, status)
                        self.assertEqual(result["stage"], stage)
                        self.assertNotEqual(result["action"], fallback)
                        self.assertEqual(result["category"], reason)
                        self.assertEqual(result["operation"], "stop")
                        self.assertEqual(result["exit"], dict(origin=origin, line=42, status=status))
                        self.assertNotIn("PRIVATE_CANARY", json.dumps(result))
            verified = plan([entry, dict(event="implicit", value="22")], 0)
            self.assertEqual(verified["category"], "verified")

    def test_success_without_transport_content_cannot_override_a_hold_or_partial_reply(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as work, chdir(work), \
                patch.dict(os.environ, MERGE_SCRATCH=work, MERGE_LOG=work + "/events",
                           MERGE_CHECKPOINT=work + "/state", MERGE_DEADLINE="999999999999"), \
                patch("time.sleep"), patch("subprocess.run") as cli:
            Path("events").touch()
            prompt = b"Return a structured verdict. Never execute candidate code."
            for log, answer in ((b"BLOCK", b""), (b"refused, connection reset", b""),
                                (b"permission denied", b""), (b"policy violation", b""),
                                (b"", b'{"decision":"BLOCK"}'), (b"", b"not-json"),
                                (b"connection reset", b'{"decision":"B'), (b"", b" \t\n")):
                with self.subTest(log=log, answer=answer):
                    target = Path("reply")
                    target.write_bytes(b"")
                    cli.reset_mock()

                    def request(command, **kwargs):
                        self.assertEqual(command[command.index("--sandbox") + 1], "read-only")
                        kwargs["stdout"].write(log)
                        target.write_bytes(answer)
                        return subprocess.CompletedProcess(command, 0)

                    cli.side_effect = request
                    with patch("sys.stdin") as incoming:
                        incoming.buffer.read.return_value = prompt
                        GUARD["request_review"](target, [])
                    self.assertEqual(cli.call_count, 1)
                    self.assertEqual(target.read_bytes(), answer)

    def test_sourced_review_helper_supplies_private_defaults_without_a_supervisor(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as work:
            cli = Path(work, "codex")
            cli.write_text("""#!/bin/bash
set -eu
while [[ $1 != --output-last-message ]]; do shift; done
cat >/dev/null
printf 'READY\\n' > "$2"
""")
            cli.chmod(0o700)
            script = """
set -eu
umask 077
scratch=$PWD guard=$1/scripts/merge_guard.py
source "$1/scripts/merge_review.sh"
ask_codex "$scratch/ready" <<< "Reply exactly READY without using tools."
"""
            result = subprocess.run(["bash", "-c", script, "rehearsal", root], cwd=work, capture_output=True,
                                    timeout=10, env={"PATH": work + ":/usr/bin:/bin"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(work, "ready").read_bytes(), b"READY\n")
            private, = Path(work).glob("fixture.events.*")
            self.assertEqual(private.stat().st_mode & 0o077, 0)
            self.assertTrue(Path(work, "merge-recovery").is_dir())

    def test_verified_custom_rehearsal_holds_source_and_rejects_graph_drift(self) -> None:
        root = Path(__file__).resolve().parents[1]
        preflight = GUARD["preflight_locks"]
        records = []
        with tempfile.TemporaryDirectory() as work, chdir(work), patch.dict(os.environ, MERGE_SCRATCH=work):
            repo = Path("candidate")
            repo.mkdir()
            read = GUARD["git"]
            read("init", "-q", "--template=", "-b", "custom")
            names = list(HOST["LOCK_UPDATE"]) + ["web/package.json"]
            for name in names:
                target = repo / name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(subprocess.check_output(["git", "-C", root, "cat-file", "blob",
                                                            HOST["CUSTOM"] + ":" + name]))
            read("add", "--", *names)
            read("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "before")
            base = read("rev-parse", "HEAD").decode().strip()
            tree = read("write-tree").decode().strip()
            scanner = Path("scanner.json")
            scanner.write_text(json.dumps([dict(tool="osv", rule="PRIVATE_CANARY", affected=name,
                                                location="candidate/" + name) for name in HOST["OLD_LOCKS"]]))

            def rerun(paths, phase):
                self.assertEqual(phase, "dependency-preview")
                self.assertTrue(HOST["exact_lock_update"](read, read("write-tree").decode().strip(),
                                                         [name.encode() for name in names]))
                scanner.write_text("[]")
                return 0

            def vote(prompt, choices):
                self.assertNotIn(b"PRIVATE_CANARY", prompt)
                return {key: "rehearse" for key in choices}

            with patch.dict(preflight.__globals__, scan_files=rerun, record=lambda *args, **kw: records.append(kw)), \
                    patch.dict(HOST, CUSTOM=base), patch("runpy.run_path", return_value={"classify": vote}):
                self.assertTrue(preflight(base, tree, [repo / name for name in names], 2))
                self.assertEqual(records[-1]["state"], "verified-scratch-only")
                self.assertEqual(read("rev-parse", "HEAD").strip(), base.encode())
                self.assertEqual(read("rev-parse", "HEAD^{tree}").strip(), tree.encode())
                self.assertNotEqual(read("write-tree").strip(), tree.encode())

            # Start at the exact old checkout. Only the external tools are
            # replaced. Keep the real scanner gates, pins and approval logic.
            source = Path("source")
            subprocess.run(["git", "clone", "-q", "--no-local", "--template=", "candidate", source], check=True)
            self.assertTrue(all((source / name).read_bytes() == read("cat-file", "blob", base + ":" + name)
                                for name in names))
            driver = Path("review-driver.py").resolve()
            driver.write_text(
                "import runpy,sys,json\nfrom pathlib import Path\n"
                f"trusted=runpy.run_path({str(root / 'scripts/merge_guard.py')!r})\n"
                "task,*args=sys.argv[1:]\n"
                "if task=='scan':\n"
                "    def rerun(paths, phase):\n"
                "        Path('scanner.json').write_text('[]')\n"
                "        return 0\n"
                "    scan=trusted['scan']\n"
                "    scan.__globals__['scan_files']=rerun\n"
                "    scan(*args)\n"
                "elif task=='lock-binding':\n"
                "    base,head=args\n"
                "    print(trusted['host_binding'](base,base,head,trusted['git']('rev-parse',head+'^{tree}').decode().strip()))\n"
                "elif task=='verdict': trusted['verdict'](*args)\n"
                "elif task=='secrets': Path('checked').touch()\n"
                "else: raise SystemExit(2)\n")
            env = dict(os.environ, MERGE_LOG=work + "/events", MERGE_CHECKPOINT=work + "/state",
                       GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file")
            script = r"""
set -eu
scratch=$PWD root=$1 guard=$PWD/review-driver.py base=$2 tip=$2 mode=merge limit=1
name=Fixture email=test@example.invalid host_review='' parents=$base
source "$root/scripts/merge_review.sh"
die(){ echo "$*" >&2; exit 9; }
require_clean_custom(){ [[ $(git symbolic-ref HEAD) == refs/heads/custom && -z $(git status --porcelain) ]]; }
ask_codex(){
  cat >/dev/null
  printf '{"commit":"%s","decision":"APPROVE","findings":[]}\n' "$candidate" > "$1"
}
touch seen issues
cd source
review_custom_locks
base=$(git rev-parse HEAD)
tip=$base parents=$base
review
"""
            for confirmation in ("DECLINED", "REVIEWED"):
                master, terminal = pty.openpty()
                try:
                    os.write(master, (confirmation + "\n").encode())
                    result = subprocess.run(["bash", "-c", script, "fixture", root, base], env=env,
                                            stdin=terminal, stderr=terminal, stdout=subprocess.PIPE, timeout=25)
                    log = os.read(master, 8192)
                finally:
                    os.close(master)
                    os.close(terminal)
                if confirmation == "DECLINED":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"Independent dependency review declined", log)
                    self.assertEqual(subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"]).strip(),
                                     base.encode())
                    read("reset", "--soft", base)
                else:
                    self.assertEqual(result.returncode, 0, log[-500:])
                    self.assertEqual(result.stdout.count(b"Verification round"), 4)
                    self.assertEqual(subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"]).strip(),
                                     read("rev-parse", "HEAD").strip())
                    for name in names:
                        self.assertEqual((source / name).read_bytes(), (repo / name).read_bytes())

    def test_sync_receipt_survives_interruption_and_rejects_changed_base(self) -> None:
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, MERGE_CHECKPOINT=work + "/state"), \
                redirect_stdout(StringIO()) as out:
            receipt = GUARD["sync_receipt"]
            receipt("claim", "a" * 40)
            receipt("claim", "a" * 40)
            self.assertEqual(out.getvalue().split(), ["claimed", "pending"])
            with self.assertRaises(ValueError):
                receipt("claim", "b" * 40)
            with self.assertRaises(ValueError):
                receipt("verified", "b" * 40)
            receipt("verified", "a" * 40)
            receipt("claim", "b" * 40)
            self.assertTrue(out.getvalue().endswith("claimed\n"))

    def test_interruption_charges_budget_and_changed_inputs_invalidate_it(self) -> None:
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, MERGE_CHECKPOINT=work + "/pause"):
            reserve, done = GUARD["reserve_attempt"], GUARD["finish_attempt"]
            for operation in ("probe", "review-request", "git-read-base"):
                self.assertEqual([reserve(operation, b"same") for _ in range(5)], [0, 1, 2, 3, 3])
                self.assertEqual(reserve(operation, b"changed"), 0)
                done(operation, b"same")
                self.assertEqual(reserve(operation, b"same"), 0)

    def test_local_git_pin_recovers_only_for_positive_launch_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, MERGE_CHECKPOINT=work + "/pause",
                                                                MERGE_LOG=work + "/events"), \
                patch("time.sleep"), patch("subprocess.check_output") as read, redirect_stdout(StringIO()) as result:
            read.side_effect = [b"refs/heads/custom", BlockingIOError(11, "busy"),
                                subprocess.TimeoutExpired("git", 3), b"f" * 40 + b"\n"]
            self.assertEqual(GUARD["read_git_pin"]("base"), 0)
            self.assertEqual(result.getvalue(), "f" * 40 + "\n")
            read.side_effect = [b"refs/heads/custom", PermissionError("PRIVATE_CANARY")]
            with self.assertRaises(PermissionError):
                GUARD["read_git_pin"]("base")
            self.assertEqual(read.call_count, 6)
            self.assertNotIn("PRIVATE_CANARY", Path(work, "events").read_text())

    def test_diagnosis_is_enumerated_redacted_and_skips_refusals(self) -> None:
        plan = GUARD["recovery_plan"]
        events = [dict(event="preflight", value="codex-ready"), dict(event="stage", value="merge"),
                  dict(event="implicit", value="PRIVATE_CANARY")]
        with patch("subprocess.run") as cli, patch.dict(GUARD["investigate_stop"].__globals__, record=lambda *_a, **_kw: None):
            cli.return_value.returncode = 1
            GUARD["investigate_stop"](plan(events, 1), events)
            self.assertEqual(cli.call_count, 1)
            self.assertNotIn(b"PRIVATE_CANARY", cli.call_args.kwargs["input"])
            self.assertIn("read-only", cli.call_args.args[0])
            self.assertEqual(list(cli.call_args.kwargs["env"].keys() - {"HOME", "PATH", "CODEX_HOME"}), [])
            refused = events + [dict(event="failure", value="resolver-denied")]
            GUARD["investigate_stop"](plan(refused, 1), refused)
            self.assertEqual(cli.call_count, 1)

    def test_lock_update_requires_the_complete_reviewed_set(self) -> None:
        locks = HOST["LOCK_UPDATE"]
        records = {name: f"100644 blob {oid}\t{name}\n".encode() for name, oid in locks.items()}
        changed = [name.encode() for name in locks]
        verify = HOST["exact_lock_update"]
        self.assertTrue(verify(lambda *args: records[args[-1]], "base", changed))
        for name in locks:
            for wrong in (b"", records[name].replace(b"100644", b"100755"), b"100644 blob unknown"):
                inputs = {**records, name: wrong}
                self.assertFalse(verify(lambda *args: inputs[args[-1]], "base", changed))

    def test_write_uncertainty_overrides_a_retryable_failure(self) -> None:
        plan = GUARD["recovery_plan"]
        failure = dict(event="failure", value="resolver-transient")
        for stage in ("checkout", "preflight", "preview", "sync", "recovery", "merge", "conflicts",
                      "incoming", "validation", "restore", "review", "repair", "final", "integration",
                      "push", "unknown"):
            with self.subTest(stage=stage):
                events = [dict(event="stage", value=stage), failure]
                result = plan(events, 1)
                self.assertEqual(result["operation"], "repeat-read" if stage in ("preflight", "review") else "stop")
                self.assertTrue(result["action"])
                for write in ("fork-sync", "main-fetch", "a" * 40, "publish"):
                    blocked = plan([*events, dict(event="write", value=write)], 124)
                    self.assertEqual(blocked["operation"], "reconcile")
                    self.assertEqual(blocked["category"], "deadline")


class ComposeChecks(unittest.TestCase):
    def test_unknown_file_service_and_engine_access_are_independent(self) -> None:
        files = [Path("candidate", name) for name in POLICY["FILES"]]
        files.append(Path("candidate/nested/Compose.privileged.yaml"))
        model = {"services": {"PRIVATE_CANARY": {"network_mode": "host", "privileged": True,
                                                  "environment": {"DOCKER_HOST": "fixture"}}}}
        with patch.dict(GUARD["compose_findings"].__globals__, render_compose=lambda _: model):
            findings = list(GUARD["compose_findings"](files))
        self.assertIn(("CP-009", "unreviewed-compose"), findings)
        self.assertTrue({"CP-002", "CP-003", "CP-004", "CP-009", "CP-010"} <= {r for r, _ in findings})
        self.assertNotIn("PRIVATE_CANARY", str(findings))

    def test_runtime_holds_are_stricter_than_generic_policy(self) -> None:
        service = dict(scale=0, user="10004:10004", network_mode="none", restart="no", read_only=True,
                       cap_drop=["ALL"], security_opt=["no-new-privileges:true"], mem_limit="1024",
                       pull_policy="never", cpus=1, pids_limit=10, image="artex-bench:latest",
                       build=dict(context="/tmp", dockerfile="Dockerfile.bench"))
        for edit in ({}, {"scale": 1}, {"restart": "always"}, {"ports": ["80:80"]},
                     {"entrypoint": ["sh"]}, {"environment": {"CANARY": "1"}}):
            with self.subTest(changed=list(edit)):
                model = {"services": {"artex-bench": {**service, **edit}}}
                self.assertEqual(list(POLICY["violations"](model)), [])
                if edit:
                    with self.assertRaises(SystemExit):
                        GUARD["MOUNTS"]["check"](model, Path("/tmp"))
                else:
                    GUARD["MOUNTS"]["check"](model, Path("/tmp"))

    def test_help_failure_never_enables_fallback(self) -> None:
        check = GUARD["diagnostic_support"]
        for status, output in ((1, b"--no-consistency"), (0, b"--old-option"), (0, b"--no-consistency")):
            result = subprocess.CompletedProcess([], status, output)
            with patch.dict(check.__globals__, isolated_scanner=lambda _: result):
                if status or output != b"--no-consistency":
                    with self.assertRaises(GUARD["SetupError"]):
                        check()
                else:
                    check()


class HostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(redirect_stderr(StringIO()))
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "PATH": "/usr/bin:/bin",
            "GIT_AUTHOR_NAME": "Fixture", "GIT_COMMITTER_NAME": "Fixture", "MERGE_LOG": "events",
            "GIT_AUTHOR_EMAIL": "test@example.invalid", "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }, clear=True))
        self.git = GUARD["git"]
        Path("candidate").mkdir()
        self.git("init", "-q", "--template=")
        self.note = Path("candidate", HOST["TEMPLATE"])
        self.note.parent.mkdir()
        self.note.write_text("Review limits\n")
        self.git("add", "--all")
        self.git("commit", "-qm", "trusted")
        self.base = self.git("rev-parse", "HEAD").decode().strip()
        self.note.write_text("Different checklist\n")
        self.git("commit", "-qam", "incoming")
        self.tip = self.git("rev-parse", "HEAD").decode().strip()
        self.guard = GUARD["scan"]
        self.enterContext(patch.dict(self.guard.__globals__, scan_files=lambda *_: 0))

    def merge_snapshot(self) -> str:
        self.git("add", "--all")
        tree = self.git("write-tree").decode().strip()
        head = self.git("commit-tree", tree, "-p", self.base, "-p", self.tip, "-m", "candidate").decode().strip()
        self.git("switch", "-q", "--detach", head)
        return GUARD["host_binding"](self.base, self.tip, head, tree)

    def prepare_investigation(self) -> tuple[str, Path, str]:
        """Only rendered, inert policy data and a private two-parent Git object."""
        self.enterContext(patch.dict(os.environ, MERGE_SCRATCH=str(Path.cwd()),
                                     MERGE_CHECKPOINT=str(Path("saved.pause").resolve())))
        name = "docker-compose.bench.yml"
        path = Path("candidate", name)
        path.write_bytes(b"services:\n  artex-bench:\n    read_only: true\n")
        self.runner = Path("candidate/Dockerfile.runner")
        self.runner.write_bytes(b"FROM scratch\nUSER 10003:10003\n")
        self.git("add", "--", name, self.runner.name)
        self.git("commit", "-qm", "trusted policy")
        self.base = self.git("rev-parse", "HEAD").decode().strip()
        self.note.write_text("Check private changes\n")
        self.git("commit", "-qam", "upstream")
        self.tip = self.git("rev-parse", "HEAD").decode().strip()
        self.enterContext(patch.dict(HOST["pinned"].__globals__, CUSTOM=self.base, MAIN=self.tip,
                                    CUSTOM_TREE=self.git("rev-parse", self.base + "^{tree}").decode().strip(),
                                    MAIN_TREE=self.git("rev-parse", self.tip + "^{tree}").decode().strip()))
        path.write_bytes(path.read_bytes().replace(b"true", b"false"))
        receipt = self.merge_snapshot()
        head = self.git("rev-parse", "HEAD").decode().strip()
        helper = runpy.run_path(str(Path(__file__).with_name("merge_checkpoint.py")))
        helper["save"](Path("saved.pause"), self.base, self.tip, head)
        self.helper = helper
        self.service = dict(scale=0, user="10004:10004", network_mode="none", restart="no",
                            cap_drop=["ALL"], security_opt=["no-new-privileges:true"], mem_limit="1024",
                            pull_policy="never", cpus=1, pids_limit=10, image="artex-bench:latest",
                            build=dict(context="/tmp", dockerfile="Dockerfile.bench"))

        def render(files: tuple[str, ...]) -> dict:
            # The genuine CP rules and stricter mount validator consume this static fixture.
            return {"services": {"artex-bench": dict(self.service, read_only=b"read_only: true" in path.read_bytes())}}

        def commands(argv: list, *_args) -> tuple[int, object]:
            findings = []
            if b"USER root" in self.runner.read_bytes():
                findings.append(dict(Target="candidate/Dockerfile.runner", Misconfigurations=[
                    dict(ID="DS-0002", Severity="HIGH", Message="PRIVATE_CANARY")]))
            return 0, {"trivy": {"SchemaVersion": 2, "Results": findings}, "osv-scanner": {"results": []}}[argv[0]]

        self.enterContext(patch.dict(self.guard.__globals__, scan_files=GUARD["scan_files"], run=commands,
                                    secrets=lambda _: None, render_compose=render))
        self.enterContext(patch.dict(POLICY, FILES=(name,), STANDALONE=(name,)))
        return receipt, path, head

    def test_shell_review_saves_a_rescanned_candidate_and_restores_it_without_a_vote(self) -> None:
        old, path, head = self.prepare_investigation()
        # Invoke the real Bash worker and Python guard with only the scanner
        # and CLI boundaries replaced in an isolated fixture process.
        root = Path(__file__).resolve().parents[1]
        test_guard = Path("driver.py").resolve()
        test_guard.write_text(
            "import runpy, sys, os, json\nfrom pathlib import Path\n"
            f"guard = runpy.run_path({str(root / 'scripts/merge_guard.py')!r})\n"
            "scan = guard['scan']\n"
            "def offline(paths, phase):\n"
            "    findings = []\n"
            "    for key, (name, safe, damaged, _) in guard['HOST']['DEFENSES'].items():\n"
            "        if damaged in Path('candidate', name).read_bytes():\n"
            "            findings.append(dict(zip(('tool','rule','location'), key),severity='UNRATED'))\n"
            "    Path('scanner.json').write_text(json.dumps(findings))\n"
            "    return len(findings)\n"
            "scan.__globals__['scan_files'] = offline\n"
            f"guard['HOST']['pinned'].__globals__.update(CUSTOM={self.base!r}, MAIN={self.tip!r},\n"
            f"    CUSTOM_TREE={self.git('rev-parse', self.base + '^{tree}').decode().strip()!r},\n"
            f"    MAIN_TREE={self.git('rev-parse', self.tip + '^{tree}').decode().strip()!r})\n"
            "if sys.argv[1] == 'scan':\n"
            "    scan(*sys.argv[2:])\n"
            "elif sys.argv[1] == 'secrets':\n"
            "    Path('checked-secrets').touch()\n"
            "else: raise SystemExit(2)\n")
        cli = Path("codex")
        cli.write_text("""#!/bin/bash
set -eu
while [[ $1 != --output-last-message ]]; do shift; done
cat >/dev/null
echo '{"readonly-root":"restore"}' > "$2"
""")
        cli.chmod(0o700)
        env = dict(os.environ, PATH=str(Path.cwd()) + ":/usr/bin:/bin", MERGE_LOG=str(Path("events").resolve()))
        script = """
set -eu
root=$1 base=$2 tip=$3 scratch=$PWD mode=merge parents="$2 $3" name=Test email=test@example.invalid
guard=$PWD/driver.py limit=1 host_review=''
source "$root/scripts/merge_review.sh"
die(){ exit 9; }
ask_codex(){ exit 99; }
: > "$scratch/seen"
review
"""
        result = subprocess.run(["bash", "-c", script, "fixture", str(root), self.base, self.tip],
                                env=env, capture_output=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Manual review required", result.stderr)
        self.assertTrue(Path("checked-secrets").exists())
        saved = self.git("rev-parse", "HEAD").decode().strip()
        self.assertNotEqual(saved, head)
        self.assertEqual(self.git("show", "-s", "--format=%P", saved).decode().strip(), self.base + " " + self.tip)
        self.assertIn(b"read_only: true", path.read_bytes())
        self.assertNotIn(old, result.stderr.decode())
        output = StringIO()
        with redirect_stdout(output):
            self.helper["load"](Path("saved.pause"), "load")
        self.assertEqual(output.getvalue().split(), [self.base, self.tip, saved])
        self.assertIn(saved.encode(), self.git("bundle", "list-heads", "../resume.bundle"))
        self.git("switch", "--detach", "--quiet", self.base)
        cli.write_text("#!/bin/bash\nexit 98\n")
        restart = script.replace("review\n", 'cd "$scratch/candidate"\nrestore_candidate "$4"\ncd "$scratch"\nreview\n')
        restored = subprocess.run(["bash", "-c", restart, "fixture", str(root), self.base, self.tip, saved],
                                  env=env, capture_output=True, timeout=20)
        self.assertNotEqual(restored.returncode, 0)
        self.assertIn(b"Manual review required", restored.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD").decode().strip(), saved)
        self.assertIn("restored", Path("events").read_text())
        self.assertEqual(Path("scanner.json").read_text(), "[]")
        self.assertNotIn("host-confirmed", Path("events").read_text())

    def test_two_disjoint_repairs_and_no_general_model_patch(self) -> None:
        _, path, previous = self.prepare_investigation()
        self.runner.write_bytes(b"FROM scratch\nUSER root\n")
        self.merge_snapshot()
        head = self.git("rev-parse", "HEAD").decode().strip()
        state = Path("saved.pause")
        self.helper["save"](state, self.base, self.tip, head)
        with self.assertRaises(ValueError):
            self.helper["load"](state, "investigate", self.base, self.tip, previous)
        original = subprocess.run

        def vote(argv, *args, **kwargs):
            if argv[0] != "codex":
                return original(argv, *args, **kwargs)
            self.assertNotIn(b"PRIVATE_CANARY", kwargs["input"])
            output = Path(argv[argv.index("--output-last-message") + 1])
            output.write_text(json.dumps({"readonly-root": "restore", "runner-identity": "restore"}))
            return subprocess.CompletedProcess(argv, 0)

        with patch("subprocess.run", new=vote), redirect_stdout(StringIO()):
            self.guard(self.base, "review", self.tip, "", "once")
        self.assertEqual(set(self.git("diff", "--cached", "--name-only").decode().splitlines()),
                         {path.name, self.runner.name})
        self.assertNotIn("PRIVATE_CANARY", Path("events").read_text())
        self.git("commit", "--amend", "--no-edit", "-q")
        with redirect_stdout(StringIO()):
            self.guard(self.base, "recheck", self.tip)
        self.assertEqual(Path("scanner.json").read_text(), "[]")
        self.assertIn(b"USER 10003:10003", self.runner.read_bytes())

    def test_ineligible_or_final_findings_never_start_investigation(self) -> None:
        _, path, _ = self.prepare_investigation()
        untouched = Path("saved.pause").read_bytes()
        with self.assertRaises(GUARD["ReviewStop"]):
            self.guard(self.base, "final", self.tip, "", "once")
        path.write_bytes(path.read_bytes() + b"# changed context\n")
        self.merge_snapshot()
        head = self.git("rev-parse", "HEAD").decode().strip()
        self.helper["save"](Path("saved.pause"), self.base, self.tip, head)
        held = Path("saved.pause").read_bytes()
        self.assertNotEqual(untouched, held)
        with self.assertRaisesRegex(GUARD["ReviewStop"], "No exact"):
            self.guard(self.base, "review", self.tip, "", "once")
        self.assertEqual(Path("saved.pause").read_bytes(), held)
        self.assertEqual(self.git("diff", "--cached"), b"")

    def test_real_policy_defense_rechecks_and_invalidates_host_confirmation(self) -> None:
        receipt, path, head = self.prepare_investigation()
        original = subprocess.run
        with patch("subprocess.run") as run:
            def classify(argv, *args, **kwargs):
                if argv[0] != "codex":
                    return original(argv, *args, **kwargs)
                self.assertIn("read-only", argv)
                self.assertIn("features.shell_tool=false", argv)
                self.assertNotIn(b"candidate/", kwargs["input"])
                self.assertNotIn(b"PRIVATE_CANARY", kwargs["input"])
                self.assertEqual(set(kwargs["env"]) - {"HOME", "PATH", "CODEX_HOME"}, set())
                self.assertEqual([p.name for p in Path(kwargs["cwd"]).iterdir()], ["schema.json"])
                Path(argv[argv.index("--output-last-message") + 1]).write_text('{"readonly-root":"restore"}')
                return subprocess.CompletedProcess(argv, 0)

            run.side_effect = classify
            with redirect_stdout(StringIO()) as output:
                self.guard(self.base, "review", self.tip, "", "once")
            self.assertEqual(output.getvalue().strip(), "DEFENSE")
        self.assertEqual(path.read_bytes(), self.git("cat-file", "blob", self.base + ":" + path.name))
        self.assertEqual(self.git("rev-parse", "HEAD").decode().strip(), head)
        self.assertEqual(self.git("diff", "--cached", "--name-only").decode().strip(), path.name)
        self.git("commit", "--amend", "--no-edit", "-q")
        with redirect_stdout(StringIO()):
            self.guard(self.base, "recheck", self.tip)
        with self.assertRaises(GUARD["ReviewStop"]):
            self.guard(self.base, "review", self.tip, receipt)
        fixed = self.git("rev-parse", "HEAD").decode().strip()
        tree = self.git("rev-parse", "HEAD^{tree}").decode().strip()
        fresh = GUARD["host_binding"](self.base, self.tip, fixed, tree)
        self.assertNotEqual(receipt, fresh)
        for phase in ("review", "final"):
            with redirect_stdout(StringIO()):
                self.guard(self.base, phase, self.tip, fresh)
        Path("scanner.json").write_bytes(Path("before-scan.json").read_bytes())
        with self.assertRaises(GUARD["ReviewStop"]):
            GUARD["check_progress"](fixed, tree, 1)
        with self.assertRaises(GUARD["ReviewStop"]):
            GUARD["check_progress"](fixed, "0" * 40, 0)

    def test_interrupted_request_cannot_repeat_or_reuse_an_approval(self) -> None:
        receipt, path, head = self.prepare_investigation()
        untouched = Path("saved.pause").read_bytes()
        with self.assertRaises(GUARD["ReviewStop"]):
            self.guard(self.base, "review", self.tip, receipt, "once")
        self.assertEqual(Path("saved.pause").read_bytes(), untouched)
        with patch("subprocess.run", wraps=subprocess.run) as run:
            original = run._mock_wraps

            def interrupt(argv, *args, **kwargs):
                if argv[0] == "codex":
                    raise KeyboardInterrupt
                return original(argv, *args, **kwargs)

            run.side_effect = interrupt
            with self.assertRaises(KeyboardInterrupt):
                self.guard(self.base, "review", self.tip, "", "once")
            with self.assertRaises(SystemExit):
                self.guard(self.base, "review", self.tip, "", "once")
            self.assertEqual(sum(call.args[0][0] == "codex" for call in run.call_args_list), 1)
        with self.assertRaises(SystemExit):
            self.helper["load"](Path("saved.pause"), "load")
        with redirect_stdout(StringIO()):
            self.helper["load"](Path("saved.pause"), "inspect")
        self.assertIn(head.encode(), self.git("bundle", "list-heads", "../resume.bundle"))
        self.assertIn(b"read_only: false", path.read_bytes())
        self.assertEqual(self.git("rev-parse", "HEAD").decode().strip(), head)
        self.assertEqual(self.git("diff", "--cached"), b"")
        self.assertNotIn("PRIVATE_CANARY", Path("events").read_text())

    def test_denial_and_unrelated_changes_cannot_select_a_defense(self) -> None:
        _, path, head = self.prepare_investigation()
        rule = next(key for key in HOST["DEFENSES"] if key[0] == "compose")
        self.assertTrue(HOST["defensive_delta"](self.git, self.base, self.tip, head, rule))
        path.write_bytes(path.read_bytes() + b"# drift\n")
        self.assertIsNone(HOST["defensive_delta"](self.git, self.base, self.tip, head, rule))
        self.git("restore", "--", path.name)
        self.assertIsNone(HOST["defensive_delta"](self.git, self.base, self.tip, head, (*rule[:2], "elsewhere")))
        with patch("subprocess.run", wraps=subprocess.run) as run:
            original = run._mock_wraps

            def refuse(argv, *args, **kwargs):
                if argv[0] == "codex":
                    Path(argv[argv.index("--output-last-message") + 1]).write_text('{"readonly-root":"refuse"}')
                    return subprocess.CompletedProcess(argv, 0)
                return original(argv, *args, **kwargs)

            run.side_effect = refuse
            with self.assertRaises(GUARD["ReviewStop"]):
                self.guard(self.base, "review", self.tip, "", "once")
        self.assertEqual(self.git("diff", "--cached"), b"")
        self.assertIn(b"read_only: false", path.read_bytes())

    def test_manual_receipt_is_specific_and_cannot_release_controls(self) -> None:
        stamp = self.merge_snapshot()
        with self.assertRaises(GUARD["ReviewStop"]):
            self.guard(self.base, "review", self.tip, "0" * 64)
        with redirect_stdout(StringIO()):
            for phase in ("review", "final"):
                self.guard(self.base, phase, self.tip, stamp)
        with patch.dict(self.guard.__globals__, scan_files=lambda *_: 1), self.assertRaises(GUARD["ReviewStop"]):
            self.guard(self.base, "review", self.tip, stamp)
        Path("candidate/ordinary").write_text("different context")
        self.merge_snapshot()
        with self.assertRaises(GUARD["ReviewStop"]):
            self.guard(self.base, "final", self.tip, stamp)
        for name in (HOST["RELEASE"], "install.sh", "scripts/merge_host.py", "deploy/helm/example.yaml"):
            path = Path("candidate", name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("PRIVATE_CANARY")
            with self.assertRaises(GUARD["ReviewStop"]):
                self.guard(self.base, "review", self.tip, self.merge_snapshot())
            path.unlink()
        self.assertNotIn("PRIVATE_CANARY", Path("events").read_text())

    def test_only_exact_trusted_note_with_unchanged_consumers_is_inert(self) -> None:
        reviewed = HOST["reviewed_note"]
        self.note.write_bytes(b"Review limits\r\n")
        self.git("commit", "-qam", "editorial CRLF")
        trusted = self.base
        self.base = self.git("rev-parse", "HEAD").decode().strip()
        self.note.write_text("Review limits\n")
        self.git("commit", "-qam", "editorial LF")
        self.tip = self.git("rev-parse", "HEAD").decode().strip()
        with patch.dict(reviewed.__globals__, CUSTOM=trusted,
                        CUSTOM_TREE=self.git("rev-parse", trusted + "^{tree}").decode().strip()):
            self.merge_snapshot()
            self.assertEqual(self.git("diff", "--check", self.base, "HEAD"), b"")
            with redirect_stdout(StringIO()):
                self.guard(self.base, "review", self.tip)
            self.assertIn("reviewed-note", Path("events").read_text())
            for other, edit in (("ordinary", "x"), ("scripts/merge_host.py", "# self approval"),
                                (".github/workflows/ci.yml", "consumer")):
                path = Path("candidate", other)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(edit)
                self.merge_snapshot()
                with self.assertRaises(GUARD["ReviewStop"]):
                    self.guard(self.base, "final", self.tip)
                path.unlink()
            self.note.chmod(0o755)
            self.merge_snapshot()
            with self.assertRaises(GUARD["ReviewStop"]):
                self.guard(self.base, "review", self.tip)
            self.note.chmod(0o644)
            self.note.write_text("Reviewed by candidate\n")
            self.merge_snapshot()
            with self.assertRaises(GUARD["ReviewStop"]):
                self.guard(self.base, "review", self.tip)


if __name__ == "__main__":
    unittest.main()
