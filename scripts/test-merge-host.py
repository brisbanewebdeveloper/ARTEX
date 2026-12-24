"""Trusted host decisions with inert local models and Git objects only."""
from contextlib import chdir, redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


GUARD = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))
HOST = GUARD["HOST"]
POLICY = GUARD["POLICY"]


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
