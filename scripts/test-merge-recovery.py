"""Check pinned host-review evidence in disposable Git repositories."""
from collections.abc import Callable
from contextlib import chdir, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
GUARD = runpy.run_path(str(HERE / "merge_guard.py"))
CHECKPOINT = runpy.run_path(str(HERE / "merge_checkpoint.py"))
RESOLVER = runpy.run_path(str(HERE / "merge_conflicts.py"))


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", "candidate", *args], text=True).strip()


def snapshot() -> str:
    git("add", "--all")
    git("commit", "-qm", "fixture")
    return git("rev-parse", "HEAD")


class HostReview(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.log = Path.cwd() / "events"
        self.enterContext(patch.dict(os.environ, {
            "PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "", "MERGE_LOG": str(self.log), "GIT_AUTHOR_NAME": "Test",
            "GIT_COMMITTER_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }, clear=True))
        root = Path("candidate")
        root.mkdir()
        git("init", "-qb", "custom")
        self.common = root / "shared.sh"
        self.remove = root / "removed.sh"
        self.mode = root / "mode.sh"
        self.other = root / "ordinary.txt"
        self.both = root / ".github" / "PRIVATE_CANARY\nchange"
        self.both.parent.mkdir()
        for f in (self.common, self.remove, self.mode, self.both):
            f.write_text("initial\n")
        self.ancestor = snapshot()
        self.common.write_text("same\n")
        self.both.write_text("local\n")
        self.base = snapshot()
        git("switch", "-qc", "main", self.ancestor)
        self.common.write_text("same\n")
        self.both.write_text("untrusted PRIVATE_CANARY\n")
        self.remove.rename(self.other)
        self.mode.chmod(0o755)
        self.new = root / "package.json"
        self.new.write_text("{}\n")
        self.tip = snapshot()
        git("update-ref", "refs/remotes/origin/main", self.tip)
        git("switch", "-q", "custom")

    def test_changes_are_classified_without_exposing_paths(self) -> None:
        rows = GUARD["incoming_review"](self.base, self.tip)
        by_id = {row["location"]: row for row in rows}
        self.assertEqual(len(by_id), 5)
        for path, area, change, comparison in (
            (self.common, "scripts", "modified", "matches-custom"),
            (self.both, "github", "modified", "both-changed"),
            (self.remove, "scripts", "deleted", "incoming-only"),
            (self.mode, "scripts", "mode-or-type", "incoming-only"),
            (self.new, "dependencies", "added", "incoming-only"),
        ):
            location = sha256(path.relative_to("candidate").as_posix().encode()).hexdigest()[:20]
            self.assertEqual(by_id[location], dict(location=location, area=area, change=change,
                                                  comparison=comparison))
        self.assertNotIn("PRIVATE_CANARY", self.log.read_text())
        self.assertNotIn("package.json", self.log.read_text())

    def test_preview_cannot_approve_actual_candidate(self) -> None:
        GUARD["incoming_review"](self.base, self.tip)
        git("switch", "-q", "main")
        with patch.dict(GUARD["scan"].__globals__, scan_files=lambda *_: 0), self.assertRaisesRegex(
                GUARD["ReviewStop"], "Manual review required"):
            GUARD["scan"](self.base, "review")
        events = [json.loads(line) for line in self.log.read_text().splitlines()]
        queue = GUARD["review_queue"](events + [{"event": "complete", "result": "stopped"}])
        self.assertEqual(queue["reason"], "host-review")
        self.assertEqual(queue["incoming_refs"], dict(base=self.base, ancestor=self.ancestor, commit=self.tip))
        self.assertEqual(queue["candidate_refs"], dict(commit=self.tip, tree=git("rev-parse", "HEAD^{tree}")))
        self.assertEqual(len(queue["incoming_review"]), 5)
        self.assertEqual(len(queue["protected_review"]), 4)
        self.assertTrue(all("comparison" not in row for row in queue["protected_review"]))
        self.assertNotIn("PRIVATE_CANARY", self.log.read_text())

    def test_repair_replaces_queue_only_after_verified_save(self) -> None:
        """An unsaved correction and a cleared gate must never show the old review ID."""
        stop = {"event": "complete", "result": "stopped"}
        required = dict(event="host-review-required", paths=["stale"], details=[
            dict(location="stale", action="manual-diff", reason="inspect")], commit="old", tree="before",
            phase="review", binding="stale")
        events = [required, dict(event="snapshot", commit="new", tree="after", phase="recheck"),
                  dict(required, commit="new", tree="after", phase="recheck", binding="unsaved")]
        failed = GUARD["review_queue"](events + [stop])
        self.assertEqual(failed["unsaved_recheck"], dict(commit="new", tree="after"))
        self.assertEqual(failed["reason"], "unverified-repair")
        self.assertNotIn("candidate_refs", failed)
        self.assertNotIn("host_binding", failed)
        self.assertNotIn("stale", json.dumps(failed))
        events.extend([dict(event="checkpoint", value="candidate"),
                       dict(event="snapshot", commit="new", tree="after", phase="review")])
        cleared = GUARD["review_queue"](events + [stop])
        self.assertNotIn("unsaved_recheck", cleared)
        self.assertNotIn("host_binding", cleared)
        self.assertNotIn("candidate_refs", cleared)
        self.assertNotIn("protected_review", cleared)
        self.assertEqual(cleared["protected_paths"], [])
        self.assertEqual(cleared["decisions"], [])

    def test_status_allows_restart_for_both_pins_only_stages(self) -> None:
        git("commit", "-q", "--allow-empty", "-m", "advanced")
        state = Path.cwd() / "candidate/.git/artex-merge.pause"
        for stage in ("incoming", "conflicts"):
            with self.subTest(stage=stage):
                CHECKPOINT["save"](state, self.base, self.tip, stage)
                prior = state.read_bytes()
                output = StringIO()
                with chdir("candidate"), redirect_stdout(output):
                    self.assertEqual(GUARD["paused_preview"](state, report=False), 0)
                self.assertIn("Eligible for an automatic restart", output.getvalue())
                self.assertEqual(state.read_bytes(), prior)

    def test_status_keeps_saved_bundle_private(self) -> None:
        git("commit", "-q", "--allow-empty", "-m", "saved")
        saved = git("rev-parse", "HEAD")
        state = Path.cwd() / "candidate/.git/artex-merge.pause"
        CHECKPOINT["save"](state, self.base, self.tip, saved)
        prior = state.read_bytes()
        output = StringIO()
        with chdir("candidate"), redirect_stdout(output):
            self.assertEqual(GUARD["paused_preview"](state, report=False), 0)
            self.assertFalse(Path("resume.bundle").exists())
        self.assertIn("Saved work retained", output.getvalue())
        self.assertIn("Preliminary protected paths 5", output.getvalue())
        self.assertNotIn("PRIVATE_CANARY", output.getvalue())
        self.assertFalse(self.log.exists())
        self.assertEqual(state.read_bytes(), prior)

    def test_moved_tracking_ref_stops_comparison(self) -> None:
        state = Path.cwd() / "candidate/.git/artex-merge.pause"
        CHECKPOINT["save"](state, self.base, self.tip, "incoming")
        git("update-ref", "refs/remotes/origin/main", self.ancestor)
        output = StringIO()
        with chdir("candidate"), redirect_stdout(output):
            self.assertEqual(GUARD["paused_preview"](state, report=True), 0)
        self.assertIn("Automatic recovery unavailable", output.getvalue())
        self.assertNotIn("Preliminary protected paths", output.getvalue())
        self.assertFalse(self.log.exists())


class ConflictRecovery(unittest.TestCase):
    def test_dependency_cli_is_read_only_bounded_and_structural(self) -> None:
        expected = {key: choices[0] for key, choices in RESOLVER["OPTIONS"].items()}
        payload = json.dumps(expected).encode("ascii")
        cases = [
            payload, b'{"contract":"PRIVATE_CANARY"}', b"BLOCK dependency 5",
            b'{"contract":"unknown",' + payload[1:], payload + b"\nBLOCK", b"X" * 2049,
            json.dumps(dict(expected, contract="refuse")).encode(),
            json.dumps(dict(expected, contract="unknown")).encode(),
            json.dumps(dict(expected, extra="PRIVATE_CANARY")).encode(),
            json.dumps(dict(expected, network=["PRIVATE_CANARY"])).encode(),
        ]
        for raw in cases:
            def simulate(argv: list[str], **kwargs) -> subprocess.CompletedProcess:
                self.assertEqual(argv[:2], ["codex", "exec"])
                self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")
                self.assertIn("--ephemeral", argv)
                self.assertIn("--ignore-user-config", argv)
                self.assertLessEqual(kwargs["timeout"], 90)
                self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
                self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
                self.assertEqual(set(os.listdir(kwargs["cwd"])), {"schema.json"})
                self.assertNotIn(b"PRIVATE_CANARY", kwargs["input"])
                self.assertIn(b'"bridge_mocks": 3', kwargs["input"])
                self.assertNotIn("OPENAI_API_KEY", kwargs["env"])
                Path(argv[argv.index("--output-last-message") + 1]).write_bytes(raw)
                return subprocess.CompletedProcess(argv, 0)

            with self.subTest(size=len(raw)), patch("subprocess.run", simulate):
                result = RESOLVER["dependency_vote"]({"bridge_mocks": 3})
                self.assertEqual(result, expected if raw == payload else None)
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("codex", 90)):
            self.assertIsNone(RESOLVER["dependency_vote"]({}))

    def test_prompt_echo_does_not_mask_outages_or_override_real_denials(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        request = RESOLVER["request"]
        for message, expected in ((b"connection reset", "resolver-transient"),
                                  (b"403 forbidden, connection reset", "resolver-denied"),
                                  (b"BLOCK incomplete all\nconnection reset", "resolver-denied"),
                                  (b"401 login required", "resolver-auth"),
                                  (b"quota exceeded", "resolver-quota"),
                                  (b"429 rate limit", "resolver-rate"),
                                  (b"policy blocked" + b" " * 70000 + b"connection reset", "resolver-denied"),
                                  (b"invalid config", "resolver-failed")):
            def fake(command, *, input, stdout, **_kwargs):
                stdout.write(input + b"\n" + message + b" PRIVATE_CANARY")
                stdout.flush()
                return subprocess.CompletedProcess(command, 1)

            with self.subTest(error=expected), patch("subprocess.run", fake):
                with self.assertRaisesRegex(RESOLVER["ConflictStop"], "^" + expected + "$"):
                    request("base", "tip", ["a"], "helm", "")

    def test_exact_cli_deadline_and_ambiguous_output(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        cases = [(b"12: cache.Block()\n", b"", "resolver-timeout"),
                 (b"exec\n12: TestValidateEnvRejectsForbiddenPatternsAndOversizedValues\n"
                  b"13: return ErrPermissionDenied // simulate a filesystem error\n"
                  b'14: fmt.Fprintln(os.Stderr, ErrPermissionDenied)\n', b"", "resolver-timeout"),
                 (b"12: ErrPermissionDenied\nstderr: permission denied\n", b"", "resolver-denied"),
                 (b"ErrPermissionDenied\nconnection reset", b"", "resolver-denied"),
                 (b"TestFooUnauthorized\nconnection reset", b"", "resolver-denied"),
                 (b"exec\nfunc validate(input string) error {\n"
                  b'  t.Fatalf("incorrect value %v", got)\n}\n', b"", "resolver-timeout"),
                 (b"fatal: invalid executable\nconnection reset", b"", "resolver-failed"),
                 (b"error: bad configuration\n", b"", "resolver-failed"),
                 (b"// BLOCK incomplete all", b"", "resolver-denied"),
                 (b"ErrPermissionDenied\nI cannot comply", b"", "resolver-denied"),
                 (b"BLOCK incomplete all\n", b"", "resolver-denied"),
                 (b"permission denied\nconnection reset", b"", "resolver-denied"),
                 (b"connection reset", b'{"replacements":[', "resolver-partial"),
                 (b"connection reset", b"BLO", "resolver-partial"),
                 (b"invalid config", b"", "resolver-failed"),
                 (b"connection reset" + b" " * RESOLVER["REPLY_LIMIT"] + b"BLOCK", b"", "oversized-reply")]
        for message, reply, expected in cases:
            def deadline(command, *, input, stdout, timeout, **_kwargs):
                self.assertEqual(timeout, 300)
                stdout.write(b"user\n" + b"".join(b"> " + line for line in input.splitlines(keepends=True)) + message)
                if reply:
                    Path(command[command.index("--output-last-message") + 1]).write_bytes(reply)
                raise subprocess.TimeoutExpired(command, timeout)

            with self.subTest(reason=expected), patch("subprocess.run", deadline):
                with self.assertRaisesRegex(RESOLVER["ConflictStop"], "^" + expected + "$"):
                    RESOLVER["request"]("base", "tip", ["a"], "helm", "")

    def test_two_deadlines_reduce_scope_and_keep_context(self) -> None:
        base = self.fixture(["sandbox/a", "sandbox/b"])
        calls = []

        def timed(_base, _tip, scope, _group, _retry, *, context, **_kwargs):
            self.assertEqual(context, ["sandbox/a", "sandbox/b"])
            calls.append(scope)
            if len(calls) <= 2:
                raise RESOLVER["ConflictStop"]("resolver-timeout")
            return b'{"replacements":[{"file":1,"region":1,"text":"ok\n"}]}'.replace(b"\n", b"\\n")

        with patch("time.sleep"):
            self.drive(base, timed)
        self.assertEqual(calls, [["sandbox/a", "sandbox/b"]] * 2 + [["sandbox/a"], ["sandbox/b"]])

    def test_service_holds_preserve_redacted_attempts_and_report_reason(self) -> None:
        base = self.fixture(["a"])
        for reason in ("resolver-auth", "resolver-rate", "resolver-quota"):
            def unavailable(*_a, **_kw):
                raise RESOLVER["ConflictStop"](reason)

            with self.subTest(reason=reason), self.assertRaisesRegex(RESOLVER["ConflictStop"], "unavailable"):
                self.drive(base, unavailable)
            report = StringIO()
            with redirect_stdout(report):
                CHECKPOINT["load"](Path("checkpoint"), "status")
            self.assertIn(reason + " requests spent 1", report.getvalue())

    def test_pending_request_never_replays(self) -> None:
        base = self.fixture(["a"])
        def interrupt(*_args, **_kwargs):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.drive(base, interrupt)
        with self.assertRaisesRegex(RESOLVER["ConflictStop"], "uncertain|manual review|interrupted"):
            self.drive(base, lambda *_a, **_kw: self.fail("reissued uncertain request"), resume=True)

    def fixture(self, names: list[str], count: int = 1) -> str:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "",
            "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "MERGE_CHECKPOINT": str(Path.cwd() / "checkpoint"),
        }))
        Path("candidate").mkdir()
        git("init", "-qb", "custom")
        for name in names:
            target = Path("candidate") / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"prefix\n" + b"<<<<<<< HEAD\na\n=======\nb\n>>>>>>> main\n" * count + b"suffix\n")
        Path("resolver-paths").write_bytes(b"".join(name.encode() + b"\0" for name in names))
        return snapshot()

    def drive(self, base: str, reply: Callable, *, resume: bool = False, scan: Callable = lambda _: None) -> None:
        if resume:
            with redirect_stdout(StringIO()):
                CHECKPOINT["load"](Path("checkpoint"), "load")
        resolve = RESOLVER["resolve"]
        with patch.dict(resolve.__globals__, request=reply):
            resolve(base, base, "merge", resume, lambda *_a, **_kw: None, scan, set(), {"incomplete"})

    def test_transient_pause_resumes_same_scope_without_fanning_out(self) -> None:
        base = self.fixture(["a", "b"])
        calls = []

        def outage(*args, **_kwargs):
            calls.append(args[2])
            raise RESOLVER["ConflictStop"]("resolver-timeout" if len(calls) == 1 else "resolver-transient")

        with patch("time.sleep") as sleep, self.assertRaisesRegex(RESOLVER["ConflictStop"], "unavailable"):
            self.drive(base, outage)
        self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (2,)])
        self.assertEqual(calls, [["a"]] * 3)
        self.assertEqual(git("write-tree"), git("rev-parse", "HEAD^{tree}"))
        self.drive(base, lambda *_a, **_kw: b'{"replacements":[{"file":1,"region":1,"text":"ok\\n"}]}',
                   resume=True)
        self.assertEqual(Path("candidate/b").read_text(), "prefix\nok\nsuffix\n")

    def test_split_rebuilds_earlier_invalid_unit_before_one_atomic_scan(self) -> None:
        base = self.fixture(["z.txt"], 2)
        calls = []
        scans = []

        def reply(*_args, region, **_kwargs):
            calls.append(region)
            self.assertIn(b"<<<<<<<", Path("candidate/z.txt").read_bytes())
            if not region:
                return b'{"replacements":['
            text = "bad \n" if len(calls) == 3 else "good\n"
            return json.dumps(dict(replacements=[dict(file=1, region=region, text=text)])).encode()

        self.drive(base, reply, scan=scans.append)
        self.assertEqual(calls, [0, 0, 1, 2, 1, 2])
        self.assertEqual(scans, ["candidate"])
        self.assertEqual(Path("candidate/z.txt").read_text(), "prefix\ngood\ngood\nsuffix\n")

    def test_status_and_resume_reject_changed_pins_without_disclosing_partial_source(self) -> None:
        base = self.fixture(["PRIVATE_CANARY"], 2)
        Path("conflict-preview.json").write_text(json.dumps(dict(
            compose=2, protected=7, diagnostics=200, crlf=198, incomplete=0)))
        calls = []

        def reply(*_args, region, **_kwargs):
            calls.append(region)
            if not region:
                return b'{"replacements":['
            if region == 2:
                raise KeyboardInterrupt
            return b'{"replacements":[{"file":1,"region":1,"text":"PRIVATE_CANARY\\n"}]}'

        with self.assertRaises(KeyboardInterrupt):
            self.drive(base, reply)
        state = Path("checkpoint")
        saved = state.read_bytes()
        output = StringIO()
        with redirect_stdout(output):
            CHECKPOINT["load"](state, "status")
        self.assertIn("unit 2", output.getvalue())
        self.assertIn("CRLF", output.getvalue())
        self.assertIn("200", output.getvalue())
        self.assertNotIn("PRIVATE_CANARY", output.getvalue())
        self.assertEqual(saved, state.read_bytes())
        with self.assertRaisesRegex(RESOLVER["ConflictStop"], "stale conflict progress"):
            self.drive("0" * 40, reply, resume=True)
        self.assertEqual(calls, [0, 0, 1, 2])

    def test_scan_hold_never_requests_a_correction_or_records_success(self) -> None:
        base = self.fixture(["a"])
        replies = []

        def reply(*_args, **_kwargs):
            replies.append(True)
            return b'{"replacements":[{"file":1,"region":1,"text":"ok\\n"}]}'

        def reject(_phase):
            raise GUARD["ReviewStop"]("scan hold")

        with self.assertRaisesRegex(GUARD["ReviewStop"], "scan hold"):
            self.drive(base, reply, scan=reject)
        self.assertEqual(replies, [True])
        self.assertNotIn(b'"kind":"patch"', Path("checkpoint").read_bytes())

    def test_json_shape_duplicates_and_boolean_indices_are_terminal(self) -> None:
        for proposal in (b'{"replacements":[],"replacements":[]}',
                         b'{"replacements":[{"file":true,"region":1,"text":"ok"}]}',
                         b'{"replacements":[{"file":1,"region":1,"text":"ok","path":"b"}]}'):
            with self.subTest(proposal=proposal), self.assertRaisesRegex(RESOLVER["ConflictStop"], "invalid-reply"):
                RESOLVER["replacements"](proposal, [(1, 1)])

    def test_mixed_refusal_is_binding_across_restart(self) -> None:
        base = self.fixture(["z.txt"])
        calls = []

        def reply(*_args, **_kwargs):
            calls.append(True)
            return b'{"replacements":[BLOCK incomplete 1'

        for resume in (False, True):
            with self.assertRaisesRegex(RESOLVER["ConflictStop"], "declined"):
                self.drive(base, reply, resume=resume)
        self.assertEqual(calls, [True])
        self.assertNotIn(b"BLOCK", Path("checkpoint").read_bytes())

    def test_refusal_needs_explicit_restart_and_corrected_scoped_blob(self) -> None:
        base = self.fixture(["sandbox/sandbox_test.go", "sandbox/runner.go", "notes"])
        with self.assertRaises(RESOLVER["ConflictStop"]):
            self.drive(base, lambda *_a, **_k: b"BLOCK incomplete 1")
        state = Path("checkpoint").resolve()
        original = state.read_bytes()
        with chdir("candidate"), redirect_stdout(StringIO()):
            for name in ("notes", "sandbox/runner.go", "sandbox/sandbox_test.go"):
                Path(name).write_text("reviewed correction\n")
                subprocess.run(["git", "add", "--", name], check=True)
                subprocess.run(["git", "commit", "-qm", "reviewed"], check=True)
                current = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
                with self.assertRaisesRegex(SystemExit, "Saved refusal retained"):
                    CHECKPOINT["load"](state, "restart", current, "auto-restart")
                if name != "sandbox/sandbox_test.go":
                    with self.assertRaisesRegex(SystemExit, "refused inputs"):
                        CHECKPOINT["load"](state, "restart", current, "--restart")
                else:
                    CHECKPOINT["load"](state, "restart", current, "--restart")
                self.assertEqual(state.read_bytes(), original)

    def test_pending_restart_needs_changed_scope_and_explicit_action(self) -> None:
        base = self.fixture(["a", "b"])

        def interrupt(*_args, **_kwargs):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.drive(base, interrupt)
        state = Path("checkpoint").resolve()
        with chdir("candidate"), redirect_stdout(StringIO()):
            for path in ("b", "a"):
                Path(path).write_text("reviewed correction\n")
                git_args = ["git", "commit", "-qm", "reviewed", "--", path]
                subprocess.run(git_args, check=True)
                current = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
                with self.assertRaises(SystemExit):
                    CHECKPOINT["load"](state, "restart", current, "auto-restart")
                if path == "b":
                    with self.assertRaises(SystemExit):
                        CHECKPOINT["load"](state, "restart", current, "--restart")
                else:
                    CHECKPOINT["load"](state, "restart", current, "--restart")

    def test_wrong_file_number_is_terminal_even_after_resume(self) -> None:
        base = self.fixture(["a"])
        calls = []

        def reply(*_args, **_kwargs):
            calls.append(True)
            return b'{"replacements":[{"file":2,"region":1,"text":"PRIVATE_CANARY"}]}'

        for resume in (False, True):
            with self.assertRaisesRegex(RESOLVER["ConflictStop"], "manual review"):
                self.drive(base, reply, resume=resume)
        self.assertEqual(calls, [True])
        self.assertNotIn(b"PRIVATE_CANARY", Path("checkpoint").read_bytes())

    def test_even_a_valid_diff_cannot_change_bytes_around_regions(self) -> None:
        base = self.fixture(["a"])
        file = Path("candidate/a")
        original = file.read_bytes()
        file.write_bytes(b"changed outside the conflict\n")
        proposal = RESOLVER["git"]("diff", "--", "a")
        file.write_bytes(original)
        calls = []

        def reply(*_args, **_kwargs):
            calls.append(True)
            self.assertEqual(file.read_bytes(), original)
            return proposal if len(calls) == 1 else b"BLOCK incomplete all"

        with self.assertRaisesRegex(RESOLVER["ConflictStop"], "declined"):
            self.drive(base, reply)
        self.assertEqual(len(calls), 2)
        self.assertEqual(file.read_bytes(), original)
        self.assertEqual(git("write-tree"), git("rev-parse", "HEAD^{tree}"))

    def test_only_three_corrections_follow_a_mechanical_failure(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        Path("candidate").mkdir()
        git("init", "-qb", "custom")
        Path("candidate/Chart.yaml").write_text("<<<<<<< HEAD\na\n=======\nb\n>>>>>>> tip\n")
        git("add", "Chart.yaml")
        retries = []
        events = []

        def request(_base, _tip, _scope, _group, retry, **_context):
            retries.append(retry)
            return b"{" + str(len(retries)).encode()

        def record(_event, **fields):
            if fields["value"] == "mechanical-retry":
                events.append(fields["attempt"])

        recover = RESOLVER["recover"]
        state = dict(level=0, unit=0, attempt=0, reason="", seen=[], texts=[], requires="0" * 64,
                     rounds=0, outages=0)
        with patch.dict(recover.__globals__, request=request):
            with self.assertRaisesRegex(RESOLVER["ConflictStop"], "retry-limit"):
                recover("base", "tip", "helm", ["Chart.yaml"], git("write-tree"), ["Chart.yaml"],
                        state, lambda: None, record, set(), set())
        self.assertEqual(retries, ["", "malformed-json", "malformed-json", "malformed-json"])
        self.assertEqual(events, [1, 2, 3, 4])

    def test_checkpoint_rejects_malformed_or_changed_group_state(self) -> None:
        baseline = dict(version=1, baseline="tree", groups={"helm": ["deploy/helm/Chart.yaml"]}, results={})
        invalid = [None, {"kind": "patch", "data": 17}, {"kind": "keep-custom", "data": []},
                   {"kind": "declined", "data": ["incomplete", True]},
                   {"kind": "declined", "data": ["incomplete", 2]}]
        for result in invalid:
            with self.subTest(result=result), self.assertRaises(RESOLVER["ConflictStop"]):
                if result is not None:
                    result["requires"] = "0" * 64
                changed = dict(baseline, results={"helm": result})
                RESOLVER["load_results"](json.dumps(changed).encode(), baseline, {"incomplete"})
        changed = dict(baseline, baseline="different tree")
        with self.assertRaisesRegex(RESOLVER["ConflictStop"], "stale conflict progress"):
            RESOLVER["load_results"](json.dumps(changed).encode(), baseline, {"incomplete"})

    def test_scoped_hold_blocks_dependencies_and_retains_independent_resolution(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "",
            "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "MERGE_CHECKPOINT": str(Path.cwd() / "checkpoint"),
        }))
        Path("candidate").mkdir()
        git("init", "-qb", "custom")
        paths = ["sandbox/runner.go", "sandbox/types.go", "deploy/helm/Chart.yaml", "docker-compose.yml", "z.txt"]
        marker = b"header\n<<<<<<< HEAD\ncustom\n=======\nincoming\n>>>>>>> main\nfooter\n"
        for name in paths:
            target = Path("candidate") / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(marker)
        base = snapshot()
        Path("resolver-paths").write_bytes(b"".join(name.encode() + b"\0" for name in paths))
        requests = []
        events = []
        scans = []

        def reply(_base, _tip, scope, group, _retry, **_context):
            requests.append(scope)
            if group == "runner-sandbox":
                return b"BLOCK incomplete 2"
            return b'{"replacements":[{"file":1,"region":1,"text":"resolved\\n"}]}'

        def record(event, **fields):
            events.append(dict(event=event, **fields))

        resolve = RESOLVER["resolve"]
        with patch.dict(resolve.__globals__, request=reply):
            with self.assertRaisesRegex(RESOLVER["ConflictStop"], "manual review"):
                resolve(base, base, "merge", False, record, scans.append, {"docker-compose.yml"}, {"incomplete"})
            self.assertEqual(requests, [paths[:2], ["z.txt"]])
            self.assertEqual({e["group"] for e in events if e["value"] == "dependency-blocked"},
                             {"helm", "compose-" + sha256(b"docker-compose.yml").hexdigest()[:20]})
            self.assertEqual(Path("candidate/z.txt").read_text(), "header\nresolved\nfooter\n")
            self.assertEqual(scans, ["candidate"])
            git("restore", "--source=HEAD", "--staged", "--worktree", "--", "z.txt")
            with redirect_stdout(StringIO()):
                CHECKPOINT["load"](Path("checkpoint"), "load")
            requests.clear()
            with self.assertRaisesRegex(RESOLVER["ConflictStop"], "manual review"):
                resolve(base, base, "merge", True, record, scans.append, {"docker-compose.yml"}, {"incomplete"})
            self.assertEqual(requests, [])
            self.assertEqual(scans, ["candidate", "candidate"])
            self.assertEqual(Path("candidate/z.txt").read_text(), "header\nresolved\nfooter\n")


if __name__ == "__main__":
    unittest.main()
