"""Regression checks for the run-only Gitleaks fixture review. Live mode is opt-in."""
from contextlib import chdir, redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


GUARD = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))
FIXTURES = runpy.run_path(str(Path(__file__).with_name("merge_fixtures.py")))
SCAN = GUARD["secrets"]
STOP = GUARD["ReviewStop"]
NAME = "example_test.go"
BEFORE = b"sample\nold\n"
AFTER = b"sample\nchanged\n"
BASE, TIP = "a" * 40, "b" * 40
KEY = ("generic-api-key", 1, 1, 1, 6)


def digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def hit(**changes) -> dict:
    return dict({"File": "candidate/" + NAME, "RuleID": KEY[0], "StartLine": 1,
                 "StartColumn": 1, "EndLine": 1, "EndColumn": 6, "Secret": "PRIVATE_CANARY"}, **changes)


def approved_source(*args: str) -> bytes:
    if args[0] == "log":
        return BASE.encode() + b"\n"
    if args[0] == "ls-tree":
        return f"100644 blob {args[2]} 11\t{NAME}\0".encode()
    if args[0] == "cat-file":
        return BEFORE if args[2] == BASE else (Path("candidate") / NAME).read_bytes()
    raise AssertionError("Unexpected history lookup")


def vote(argv: list, **options) -> None:
    folder = options["cwd"]
    prompt = options["input"].decode()
    assert folder != Path.cwd() and set(folder.iterdir()) == {folder / "schema.json"}
    assert options["timeout"] > 0 and options["check"]
    assert options["stdout"] == options["stderr"] == subprocess.DEVNULL
    assert set(options["env"]) <= {"USER", "HOME", "CODEX_HOME", "PATH", "LANG"}
    assert argv[:2] == ["codex", "exec"]
    assert "--ephemeral" in argv and "--ignore-user-config" in argv and "read-only" in argv
    assert "features.shell_tool=false" in argv and 'web_search="disabled"' in argv
    assert all(s not in prompt for s in (NAME, "sample", "CANARY", digest(AFTER), TIP))
    message = json.loads(prompt.splitlines()[-1])
    item, = message["evidence"]
    assert item["id"] == 1 and item["rule"] == KEY[0] and item["unchanged_prefix"] is True
    assert type(item["other_unproven_hits_in_file"]) is bool
    assert message["request"] in json.loads((folder / "schema.json").read_text())["properties"]["request"]["enum"]
    (folder / "vote.json").write_text(json.dumps(
        {"request": message["request"], "votes": [{"id": 1, "decision": "REPEAT"}]}))


class TestFixtureReview(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.messages = self.enterContext(redirect_stderr(StringIO()))
        self.enterContext(patch.dict(os.environ, MERGE_SCRATCH=str(Path.cwd())))
        self.path = Path("candidate") / NAME
        self.path.parent.mkdir()
        self.path.write_bytes(AFTER)
        self.events = []
        self.scanner = Mock(return_value=[hit()])
        self.cli = self.enterContext(patch("subprocess.run", side_effect=vote))
        self.enterContext(patch.dict(
            SCAN.__globals__, REVIEWED_MATCHES={NAME: (digest(BEFORE), {KEY: 1})},
            REVIEWED_VERSIONS={}, INCOMING_ONLY={}, gitleaks_scan=self.scanner,
            record=lambda event, **fields: self.events.append({"event": event, **fields})))

    def incoming(self, read=approved_source) -> str:
        receipt = SCAN("incoming", incoming_commit=TIP, review=(BASE, read))
        self.receipt = Path("fixture-receipt")
        self.receipt.write_text(receipt + "\n")
        self.receipt.chmod(0o600)
        return receipt

    def test_two_scans_and_exact_later_checks(self) -> None:
        receipt = self.incoming()
        self.assertRegex(receipt, "^" + TIP + ":[0-9a-f]{64}$")
        self.assertEqual(self.scanner.call_count, 2)
        for phase in ("conflicted", "candidate", "review", "final"):
            SCAN(phase)
        self.assertEqual(self.scanner.call_count, 6)
        self.cli.assert_called_once()
        self.assertNotIn("CANARY", str(self.events))
        self.assertEqual(self.events[-1]["reviewed"], 1)
        queue = GUARD["review_queue"](self.events + [{"event": "complete", "result": "passed"}])
        self.assertEqual(queue["blocked_matches"], [])
        for bad in ("", receipt[1:], receipt.replace(TIP, BASE)):
            self.receipt.write_text(bad)
            with self.assertRaises(STOP):
                SCAN()
        self.receipt.write_text(receipt)
        self.path.write_bytes(AFTER + b"other edit\n")
        with self.assertRaises(STOP):
            SCAN()

    def test_receipt_is_private_and_bound_to_current_run(self) -> None:
        receipt = self.incoming()
        self.receipt.chmod(0o644)
        with self.assertRaises(STOP):
            SCAN()
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp), patch.dict(os.environ, MERGE_SCRATCH=str(Path.cwd())):
            self.path.parent.mkdir()
            self.path.write_bytes(AFTER)
            self.receipt.write_text(receipt)
            self.receipt.chmod(0o600)
            with self.assertRaises(STOP):
                SCAN()

    def test_no_transfer_to_other_phases_or_new_matches(self) -> None:
        self.incoming()
        for phase in ("preflight", "offline", "incoming"):
            with self.subTest(phase), redirect_stderr(StringIO()), self.assertRaises(STOP):
                SCAN(phase, incoming_commit=TIP)
        for replacement in ([hit(), hit()], [hit(EndColumn=5)], [hit(File=NAME)],
                            [hit(RuleID="github-pat")], [hit(File="candidate/other_test.go")]):
            self.scanner.return_value = replacement
            with self.assertRaises(STOP):
                SCAN("final")
        self.cli.assert_called_once()

    def test_mixed_result_removes_only_proven_repeats(self) -> None:
        new = hit(StartLine=2, EndLine=2)
        unknown = hit(File="candidate/PRIVATE_CANARY", RuleID="PRIVATE_CANARY")
        self.scanner.side_effect = [[hit(), new, unknown], [unknown, new, hit()]]
        with self.assertRaisesRegex(STOP, "2 unreviewed matches .*1 reviewed"):
            self.incoming()
        self.assertEqual(self.scanner.call_count, 2)
        self.assertEqual(len(self.events[-1]["locations"]), 2)
        self.assertEqual(self.events[-1]["locations"][0]["hint"], "unclassified")
        queue = GUARD["review_queue"](self.events + [{"event": "complete", "result": "stopped"}])
        self.assertEqual(queue["blocked_matches"], self.events[-1]["locations"])
        self.assertNotIn("CANARY", str(self.events))

    def test_prior_approval_and_commit_only_path_cannot_be_reused(self) -> None:
        self.path.write_bytes(BEFORE)
        self.scanner.return_value = [hit(), hit()]
        with self.assertRaises(STOP):
            self.incoming()
        self.path.write_bytes(AFTER)
        self.scanner.return_value = [hit()]
        with patch.dict(SCAN.__globals__, INCOMING_ONLY={(BASE, NAME, digest(AFTER)): {KEY: 1}}):
            with self.assertRaises(STOP):
                self.incoming()
        self.cli.assert_not_called()

    def test_two_votes_apply_only_to_their_own_locations(self) -> None:
        def partial(argv: list, **options) -> None:
            message = json.loads(options["input"].decode().splitlines()[-1])
            self.assertEqual([item["id"] for item in message["evidence"]], [1, 2])
            reply = {"request": message["request"], "votes": [
                {"id": 2, "decision": "REPEAT"}, {"id": 1, "decision": "BLOCK"}]}
            (options["cwd"] / "vote.json").write_text(json.dumps(reply))

        self.cli.side_effect = partial
        self.path.write_bytes(BEFORE + b"change\n")
        keys = {KEY: 1, ("generic-api-key", 2, 1, 2, 3): 1}
        self.scanner.return_value = [hit(), hit(StartLine=2, EndLine=2, EndColumn=3)]
        with patch.dict(SCAN.__globals__, REVIEWED_MATCHES={NAME: (digest(BEFORE), keys)}):
            with self.assertRaisesRegex(STOP, "1 unreviewed match .*1 reviewed"):
                self.incoming()
        self.assertEqual(self.events[-1]["locations"][0]["span"][0], 1)
        self.assertEqual(self.events[-2]["locations"][0]["span"][0], 2)
        self.assertFalse(Path("fixture-receipt").exists())

    def test_whole_file_proof_must_match_the_pinned_incoming_blob(self) -> None:
        def different_tip(*args: str) -> bytes:
            if args == ("cat-file", "blob", TIP):
                return AFTER + b"nonmatching snapshot\n"
            return approved_source(*args)

        with self.assertRaises(STOP):
            self.incoming(different_tip)
        self.path.chmod(0o700)
        with self.assertRaises(STOP):
            self.incoming()
        self.cli.assert_not_called()

    def test_exact_end_column_may_cover_lf_but_nothing_beyond(self) -> None:
        for end in (7, 8):
            keys = {(*KEY[:-1], end): 1}
            self.scanner.return_value = [hit(EndColumn=end)]
            with patch.dict(SCAN.__globals__, REVIEWED_MATCHES={NAME: (digest(BEFORE), keys)}):
                if end == 7:
                    self.assertTrue(self.incoming())
                    self.path.write_bytes(b"sample")
                    with self.assertRaises(STOP):
                        self.incoming()
                    self.path.write_bytes(AFTER)
                else:
                    with self.assertRaises(STOP):
                        self.incoming()
        self.cli.assert_called_once()

    def test_large_batch_or_nonregular_reply_does_not_grant_an_exception(self) -> None:
        with self.assertRaises(ValueError):
            FIXTURES["review"]([], dict.fromkeys(range(FIXTURES["MAX_VOTES"] + 1)), GUARD["unique_fields"])
        self.cli.assert_not_called()

        def symlink_reply(*args, **options) -> None:
            (options["cwd"] / "vote.json").symlink_to("schema.json")

        self.cli.side_effect = symlink_reply
        with self.assertRaises(STOP):
            self.incoming()
        self.assertEqual(self.scanner.call_count, 1)

    def test_unknown_digest_or_changed_line_receives_no_vote(self) -> None:
        for body in (b"sample!\nchanged\n", b"edited\nchanged\n", b"sample\r\nold\r\n",
                     b"sample\n\0", b"sample\n" + b"x" * (1024 * 1024)):
            self.path.write_bytes(body)
            with self.assertRaises(STOP):
                self.incoming()
        self.path.write_bytes(AFTER)
        with patch.dict(SCAN.__globals__, REVIEWED_MATCHES={NAME: (digest(b"unknown"), {KEY: 1})}):
            with self.assertRaises(STOP):
                self.incoming()
        self.cli.assert_not_called()

    def test_new_location_rule_noncanonical_paths_and_count_excess_stay_blocked(self) -> None:
        for leaks in ([hit(StartColumn=2)], [hit(EndColumn=5)], [hit(), hit()],
                      [hit(StartLine=True)], [hit(EndLine=2)], [hit(RuleID="github-pat")],
                      [hit(File=NAME)], [hit(File="candidate/./" + NAME)]):
            self.scanner.return_value = leaks
            with self.assertRaises(STOP):
                self.incoming()
        self.cli.assert_not_called()

    def test_history_lookup_error_keeps_original_finding(self) -> None:
        with self.assertRaises(STOP):
            self.incoming(Mock(side_effect=subprocess.CalledProcessError(1, "PRIVATE_CANARY")))
        self.cli.assert_not_called()
        self.assertEqual(self.events[-2]["result"], "reference-failed")
        self.assertNotIn("CANARY", str(self.events))

    def test_approved_extra_version_can_supply_evidence(self) -> None:
        with patch.dict(SCAN.__globals__, REVIEWED_MATCHES={NAME: (digest(b"other"), {KEY: 1})},
                        REVIEWED_VERSIONS={(NAME, digest(BEFORE)): {KEY: 1}}):
            self.assertTrue(self.incoming())
        self.cli.assert_called_once()

    def test_changed_rescan_cannot_issue_receipt(self) -> None:
        for changed in ([], [hit(), hit()], [hit(RuleID="PRIVATE_CANARY")], [hit(EndColumn=4)]):
            self.scanner.side_effect = [[hit()], changed]
            with self.assertRaisesRegex(STOP, "rescan changed"):
                self.incoming()
        self.assertNotIn("CANARY", str(self.events))

    def test_rescan_file_mutation_or_scanner_failure_stops(self) -> None:
        def change(*args, **kwargs) -> None:
            vote(*args, **kwargs)
            self.path.write_bytes(AFTER + b"changed\n")

        self.cli.side_effect = change
        with self.assertRaisesRegex(STOP, "rescan changed"):
            self.incoming()
        self.path.write_bytes(AFTER)
        self.cli.side_effect = vote
        self.scanner.side_effect = [[hit()], GUARD["SetupError"]("scan unavailable")]
        with self.assertRaises(GUARD["SetupError"]):
            self.incoming()
        queue = GUARD["review_queue"](self.events + [{"event": "complete", "result": "stopped"}])
        self.assertEqual(queue["blocked_matches"], [GUARD["leak_location"](hit())])
        self.assertNotIn("CANARY", str(queue))

    def test_cli_failure_no_raw_output_or_recheck(self) -> None:
        for error in (FileNotFoundError("PRIVATE_CANARY"), subprocess.TimeoutExpired("PRIVATE_CANARY", 1),
                      subprocess.CalledProcessError(1, "PRIVATE_CANARY")):
            self.cli.side_effect = error
            with self.assertRaises(STOP):
                self.incoming()
            self.assertEqual(self.events[-2]["result"], "codex-failed")
        self.assertEqual(self.scanner.call_count, 3)
        self.assertNotIn("CANARY", self.messages.getvalue())
        self.assertNotIn("CANARY", str(self.events))

    def test_malformed_stale_declined_and_duplicate_votes_stay_blocked(self) -> None:
        variants = (lambda raw: raw.replace('"REPEAT"', '"BLOCK"'),
                    lambda raw: raw.replace('"REPEAT"', '"PRIVATE_CANARY"'),
                    lambda raw: raw.replace('"id": 1', '"id": true'),
                    lambda raw: raw.replace('"id": 1', '"id": 2'),
                    lambda raw: raw.replace('"id": 1', '"id": 1, "id": 1'),
                    lambda raw: raw.replace('"id": 1', '"id": 1, "text": "PRIVATE_CANARY"'),
                    lambda raw: raw.replace('"request": "', '"request": "expired'),
                    lambda raw: raw.split("[")[0] + "[]}",
                    lambda raw: raw[:-2] + ', {"id":1,"decision":"REPEAT"}]}',
                    lambda raw: raw + " extra", lambda raw: raw + " " * 16384)
        for transform in variants:
            def malformed(*args, **kwargs) -> None:
                vote(*args, **kwargs)
                reply = kwargs["cwd"] / "vote.json"
                reply.write_text(transform(reply.read_text()))

            self.cli.side_effect = malformed
            with self.assertRaises(STOP):
                self.incoming()
        self.assertEqual(self.scanner.call_count, len(variants))
        self.assertNotIn("CANARY", str(self.events))


def synthetic_span(leaks: list[dict]) -> tuple:
    """Pin one exact 40-byte span. Some versions count from the preceding LF."""
    if len(leaks) != 1 or leaks[0].get("File") != "candidate/" + NAME:
        raise ValueError("Unexpected synthetic match set")
    location = GUARD["leak_location"](leaks[0])
    key = (location["rule"], *location["span"])
    print("Synthetic baseline rule and coordinates", *key, flush=True)
    if key not in (("github-pat", 2, 4, 2, 43), ("github-pat", 2, 5, 2, 44)):
        raise ValueError("Unexpected synthetic match span")
    return key


def live() -> None:
    """Run the real isolated scanner and one Codex vote on disposable, synthetic Git blobs."""
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Fixture",
             "-c", "user.email=fixture@example.invalid", *args],
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": ""},
            stderr=subprocess.DEVNULL, text=True).strip()

    with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
        root = Path.cwd()
        log = root / "events"
        repo = root / "candidate"
        git("init", "-q", "--template=", "-b", "fixture", str(repo))
        # A deterministic, nonfunctional example in an isolated test repository only.
        before = b"package fixture\n// " + b"ghp_" + digest(b"ARTEX synthetic fixture")[:36].encode() + b"\n"
        source = repo / NAME
        source.write_bytes(before)
        git("-C", str(repo), "add", "--", NAME)
        git("-C", str(repo), "commit", "-qm", "Known synthetic line")
        base = git("-C", str(repo), "rev-parse", "HEAD")
        with patch.dict(os.environ, MERGE_LOG=str(log)):
            key = synthetic_span(GUARD["gitleaks_scan"]())
        source.write_bytes(before + b"// change outside fixture\n")
        git("-C", str(repo), "commit", "-qam", "Unrelated change")
        tip = git("-C", str(repo), "rev-parse", "HEAD")
        policy = {NAME: (digest(before), {key: 1})}
        with patch.dict(os.environ, MERGE_SCRATCH=str(root), MERGE_LOG=str(log)), patch.dict(
                SCAN.__globals__, REVIEWED_MATCHES=policy, REVIEWED_VERSIONS={}, INCOMING_ONLY={}):
            GUARD["snapshot_scan"](repo, base, incoming=True)
            if json.loads(log.read_text().splitlines()[-1])["reviewed"] != 1:
                raise ValueError("Missing synthetic finding")
            print("PASS isolated Gitleaks recognized one synthetic baseline match", flush=True)
            with (root / "fixture-receipt").open("x") as receipt, redirect_stdout(receipt):
                os.fchmod(receipt.fileno(), 0o600)
                GUARD["snapshot_scan"](repo, tip, incoming=True, review_base=base)
            SCAN("candidate")
            events = [json.loads(line) for line in log.read_text().splitlines()]
            reviews = [e["result"] for e in events if e["event"] == "fixture-review"]
            if (reviews != ["rescan", "rechecked", "identical-candidate"]
                    or sum(e["event"] == "running" for e in events) != 5):
                raise ValueError("Missing live rescan")
            print("PASS Codex CLI confirmed the repeat, isolated rescan and identical candidate passed")
            source.write_bytes(source.read_bytes() + b"// later change\n")
            try:
                SCAN("candidate")
            except STOP:
                print("PASS a subsequent file change invalidated the run-only receipt")
            else:
                raise ValueError("Changed fixture accepted")


class TestLiveHarness(unittest.TestCase):
    def test_live_path_pins_exactly_one_observed_span(self) -> None:
        real_run = subprocess.run

        def command(argv: list, **options):
            if argv[0] != "codex":
                self.assertEqual(argv[0], "/usr/bin/git")
                return real_run(argv, **options)
            message = json.loads(options["input"].decode().splitlines()[-1])
            self.assertEqual(message["evidence"][0]["rule"], "github-pat")
            reply = {"request": message["request"], "votes": [{"id": 1, "decision": "REPEAT"}]}
            (options["cwd"] / "vote.json").write_text(json.dumps(reply))

        for start, end in ((4, 43), (5, 44)):
            match = hit(RuleID="github-pat", StartLine=2, StartColumn=start, EndLine=2, EndColumn=end)
            scanner = Mock(return_value=subprocess.CompletedProcess(
                ["gitleaks"], 10, stdout=json.dumps([match]).encode()))
            with self.subTest(end), patch.dict(SCAN.__globals__, isolated_scanner=scanner), \
                    patch("subprocess.run", side_effect=command), redirect_stderr(StringIO()), \
                    redirect_stdout(StringIO()) as output:
                live()
                self.assertEqual(scanner.call_count, 6)
                self.assertIn("PASS a subsequent file change", output.getvalue())
                self.assertNotIn("CANARY", output.getvalue())

    def test_synthetic_baseline_rejects_changed_identity_and_redacts_unknown_rule(self) -> None:
        match = hit(RuleID="github-pat", StartLine=2, StartColumn=4, EndLine=2, EndColumn=43)
        for other in ([], [match, match], [dict(match, RuleID="PRIVATE_CANARY")],
                      [dict(match, StartColumn=5)], [dict(match, EndColumn=44)], [dict(match, EndColumn=45)],
                      [dict(match, File="candidate/other_test.go")]):
            with redirect_stdout(StringIO()) as output, self.assertRaises(ValueError):
                synthetic_span(other)
            self.assertNotIn("CANARY", output.getvalue())


if __name__ == "__main__":
    if sys.argv[1:] == ["--live"]:
        try:
            live()
        except (GUARD["SetupError"], STOP) as error:
            sys.exit(f"Live check stopped. {error}")
        except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
            sys.exit("Live check incomplete. " + type(error).__name__)
    else:
        unittest.main()
