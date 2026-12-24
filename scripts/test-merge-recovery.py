"""Check pinned host-review evidence in disposable Git repositories."""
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
        with self.assertRaisesRegex(GUARD["ReviewStop"], "Manual review required"):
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
    def test_only_three_corrections_follow_a_mechanical_failure(self) -> None:
        choose = RESOLVER["choose_resolution"]
        retries = []
        events = []

        def request(_base, _tip, _scope, _group, retry):
            retries.append(retry)
            return str(len(retries)).encode()

        def record(_event, **fields):
            events.append(fields)

        with patch.dict(choose.__globals__, request=request, apply_patch=lambda *_: "patch-context"):
            with self.assertRaisesRegex(RESOLVER["ConflictStop"], "retry-limit"):
                choose("base", "tip", "helm", ["Chart.yaml"], None, record, set(), set())
        self.assertEqual(retries, ["", "patch-context", "patch-context", "patch-context"])
        self.assertEqual([event["attempt"] for event in events], [1, 2, 3])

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

        def reply(_base, _tip, scope, group, _retry):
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
