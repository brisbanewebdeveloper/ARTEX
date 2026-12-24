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


if __name__ == "__main__":
    unittest.main()
