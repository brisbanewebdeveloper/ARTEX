"""Exercise the trusted worker's Git checks in local disposable repositories."""
from contextlib import chdir
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", "candidate", *args], text=True).strip()


class LineEndings(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.log = Path.cwd() / "events"
        self.enterContext(patch.dict(os.environ, {
            "PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "", "MERGE_LOG": str(self.log), "GIT_AUTHOR_NAME": "Test",
            "GIT_COMMITTER_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }, clear=True))
        Path("candidate").mkdir()
        git("init", "-q")

    def snapshot(self, files: dict[str, bytes]) -> str:
        for name, content in files.items():
            path = Path("candidate") / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        git("add", "--all")
        git("commit", "-qm", "fixture")
        return git("rev-parse", "HEAD")

    def check(self, base: str, tip: str, *, passed: bool) -> list[dict]:
        before = git("write-tree")
        result = subprocess.run(["bash", "-euc", """
            scratch=$PWD
            guard=$1/scripts/merge_guard.py
            base=$2 tip=$3
            die(){ exit 1; }
            source "$1/scripts/merge_review.sh"
            cd candidate
            check_candidate
        """, "fixture", str(ROOT), base, tip], capture_output=True)
        self.assertEqual(git("write-tree"), before)
        self.assertEqual(git("diff", "--name-only"), "")
        self.assertEqual(result.returncode, 0 if passed else 1, result.stderr)
        report = self.log.read_text()
        self.assertNotIn("PRIVATE_CANARY", report + result.stderr.decode() + result.stdout.decode())
        events = [json.loads(line) for line in report.splitlines()]
        if not passed:
            self.assertEqual(events[-1]["value"], "diff-check")
            self.assertFalse(any(e.get("value") == "crlf-verified" for e in events))
        return events

    def test_verified_paths_keep_exact_bytes(self) -> None:
        names = ["notes.md", "sub/file.py", "sub/file.js"]
        base = self.snapshot(dict.fromkeys(names, b"old\r\n"))
        tip = self.snapshot(dict.fromkeys(names, b"PRIVATE_CANARY\r\nnext\r\n"))
        events = self.check(base, tip, passed=True)
        self.assertEqual([(e["value"], e["count"]) for e in events], [("crlf-verified", 2)] * 3)
        self.assertEqual(git("write-tree"), git("rev-parse", tip + "^{tree}"))
        self.assertFalse(any(name in self.log.read_text() for name in names))

    def test_trailing_spaces_tabs_and_markers_still_block(self) -> None:
        base = self.snapshot({"doc.md": b"before\r\n"})
        for suffix in (b" \r\n", b"\t\r\n", b"\r\n<<<<<<< conflict\r\n", b"\r\n\r\n"):
            with self.subTest(suffix=suffix):
                tip = self.snapshot({"doc.md": b"PRIVATE_CANARY" + suffix})
                self.check(base, tip, passed=False)

    def test_unrelated_error_remains_fatal(self) -> None:
        base = self.snapshot({"doc.md": b"old\r\n"})
        tip = self.snapshot({"doc.md": b"new\r\n", "other.txt": b"PRIVATE_CANARY \n"})
        events = self.check(base, tip, passed=False)
        self.assertEqual(events[0]["value"], "whitespace-review")
        self.assertEqual(events[0]["line"], 1)
        self.assertRegex(events[0]["location"], r"^[a-f0-9]{20}$")
        self.assertNotIn("other.txt", self.log.read_text())

    def test_unverified_inheritance(self) -> None:
        for name, old, new in (
            ("new.md", None, b"new\r\n"),
            ("changed.md", b"old\n", b"new\r\n"),
            ("mixed.js", b"old\r\n", b"new\r\nmixed\n"),
            ("scripts/host.py", b"old\r\n", b"new\r\n"),
            ("other.sh", b"old\r\n", b"new\r\n"),
            ("invalid.py", b"old\r\n", b"\xff\r\n"),
        ):
            with self.subTest(name=name):
                base = self.snapshot({name: old} if old else {"control": b"safe\n"})
                tip = self.snapshot({name: new})
                self.check(base, tip, passed=False)

    def test_staged_edit_is_ineligible(self) -> None:
        base = self.snapshot({"doc.md": b"before\r\n"})
        tip = self.snapshot({"doc.md": b"after\r\n"})
        Path("candidate/doc.md").write_bytes(b"different\r\n")
        git("add", "doc.md")
        self.check(base, tip, passed=False)

    def test_explicit_attributes_require_review(self) -> None:
        base = self.snapshot({"doc.md": b"before\r\n", ".gitattributes": b"*.md whitespace\n"})
        tip = self.snapshot({"doc.md": b"after\r\n"})
        self.check(base, tip, passed=False)

    def test_stricter_git_settings_are_preserved(self) -> None:
        base = self.snapshot({"doc.md": b"before\r\n"})
        tip = self.snapshot({"doc.md": b"after\r\n"})
        git("config", "core.whitespace", "tab-in-indent")
        self.check(base, tip, passed=False)
        self.assertEqual(git("config", "core.whitespace"), "tab-in-indent")


if __name__ == "__main__":
    unittest.main()
