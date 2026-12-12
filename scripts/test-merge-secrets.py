"""Exercise the trusted Gitleaks filter without real secrets or project execution."""
import hashlib
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

guard = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))


class ReviewedMatches(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        self.source = Path("candidate/example.go")
        self.source.parent.mkdir()
        self.source.write_bytes(b"fixture\n")
        self.item = dict(File=str(self.source), RuleID="example", StartLine=1,
                         StartColumn=1, EndLine=1, EndColumn=7)
        rules = {"example.go": (hashlib.sha256(self.source.read_bytes()).hexdigest(),
                                {("example", 1, 1, 1, 7): 2})}
        policy = patch.dict(guard["REVIEWED_MATCHES"], rules, clear=True)
        policy.start()
        self.addCleanup(policy.stop)

    def test_duplicate_limits_reset_between_scans(self):
        for size, blocked in ((2, 0), (3, 1), (1, 0)):
            self.assertEqual(guard["unreviewed_count"]([self.item] * size), blocked)

    def test_any_file_edit_invalidates_exception(self):
        for data in (b"changed\n", b"fixture\nextra\n"):
            self.source.write_bytes(data)
            self.assertEqual(guard["unreviewed_count"]([self.item]), 1)

    def test_exact_location_rule_and_path(self):
        for field, value in self.item.items():
            changed = value + 1 if isinstance(value, int) else value + ".copy"
            with self.subTest(field=field):
                leaks = [self.item, dict(self.item, **{field: changed})]
                self.assertEqual(guard["unreviewed_count"](leaks), 1)

    def test_symlink_cannot_reuse_fingerprint(self):
        self.source.rename("outside")
        self.source.symlink_to("../outside")
        with self.assertRaises(ValueError):
            guard["unreviewed_count"]([self.item])


if __name__ == "__main__":
    unittest.main()
