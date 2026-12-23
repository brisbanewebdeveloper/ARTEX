"""Exercise exact file-version approvals with disposable, synthetic inputs."""
from collections.abc import Iterator
from contextlib import chdir, contextmanager, redirect_stderr
from hashlib import sha256
from io import StringIO
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


guard = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))
count = guard["unreviewed_count"]
NAME = "example.txt"
FIRST = b"one\nsample\n"
SECOND = b"two\nsample\n"
SPAN = ("fixture", 2, 1, 2, 6)
OTHER = ("different", 1, 1, 1, 3)


def finding(span: tuple = SPAN, name: str = NAME) -> dict:
    rule, line, column, end, last = span
    return dict(File="candidate/" + name, RuleID=rule, StartLine=line, StartColumn=column,
                EndLine=end, EndColumn=last)


@contextmanager
def fixture() -> Iterator[Path]:
    """Supply two independent approvals for the same path."""
    primary = {NAME: (sha256(FIRST).hexdigest(), {SPAN: 1})}
    extra = {(NAME, sha256(SECOND).hexdigest()): {OTHER: 2}}
    with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
        Path("candidate").mkdir()
        with patch.dict(count.__globals__, REVIEWED_MATCHES=primary, REVIEWED_VERSIONS=extra):
            yield Path("candidate") / NAME


class ReviewedVersions(unittest.TestCase):
    def test_position_hints_do_not_extend_existing_approvals(self) -> None:
        hint = guard["review_hint"]
        pinned = {("a" * 40, NAME, sha256(FIRST).hexdigest()): {SPAN: 1}}
        with fixture() as path, patch.dict(count.__globals__, REPORT_RULES={"fixture", "different"},
                                            INCOMING_ONLY=pinned):
            path.write_bytes(SECOND + b"change\n")
            hits = []
            self.assertEqual(count([finding(), finding(OTHER), finding(OTHER, "copy.txt")],
                                   findings=hits, incoming_commit="b" * 40), 3)
            self.assertEqual([hint(h) for h in hits], ["prior-position", "prior-position", "unclassified"])
            self.assertNotIn("copy.txt", str(hits))
            with patch.dict(count.__globals__["REVIEWED_MATCHES"], {}, clear=True):
                self.assertEqual(hint(hits[0]), "prior-incoming-position")

    def test_normalization_only_changes_added_json_lines(self) -> None:
        repair = guard["repair_json"]
        source = '[  \n  "literal,}  ",  \n  2,\n]\n'
        self.assertEqual(repair(source, {2, 3}), '[  \n  "literal,}  ",\n  2\n]\n')
        self.assertEqual(repair('[1, 2]  \r\n', {1}), '[1, 2]\r\n')
        with self.assertRaises(ValueError):
            repair(source, {1, 2})
        for bad in ('[,]', '{,}', '[1,,]', '{"x":}', '{"x":1,"x":2}', '[1,] other'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                repair(bad, {1})

    def test_incoming_approval_is_bound_to_commit_file_and_span(self) -> None:
        commit = "a" * 40
        body = b"upstream\nsample\n"
        approval = {(commit, NAME, sha256(body).hexdigest()): {SPAN: 1}}
        with fixture() as path, patch.dict(count.__globals__, INCOMING_ONLY=approval):
            path.write_bytes(body)
            self.assertEqual(count([finding()]), 1)
            self.assertEqual(count([finding()], incoming_commit="b" * 40), 1)
            self.assertEqual(count([finding()], incoming_commit=commit), 0)
            self.assertEqual(count([finding(), finding(), finding(OTHER)], incoming_commit=commit), 2)
            self.assertEqual(count([dict(finding(), StartColumn=2)], incoming_commit=commit), 1)
            path.write_bytes(body + b"edit\n")
            self.assertEqual(count([finding()], incoming_commit=commit), 1)
            path.write_bytes(SECOND)
            self.assertEqual(count([finding(), finding(OTHER)], incoming_commit=commit), 1)

    def test_only_incoming_scan_can_use_pinned_exception(self) -> None:
        commit = "a" * 40
        body = b"upstream\nsample\n"
        approval = {(commit, NAME, sha256(body).hexdigest()): {SPAN: 1}}
        scan = guard["secrets"]
        with fixture() as path, patch.dict(scan.__globals__, INCOMING_ONLY=approval,
                                          run=lambda *a, **kw: (10, [finding()]),
                                          record=lambda *a, **kw: None):
            path.write_bytes(body)
            scan("incoming", incoming_commit=commit)
            with self.assertRaises(guard["ReviewStop"]):
                scan("incoming")
            with redirect_stderr(StringIO()) as output:
                for phase in ("preflight", "conflicted", "candidate", "review", "final", "offline"):
                    with self.subTest(phase=phase), self.assertRaises(guard["ReviewStop"]):
                        scan(phase, incoming_commit=commit)
            self.assertIn("Gitleaks redacted example.txt", output.getvalue())

    def test_versions_do_not_share_spans_or_counts(self) -> None:
        with fixture() as path:
            path.write_bytes(FIRST)
            self.assertEqual(count([finding()]), 0)
            self.assertEqual(count([finding(), finding(), finding(OTHER)]), 2)
            path.write_bytes(SECOND)
            self.assertEqual(count([finding(OTHER)] * 2), 0)
            self.assertEqual(count([finding(OTHER)] * 3 + [finding()]), 2)
            self.assertEqual(count([finding(OTHER)] * 2), 0)

    def test_edit_elsewhere_invalidates_approval(self) -> None:
        with fixture() as path:
            path.write_bytes(SECOND + b"unrelated change\n")
            self.assertEqual(count([finding(), finding(OTHER)]), 2)

    def test_exact_path_rule_and_coordinates(self) -> None:
        with fixture() as path:
            path.write_bytes(SECOND)
            path.with_name("copy.txt").write_bytes(SECOND)
            self.assertEqual(count([finding(OTHER, "copy.txt")]), 1)
            for key in ("RuleID", "StartLine", "StartColumn", "EndLine", "EndColumn"):
                with self.subTest(key=key):
                    item = finding(OTHER)
                    item[key] = "other" if key == "RuleID" else item[key] + 1
                    self.assertEqual(count([item]), 1)
            self.assertEqual(count([dict(finding(OTHER), StartLine=True)]), 1)

    def test_version_for_a_different_path_does_not_apply(self) -> None:
        with fixture() as path:
            path.write_bytes(SECOND)
            with patch.dict(count.__globals__["REVIEWED_VERSIONS"],
                            {("copy.txt", sha256(SECOND).hexdigest()): {OTHER: 1}}, clear=True):
                self.assertEqual(count([finding(OTHER)]), 1)

    def test_extra_version_cannot_approve_a_new_path(self) -> None:
        with fixture() as path:
            path.write_bytes(SECOND)
            with patch.dict(count.__globals__["REVIEWED_MATCHES"], {}, clear=True):
                self.assertEqual(count([finding(OTHER)]), 1)

    def test_symlink_rejected(self) -> None:
        with fixture() as path:
            target = path.with_name("other.txt")
            target.write_bytes(SECOND)
            path.symlink_to(target.name)
            with self.assertRaises(ValueError):
                count([finding(OTHER)])


if __name__ == "__main__":
    unittest.main()
