"""Verify the release publication hold offline using only the standard library."""

from pathlib import Path
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"

# Approve the entire file so new YAML keys, expressions, or commands fail the check.
EXPECTED_WORKFLOW = b"""\
name: release
on:
  push:
    tags: ["v*"]
  workflow_dispatch:

permissions: {}

jobs:
  publication-hold:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: |
          echo "::error::Release publication is on hold pending security review."
          exit 1
"""


class PublicationHoldTests(unittest.TestCase):
    def assert_denial_only(self, workflow: bytes) -> None:
        self.assertEqual(workflow, EXPECTED_WORKFLOW, "The publication hold has changed.")

    def test_release_workflow_matches_the_denial_only_hold(self) -> None:
        self.assertFalse(WORKFLOW.is_symlink(), "The hold must be a release workflow file.")
        self.assert_denial_only(WORKFLOW.read_bytes())

    def test_rejects_changes_that_weaken_or_expand_the_hold(self) -> None:
        job = b"  publication-hold:\n"
        step = b"      - shell: bash\n"
        cases = (
            ("broaden tags", b'tags: ["v*"]', b'tags: ["*"]'),
            ("remove manual trigger", b"  workflow_dispatch:\n", b""),
            ("add triggers", b"  workflow_dispatch:", b"  pull_request:\n  workflow_dispatch:"),
            ("grant global permissions", b"permissions: {}", b"permissions: write-all"),
            ("duplicate permissions", b"permissions: {}", b"permissions: {}\npermissions: read-all"),
            ("grant job permissions", job, job + b"    permissions: {contents: write}\n"),
            ("expose credentials", job, job + b"    env: {TOKEN: '${{ secrets.TEST_TOKEN }}'}\n"),
            ("skip denial", job, job + b"    if: ${{ false }}\n"),
            ("allow failure", job, job + b"    continue-on-error: true\n"),
            ("use self-hosted runner", b"ubuntu-latest", b"self-hosted"),
            ("add checkout", step, b"      - uses: actions/checkout@v4\n" + step),
            ("add cache", step, b"      - uses: actions/cache@v4\n" + step),
            ("add artifact upload", step, b"      - uses: actions/upload-artifact@v4\n" + step),
            ("add attestation", step, b"      - uses: actions/attest-build-provenance@v2\n" + step),
            ("add publish job", b"jobs:\n", b"jobs:\n  publish:\n    uses: ./publish.yml\n"),
            ("add build command", b"          exit 1", b"          npm run build\n          exit 1"),
            ("succeed instead of failing", b"exit 1", b"exit 0"),
        )
        for behavior, original, replacement in cases:
            with self.subTest(behavior=behavior):
                self.assertIn(original, EXPECTED_WORKFLOW)
                with self.assertRaises(AssertionError):
                    self.assert_denial_only(EXPECTED_WORKFLOW.replace(original, replacement, 1))


if __name__ == "__main__":
    unittest.main()
