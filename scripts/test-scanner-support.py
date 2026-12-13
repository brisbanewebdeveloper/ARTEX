"""Cache and platform tests, using no network or developer caches."""
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

support = runpy.run_path(str(Path(__file__).with_name("scanner_support.py")))
prepare = support["prepare"]
database = support["database"]
SetupError = support["SetupError"]


def archive(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("fixture.json", "{}")


def policy(path):
    (path / "content").mkdir(parents=True, exist_ok=True)
    (path / "content/check.rego").write_text("package fixture")
    stamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    (path / "metadata.json").write_text(json.dumps({"DownloadedAt": stamp.replace("+00:00", "123Z")}))


class SupportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / ".cache"
        env = patch.dict(os.environ, {"HOME": str(self.home)}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        deps = patch.dict(prepare.__globals__, {"dependencies": Mock()})
        deps.start()
        self.addCleanup(deps.stop)
        for name in support["ECOSYSTEMS"]:
            archive(self.root / "osv-scalibr" / name / "all.zip")
        policy(self.root / "trivy/policy")

    def test_missing_tools_reported_together(self):
        with patch.dict(prepare.__globals__, {"executable": lambda _: None}), \
             patch("os.access", return_value=False), patch("os.geteuid", return_value=501), \
             patch.object(sys, "platform", "darwin"), self.assertRaises(SetupError) as err:
            support["dependencies"]()
        for name in (*support["TOOLS"], "/usr/bin/sandbox-exec"):
            self.assertIn(name, str(err.exception))

    def test_user_cache_override_and_offline_mode(self):
        with patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.home / "alternate"),
                                    "TRIVY_CACHE_DIR": str(self.home / "policy-cache"),
                                    "MERGE_OFFLINE_CACHE": "1"}), patch.object(sys, "platform", "linux"):
            self.assertEqual(support["locations"]("trivy")[-1], self.home / "policy-cache/policy")
            with patch("urllib.request.urlopen") as fetch, self.assertRaisesRegex(SetupError, "Go cache"):
                prepare(Mock(), True)
            fetch.assert_not_called()

    def test_macos_discovery(self):
        with patch.object(sys, "platform", "darwin"):
            native = self.home / "Library/Caches/osv-scalibr/Go/all.zip"
            archive(native)
            self.assertEqual(database("Go"), native)
            self.assertEqual(database("npm"), self.root / "osv-scalibr/npm/all.zip")
            prepare(Mock(), False)

    def test_missing_and_stale(self):
        path = database("Go")
        for bad in ("stale", "corrupt", "missing"):
            archive(path)
            if bad == "stale":
                os.utime(path, (1, 1))
            elif bad == "corrupt":
                path.write_bytes(b"invalid")
            else:
                path.unlink()
            with patch("urllib.request.urlopen") as fetch, self.assertRaisesRegex(SetupError, "Go cache"):
                prepare(Mock(), False)
            fetch.assert_not_called()

    def test_refresh_only_missing(self):
        database("Go").unlink()
        data = io.BytesIO(database("npm").read_bytes())
        data.status = 200
        data.geturl = lambda: "https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip"
        with patch("urllib.request.urlopen", return_value=data) as fetch:
            prepare(Mock(), True)
            prepare(Mock(), True)
        fetch.assert_called_once_with(data.geturl(), timeout=90)
        self.assertTrue(database("Go").is_file())

    def test_failed_refresh_keeps_old_copy(self):
        path = support["locations"]("Go")[0]
        archive(path)
        database_path = self.root / "osv-scalibr/Go/all.zip"
        database_path.unlink()
        os.utime(path, (1, 1))
        original = path.read_bytes()
        with patch("urllib.request.urlopen", side_effect=OSError("PRIVATE")):
            with self.assertRaisesRegex(SetupError, "Go refresh failed") as err:
                prepare(Mock(), True)
        self.assertNotIn("PRIVATE", str(err.exception))
        self.assertEqual(path.read_bytes(), original)

    def test_missing_policy(self):
        (database("trivy") / "metadata.json").unlink()
        with patch.dict(prepare.__globals__, {"executable": lambda _: "/bin/trivy"}), \
             patch("subprocess.run") as run, self.assertRaisesRegex(SetupError, "trivy refresh failed"):
            prepare(Mock(), True)
        self.assertEqual(run.call_args.args[0][-1], "empty")

    def test_diagnostics_never_echo_stderr(self):
        for message, expected in [
            (b"sandbox-exec: syntax error", "profile"),
            (b"sandbox-exec: execvp() of /private/tool", "exec"),
            (b"dyld: Library not loaded", "loader"),
            (b"bad CPU type", "architecture"),
            (b"unknown flag: --version", "options"),
            (b"setting up uid map: Read-only file system", "isolation"),
            (b"operation not permitted", "permission"),
            (b"fatal error: runtime", "runtime"),
            (b"", "process"),
        ]:
            failed = subprocess.CompletedProcess([], -9, stderr=message + b" PRIVATE_CANARY")
            error = str(support["scanner_error"]("gitleaks", failed))
            self.assertIn(f"[{expected}, signal 9]", error)
            self.assertNotIn("PRIVATE_CANARY", error)

    def test_macos_profile_failure_stops_before_tools(self):
        startup = support["check_startup"]
        probe = Mock(return_value=subprocess.CompletedProcess([], 1, stderr=b"sandbox-exec: syntax error"))
        launch = Mock()
        with patch.object(sys, "platform", "darwin"), patch.dict(startup.__globals__, mac_scanner=probe):
            with self.assertRaisesRegex(SetupError, "macOS sandbox probe.*profile"):
                startup(launch, Mock())
        probe.assert_called_once_with(["gitleaks"], Path("/usr/bin/true"))
        launch.assert_not_called()

    def test_macos_tool_failure_after_profile(self):
        startup = support["check_startup"]
        probe = Mock(return_value=subprocess.CompletedProcess([], 0))
        launch = Mock(return_value=subprocess.CompletedProcess([], 1, stderr=b"dyld: missing"))
        with patch.object(sys, "platform", "darwin"), patch.dict(startup.__globals__, mac_scanner=probe):
            with self.assertRaisesRegex(SetupError, "gitleaks.*loader"):
                startup(launch, Mock())
        launch.assert_called_once_with(["gitleaks", "version"])

    def test_darwin_profile(self):
        with patch("subprocess.run", side_effect=FileNotFoundError) as launch, \
             patch.dict(os.environ, {"PRIVATE": "hidden"}):
            before = Path.cwd()
            try:
                os.chdir(self.home)
                Path("candidate").mkdir()
                with self.assertRaises(FileNotFoundError):
                    support["mac_scanner"](["shellcheck", "--version"], Path("/bin/shellcheck"))
            finally:
                os.chdir(before)
        launch.assert_called_once()
        argv = launch.call_args.args[0]
        self.assertEqual(argv[0], "/usr/bin/sandbox-exec")
        profile = argv[argv.index("-p") + 1]
        for term in ("(deny default)", "(deny network*)", '(deny file-read* (subpath (param "GIT")))',
                     '(allow file-read* file-write* (subpath (param "TEMP")))'):
            self.assertIn(term, profile)
        self.assertIn('(allow file-read-data (literal "/"))', profile)
        self.assertNotIn('(subpath "/")', profile)
        self.assertNotIn('(allow file-write* (literal "/"))', profile)
        self.assertNotIn("PRIVATE", launch.call_args.kwargs["env"])
        self.assertEqual(launch.call_args.kwargs["stdin"], subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
