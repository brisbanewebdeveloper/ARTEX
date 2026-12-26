"""Cache and platform tests, using no network or developer caches."""
from datetime import datetime, timezone
import errno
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


class RetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scan = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))["isolated_scanner"]
        self.invoke = Mock()
        self.events = Mock()
        self.enterContext(patch.dict(self.scan.__globals__, {"scanner_attempt": self.invoke, "record": self.events}))
        self.delay = self.enterContext(patch("time.sleep"))

    def test_transient_failures_retry_same_isolated_command(self) -> None:
        command = ["trivy", "fs"]
        finding = subprocess.CompletedProcess(command, 1)
        self.invoke.side_effect = [OSError(errno.EAGAIN, "busy"), subprocess.TimeoutExpired(command, 10), finding]
        self.assertIs(self.scan(command), finding)
        self.assertEqual([c.args for c in self.invoke.call_args_list], [(command,)] * 3)
        self.assertEqual([c.args for c in self.delay.call_args_list], [(1,), (2,)])
        self.assertEqual(self.events.call_count, 2)

    def test_timeout_exhaustion_stops(self) -> None:
        self.invoke.side_effect = subprocess.TimeoutExpired("scanner", 10)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.scan(["gitleaks"])
        self.assertEqual(self.invoke.call_count, 3)

    def test_denials_and_invalid_setup_stop_immediately(self) -> None:
        for error in (PermissionError(), ValueError(), SetupError("isolation denied")):
            with self.subTest(error=type(error)):
                self.invoke.side_effect = error
                with self.assertRaises(type(error)):
                    self.scan(["gitleaks"])
                self.delay.assert_not_called()
                self.events.assert_not_called()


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

    def test_missing_tools_reported_together(self) -> None:
        for platform, sandbox in (("darwin", "sandbox-exec"), ("linux", "bwrap")):
            with self.subTest(platform=platform), patch.object(sys, "platform", platform), \
                 patch.dict(prepare.__globals__, {"executable": lambda _: None}), \
                 patch("os.access", return_value=False), patch("os.geteuid", return_value=501):
                with self.assertRaises(SetupError) as err:
                    support["dependencies"]()
                for name in (*support["TOOLS"], "/usr/bin/" + sandbox, "Docker Compose 5.8.0"):
                    self.assertIn(name, str(err.exception))
                self.assertNotIn("Compose v2", str(err.exception))

    def test_startup_requires_exact_compose_version(self) -> None:
        for output in (b"5.8.0", b"5.8.0\n", b"5.8.0\r\n"):
            with self.subTest(output=output), patch.object(sys, "platform", "linux"):
                launch = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=output))
                support["check_startup"](launch, Mock())
                self.assertEqual([call.args[0] for call in launch.call_args_list], [
                    ["gitleaks", "version"], ["shellcheck", "--version"], ["trivy", "--version"],
                    ["osv-scanner", "--version"], ["docker-compose", "version", "--short"],
                ])

    def test_startup_rejects_wrong_or_unreadable_versions_without_echo(self) -> None:
        for code, output in (
            (0, b"2.40.3\n"), (0, b"5.8.1\n"), (0, b"5.8.00"), (0, b"5.8.0-rc.1"), (0, b"v5.8.0"),
            (0, b"5.8.0+build"), (0, b""), (0, b"\xff"), (0, b" 5.8.0"), (0, b"5.8.0\n\n"),
            (0, b"5.8.0\nPRIVATE_CANARY"), (1, b"5.8.0\n"),
        ):
            def launch(command: list[str]) -> subprocess.CompletedProcess:
                if command[0] == "docker-compose":
                    return subprocess.CompletedProcess(command, code, output, b"PRIVATE_CANARY")
                return subprocess.CompletedProcess(command, 0)

            with self.subTest(code=code, output=output), patch.object(sys, "platform", "linux"):
                with self.assertRaisesRegex(SetupError, r"Docker Compose 5\.8\.0") as err:
                    support["check_startup"](launch, Mock())
                self.assertNotIn("PRIVATE_CANARY", str(err.exception))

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

    def test_transient_cache_recovery_and_policy_stop(self):
        retry = support["recover_cache"]
        for fault, expected in ((TimeoutError(), 3), (PermissionError(), 1), (ValueError(), 1)):
            with self.subTest(error=type(fault).__name__), patch("time.sleep") as sleep, \
                    patch.dict(retry.__globals__, refresh=Mock(side_effect=[fault, fault, None]),
                               database=Mock()) as context:
                if expected == 1:
                    with self.assertRaises(type(fault)):
                        retry("npm", Mock())
                else:
                    retry("npm", Mock())
                self.assertEqual(context["refresh"].call_count, expected)
                self.assertEqual(context["database"].call_count, int(expected == 3))
                self.assertEqual(sleep.call_count, expected - 1)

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

    def _mac_launch(self, tool: str, binary: Path, *args: str) -> tuple[dict[str, str], str, dict[str, str]]:
        with patch("subprocess.run", side_effect=FileNotFoundError) as launch, \
             patch.dict(os.environ, {"PRIVATE": "hidden", "PWD": str(self.root)}):
            before = Path.cwd()
            try:
                os.chdir(self.home)
                Path("candidate").mkdir(exist_ok=True)
                for name in ("rules.toml", "empty.ignore", "osv.toml"):
                    Path(name).touch()
                with self.assertRaises(FileNotFoundError):
                    support["mac_scanner"]([tool, *(args or ("--version",))], binary)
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
        self.assertNotIn("/Cellar/", profile)
        self.assertNotIn("/opt/homebrew", profile)
        self.assertNotIn("/usr/local", profile)
        env = launch.call_args.kwargs["env"]
        self.assertNotIn("PRIVATE", env)
        self.assertEqual(launch.call_args.kwargs["stdin"], subprocess.DEVNULL)
        return dict(arg.split("=", 1) for arg in argv[2:argv.index("-p"):2]), profile, env

    def test_darwin_profile(self) -> None:
        params, profile, env = self._mac_launch("shellcheck", Path("/bin/shellcheck"))
        self.assertNotIn("GMP", profile)
        self.assertNotIn("GMP_LIB", params)
        self.assertNotIn("PWD", env)

    def test_macos_compose_and_osv_use_real_working_directory(self) -> None:
        for tool, args in (
            ("docker-compose", ("version", "--short")),
            ("docker-compose", ("-f", "candidate/compose.yml", "config")),
            ("docker-compose", ("--project-directory", "/tmp", "-f", "candidate/compose.bench.yml", "config")),
            ("osv-scanner", ("--version",)),
        ):
            with self.subTest(tool=tool, args=args):
                params, _, env = self._mac_launch(tool, Path("/bin") / tool, *args)
                self.assertEqual(params["WORK"], str(self.home))
                self.assertEqual(env.get("PWD"), params["WORK"])

    def test_only_homebrew_shellcheck_can_load_its_gmp(self) -> None:
        prefix = self.home / "brew"
        binary = prefix / "Cellar/shellcheck/0.12.0/bin/shellcheck"
        link = prefix / "opt/gmp"
        link.parent.mkdir(parents=True)
        link.symlink_to("../Cellar/gmp/6.3.0_1")
        library = prefix / "Cellar/gmp/6.3.0_1/lib/libgmp.10.dylib"
        library.parent.mkdir(parents=True)
        library.touch()
        with patch.dict(prepare.__globals__, HOMEBREW_PREFIXES=(prefix,)):
            params, profile, _ = self._mac_launch("shellcheck", binary)
            self.assertEqual(params["GMP_LINK"], str(link))
            self.assertEqual(params["GMP_LIB"], str(library))
            self.assertEqual([line for line in profile.splitlines() if "GMP" in line], [
                '(allow file-read* (literal (param "GMP_LINK")))',
                '(allow file-read* file-map-executable (literal (param "GMP_LIB")))',
            ])
            for tool in support["TOOLS"]:
                with self.subTest(tool=tool):
                    # Vary one condition at a time: executable location or tool identity.
                    path = prefix / "bin/other" if tool == "shellcheck" else binary
                    params, profile, _ = self._mac_launch(tool, path)
                    self.assertNotIn("GMP", profile)
                    self.assertNotIn("GMP_LIB", params)

    def test_redirected_or_missing_gmp_gets_no_library_access(self) -> None:
        prefix = self.home / "brew"
        binary = prefix / "Cellar/shellcheck/0.12.0/bin/shellcheck"
        link = prefix / "opt/gmp"
        link.parent.mkdir(parents=True)
        other = prefix / "Cellar/other/6.3.0/lib/libgmp.10.dylib"
        other.parent.mkdir(parents=True)
        other.touch()
        keg = prefix / "Cellar/gmp/6.3.0"
        keg.mkdir(parents=True)
        with patch.dict(prepare.__globals__, HOMEBREW_PREFIXES=(prefix,)):
            for target in ("../Cellar/other/6.3.0", "../Cellar/gmp/6.3.0"):
                link.symlink_to(target)
                self.assertNotIn("GMP", self._mac_launch("shellcheck", binary)[1])
                link.unlink()
            link.symlink_to("../Cellar/gmp/6.3.0")
            (keg / "lib").symlink_to(other.parent)
            self.assertNotIn("GMP", self._mac_launch("shellcheck", binary)[1])
            (keg / "lib").unlink()
            (keg / "lib").mkdir()
            (keg / "lib/libgmp.10.dylib").symlink_to(other)
            self.assertNotIn("GMP", self._mac_launch("shellcheck", binary)[1])


if __name__ == "__main__":
    unittest.main()
