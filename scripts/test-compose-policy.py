"""Offline security tests. Use synthetic models and inert installer fixtures."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
policy = runpy.run_path(str(ROOT / "scripts/compose_policy.py"))


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.service = dict(user="1000:1000", read_only=True, cap_drop=["ALL"],
                            security_opt=["no-new-privileges:true"], cpus=1,
                            mem_limit="67108864", pids_limit=64,
                            volumes=[dict(type="volume", source="data", target="/data")])
        self.model = dict(name="test", services={"artex": self.service},
                          volumes={"data": {"name": "test_data"}})

    def rules(self):
        return {rule for rule, _ in policy["violations"](self.model)}

    def test_named_volume_only(self):
        self.assertEqual(self.rules(), set())
        for change in (dict(name="other_data"), dict(external=True), dict(driver="other"),
                       dict(driver_opts={"type": "none", "o": "bind", "device": "/"})):
            with self.subTest(change=change):
                self.model["volumes"]["data"] = {"name": "test_data", **change}
                self.assertIn("CP-001", self.rules())

    def test_service_controls(self):
        cases = {
            "CP-001": [dict(volumes=[dict(type="bind", source="/etc", target="/etc", read_only=True)]),
                       dict(volumes=[dict(type="volume", target="/tmp")]), dict(volumes_from=["other"])],
            "CP-002": [dict(use_api_socket=True), dict(environment={"DOCKER_HOST": "hidden"}),
                       dict(volumes=[dict(type="bind", source="/run/docker.sock", target="/other")])],
            "CP-003": [dict(network_mode="host"), dict(pid="host"), dict(ipc="host"), dict(uts="host")],
            "CP-004": [dict(privileged=True), dict(devices=["other"]), dict(post_start=[{}]),
                       dict(build={"network": "host"}), dict(build={"entitlements": ["security.insecure"]})],
            "CP-005": [dict(user=v) for v in ("", "0", "0:100", "100:0", "root", "00:00", "4294967295:1")],
            "CP-006": [dict(cap_add=["NET_ADMIN"]), dict(cap_drop=[]), dict(security_opt=[]),
                       dict(security_opt=["no-new-privileges:true", "seccomp:unconfined"])],
            "CP-007": [dict(read_only=False)],
            "CP-008": [dict(cpus=0), dict(pids_limit=-1), dict(mem_limit="0"), dict(cpus="inf"),
                       dict(deploy={"resources": {"limits": {"pids": -1}}})],
        }
        for rule, changes in cases.items():
            for change in changes:
                with self.subTest(rule=rule, change=change):
                    self.model["services"]["artex"] = {**self.service, **change}
                    self.assertIn(rule, self.rules())

    def test_network_aliases(self):
        for network in (dict(external=True), dict(name="host"), dict(driver="macvlan")):
            self.model["networks"] = {"default": network}
            self.assertIn("CP-003", self.rules())

    def test_incomplete_model(self):
        with self.assertRaises(ValueError):
            list(policy["violations"]({"services": {}}))
        self.model["services"] = {"unreviewed": self.service}
        self.assertIn("CP-009", self.rules())

    def test_build_context_quarantine(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = Path.cwd()
            os.chdir(tmp)
            try:
                inputs = []
                for name in policy["IMAGES"] + policy["CONTEXTS"]:
                    path = Path("candidate") / name
                    path.parent.mkdir(exist_ok=True, parents=True)
                    shutil.copyfile(ROOT / name, path)
                    inputs.append(path)
                check = policy["changed_build_inputs"]
                self.assertEqual(list(check(inputs)), [])
                self.assertTrue(list(check(inputs[:-1])))
                self.assertTrue(list(check(inputs + [Path("candidate/Dockerfile.runner.dockerignore")])))
                self.assertTrue(list(check(inputs + [Path("candidate/Dockerfile.new")])))
                inputs[0].write_text("FROM scratch\nUSER root\n")
                self.assertEqual(list(check(inputs)), ["Dockerfile"])
            finally:
                os.chdir(original)

    def test_release_hold(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in ("docker", "git", "python3", "go", "npm"):
                stub = base / name
                stub.write_text("#!/bin/sh\ntouch invoked\nexit 1\n")
                stub.chmod(0o700)
            for script in ("install.sh", "update.sh"):
                shutil.copyfile(ROOT / script, base / script)
                for choice in ("1", "2"):
                    with self.subTest(script=script, choice=choice):
                        result = subprocess.run(["/bin/bash", script], cwd=tmp, input=choice + "\n",
                                                env={"PATH": tmp + ":/usr/bin:/bin"}, text=True,
                                                capture_output=True, timeout=5)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("Deployment blocked", result.stderr)
                        self.assertFalse((base / "invoked").exists())
                        self.assertFalse((base / ".env").exists())


if __name__ == "__main__":
    unittest.main()
