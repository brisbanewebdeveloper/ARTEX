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
MARKER_SOURCE = "/etc/artex/isolated-vm"
MARKER_TARGET = "/run/artex-isolated-vm"


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.marker = dict(type="bind", source=MARKER_SOURCE, target=MARKER_TARGET,
                           read_only=True, bind={"create_host_path": False})
        self.volume = dict(type="volume", source="data", target="/data")
        self.service = dict(user="1000:1000", read_only=True, cap_drop=["ALL"],
                            security_opt=["no-new-privileges:true"], cpus=1,
                            mem_limit="67108864", pids_limit=64,
                            volumes=[self.volume, self.marker])
        self.model = dict(name="test", services={"artex": self.service},
                          volumes={"data": {"name": "test_data"}})

    def rules(self):
        return {rule for rule, _ in policy["violations"](self.model)}

    def test_managed_volumes(self):
        self.assertEqual(self.rules(), set())
        for change in (dict(name="other_data"), dict(external=True), dict(driver="other"),
                       dict(driver_opts={"type": "none", "o": "bind", "device": "/"})):
            with self.subTest(change=change):
                self.model["volumes"]["data"] = {"name": "test_data", **change}
                self.assertIn("CP-001", self.rules())

    def test_required_vm_marker(self):
        for name in ("artex", "artex-runner", "postgres", "ghidra", "egress-guard"):
            with self.subTest(service=name):
                self.model["services"] = {name: {**self.service, "volumes": [self.volume]}}
                self.assertEqual(self.rules(), {"CP-001"})
                self.model["services"][name]["volumes"].append(self.marker)
                self.assertEqual(self.rules(), set())

    def test_vm_marker_forbidden_on_other_services(self):
        for name in ("artex-worker", "artex-egress-proxy", "artex-bench", "unknown"):
            with self.subTest(service=name):
                self.model["services"] = {name: {**self.service, "volumes": [self.volume]}}
                other_rules = {"CP-009"} if name == "unknown" else set()
                self.assertEqual(self.rules(), other_rules)
                self.model["services"][name]["volumes"].append(self.marker)
                self.assertEqual(self.rules(), other_rules | {"CP-001"})

    def test_vm_marker_strict_options(self):
        for change in (dict(type="volume", source="data"), dict(source="/etc/artex/other"),
                       dict(target="/run/other"), dict(read_only=False), dict(read_only="true"),
                       dict(read_only=1), dict(bind=None), dict(bind=[]), dict(bind={}),
                       dict(bind={"create_host_path": True}), dict(bind={"create_host_path": 0}),
                       dict(bind={"create_host_path": None}), dict(bind={"create_host_path": ""}),
                       dict(bind={"create_host_path": False, "propagation": "rprivate"}),
                       dict(bind={"create_host_path": False, "selinux": "z"}),
                       dict(bind={"create_host_path": False, "recursive": "disabled"}),
                       dict(consistency="cached"), dict(volume={})):
            with self.subTest(change=change):
                self.service["volumes"] = [self.volume, {**self.marker, **change}]
                self.assertEqual(self.rules(), {"CP-001"})
        for key in ("type", "source", "target", "read_only", "bind"):
            with self.subTest(missing=key):
                marker = self.marker.copy()
                del marker[key]
                self.service["volumes"] = [self.volume, marker]
                self.assertEqual(self.rules(), {"CP-001"})

    def test_vm_marker_and_extra_storage(self):
        for extra in (self.marker, dict(type="bind", source=MARKER_SOURCE, target="/approval"),
                      dict(type="bind", source="/etc/artex", target="/approval"),
                      dict(type="bind", source="/elsewhere", target="/extra", read_only=True),
                      *({**self.volume, "target": target} for target in
                        ("/", "/run", "//run/./artex-isolated-vm", MARKER_TARGET + "/child"))):
            with self.subTest(extra=extra):
                self.service["volumes"] = [self.volume, self.marker, extra]
                self.assertEqual(self.rules(), {"CP-001"})
        self.service["environment"] = {"DOCKER_HOST": "fixture"}
        self.assertEqual(self.rules(), {"CP-001", "CP-002"})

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

    def test_vm_gate(self):
        # The educational-purpose restoration keeps the dedicated-VM gate
        # before any build, secret, engine or Git contact.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in ("docker", "git", "go", "npm"):
                stub = base / name
                stub.write_text("#!/bin/sh\ntouch invoked\nexit 1\n")
                stub.chmod(0o700)
            shutil.copytree(ROOT / "internal" / "hostguard", base / "internal" / "hostguard")
            for script in ("install.sh", "update.sh"):
                shutil.copyfile(ROOT / script, base / script)
                for choice in ("1", "2"):
                    with self.subTest(script=script, choice=choice):
                        result = subprocess.run(["/bin/bash", script], cwd=tmp, input=choice + "\n",
                                                env={"PATH": tmp + ":/usr/bin:/bin"}, text=True,
                                                capture_output=True, timeout=5)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("Dedicated VM required", result.stderr)
                        self.assertFalse((base / "invoked").exists())
                        self.assertFalse((base / ".env").exists())


if __name__ == "__main__":
    unittest.main()
