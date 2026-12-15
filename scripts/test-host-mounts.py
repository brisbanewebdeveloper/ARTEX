"""Offline Compose and filesystem tests. Never build or launch the application."""
import json
import os
import runpy
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOCKET = "/var/run/docker.sock"
MARKER_TARGET = "/run/artex-isolated-vm"


class HostMountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.model = self.render("docker-compose.yml")
        self.panel = self.model["services"]["artex"]["volumes"]
        self.runner = self.model["services"]["artex-runner"]["volumes"]

    def render(self, *files):
        command = ["docker", "compose", "--project-directory", str(self.base),
                   "--profile", "*", "--env-file", os.devnull]
        for file in files:
            command.extend(["-f", str(ROOT / file)])
        command.extend(["config", "--format", "json"])
        env = dict(os.environ, POSTGRES_PASSWORD="test", ARTEX_RUNNER_TOKEN="test",
                   ARTEX_DOCKER_SOCK=SOCKET, ARTEX_IMAGE_TAG="", ARTEX_WORKER_IMAGE="",
                   ARTEX_EGRESS_PROXY_IMAGE="")
        return json.loads(subprocess.check_output(command, cwd=self.base, env=env))

    def check(self, ok=True):
        result = subprocess.run(["python3", "-I", ROOT / "scripts/check-host-mounts.py", SOCKET],
                                input=json.dumps(self.model), text=True, cwd=self.base,
                                capture_output=True)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Host storage check failed", result.stderr)

    def test_no_implicit_socket(self):
        for file in ("docker-compose.yml", "docker-compose.ghcr.yml"):
            result = subprocess.run(["docker", "compose", "--env-file", os.devnull,
                                     "-f", ROOT / file, "config", "--quiet"],
                                    env=dict(os.environ, POSTGRES_PASSWORD="test",
                                             ARTEX_RUNNER_TOKEN="test", ARTEX_DOCKER_SOCK=""),
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"ARTEX_DOCKER_SOCK", result.stderr)

    def test_pinned_images(self):
        model = self.render("docker-compose.ghcr.yml")["services"]
        for service in model.values():
            self.assertRegex(service["image"], r"@sha256:[a-f0-9]{64}$")
        runner = model["artex-runner"]["environment"]
        self.assertEqual(runner["ARTEX_WORKER_IMAGE"], model["artex-worker"]["image"])
        self.assertEqual(runner["ARTEX_EGRESS_PROXY_IMAGE"], model["artex-egress-proxy"]["image"])

    def test_variants(self):
        for files in [("docker-compose.yml",), ("docker-compose.ghcr.yml",),
                      ("docker-compose.yml", "docker-compose.sandbox.yml"),
                      ("docker-compose.yml", "docker-compose.desktop.yml"),
                      ("docker-compose.yml", "docker-compose.egress.yml"),
                      ("docker-compose.yml", "docker-compose.ghidra.yml"),
                      ("docker-compose.yml", "docker-compose.selinux.yml")]:
            with self.subTest(files=files):
                self.model = self.render(*files)
                self.check()

    def test_compose_resource_controls(self):
        policy = runpy.run_path(str(ROOT / "scripts/compose_policy.py"))
        # The standalone benchmark references an environment file. Never read
        # a developer's settings during model rendering.
        (self.base / "bench").mkdir()
        (self.base / "bench/.env").touch()
        for name in policy["FILES"]:
            files = (policy["BASE"], name) if name in policy["OVERLAYS"] else (name,)
            with self.subTest(files=files):
                model = self.render(*files)
                violations = list(policy["violations"](model))
                self.assertFalse([item for item in violations if item[0] == "CP-008"])
                for service, config in model["services"].items():
                    self.assertLessEqual(float(config["cpus"]), 2)
                    self.assertLessEqual(int(config["mem_limit"]), 4 * 1024**3)
                    self.assertLessEqual(config["pids_limit"], 256)
                    if service in ("artex-worker", "artex-egress-proxy"):
                        self.assertFalse([item for item in violations if item[1] == service])

    def test_private_creation(self):
        self.check()
        for name in ("keys", "data"):
            self.assertEqual((self.base / name).stat().st_mode & 0o777, 0o700)
        self.check()

    def test_socket(self):
        mount = next(m for m in self.runner if m["target"] == SOCKET)
        mount["read_only"] = False
        self.check(False)
        mount["read_only"] = True
        mount["source"] = "/other.sock"
        self.check(False)
        mount["source"] = SOCKET
        self.panel.append(mount)
        self.check(False)

    def test_escape(self):
        (self.base / "data").mkdir()
        (self.base / "data/tasks").symlink_to(self.base.parent)
        self.check(False)

    def test_permissions(self):
        keys = self.base / "keys"
        keys.mkdir(mode=0o700)
        self.check()
        keys.chmod(0o777)
        self.check(False)

    def test_override(self):
        next(m for m in self.panel if m["target"] == "/app/data")["source"] = "/"
        self.check(False)

    def test_runner_override(self):
        self.model["services"]["artex-runner"]["environment"]["ARTEX_HOST_AUDIT_ROOT"] = "/"
        self.check(False)

    def test_isolation(self):
        runner = self.model["services"]["artex-runner"]
        for key, value in [("cap_add", ["CHOWN", "SYS_ADMIN"]), ("cap_drop", []),
                           ("read_only", False), ("security_opt", []), ("privileged", True),
                           ("ports", [8789]), ("image", "unknown"), ("command", ["other"]),
                           ("security_opt", ["no-new-privileges:true", "label:disable"]),
                           ("build", {"context": "/"}), ("use_api_socket", True), ("pid", "host")]:
            with self.subTest(key=key):
                old = runner.get(key)
                runner[key] = value
                self.check(False)
                runner[key] = old
        self.model["networks"]["runner-net"]["internal"] = False
        self.check(False)

    def test_volume_aliases(self):
        self.model = self.render("docker-compose.yml", "docker-compose.desktop.yml")
        volumes = self.model["services"]["artex"]["volumes"]
        keys = next(m for m in volumes if m["target"] == "/app/keys")
        keys["source"] = "data"
        self.check(False)
        keys["source"] = "keys"
        self.model["volumes"]["keys"]["name"] = "other_keys"
        self.check(False)

    def test_runner_storage_overrides(self):
        for mount in [dict(type="volume", source="pgdata", target="/etc"),
                      dict(type="volume", target="/tmp"), dict(type="tmpfs", target="/run")]:
            self.runner.append(mount)
            self.check(False)
            self.runner.pop()
        env = self.model["services"]["artex-runner"]["environment"]
        for key in ("ARTEX_HOST_WORKSPACE_ROOT", "ARTEX_HOST_AUDIT_ROOT"):
            value = env.pop(key)
            self.check(False)
            env[key] = ""
            self.check(False)
            env[key] = value
        self.check()

    def test_privileged_commands(self):
        self.model = self.render("docker-compose.yml", "docker-compose.egress.yml")
        for name in ("artex-runner", "egress-guard"):
            service = self.model["services"][name]
            for key, value in [("command", []), ("entrypoint", ["other"]),
                               ("build", {"context": "/"}), ("tmpfs", ["/run"]),
                               ("healthcheck", {"test": ["CMD", "other"]}),
                               ("post_start", [{"command": "other", "privileged": True}]),
                               ("pre_stop", [{"command": "other"}]), ("configs", ["other"])]:
                with self.subTest(name=name, key=key):
                    self.model["services"][name] = {**service, key: value}
                    self.check(False)
            self.model["services"][name] = service
        self.check()

    def test_privileged_environment(self):
        self.model = self.render("docker-compose.yml", "docker-compose.egress.yml")
        services = self.model["services"]
        firewall = services["egress-guard"]["environment"]
        runner = services["artex-runner"]["environment"]
        firewall.update(ARTEX_SUBNET6="fd12:3456::/64", EGRESS_FILTER_GATEWAY="1",
                        IPSET_TIMEOUT="600", UPSTREAM_DNS="192.0.2.1,192.0.2.2")
        self.check(False)
        network = self.model["networks"]["default"]
        network["enable_ipv6"] = True
        network["ipam"]["config"].append({"subnet": "fd12:3456::/64"})
        self.check()
        for env, key, value in [(runner, "DOCKER_HOST", "other"), (runner, "LD_PRELOAD", "other"),
                                (firewall, "BASH_ENV", "other"), (firewall, "IPTABLES_BIN", "other"),
                                (firewall, "ARTEX_SUBNET", "0.0.0.0/0"), (firewall, "ARTEX_SUBNET6", "::/0"),
                                (firewall, "ARTEX_SUBNET6", "fd12:3457::/64"),
                                (firewall, "ARTEX_GATEWAY", "192.0.2.1"), (firewall, "UPSTREAM_DNS", "a\nb"),
                                (firewall, "IPSET_TIMEOUT", "bad"), (firewall, "EGRESS_MODE", "bad")]:
            with self.subTest(key=key):
                original = env.copy()
                env[key] = value
                self.check(False)
                env.clear()
                env.update(original)
        self.model["networks"]["default"]["ipam"]["config"][0]["subnet"] = "192.0.2.0/24"
        self.check(False)

    def test_host_overrides(self):
        services = self.model["services"]
        for key, value in [("network_mode", "host"), ("cap_add", ["NET_ADMIN"]),
                           ("security_opt", ["seccomp:unconfined"]), ("pid", "host")]:
            with self.subTest(key=key):
                services["postgres"][key] = value
                self.check(False)
                del services["postgres"][key]
        services["other"] = {"image": "unknown"}
        self.check(False)

    def test_extra_storage(self):
        env = self.model["services"]["artex-runner"]["environment"]
        for name, ok in [("kb", True), ("keys", False)]:
            path = self.base / name
            path.mkdir(exist_ok=True)
            env["ARTEX_WORKER_EXTRA_BIND_ROOTS"] = str(path)
            self.check(False)
            self.runner.append(dict(type="bind", source=str(path), target=str(path), read_only=True))
            self.check(ok)
            self.runner[-1]["read_only"] = False
            self.check(False)
            self.runner.pop()

    def test_vm_marker(self):
        self.check()
        for name in ("artex", "artex-runner", "postgres"):
            volumes = self.model["services"][name]["volumes"]
            marker = next(m for m in volumes if m["target"] == MARKER_TARGET)
            volumes.remove(marker)
            with self.subTest(missing=name):
                self.check(False)
            volumes.append(marker)
        marker = next(m for m in self.panel if m["target"] == MARKER_TARGET)
        self.panel.remove(marker)
        for change in (dict(read_only=False), dict(read_only="true"), dict(read_only=1),
                       dict(bind={}), dict(bind={"create_host_path": True}),
                       dict(bind={"create_host_path": 0}), dict(bind={"create_host_path": None}),
                       dict(bind={"create_host_path": ""}), dict(bind={"create_host_path": False,
                                                                      "propagation": "rprivate"}),
                       dict(bind={"create_host_path": False, "selinux": "Z"}),
                       dict(consistency="cached"), dict(volume={})):
            self.panel.append({**marker, **change})
            with self.subTest(change=change):
                self.check(False)
            self.panel.pop()
        without_bind = marker.copy()
        del without_bind["bind"]
        self.panel.append(without_bind)
        self.check(False)
        self.panel.pop()
        self.panel.append(marker)

        self.panel.append(marker.copy())
        self.check(False)
        self.panel.pop()
        for name in ("artex-worker", "artex-egress-proxy"):
            with self.subTest(forbidden=name):
                service = self.model["services"][name]
                service["volumes"] = [marker]
                self.check(False)
                del service["volumes"]
        self.check()

    def test_vm_marker_tmpfs_overlap(self):
        self.model = self.render("docker-compose.yml", "docker-compose.ghidra.yml")
        self.check()
        scratch = self.model["services"]["ghidra"]["tmpfs"]
        scratch.append("/run:rw,size=128m")
        self.check(False)

    def test_vm_marker_renderer(self):
        policy = runpy.run_path(str(ROOT / "scripts/compose_policy.py"))
        fixture = self.base / "compose-fixture.yml"
        marker = "      - type: bind\n        source: /etc/artex/isolated-vm\n"
        marker += "        target: /run/artex-isolated-vm\n        read_only: true\n"
        for label, volumes, valid in (
                ("disabled", marker + "        bind:\n          create_host_path: false\n", True),
                ("enabled", marker + "        bind:\n          create_host_path: true\n", False),
                ("implicit", marker, False),
                ("short syntax", "      - /etc/artex/isolated-vm:/run/artex-isolated-vm:ro\n", False)):
            with self.subTest(syntax=label):
                fixture.write_text("services:\n  artex:\n    image: fixture\n    volumes:\n" + volumes)
                model = self.render(fixture)
                rejected = ("CP-001", "artex") in policy["violations"](model)
                self.assertEqual(rejected, not valid)

    def test_missing_runner_mount(self):
        self.runner[:] = [m for m in self.runner if m["target"] != "/app/data/tasks"]
        self.check(False)

    def test_invalid_socket_options(self):
        mount = next(m for m in self.runner if m["target"] == SOCKET)
        for key, value in [("create_host_path", True), ("selinux", "Z"), ("propagation", "shared")]:
            mount["bind"] = {key: value}
            self.check(False)

    def test_noninteractive_engine(self):
        for file in ("install.sh", "update.sh"):
            source = (ROOT / file).read_text().split('echo "====')[0]
            (self.base / "functions").write_text(source)
            for security, mounted, ok in [("name=rootless", "name=rootless", True),
                                          ("name=rootless", "name=seccomp", False),
                                          ("name=seccomp", "name=rootless", False), ("", "", False)]:
                with self.subTest(file=file, security=security):
                    result = subprocess.run(["bash", "-c", """
                        source ./functions
                        resolve_docker_sock(){ DOCKER_CLIENT_SOCKET=$PWD/functions; DOCKER_SOCK_RESOLVED=$PWD/functions; }
                        docker(){
                            if [[ $1 == --host ]]; then echo "$MOUNTED"; else echo "$SECURITY"; fi
                        }
                        ensure_docker_engine
                    """], cwd=self.base, stdin=subprocess.DEVNULL, capture_output=True,
                        env=dict(os.environ, SECURITY=security, MOUNTED=mounted, DOCKER_HOST="", DOCKER_CONTEXT=""))
                    self.assertEqual(result.returncode == 0, ok, result.stderr)


if __name__ == "__main__":
    unittest.main()
