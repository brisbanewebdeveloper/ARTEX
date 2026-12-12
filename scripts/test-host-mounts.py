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
POLICY = runpy.run_path(str(ROOT / "scripts/compose_policy.py"))


class HostMountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.model = self.legacy_model()
        self.panel = self.model["services"]["artex"]["volumes"]
        self.runner = self.model["services"]["artex-runner"]["volumes"]

    def legacy_model(self, *, desktop=False, firewall=False):
        """Exercise the old storage validator with inert dictionaries only."""
        def marker():
            return dict(type="bind", source="/etc/artex/isolated-vm",
                        target="/run/artex-isolated-vm", read_only=True)

        def bind(path):
            return dict(type="bind", source=str(self.base / path), target="/app/" + path)

        names = ("data", "keys", "skills")
        storage = [dict(type="volume", source=n, target="/app/" + n) if desktop else bind(n)
                   for n in names]
        opts = ["no-new-privileges:true"]
        health = runpy.run_path(str(ROOT / "scripts/check-host-mounts.py"))["RUNNER_HEALTH"]
        runner = dict(image="artex-runner:local", read_only=True, cap_add=["CHOWN"], cap_drop=["ALL"],
                      networks={"runner-net": {}}, security_opt=opts, healthcheck={"test": health},
                      build=dict(context=str(self.base), dockerfile="Dockerfile.runner"),
                      volumes=[marker(), dict(type="bind", source=SOCKET, target=SOCKET, read_only=True),
                               bind("data/tasks"), bind("data/egress-audit")],
                      environment=dict(DOCKER_SOCK=SOCKET, ARTEX_HOST_WORKSPACE_ROOT="data/tasks",
                                       ARTEX_HOST_AUDIT_ROOT="data/egress-audit",
                                       ARTEX_WORKSPACE_ROOT="/app/data/tasks",
                                       ARTEX_AUDIT_ROOT="/app/data/egress-audit"))
        services = {"artex": dict(volumes=[marker(), *storage], security_opt=opts),
                    "artex-runner": runner, "postgres": dict(volumes=[marker()])}
        networks = {"runner-net": {"internal": True}}
        if firewall:
            bridge = dict(subnet="172.31.250.0/24", gateway="172.31.250.1")
            networks["default"] = {"ipam": {"config": [bridge]}}
            services["egress-guard"] = dict(image="artex-egress-guard:local", network_mode="host",
                build=dict(context=str(self.base / "egress-guard"), dockerfile="Dockerfile"),
                environment=dict(ARTEX_SUBNET=bridge["subnet"], ARTEX_GATEWAY=bridge["gateway"]),
                volumes=[marker()], cap_add=["NET_ADMIN", "NET_RAW"])
        return dict(services=services, networks=networks, name="test",
                    volumes={n: {"name": "test_" + n} for n in names})

    def render(self, *files, active=True):
        command = ["docker", "compose", "--project-directory", str(self.base), "--env-file", os.devnull]
        if active:
            command.extend(["--profile", "*"])
        for file in files:
            command.extend(["-f", str(ROOT / file)])
        command.extend(["config", "--format", "json"])
        env = dict(PATH=os.environ["PATH"], HOME=str(self.base), ARTEX_DOCKER_SOCK="/run/test.sock")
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

    def test_no_default_services(self):
        for file in POLICY["FILES"]:
            with self.subTest(file=file):
                self.assertFalse(self.render(file, active=False).get("services"))

    def test_all_profiles_inert(self):
        for name in POLICY["FILES"]:
            files = (POLICY["BASE"], name) if name in POLICY["OVERLAYS"] else (name,)
            with self.subTest(files=files):
                model = self.render(*files)
                self.assertFalse(list(POLICY["violations"](model)))
                self.assertFalse(list(POLICY["quarantine_violations"](model, name)))

    def test_combined_overlays(self):
        model = self.render(POLICY["BASE"], *POLICY["OVERLAYS"])
        self.assertFalse(list(POLICY["violations"](model)))
        self.assertEqual(set(model["services"]), POLICY["SERVICES"] - {"artex-bench"})
        for service in model["services"].values():
            self.assertTrue(POLICY["inert"](service))

    def test_old_validator_cannot_approve_quarantine(self):
        self.model = self.render(POLICY["BASE"])
        self.check(False)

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
        self.model = self.legacy_model(desktop=True)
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
        self.model = self.legacy_model(firewall=True)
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
        self.model = self.legacy_model(firewall=True)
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
        for volumes in (self.panel, self.runner):
            marker = next(m for m in volumes if m["target"] == "/run/artex-isolated-vm")
            marker["read_only"] = False
            self.check(False)
            marker["read_only"] = True
            volumes.remove(marker)
            self.check(False)
            volumes.append(marker)
        self.check()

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
