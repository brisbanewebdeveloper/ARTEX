"""Offline Compose and filesystem tests. Never build or launch the application."""
import json
import os
import runpy
from pathlib import Path
import shutil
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

    def check(self, ok: bool = True, message: str = "Host storage check failed") -> None:
        result = subprocess.run(["python3", "-I", ROOT / "scripts/check-host-mounts.py", SOCKET],
                                input=json.dumps(self.model), text=True, cwd=self.base,
                                capture_output=True)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertIn(message, result.stderr)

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

    def test_postgres_identity_and_privileges(self) -> None:
        policy = runpy.run_path(str(ROOT / "scripts/compose_policy.py"))
        base = policy["BASE"]
        variants = [(base,), ("docker-compose.ghcr.yml",)]
        variants.extend((base, overlay) for overlay in policy["OVERLAYS"])
        for files in variants:
            with self.subTest(files=files):
                model = self.render(*files)
                rules = {rule for rule, service in policy["violations"](model)
                         if service == "postgres"}
                self.assertFalse(rules, f"Unexpected PostgreSQL policy findings: {rules}")
                postgres = model["services"]["postgres"]
                self.assertEqual(postgres["user"], "70:70")
                self.assertIs(postgres["read_only"], True)
                self.assertCountEqual(
                    [(m["source"], m["target"]) for m in postgres["volumes"] if m["type"] == "volume"],
                    [("pgdata", "/var/lib/postgresql/data"), ("pgrun", "/run/postgresql")],
                )

    def test_postgres_requires_read_only_root(self) -> None:
        postgres = self.model["services"]["postgres"]
        del postgres["read_only"]
        self.check(False, "read-only PostgreSQL root")
        for value in (False, "true", 1):
            with self.subTest(value=value):
                postgres["read_only"] = value
                self.check(False, "read-only PostgreSQL root")

    def test_postgres_requires_exact_writable_storage(self) -> None:
        postgres = self.model["services"]["postgres"]
        mounts = postgres["volumes"]
        for mount in mounts:
            if mount["type"] != "volume":
                continue
            source = mount["source"]
            others = [m for m in mounts if m is not mount]
            postgres["volumes"] = others
            self.check(False, "Missing PostgreSQL storage")
            postgres["volumes"] = [*mounts, mount]
            self.check(False, "unique writable PostgreSQL volumes")
            for change in (dict(source="other"), dict(target="/tmp"), dict(type="bind", source="/tmp"),
                           dict(type="tmpfs"), dict(read_only=True), dict(read_only=0), dict(bind={}),
                           dict(volume={"subpath": "other"}), dict(volume={"nocopy": True}),
                           dict(consistency="cached")):
                with self.subTest(source=source, change=change):
                    postgres["volumes"] = [*others, {**mount, **change}]
                    self.check(False)
            postgres["volumes"] = mounts
        self.check()

    def test_postgres_volumes_are_private_to_the_project_and_service(self) -> None:
        volumes = self.model["volumes"]
        for source in ("pgdata", "pgrun"):
            volume = volumes[source]
            for change in (dict(name="other_" + source), dict(external=True), dict(driver="other"),
                           dict(driver_opts={"type": "none", "o": "bind", "device": "/tmp"})):
                with self.subTest(source=source, change=change):
                    volumes[source] = {**volume, **change}
                    self.check(False)
            volumes[source] = volume
            volumes["alias"] = volume
            self.check(False, "PostgreSQL volume alias")
            del volumes["alias"]
            self.panel.append(dict(type="volume", source=source, target="/app/data"))
            self.check(False, "Unexpected volume mapping on artex")
            self.panel.pop()
        self.check()

    def test_panel_startup_requires_isolation(self):
        services = self.model["services"]
        panel = services["artex"]
        cases = [("environment", env) for env in (
            {}, {"ARTEX_SANDBOX": "off"}, {"ARTEX_SANDBOX": " required "},
            {"ARTEX_SANDBOX": None}, {"ARTEX_SANDBOX": True},
            *({"ARTEX_SANDBOX": "required", "ARTEX_ALLOW_UNISOLATED": value}
              for value in ("", "0", None)),
        )]
        cases.extend((key, value) for key in ("command", "entrypoint")
                     for value in ([], "", ["other"], "other"))
        for key, value in cases:
            with self.subTest(key=key, value=value):
                services["artex"] = {**panel, key: value}
                self.check(False, "Unexpected panel startup settings")
        services["artex"] = {key: value for key, value in panel.items() if key != "environment"}
        self.check(False, "Unexpected panel startup settings")
        services["artex"] = {**panel, "command": None, "entrypoint": None}
        self.check()

    def test_panel_inherits_identity(self):
        services = self.model["services"]
        panel = services["artex"]
        for overrides in (dict(user="0:0"), dict(user="1000:1000"), dict(user=""),
                          dict(group_add=["1000"]), dict(runtime="other")):
            with self.subTest(overrides=overrides):
                services["artex"] = {**panel, **overrides}
                self.check(False, "Unexpected panel identity override")

    def test_panel_local_build_requires_reviewed_inputs(self):
        services = self.model["services"]
        panel = services["artex"]
        build = panel["build"]
        for label, change in (
            ("image", dict(image="fixture:local")),
            ("build omitted", dict(build=None)),
            ("pulled local tag", dict(pull_policy="always")),
            ("context", dict(build={**build, "context": str(self.base / "other")})),
            ("dockerfile", dict(build={**build, "dockerfile": "Dockerfile.other"})),
            ("stage", dict(build={**build, "target": "other"})),
            ("unreviewed argument", dict(build={**build, "args": {"OTHER": "value"}})),
        ):
            with self.subTest(label=label):
                services["artex"] = {**panel, **change}
                self.check(False, "Unreviewed panel image" if label == "build omitted"
                           else "Unexpected panel build source")
        services["artex"] = {**panel, "build": {**build, "dockerfile": "Dockerfile"}}
        self.check()

    def test_panel_published_image_requires_reviewed_digest(self):
        self.model = self.render("docker-compose.ghcr.yml")
        panel = self.model["services"]["artex"]
        self.check()
        panel["image"] = panel["image"].split("@")[0]
        self.check(False, "Unreviewed panel image")
        panel["image"] += "@sha256:" + "0" * 64
        self.check(False, "Unreviewed panel image")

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

    def test_installer_and_updater_check_panel_before_build_and_startup(self):
        # Use the shell functions and real checker. Stub the VM, engine and
        # setup boundaries so no install, build, restart or network can occur.
        hostguard = self.base / "internal" / "hostguard"
        hostguard.mkdir(parents=True)
        (hostguard / "check-vm.py").write_text("# Inert VM fixture\n")
        scripts = self.base / "scripts"
        scripts.mkdir()
        for file in ("check-host-mounts.py", "compose_policy.py"):
            shutil.copyfile(ROOT / "scripts" / file, scripts / file)
        (self.base / ".env").touch()
        valid = json.dumps(self.model)
        canary = "fixture-invalid-sandbox-value-must-stay-private"
        self.model["services"]["artex"]["environment"]["ARTEX_SANDBOX"] = canary
        invalid = json.dumps(self.model)

        for file, function in (("install.sh", "install_docker"), ("update.sh", "update_docker")):
            functions = (ROOT / file).read_text().split('echo "====', 1)[0]
            (self.base / "functions").write_text(functions)
            for before, after, actions in ((invalid, valid, []),
                                           (valid, invalid, ["build", "build-only"]),
                                           (valid, valid, ["build", "build-only", "up"])):
                with self.subTest(file=file, actions=actions):
                    (self.base / "before.json").write_text(before)
                    (self.base / "after.json").write_text(after)
                    calls = self.base / "calls"
                    calls.write_text("")
                    result = subprocess.run(["bash", "-c", r"""
                        source ./functions
                        ensure_docker(){ :; }
                        ensure_buildx(){ :; }
                        ensure_docker_engine(){ :; }
                        normalize_env(){ :; }
                        stamp_version(){ :; }
                        ensure_runner_token(){ :; }
                        persist_docker_sock(){ :; }
                        detect_compose(){ :; }
                        docker(){ [[ $* == 'buildx version' ]]; }
                        compose_fixture(){
                            case "$*" in
                                '--profile * config --format json')
                                    if [[ -s calls ]]; then cat after.json; else cat before.json; fi ;;
                                'build artex artex-runner') echo build >> calls ;;
                                '--profile build-only build artex-worker artex-egress-proxy')
                                    echo build-only >> calls ;;
                                'up -d'|'up -d artex artex-runner') echo up >> calls ;;
                                *) return 96 ;;
                            esac
                        }
                        COMPOSE_CMD=(compose_fixture)
                        DOCKER_SOCK_RESOLVED=$2
                        "$1"
                    """, "fixture", function, SOCKET], cwd=self.base, stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=10, env={"PATH": os.environ["PATH"]})
                    if "up" in actions:
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                        self.assertIn("Unexpected panel startup settings", result.stderr)
                        self.assertIn("Refusing to continue", result.stderr)
                        self.assertNotIn(canary, result.stdout + result.stderr)
                    self.assertEqual(calls.read_text().splitlines(), actions)


if __name__ == "__main__":
    unittest.main()
