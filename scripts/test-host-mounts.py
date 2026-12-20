"""Offline Compose and filesystem tests. Never build or launch the application."""
import json
import os
import runpy
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Union
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
POLICY = runpy.run_path(str(ROOT / "scripts/compose_policy.py"))
FIXTURE = runpy.run_path(str(ROOT / "scripts/compose_fixture.py"))
SOCKET = "/var/run/docker.sock"
MARKER_TARGET = "/run/artex-isolated-vm"


class RendererTests(unittest.TestCase):
    def test_go_helper_rejects_options_and_unreviewed_combinations(self) -> None:
        helper = ROOT / "scripts/compose_fixture.py"
        for args in ([], ["--help"], ["unknown.yml"], [POLICY["BASE"], "docker-compose.ghcr.yml"]):
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, "-IB", helper, *args], capture_output=True,
                                        env={"PATH": os.defpath}, timeout=20)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"Expected a reviewed Compose model.\n")

    def test_probe_and_render_use_the_same_command_and_private_environment(self) -> None:
        render = FIXTURE["render"]
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder).resolve()
            plugin = base / "docker-compose"
            plugin.touch()
            version = subprocess.CompletedProcess([], 0, b"5.8.0\n")
            for path, prefix in ((base / "missing", ["docker", "compose"]), (plugin, [str(plugin)])):
                with self.subTest(prefix=prefix), patch.dict(render.__globals__, PLUGIN=path), \
                     patch("subprocess.run", return_value=version) as probe, \
                     patch("subprocess.check_output", return_value=b"{}") as config:
                    render(base, "docker-compose.yml")
                    probe.assert_called_once()
                    config.assert_called_once()
                    self.assertEqual(probe.call_args.args[0], prefix + ["version", "--short"])
                    self.assertEqual(config.call_args.args[0][:len(prefix)], prefix)
                    self.assertIn("--no-env-resolution", config.call_args.args[0])
                    self.assertEqual(probe.call_args.kwargs["env"], config.call_args.kwargs["env"])
                    for call in (probe.call_args, config.call_args):
                        self.assertEqual(call.kwargs["cwd"], base)
                        self.assertEqual(call.kwargs["env"]["DOCKER_CONFIG"], str(base))
                        self.assertEqual(call.kwargs["env"]["DOCKER_HOST"], "unix:///nonexistent")

    def test_unverified_renderer_never_runs_config_or_tries_another_command(self) -> None:
        render = FIXTURE["render"]
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder).resolve()
            plugin = base / "docker-compose"
            plugin.touch()
            for path in (base / "missing", plugin):
                for result in (subprocess.CompletedProcess([], 0, b"2.40.3\n"),
                               subprocess.CompletedProcess([], 1, b"5.8.0\n"),
                               FileNotFoundError(), subprocess.TimeoutExpired("fixture", 20)):
                    with self.subTest(path=path, result=result), patch.dict(render.__globals__, PLUGIN=path), \
                         patch("subprocess.run", side_effect=[result]) as probe, \
                         patch("subprocess.check_output") as config:
                        with self.assertRaisesRegex(FIXTURE["SUPPORT"]["SetupError"], r"Docker Compose 5\.8\.0"):
                            render(base, "docker-compose.yml")
                        probe.assert_called_once()
                        config.assert_not_called()


class HostMountTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.model = self.render("docker-compose.yml")
        self.panel = self.model["services"]["artex"]["volumes"]
        self.runner = self.model["services"]["artex-runner"]["volumes"]

    def render(self, *files: Union[str, Path], socket: str = "/run/fixture.sock") -> dict:
        return json.loads(FIXTURE["render"](self.base, *files, socket=socket))

    def test_all_reviewed_models_are_held_and_meet_release_policy(self) -> None:
        self.assertCountEqual(POLICY["STANDALONE"], [
            "docker-compose.yml", "docker-compose.ghcr.yml", "docker-compose.bench.yml",
        ])
        self.assertCountEqual(POLICY["OVERLAYS"], [
            "docker-compose.desktop.yml", "docker-compose.egress.yml", "docker-compose.ghidra.yml",
            "docker-compose.sandbox.yml", "docker-compose.selinux.yml",
        ])
        self.assertCountEqual(POLICY["FILES"], POLICY["STANDALONE"] + POLICY["OVERLAYS"])
        main = {"postgres", "artex", "artex-runner", "artex-worker", "artex-egress-proxy"}
        additions = {"docker-compose.ghidra.yml": {"ghidra"},
                     "docker-compose.egress.yml": {"egress-guard"}}
        for name in POLICY["FILES"]:
            with self.subTest(model=name):
                files = (POLICY["BASE"], name) if name in POLICY["OVERLAYS"] else (name,)
                model = self.render(*files)
                expected = ({"artex-bench"} if name == "docker-compose.bench.yml"
                            else main | additions.get(name, set()))
                self.assertEqual(set(model["services"]), expected)
                self.assertEqual(list(POLICY["violations"](model)), [])
                for service, config in model["services"].items():
                    self.assertEqual(config.get("scale"), 0, service)
                    profiles = ["build-only"] if service in {"artex-worker", "artex-egress-proxy"} else []
                    self.assertEqual(config.get("profiles", []), profiles, service)
                    if service != "postgres":
                        self.assertEqual(config.get("network_mode"), "none", service)
                        self.assertFalse(config.get("ports"), service)
                        self.assertFalse(config.get("extra_hosts"), service)
                        self.assertFalse(config.get("env_file"), service)
                        self.assertTrue(all(m["target"] == MARKER_TARGET
                                            for m in config.get("volumes", [])), service)

    def check(self, valid: bool = True, message: str = "Host storage check failed") -> None:
        """Invalid models must fail review. Even a valid model must fail deployment."""
        result = subprocess.run(["python3", "-I", ROOT / "scripts/check-host-mounts.py", SOCKET],
                                input=json.dumps(self.model), text=True, cwd=self.base,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("private-fixture", result.stderr)
        if valid:
            self.assertEqual(result.stderr, "Deployment blocked pending security review. "
                             "See docs/merge-review.md.\n")
        else:
            self.assertTrue(result.stderr.startswith("Host storage check failed."), result.stderr)
            self.assertIn(message, result.stderr)

    def test_final_image_users_match_held_services(self) -> None:
        self.model = self.render(POLICY["BASE"], "docker-compose.egress.yml")
        self.check()  # Verify the exact service identities and the deployment hold.
        for name, filename in (("artex", "Dockerfile"), ("artex-runner", "Dockerfile.runner"),
                               ("egress-guard", "egress-guard/Dockerfile")):
            with self.subTest(image=name):
                expected = self.model["services"][name]["user"]
                self.assertRegex(expected, r"^[1-9][0-9]*:[1-9][0-9]*\Z")
                # A USER in a build stage cannot establish the final image default.
                user = None
                for line in (ROOT / filename).read_text(encoding="utf-8").splitlines():
                    fields = line.split()
                    if not fields:
                        continue
                    if fields[0].upper() == "FROM":
                        user = None
                    elif fields[0].upper() == "USER":
                        user = " ".join(fields[1:])
                self.assertEqual(user, expected)

    def test_incomplete_models_never_reach_the_valid_model_diagnostic(self) -> None:
        for model in ({}, {"services": None}, {"services": {"private-fixture": {}}},
                      {**self.model, "volumes": []}, {**self.model, "networks": None}):
            with self.subTest(fields=list(model)):
                self.model = model
                self.check(False)

    def test_no_implicit_socket(self) -> None:
        for file in ("docker-compose.yml", "docker-compose.ghcr.yml"):
            for sock in ("", "/run/user/1000/podman/podman.sock", "/run/private-fixture"):
                with self.subTest(file=file, socket_set=bool(sock)):
                    self.model = self.render(file, socket=sock)
                    self.check()
                    for service in self.model["services"].values():
                        self.assertNotIn("DOCKER_SOCK", service.get("environment", {}))
                        self.assertFalse(any(m["target"] == SOCKET for m in service.get("volumes", [])))

    def test_pinned_images(self) -> None:
        self.model = self.render("docker-compose.ghcr.yml")
        for service in self.model["services"].values():
            image = service["image"]
            self.assertRegex(image, r"@sha256:[a-f0-9]{64}$")
            service["image"] = image.split("@")[0] + "@sha256:" + "0" * 64
            self.check(False, "Unreviewed published image")
            service["image"] = image
        self.check()

    def test_every_valid_model_still_reaches_the_deployment_hold(self) -> None:
        for file in POLICY["FILES"]:
            files = (POLICY["BASE"], file) if file in POLICY["OVERLAYS"] else (file,)
            with self.subTest(files=files):
                self.model = self.render(*files)
                self.check()

    def test_postgres_identity_and_privileges(self) -> None:
        base = POLICY["BASE"]
        variants = [(base,), ("docker-compose.ghcr.yml",)]
        variants.extend((base, overlay) for overlay in POLICY["OVERLAYS"])
        for files in variants:
            with self.subTest(files=files):
                model = self.render(*files)
                rules = {rule for rule, service in POLICY["violations"](model)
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
            self.check(False, "PostgreSQL volume or alias")
            del volumes["alias"]
            self.panel.append(dict(type="volume", source=source, target="/app/data"))
            self.check(False, "Unexpected application storage")
            self.panel.pop()
        self.check()

    def test_panel_startup_requires_isolation(self) -> None:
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

    def test_panel_requires_separate_reviewed_identity(self) -> None:
        services = self.model["services"]
        panel = services["artex"]
        for overrides in (dict(user="0:0"), dict(user="1000:1000"), dict(user=""),
                          dict(user="10002:10001"), dict(user="10001:10002"),
                          dict(group_add=["1000"]), dict(runtime="other")):
            with self.subTest(overrides=overrides):
                services["artex"] = {**panel, **overrides}
                self.check(False, "Unexpected identity override")

    def test_panel_local_build_requires_reviewed_inputs(self) -> None:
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
                self.check(False)
        services["artex"] = {**panel, "build": {**build, "dockerfile": "Dockerfile"}}
        self.check()

    def test_panel_published_image_requires_reviewed_digest(self) -> None:
        self.model = self.render("docker-compose.ghcr.yml")
        panel = self.model["services"]["artex"]
        self.check()
        panel["image"] = panel["image"].split("@")[0]
        self.check(False, "Unreviewed published image")
        panel["image"] += "@sha256:" + "0" * 64
        self.check(False, "Unreviewed published image")

    def test_compose_resource_controls(self) -> None:
        for name in POLICY["FILES"]:
            files = (POLICY["BASE"], name) if name in POLICY["OVERLAYS"] else (name,)
            with self.subTest(files=files):
                model = self.render(*files)
                violations = list(POLICY["violations"](model))
                self.assertFalse([item for item in violations if item[0] == "CP-008"])
                for service, config in model["services"].items():
                    self.assertLessEqual(float(config["cpus"]), 2)
                    self.assertLessEqual(int(config["mem_limit"]), 4 * 1024**3)
                    self.assertLessEqual(config["pids_limit"], 256)
                    if service in ("artex-worker", "artex-egress-proxy"):
                        self.assertFalse([item for item in violations if item[1] == service])

    def test_review_never_creates_or_alters_host_storage(self) -> None:
        self.check()
        for name in ("keys", "data", "skills"):
            self.assertFalse((self.base / name).exists())
        keys = self.base / "keys"
        keys.mkdir(mode=0o700)
        (self.base / "data").symlink_to(keys)
        self.check()
        self.assertTrue((self.base / "data").is_symlink())
        self.assertEqual(keys.stat().st_mode & 0o777, 0o700)

    def test_socket(self) -> None:
        for name, service in self.model["services"].items():
            for source in (SOCKET, "/run/other.sock", "/run/private-fixture"):
                for readonly in (True, False):
                    with self.subTest(service=name, readonly=readonly):
                        volumes = service.setdefault("volumes", [])
                        volumes.append(dict(type="bind", source=source, target=SOCKET,
                                            read_only=readonly, bind={"create_host_path": False}))
                        self.check(False)
                        volumes.pop()
        self.check()

    def test_no_host_bind_even_when_private_or_readonly(self) -> None:
        keys = self.base / "keys"
        keys.mkdir(mode=0o700)
        alias = self.base / "alias"
        alias.symlink_to(keys)
        for source in (str(keys), str(alias), "/", "./data/tasks", "./egress-guard/lists"):
            for mounts in (self.panel, self.runner):
                for readonly in (True, False):
                    mounts.append(dict(type="bind", source=source, target="/app/keys", read_only=readonly))
                    self.check(False, "Unexpected application storage")
                    mounts.pop()
        self.check()

    def test_isolation(self) -> None:
        services = self.model["services"]
        runner = services["artex-runner"]
        for key, value in [("cap_add", ["CHOWN"]), ("cap_add", ["CHOWN", "SYS_ADMIN"]),
                           ("cap_drop", []), ("read_only", False), ("security_opt", []),
                           ("privileged", True), ("ports", [8789]), ("image", "unknown"),
                           ("command", ["other"]), ("network_mode", "host"), ("user", "0:0"),
                           ("security_opt", ["no-new-privileges:true", "label:disable"]),
                           ("build", {"context": "/"}), ("use_api_socket", True), ("pid", "host"),
                           ("networks", {"runner-net": {}}), ("extra_hosts", ["host:host-gateway"])]:
            with self.subTest(key=key):
                services["artex-runner"] = {**runner, key: value}
                self.check(False)
        services["artex-runner"] = runner
        self.check()

    def test_incomplete_inventory_refused(self) -> None:
        services = self.model["services"]
        for name in list(services):
            with self.subTest(omitted=name):
                service = services.pop(name)
                self.check(False, "Unexpected Compose inventory")
                services[name] = service

    def test_hold_cannot_be_removed_or_overridden(self) -> None:
        services = self.model["services"]
        for name, service in list(services.items()):
            for change in ({"scale": 1}, {"scale": False}, {"scale": "0"}, {"scale": None},
                           {"deploy": {"replicas": 1}}, {"pre_start": [{"command": "other"}]}):
                with self.subTest(name=name, change=change):
                    services[name] = {**service, **change}
                    self.check(False, "Unexpected launch settings")
            services[name] = service
        self.check()

    def test_runner_storage_overrides(self) -> None:
        for mount in [dict(type="volume", source="pgdata", target="/etc"),
                      dict(type="volume", target="/tmp"), dict(type="tmpfs", target="/run")]:
            self.runner.append(mount)
            self.check(False)
            self.runner.pop()
        runner = self.model["services"]["artex-runner"]
        for key in ("ARTEX_HOST_WORKSPACE_ROOT", "ARTEX_HOST_AUDIT_ROOT", "ARTEX_HOST_KEYS_ROOT",
                    "ARTEX_WORKER_EXTRA_BINDS", "ARTEX_WORKER_EXTRA_BIND_ROOTS"):
            for value in ("", "/private-fixture"):
                runner["environment"] = {key: value}
                self.check(False, "Unexpected application environment")
        del runner["environment"]
        self.check()

    def test_privileged_commands(self) -> None:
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

    def test_privileged_environment(self) -> None:
        self.model = self.render("docker-compose.yml", "docker-compose.egress.yml")
        for name in ("artex-runner", "egress-guard"):
            service = self.model["services"][name]
            for key in ("DOCKER_SOCK", "DOCKER_HOST", "CONTAINER_HOST", "DOCKER_CONTEXT",
                        "LD_PRELOAD", "BASH_ENV", "IPTABLES_BIN", "ARTEX_SUBNET",
                        "ARTEX_SUBNET6", "ARTEX_GATEWAY", "UPSTREAM_DNS", "IPSET_TIMEOUT",
                        "EGRESS_MODE", "ARTEX_DOCKER_SOCK"):
                with self.subTest(service=name, key=key):
                    service["environment"] = {key: "private-fixture"}
                    self.check(False, "Unexpected application environment")
            del service["environment"]
        self.check()

    def test_firewall_cannot_regain_host_access(self) -> None:
        self.model = self.render("docker-compose.yml", "docker-compose.egress.yml")
        services = self.model["services"]
        guard = services["egress-guard"]
        for change in ({"network_mode": "host"}, {"cap_add": ["NET_ADMIN", "NET_RAW"]},
                       {"dns": ["192.0.2.1"]}, {"user": "0:0"}, {"read_only": False},
                       {"scale": 1}, {"privileged": True}, {"networks": {"default": {}}}):
            with self.subTest(change=change):
                services["egress-guard"] = {**guard, **change}
                self.check(False)
        services["egress-guard"] = guard
        self.check()

    def test_host_overrides(self) -> None:
        services = self.model["services"]
        postgres = services["postgres"]
        for key, value in [("network_mode", "host"), ("cap_add", ["NET_ADMIN"]),
                           ("security_opt", ["seccomp:unconfined"]), ("pid", "host")]:
            with self.subTest(key=key):
                services["postgres"] = {**postgres, key: value}
                self.check(False)
        services["postgres"] = postgres
        self.check()
        services["other"] = {"image": "unknown"}
        self.check(False, "Unexpected Compose inventory")

    def test_no_named_volume_adoption_on_desktop(self) -> None:
        self.model = self.render("docker-compose.yml", "docker-compose.desktop.yml")
        volumes = self.model["volumes"]
        for name in ("data", "keys", "skills"):
            volumes[name] = {"name": self.model["name"] + "_" + name}
            self.check(False, "Unexpected PostgreSQL volume or alias")
            del volumes[name]
        self.check()

    def test_vm_marker(self) -> None:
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

    def test_vm_marker_tmpfs_overlap(self) -> None:
        self.model = self.render("docker-compose.yml", "docker-compose.ghidra.yml")
        self.check()
        scratch = self.model["services"]["ghidra"].setdefault("tmpfs", [])
        scratch.append("/run:rw,size=128m")
        self.check(False)

    def test_vm_marker_renderer(self) -> None:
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
                rejected = ("CP-001", "artex") in POLICY["violations"](model)
                self.assertEqual(rejected, not valid)

    def test_no_approval_grants_on_benchmark(self) -> None:
        self.model = self.render("docker-compose.bench.yml")
        bench = self.model["services"]["artex-bench"]
        bench["volumes"] = [self.panel[0]]
        self.check(False)
        del bench["volumes"]
        self.check()

    def test_invalid_approval_options(self) -> None:
        mount = next(m for m in self.runner if m["target"] == MARKER_TARGET)
        for key, value in [("create_host_path", True), ("selinux", "Z"), ("propagation", "shared")]:
            mount["bind"] = {key: value}
            self.check(False, "Compose release policy violation")

    def test_approved_vm_still_cannot_install_or_update(self) -> None:
        guard = self.base / "internal/hostguard/check-vm.py"
        guard.parent.mkdir(parents=True)
        guard.write_text("raise SystemExit(0)\n")
        for name in ("docker", "docker-compose", "git", "go", "npm", "curl", "sudo"):
            stub = self.base / name
            stub.write_text("#!/bin/sh\ntouch invoked\nexit 1\n")
            stub.chmod(0o700)
        config = self.base / "config.json"
        config.write_text("private-fixture")
        config.chmod(0o640)
        for script in ("install.sh", "update.sh"):
            shutil.copyfile(ROOT / script, self.base / script)
            for choice in ("1", "2"):
                with self.subTest(script=script, choice=choice):
                    result = subprocess.run(["/bin/bash", script], cwd=self.base, input=choice + "\n",
                                            env={"PATH": str(self.base) + ":/usr/bin:/bin"},
                                            capture_output=True, text=True, timeout=5)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Deployment blocked", result.stderr)
                    self.assertNotIn("private-fixture", result.stderr + result.stdout)
                    self.assertFalse((self.base / "invoked").exists())
                    self.assertFalse((self.base / ".env").exists())
                    self.assertEqual(config.stat().st_mode & 0o777, 0o640)
                    self.assertEqual(config.read_text(), "private-fixture")

    def test_noninteractive_engine(self) -> None:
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
                        env=dict(PATH=os.environ["PATH"], SECURITY=security, MOUNTED=mounted,
                                 HOME=str(self.base), DOCKER_HOST="", DOCKER_CONTEXT=""))
                    self.assertEqual(result.returncode == 0, ok, result.stderr)

    def test_legacy_helpers_cannot_build_or_start_even_with_a_valid_model(self) -> None:
        # The public commands stop earlier. Exercise their second gate with
        # inert shell fixtures so an accidental menu restoration still fails.
        guard = self.base / "internal/hostguard/check-vm.py"
        guard.parent.mkdir(parents=True)
        guard.write_text("raise SystemExit(0)\n")
        scripts = self.base / "scripts"
        scripts.mkdir()
        for file in ("check-host-mounts.py", "compose_policy.py"):
            shutil.copyfile(ROOT / "scripts" / file, scripts / file)
        (self.base / ".env").touch()
        valid = json.dumps(self.model)
        self.model["services"]["artex"]["environment"]["ARTEX_SANDBOX"] = "private-fixture"
        invalid = json.dumps(self.model)
        for file, function in (("install.sh", "install_docker"), ("update.sh", "update_docker")):
            functions = (ROOT / file).read_text().split('echo "====', 1)[0]
            (self.base / "functions").write_text(functions)
            for model, reason in ((invalid, "Unexpected panel startup settings"),
                                  (valid, "Deployment blocked")):
                with self.subTest(file=file, reason=reason):
                    (self.base / "model.json").write_text(model)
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
                            if [[ $* == '--profile * config --format json' ]]; then
                                cat model.json
                            else
                                touch invoked
                                return 96
                            fi
                        }
                        COMPOSE_CMD=(compose_fixture)
                        DOCKER_SOCK_RESOLVED=$2
                        "$1"
                    """, "fixture", function, SOCKET], cwd=self.base, stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=10, env={"PATH": os.environ["PATH"]})
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertIn(reason, result.stderr)
                    self.assertIn("Refusing to continue", result.stderr)
                    self.assertNotIn("private-fixture", result.stdout + result.stderr)
                    self.assertFalse((self.base / "invoked").exists())


if __name__ == "__main__":
    unittest.main()
