"""Check resolved Compose startup and storage before a build or service restart.

Read JSON from a pipe. Never print the model, which contains credentials.
"""
import ipaddress
import json
import os
from pathlib import Path
import runpy
import stat
import sys


SOCKET = "/var/run/docker.sock"
PANEL_IMAGE = ("ghcr.io/baarai/artex:0.7.1@sha256:"
               "4ff590c3234af26bfcfe0854456c5a99f19d66b81ba3c8853b3282a41f69c436")
# The installer uses Python isolated mode, which excludes sibling imports.
POLICY = runpy.run_path(str(Path(__file__).resolve().with_name("compose_policy.py")))
VOLUMES = {
    "postgres": {"/var/lib/postgresql/data": "pgdata", "/run/postgresql": "pgrun"},
    "artex": {"/app/" + name: name for name in ("data", "keys", "skills")},
    "ghidra": {"/data/ghidra_projects": "ghidra-data"},
}
RUNNER_HEALTH = [
    "CMD-SHELL",
    'curl -fsS -H "Authorization: Bearer $$ARTEX_RUNNER_TOKEN" http://127.0.0.1:8789/v1/health',
]
ROOTS = {
    "artex": {"data", "keys", "skills"},
    "artex-runner": {"data/tasks", "data/egress-audit"},
}


def refuse(message):
    raise SystemExit("Host storage check failed. " + message)


def check_directory(base, relative):
    path = base
    for part in ("", *Path(relative).parts):
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            # A clean installation has no runtime directories yet.
            return
        if not stat.S_ISDIR(info.st_mode) or (part and path.is_mount()):
            refuse(f"Expected an ordinary directory at {path}")
        if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            refuse(f"Untrusted owner or group/other write access at {path}")


def check_firewall(model, env):
    # The guard shares the guest network namespace. Only the reviewed bridge
    # may be affected, even when both service and network are overridden.
    bridge = {"subnet": "172.31.250.0/24", "gateway": "172.31.250.1"}
    network = model["networks"]["default"]
    pools = network["ipam"]["config"]
    if (network.get("external") or network.get("driver", "bridge") != "bridge"
            or bridge not in pools
            or env.get("ARTEX_SUBNET") != bridge["subnet"]
            or env.get("ARTEX_GATEWAY") != bridge["gateway"]):
        refuse("Unexpected firewall network")
    allowed = {"ARTEX_SUBNET", "ARTEX_GATEWAY", "ARTEX_SUBNET6", "EGRESS_MODE",
               "EGRESS_FILTER_GATEWAY", "UPSTREAM_DNS", "IPSET_TIMEOUT"}
    timeout = env.get("IPSET_TIMEOUT", "21600")
    if (set(env) - allowed or env.get("EGRESS_MODE", "") not in ("", "monitor", "enforce", "off")
            or env.get("EGRESS_FILTER_GATEWAY", "0") not in ("0", "1")
            or not timeout.isascii() or not timeout.isdecimal()):
        refuse("Unexpected firewall environment")
    if network.get("enable_ipv6"):
        other = [pool for pool in pools if pool != bridge]
        subnet = ipaddress.IPv6Network(env["ARTEX_SUBNET6"])
        if (len(other) != 1 or subnet.prefixlen < 64
                or ipaddress.IPv6Network(other[0]["subnet"]) != subnet):
            refuse("Expected a matching IPv6 bridge subnet of /64 or narrower")
    elif env.get("ARTEX_SUBNET6") or len(pools) != 1:
        refuse("Unexpected firewall subnet")
    dns = env.get("UPSTREAM_DNS", "")
    if not isinstance(dns, str) or any(not c.isprintable() for c in dns):
        refuse("Invalid firewall DNS setting")


def check_panel(service: dict, base: Path) -> None:
    """Limit inherited identity to the reviewed educational Compose inputs."""
    if not POLICY["panel_startup_valid"](service):
        refuse("Unexpected panel startup settings")
    if any(service.get(key) is not None for key in ("user", "group_add", "runtime")):
        refuse("Unexpected panel identity override")

    build = service.get("build")
    if build is None:
        if service.get("image") != PANEL_IMAGE:
            refuse("Unreviewed panel image")
        return

    args = build.get("args", {})
    # A pull of the mutable local tag could substitute a different image.
    if (service.get("image") != "artex:local" or build.get("context") != str(base)
            or build.get("dockerfile", "Dockerfile") != "Dockerfile"
            or service.get("pull_policy", "missing") not in ("missing", "if_not_present", "never", "build")
            or set(build) - {"context", "dockerfile", "args"}
            or not isinstance(args, dict) or set(args) - {"ARTEX_VERSION", "ARTEX_REVISION"}
            or any(not isinstance(value, str) for value in args.values())):
        refuse("Unexpected panel build source")


def check(model, socket, base):
    services = model["services"]
    check_panel(services["artex"], base)
    if services["postgres"].get("read_only") is not True:
        refuse("Expected a read-only PostgreSQL root filesystem")
    required_postgres = set(VOLUMES["postgres"].values())
    postgres_names = {model["name"] + "_" + source for source in required_postgres}
    for key, volume in model["volumes"].items():
        if key not in required_postgres and volume.get("name") in postgres_names:
            refuse("Unexpected PostgreSQL volume alias")
    runner = services["artex-runner"]
    env = runner.get("environment", {})
    # Do not accept alternate engine endpoints, loader variables or shell
    # startup settings in the service that holds the engine socket.
    if any(key != "DOCKER_SOCK" and not key.startswith("ARTEX_") for key in env):
        refuse("Unexpected runner environment")
    if (runner.get("healthcheck", {}).get("test") != RUNNER_HEALTH
            or runner.get("links")
            or set(runner.get("security_opt", [])) != {"no-new-privileges:true"}
            or env.get("ARTEX_WORKSPACE_ROOT") != "/app/data/tasks"
            or env.get("ARTEX_AUDIT_ROOT") != "/app/data/egress-audit"):
        refuse("Unexpected runner command, storage or identity")
    build = runner.get("build")
    if build is not None:
        if (runner.get("image") != "artex-runner:local" or build.get("context") != str(base)
                or build.get("dockerfile") != "Dockerfile.runner"
                or set(build) - {"context", "dockerfile"}):
            refuse("Unexpected runner build source")
    elif runner.get("image") != ("ghcr.io/baarai/artex-runner:0.7.1@sha256:"
                                 "2f5739db0e483ecbe79a38ab430e47a271619a76766f26e943ccbe1f8527a3dc"):
        refuse("Unreviewed runner image")
    if (env.get("DOCKER_SOCK") != SOCKET or not runner.get("read_only")
            or set(runner.get("cap_add", [])) != {"CHOWN"}
            or set(runner.get("cap_drop", [])) != {"ALL"}
            or runner.get("ports") or runner.get("network_mode")
            or set(runner.get("networks", {})) != {"runner-net"}
            or not model["networks"]["runner-net"].get("internal")):
        refuse("Runner isolation changed")
    for name in ROOTS:
        service = model["services"][name]
        if ("no-new-privileges:true" not in service.get("security_opt", [])
                or service.get("pid") or service.get("devices")
                or service.get("userns_mode") or service.get("use_api_socket")):
            refuse(f"Unexpected privilege settings on {name}")
    extras = {s.strip() for s in (env.get("ARTEX_WORKER_EXTRA_BIND_ROOTS") or "").split(",")}
    extras.discard("")
    required = {"/app/" + path for path in ROOTS["artex-runner"]}
    found = False
    private = set()
    for name, service in model["services"].items():
        if service.get("privileged") or service.get("volumes_from") or service.get("use_api_socket"):
            refuse(f"Unexpected privileges or inherited volumes on {name}")
        if name not in {"artex", "artex-runner", "artex-worker", "artex-egress-proxy",
                        "postgres", "ghidra", "egress-guard"}:
            refuse("Unexpected Compose service")
        if (service.get("devices") or service.get("pid") or service.get("ipc") == "host"
                or service.get("userns_mode") or service.get("uts") == "host"):
            refuse(f"Unexpected host access on {name}")
        if (service.get("post_start") or service.get("pre_stop") or service.get("configs")
                or service.get("secrets") or service.get("device_cgroup_rules")
                or (service.get("tmpfs") and name != "ghidra")):
            refuse(f"Unexpected lifecycle hooks, devices or storage on {name}")
        if name in ("artex-runner", "egress-guard"):
            if (service.get("entrypoint") is not None or service.get("command") is not None
                    or service.get("user") or service.get("group_add") or service.get("runtime")):
                refuse(f"Unexpected command or identity on {name}")
        if name == "egress-guard":
            check_firewall(model, service["environment"])
            check_directory(base, "egress-guard")
            if (service.get("build") != {"context": str(base / "egress-guard"), "dockerfile": "Dockerfile"}
                    or service.get("healthcheck") or service.get("security_opt")):
                refuse("Unexpected firewall build or execution settings")
            if (service.get("network_mode") != "host"
                    or set(service.get("cap_add", [])) != {"NET_ADMIN", "NET_RAW"}
                    or service.get("image") != "artex-egress-guard:local"):
                refuse("Unexpected firewall privileges or image")
        elif service.get("network_mode") or (name != "artex-runner" and service.get("cap_add")):
            refuse(f"Unexpected network mode or capabilities on {name}")
        if any("unconfined" in option for option in service.get("security_opt", [])):
            refuse(f"Unconfined service {name}")
        if problem := POLICY["vm_approval_problem"](name, service):
            refuse(f"{problem} on {name}")
        for mount in service.get("volumes", []):
            source = mount.get("source")
            target = mount["target"]
            kind = mount["type"]
            if mount.get("bind", {}).get("propagation", "rprivate") not in ("private", "rprivate"):
                refuse("Shared mount propagation is not allowed")
            if target == POLICY["VM_APPROVAL_TARGET"]:
                continue
            if target == SOCKET:
                if (name != "artex-runner" or kind != "bind" or source != socket
                        or not mount.get("read_only") or found
                        or mount.get("bind", {}).get("create_host_path")
                        or mount.get("bind", {}).get("selinux")):
                    refuse("Unexpected engine socket mapping")
                found = True
                continue
            if kind == "volume":
                if not source or VOLUMES.get(name, {}).get(target) != source:
                    refuse(f"Unexpected volume mapping on {name}")
                volume = model["volumes"][source]
                if volume.get("name") != model["name"] + "_" + source:
                    refuse("Unexpected volume name")
                if volume.get("external") or volume.get("driver_opts") or volume.get("driver", "local") != "local":
                    refuse("Custom volume drivers and host-backed volume options require review")
                if name == "postgres":
                    # Compose may render a plain writable mount with an empty volume object.
                    if (source not in required_postgres or mount.get("read_only", False) is not False
                            or mount.get("volume", {}) != {}
                            or set(mount) - {"type", "source", "target", "read_only", "volume"}):
                        refuse("Expected unique writable PostgreSQL volumes without mount options")
                    required_postgres.remove(source)
                continue
            if kind != "bind" or not source:
                refuse(f"Unknown storage on {name}")
            if Path(source).resolve() == Path(socket).resolve():
                refuse("Engine socket exposed outside its designated mount")
            if name == "egress-guard" and target in ("/etc/egress-guard", "/var/log/egress"):
                lists = target == "/etc/egress-guard"
                relative = "egress-guard/lists" if lists else "egress-guard/logs"
                if source != str(base / relative) or (lists and not mount.get("read_only")):
                    refuse("Unexpected firewall storage")
                check_directory(base, relative)
                continue
            if mount.get("read_only"):
                # Read-only directory mounts may still expose Unix sockets.
                if name == "artex-runner" and target == source and source in extras:
                    path = Path(source)
                    if (not path.is_dir() or path.resolve() != path or path == Path("/")
                            or path in Path(socket).resolve().parents or path in Path(socket).parents):
                        refuse("Unsafe extra storage root")
                    keys = base / "keys"
                    if path == keys or keys in path.parents or path in keys.parents:
                        refuse("Extra storage overlaps private keys")
                    check_directory(path, "")
                    extras.remove(source)
                    continue
            allowed = ROOTS.get(name, set())
            relative = next((p for p in allowed if target == "/app/" + p), None)
            if not relative or source != str(base / relative):
                refuse(f"Unexpected bind mount on {name} at {target}")
            if name == "artex-runner":
                if mount.get("read_only") or target not in required:
                    refuse("Expected writable task and audit storage")
                required.remove(target)
            check_directory(base, relative)
            if relative in ("data", "keys"):
                private.add(base / relative)
    if required_postgres:
        refuse("Missing PostgreSQL storage")
    if required:
        refuse("Missing runner storage")
    if extras:
        refuse("Extra storage must have a matching read-only directory mount")
    if not found:
        refuse("Missing runner socket")
    for key, path in (("ARTEX_HOST_WORKSPACE_ROOT", "data/tasks"),
                      ("ARTEX_HOST_AUDIT_ROOT", "data/egress-audit"),
                      ("ARTEX_HOST_KEYS_ROOT", "keys")):
        if key == "ARTEX_HOST_KEYS_ROOT" and not env.get(key):
            continue
        if not env.get(key) or Path(env[key]) not in (Path(path), base / path):
            refuse(f"{key} points outside the expected location")

    # Avoid Docker's default world-traversable directory mode on first install.
    # Leave existing storage and permissions intact.
    for path in sorted(private):
        if not path.exists():
            path.mkdir(mode=0o700)


if __name__ == "__main__":
    try:
        check(json.load(sys.stdin), sys.argv[1], Path.cwd())
    except (KeyError, ValueError, OSError, TypeError, RuntimeError, AttributeError):
        refuse("Cannot validate Compose configuration or host paths")
