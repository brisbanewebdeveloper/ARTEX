"""Release policy and shared checks for resolved Compose JSON. Never emit values."""
import math
import posixpath
import re
from typing import Optional, Tuple

BASE = "docker-compose.yml"
STANDALONE = (BASE, "docker-compose.ghcr.yml", "docker-compose.bench.yml")
OVERLAYS = tuple(f"docker-compose.{name}.yml" for name in
                 ("desktop", "egress", "ghidra", "sandbox", "selinux"))
FILES = STANDALONE + OVERLAYS
SERVICES = {"artex", "artex-runner", "artex-worker", "artex-egress-proxy", "postgres",
            "egress-guard", "ghidra", "artex-bench"}
VM_APPROVAL_SERVICES = {"artex", "artex-runner", "postgres", "ghidra", "egress-guard"}
VM_APPROVAL_SOURCE = "/etc/artex/isolated-vm"
VM_APPROVAL_TARGET = "/run/artex-isolated-vm"
DEFAULT_EXECUTOR_IDENTITY = (10001, 10001)  # server/execpriv.go
RUNTIME_WORKER_IDENTITY = (10001, 10001)  # sandbox/types.go
RULES = {
    "CP-001": "Host, inherited, anonymous or unmanaged storage",
    "CP-002": "Container engine access or socket mapping",
    "CP-003": "Host or shared namespaces or unapproved network driver",
    "CP-004": "Privileged service, device, hook or build entitlement",
    "CP-005": "Non-root numeric identity or panel isolation settings failed review",
    "CP-006": "Drop ALL capabilities and enable no-new-privileges",
    "CP-007": "Read-only root filesystem required",
    "CP-008": "Positive CPU, memory and process limits required",
    "CP-009": "Unreviewed Compose file or service",
}


def positive(value):
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return False
    try:
        return math.isfinite(float(value)) and float(value) > 0
    except (ValueError, OverflowError):
        return False


def managed(model, name):
    volume = model.get("volumes", {}).get(name)
    return (isinstance(volume, dict) and volume.get("name") == model["name"] + "_" + name
            and not volume.get("external") and not volume.get("driver_opts")
            and volume.get("driver", "local") == "local")


def _overlaps(path: object, expected: str) -> bool:
    if not isinstance(path, str) or not path.startswith("/"):
        return False
    # Container paths are POSIX even when the offline review runs on another OS.
    path = posixpath.normpath("/" + path.lstrip("/"))
    return (path == expected or path.startswith(expected + "/")
            or expected.startswith(path.rstrip("/") + "/"))


def vm_approval_problem(name: str, service: dict) -> Optional[str]:
    """Validate the marker declaration without opening the administrator's file."""
    required = name in VM_APPROVAL_SERVICES
    found = False
    for mount in service.get("volumes", []):
        target = mount.get("target")
        source = mount.get("source")
        if target == VM_APPROVAL_TARGET:
            bind = mount.get("bind")
            # A renderer that drops explicit false cannot certify this bind.
            if (not required or found or set(mount) != {"type", "source", "target", "read_only", "bind"}
                    or mount.get("type") != "bind" or source != VM_APPROVAL_SOURCE
                    or mount.get("read_only") is not True or not isinstance(bind, dict)
                    or set(bind) != {"create_host_path"} or bind["create_host_path"] is not False):
                return "Invalid VM approval mount"
            found = True
        elif (_overlaps(target, VM_APPROVAL_TARGET) or
              (mount.get("type") == "bind" and _overlaps(source, VM_APPROVAL_SOURCE))):
            return "Storage overlaps the VM approval mount"
    tmpfs = service.get("tmpfs", [])
    if not isinstance(tmpfs, list) or any(
        not isinstance(entry, str) or _overlaps(entry.partition(":")[0], VM_APPROVAL_TARGET)
        for entry in tmpfs
    ):
        return "Invalid tmpfs storage at the VM approval mount"
    if required and not found:
        return "Missing VM approval mount"
    return None


def _user_ids(user: object) -> Optional[Tuple[int, int]]:
    if not isinstance(user, str) or not re.fullmatch(r"[1-9][0-9]{0,9}:[1-9][0-9]{0,9}", user):
        return None
    uid, gid = map(int, user.split(":"))
    if max(uid, gid) > 2147483647:
        return None
    return uid, gid


def panel_startup_valid(service: dict) -> bool:
    """Require sandboxing and inherit the image command and entrypoint."""
    env = service.get("environment", {})
    return (env.get("ARTEX_SANDBOX") == "required" and "ARTEX_ALLOW_UNISOLATED" not in env
            and all(service.get(key) is None for key in ("command", "entrypoint")))


def _panel_identity_settings_valid(service: dict, identity: Tuple[int, int], worker: dict) -> bool:
    if not panel_startup_valid(service):
        return False
    uid, gid = identity
    # The runner's worker identity applies even when Compose only declares an image build profile.
    other_identities = (DEFAULT_EXECUTOR_IDENTITY, RUNTIME_WORKER_IDENTITY, _user_ids(worker.get("user")))
    return all(uid != other[0] and gid != other[1] for other in other_identities if other is not None)


def violations(model):
    """Only accept normalized 'compose config --format json' models."""
    services = model["services"]
    if not isinstance(services, dict) or not services:
        raise ValueError("No Compose services")
    if any(not managed(model, name) for name in model.get("volumes", {})):
        yield "CP-001", "volumes"
    for network in model.get("networks", {}).values():
        if (network.get("external") or network.get("driver", "bridge") != "bridge"
                or network.get("driver_opts") or network.get("name") == "host"):
            yield "CP-003", "networks"
    for name, service in services.items():
        if name not in SERVICES:
            yield "CP-009", "unknown"
            name = "unknown"
        mounts = service.get("volumes", [])
        if (any(service.get(k) for k in ("volumes_from", "configs", "secrets", "tmpfs"))
                or vm_approval_problem(name, service)
                or any(m["type"] != "volume" or not m.get("source")
                       or not managed(model, m["source"]) for m in mounts
                       if m.get("target") != VM_APPROVAL_TARGET)):
            yield "CP-001", name
        env = service.get("environment", {})
        if (service.get("use_api_socket") or any(key in env for key in
                ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_SOCK", "ARTEX_DOCKER_SOCK", "CONTAINER_HOST"))
                or any(str(m.get(key, "")).rstrip("/").endswith(".sock")
                       for m in mounts for key in ("source", "target"))):
            yield "CP-002", name
        if (service.get("network_mode", "none") != "none"
                or any(service.get(k) for k in ("pid", "userns_mode", "uts"))
                or service.get("ipc", "private") != "private"
                or service.get("cgroup", "private") != "private"):
            yield "CP-003", name
        build = service.get("build", {})
        resources = service.get("deploy", {}).get("resources", {})
        if (any(service.get(k) for k in ("privileged", "devices", "device_cgroup_rules",
                                        "gpus", "post_start", "pre_stop", "runtime", "group_add",
                                        "sysctls", "provider"))
                or resources.get("reservations", {}).get("devices")
                or build.get("network") == "host" or build.get("entitlements")
                or build.get("privileged") or build.get("ssh") or build.get("secrets")):
            yield "CP-004", name
        identity = _user_ids(service.get("user"))
        if (identity is None or (name == "artex" and not _panel_identity_settings_valid(
                service, identity, services.get("artex-worker", {})))):
            yield "CP-005", name
        if (set(service.get("cap_drop", [])) != {"ALL"} or service.get("cap_add")
                or set(service.get("security_opt", [])) != {"no-new-privileges:true"}):
            yield "CP-006", name
        if service.get("read_only") is not True:
            yield "CP-007", name
        limits = resources.get("limits", {})
        for field, key in (("cpus", "cpus"), ("mem_limit", "memory"), ("pids_limit", "pids")):
            values = [obj[k] for obj, k in ((service, field), (limits, key)) if k in obj]
            if not values or not all(positive(v) for v in values):
                yield "CP-008", name
                break
