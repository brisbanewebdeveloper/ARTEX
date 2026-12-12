"""Strict release policy for resolved Compose JSON. Never emit configuration values."""
import math
import re

BASE = "docker-compose.yml"
STANDALONE = (BASE, "docker-compose.ghcr.yml", "docker-compose.bench.yml")
OVERLAYS = tuple(f"docker-compose.{name}.yml" for name in
                 ("desktop", "egress", "ghidra", "sandbox", "selinux"))
FILES = STANDALONE + OVERLAYS
SERVICES = {"artex", "artex-runner", "artex-worker", "artex-egress-proxy", "postgres",
            "egress-guard", "ghidra", "artex-bench"}
RULES = {
    "CP-001": "Host, inherited, anonymous or unmanaged storage",
    "CP-002": "Container engine access or socket mapping",
    "CP-003": "Host or shared namespaces or unapproved network driver",
    "CP-004": "Privileged service, device, hook or build entitlement",
    "CP-005": "Explicit non-root numeric UID and GID required",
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
                or any(m["type"] != "volume" or not m.get("source")
                       or not managed(model, m["source"]) for m in mounts)):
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
        user = service.get("user", "")
        if (not re.fullmatch(r"[1-9][0-9]{0,9}:[1-9][0-9]{0,9}", user)
                or any(int(n) > 2147483647 for n in user.split(":"))):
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
