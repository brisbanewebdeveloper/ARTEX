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
    "CP-010": "Deployment quarantine changed or executable content restored",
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


# A general policy pass alone must never authorize an executable replacement.
IMAGES = ("Dockerfile", "Dockerfile.worker", "Dockerfile.runner", "Dockerfile.mcp-rea",
          "Dockerfile.egress-proxy", "egress-guard/Dockerfile")
CONTEXTS = (".dockerignore", "egress-guard/.dockerignore")
EMPTY_IMAGE = """# QUARANTINE. Intentionally empty image. No base download, build steps or payload.
FROM scratch
LABEL org.opencontainers.image.description="ARTEX execution disabled pending security review"
USER 65534:65534
ENTRYPOINT ["/ARTEX-EXECUTION-DISABLED"]
"""
EMPTY_CONTEXT = "# Quarantine excludes the entire build context, including secrets.\n**\n"


def inventory(file):
    if file == "docker-compose.bench.yml":
        return {"artex-bench"}
    names = {"artex", "postgres", "artex-runner", "artex-worker", "artex-egress-proxy"}
    if file == "docker-compose.ghidra.yml":
        names.add("ghidra")
    if file == "docker-compose.egress.yml":
        names.add("egress-guard")
    return names


def inert(service):
    return service == {
        "profiles": ["quarantine"], "cap_drop": ["ALL"], "cpus": 0.1, "command": None,
        "entrypoint": ["/ARTEX-EXECUTION-DISABLED"], "image": "quarantine.invalid/artex/disabled:hold",
        "mem_limit": "33554432", "network_mode": "none", "pids_limit": 1, "pull_policy": "never",
        "read_only": True, "restart": "no", "scale": 0, "security_opt": ["no-new-privileges:true"],
        "user": "65534:65534",
    }


def quarantine_violations(model, file):
    if (set(model["services"]) != inventory(file)
            or set(model) - {"name", "services", "x-quarantine"}):
        yield "CP-010", "inventory"
    for name, service in model["services"].items():
        if not inert(service):
            yield "CP-010", name if name in SERVICES else "unknown"


def changed_build_inputs(paths):
    # Per-recipe ignore files take precedence over the context-wide .dockerignore.
    expected = {**dict.fromkeys(IMAGES, EMPTY_IMAGE), **dict.fromkeys(CONTEXTS, EMPTY_CONTEXT)}
    for path in paths:
        file = path.relative_to("candidate").as_posix()
        if file in expected:
            if path.read_bytes() != expected.pop(file).encode():
                yield file
        elif re.search(r"(^|[.])(dockerfile|containerfile)([.]|$)|[.]dockerignore$", path.name, re.I):
            yield "unreviewed-build-input"
    yield from expected
