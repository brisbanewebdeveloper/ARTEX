"""Inspect resolved Compose JSON without opening any host storage.

The CLI is a deployment gate. Even an intact review model cannot authorize a
build or launch. Only constant diagnostics may leave this process.
"""
import json
from pathlib import Path
import runpy
import sys
from typing import NoReturn


# The installer uses Python isolated mode, which excludes sibling imports.
POLICY = runpy.run_path(str(Path(__file__).resolve().with_name("compose_policy.py")))
MAIN = {"postgres", "artex", "artex-runner", "artex-worker", "artex-egress-proxy"}
POSTGRES_STORAGE = {"/var/lib/postgresql/data": "pgdata", "/run/postgresql": "pgrun"}
IDENTITIES = {
    "postgres": "70:70", "artex": "10002:10002", "artex-runner": "10003:10003",
    "artex-worker": "10001:10001", "artex-egress-proxy": "10001:10001",
    "artex-bench": "10004:10004", "egress-guard": "10005:10005", "ghidra": "10001:10001",
}
PUBLISHED = {
    "artex": "ghcr.io/baarai/artex:0.7.1@sha256:4ff590c3234af26bfcfe0854456c5a99f19d66b81ba3c8853b3282a41f69c436",
    "artex-runner": "ghcr.io/baarai/artex-runner:0.7.1@sha256:2f5739db0e483ecbe79a38ab430e47a271619a76766f26e943ccbe1f8527a3dc",
    "artex-worker": "ghcr.io/baarai/artex-worker:0.7.1@sha256:bceb73b46e20b1b9ba3b379b5228beb4f9be76a203e8a56eb2b55f71fb6481c3",
    "artex-egress-proxy": "ghcr.io/baarai/artex-egress-proxy:0.7.1@sha256:f8b9e12604f5842974c0bd03139abe4513c8f26b2353be64ab94679dc1af881f",
    "postgres": "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
    "ghidra": "biniamfd/ghidra-headless-rest:1.2.1@sha256:971591a3a8448d8ed969079b452306e806f36079c3ddd298f4a618d6e2f1442d",
}
LOCAL = {
    "artex": ("artex:local", "Dockerfile"),
    "artex-runner": ("artex-runner:local", "Dockerfile.runner"),
    "artex-worker": ("artex-worker:local", "Dockerfile.worker"),
    "artex-egress-proxy": ("artex-egress-proxy:local", "Dockerfile.egress-proxy"),
    "egress-guard": ("artex-egress-guard:local", "Dockerfile"),
    "artex-bench": ("artex-bench:latest", "Dockerfile.bench"),
}


def refuse(message: str) -> NoReturn:
    raise SystemExit("Host storage check failed. " + message)


def check_image(name: str, service: dict, base: Path, published: bool) -> None:
    """Check the local build inputs or exact published image, never a mixture."""
    build = service.get("build")
    if name not in LOCAL or (published and name in MAIN):
        if build is not None or service.get("image") != PUBLISHED[name]:
            refuse("Unreviewed published image")
        return
    image, dockerfile = LOCAL[name]
    context = base / "egress-guard" if name == "egress-guard" else base
    if (not isinstance(build, dict) or service.get("image") != image
            or build.get("context") != str(context) or build.get("dockerfile", "Dockerfile") != dockerfile
            or set(build) - {"context", "dockerfile", "args"}):
        refuse("Unexpected build source")
    args = build.get("args", {})
    allowed = {"ARTEX_VERSION", "ARTEX_REVISION"} if name == "artex" else set()
    if (not isinstance(args, dict) or set(args) - allowed
            or any(not isinstance(value, str) for value in args.values())):
        refuse("Unexpected build arguments")


def check_postgres(model: dict) -> None:
    """Only PostgreSQL may have writable storage, at two exact destinations."""
    service = model["services"]["postgres"]
    if service.get("read_only") is not True:
        refuse("Expected a read-only PostgreSQL root filesystem")
    if (set(model.get("volumes", {})) != set(POSTGRES_STORAGE.values())
            or not all(POLICY["managed"](model, key) for key in POSTGRES_STORAGE.values())):
        refuse("Unexpected PostgreSQL volume or alias")
    required = POSTGRES_STORAGE.copy()
    for mount in service["volumes"]:
        if mount["target"] == POLICY["VM_APPROVAL_TARGET"]:
            continue
        if (mount.get("type") != "volume" or not mount.get("source")
                or mount["source"] != required.pop(mount["target"], None)
                or mount.get("read_only", False) is not False or mount.get("volume", {}) != {}
                or set(mount) - {"type", "source", "target", "read_only", "volume"}):
            refuse("Expected unique writable PostgreSQL volumes without mount options")
    if required:
        refuse("Missing PostgreSQL storage")


def check(model: dict, base: Path) -> None:
    """Validate the held inventory. This does not grant deployment approval."""
    services = model["services"]
    names = set(services)
    if names not in (MAIN, MAIN | {"ghidra"}, MAIN | {"egress-guard"}, {"artex-bench"}):
        refuse("Unexpected Compose inventory")
    if names == {"artex-bench"}:
        if model.get("volumes") or model.get("networks"):
            refuse("Unexpected benchmark resources")
    else:
        check_postgres(model)
        if not POLICY["panel_startup_valid"](services["artex"]):
            refuse("Unexpected panel startup settings")
    published = "artex" in services and services["artex"].get("build") is None
    for name, service in services.items():
        if (type(service.get("scale")) is not int or service["scale"] != 0
                or service.get("deploy") or service.get("ports") or service.get("extra_hosts")
                or service.get("links") or service.get("external_links") or service.get("env_file")
                or service.get("pre_start") or service.get("command") is not None
                or service.get("entrypoint") is not None):
            refuse("Unexpected launch settings")
        if service.get("user") != IDENTITIES[name] or service.get("group_add") or service.get("runtime"):
            refuse("Unexpected identity override")
        check_image(name, service, base, published)
        if name == "postgres":
            if (service.get("network_mode") or set(service.get("networks", {})) != {"default"}
                    or set(model["networks"]) != {"default"}):
                refuse("Unexpected PostgreSQL network")
            continue
        if (service.get("network_mode") != "none" or service.get("networks") or service.get("dns")
                or service.get("healthcheck") or service.get("pull_policy") != "never"
                or service.get("restart") != "no"):
            refuse("Expected a disconnected, held service")
        expected_env = {"ARTEX_SANDBOX": "required"} if name == "artex" else {}
        if service.get("environment", {}) != expected_env:
            refuse("Unexpected application environment")
        if any(m["target"] != POLICY["VM_APPROVAL_TARGET"] for m in service.get("volumes", [])):
            refuse("Unexpected application storage")

    # The release policy also checks the marker's exact source and mount
    # options, including the explicit false that some renderers discard.
    if next(POLICY["violations"](model), None) is not None:
        refuse("Compose release policy violation")


if __name__ == "__main__":
    try:
        check(json.load(sys.stdin), Path.cwd())
    except (KeyError, ValueError, OSError, TypeError, RuntimeError, AttributeError):
        refuse("Cannot validate Compose configuration")
    raise SystemExit("Deployment blocked pending security review. See docs/merge-review.md.")
