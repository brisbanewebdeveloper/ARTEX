"""Render synthetic models for the Python and Go tests in a trusted checkout."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from typing import Union

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = runpy.run_path(str(ROOT / "scripts/scanner_support.py"))
PLUGIN = Path("/usr/libexec/docker/cli-plugins/docker-compose")


def render(base: Path, *files: Union[str, Path], socket: str = "/run/fixture.sock") -> bytes:
    """Check the selected renderer in the same empty home used for config."""
    command = [str(PLUGIN.resolve())] if PLUGIN.is_file() else ["docker", "compose"]
    env = dict(PATH=os.environ["PATH"], HOME=str(base), DOCKER_CONFIG=str(base),
               DOCKER_HOST="unix:///nonexistent", POSTGRES_PASSWORD="test",
               ARTEX_RUNNER_TOKEN="test", ARTEX_DOCKER_SOCK=socket,
               ARTEX_SANDBOX="off", ARTEX_ALLOW_UNISOLATED="1")
    try:
        version = subprocess.run([*command, *SUPPORT["COMPOSE_PROBE"][1:]], cwd=base, env=env,
                                 stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        raise SUPPORT["SetupError"](SUPPORT["COMPOSE_REQUIREMENT"]) from None
    SUPPORT["require_compose_version"](version, isolated=False)
    command.extend(["--project-directory", str(base), "--profile", "*", "--env-file", os.devnull])
    for file in files:
        command.extend(["-f", str(ROOT / file)])
    command.extend(["config", "--format", "json", "--no-env-resolution"])
    return subprocess.check_output(command, cwd=base, env=env, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, timeout=20)


if __name__ == "__main__":
    # Accept only standalone models or one reviewed overlay with the local base.
    policy = runpy.run_path(str(ROOT / "scripts/compose_policy.py"))
    files = tuple(sys.argv[1:])
    reviewed = {(name,) for name in policy["STANDALONE"]}
    reviewed.update((policy["BASE"], name) for name in policy["OVERLAYS"])
    if files not in reviewed:
        sys.exit("Expected a reviewed Compose model.")
    try:
        with tempfile.TemporaryDirectory() as folder:
            sys.stdout.buffer.write(render(Path(folder).resolve(), *files,
                                           socket="/run/user/1000/podman/podman.sock"))
    except SUPPORT["SetupError"] as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError):
        sys.exit("Could not render the Compose test model.")
