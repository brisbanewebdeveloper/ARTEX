"""Trusted scanner dependencies, cache preparation and macOS isolation."""
from datetime import datetime
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

ECOSYSTEMS = ("Go", "npm", "PyPI")
TOOLS = ("gitleaks", "shellcheck", "trivy", "osv-scanner", "docker-compose")
COMPOSE_VERSION = "5.8.0"
COMPOSE_REQUIREMENT = f"Docker Compose {COMPOSE_VERSION} is required for static verification."
COMPOSE_PROBE = ("docker-compose", "version", "--short")
HOMEBREW_PREFIXES = (Path("/opt/homebrew"), Path("/usr/local"))
WEEK = 7 * 86400


class SetupError(ValueError):
    """Fixed diagnostic suitable for showing on the terminal."""


def require_compose_version(result: subprocess.CompletedProcess, *, isolated: bool) -> None:
    """Accept only the short version and an optional single line ending."""
    expected = COMPOSE_VERSION.encode("ascii")
    if result.returncode and isolated:
        raise SetupError(f"{COMPOSE_REQUIREMENT} {scanner_error('docker-compose', result)}")
    if result.returncode or result.stdout not in (expected, expected + b"\n", expected + b"\r\n"):
        raise SetupError(COMPOSE_REQUIREMENT)


def executable(tool):
    if tool not in TOOLS:
        raise SetupError("Unrecognised scanner")
    if tool == "docker-compose":
        for name in ("/usr/libexec/docker/cli-plugins/docker-compose",
                     "/usr/local/lib/docker/cli-plugins/docker-compose",
                     "/Applications/Docker.app/Contents/Resources/cli-plugins/docker-compose",
                     "/opt/homebrew/lib/docker/cli-plugins/docker-compose"):
            if os.access(name, os.X_OK) and Path(name).is_file():
                return name
    return shutil.which(tool)


def dependencies():
    if sys.platform not in ("linux", "darwin"):
        raise SetupError("Scanner isolation requires Linux or macOS.")
    if os.geteuid() == 0:
        raise SetupError("Run scanner checks as an unprivileged user.")
    sandbox = "/usr/bin/sandbox-exec" if sys.platform == "darwin" else "/usr/bin/bwrap"
    missing = [tool for tool in TOOLS if not executable(tool)]
    if not os.access(sandbox, os.X_OK):
        missing.append(sandbox)
    if missing:
        hint = ("Check Homebrew PATH. If sandbox-exec is unavailable use Linux."
                if sys.platform == "darwin" else "Install Bubblewrap and trusted static scanners.")
        raise SetupError(f"Missing scanner requirements: {', '.join(missing)}. {hint} {COMPOSE_REQUIREMENT}")


def roots():
    home = Path.home()
    native = home / "Library/Caches" if sys.platform == "darwin" else home / ".cache"
    primary = Path(os.environ.get("XDG_CACHE_HOME") or native)
    return list(dict.fromkeys([primary, native, home / ".cache"] if sys.platform == "darwin" else [primary]))


def locations(name):
    bases = roots()
    if name == "trivy":
        explicit = os.environ.get("TRIVY_CACHE_DIR")
        dirs = [Path(explicit)] if explicit else [base / "trivy" for base in bases]
        return [dirs[0] / "artex-review/policy", *(base / "policy" for base in dirs)]
    suffix = Path("osv-scalibr") / name / "all.zip"
    return [bases[0] / "artex-review" / suffix, *(base / suffix for base in bases)]


def validate(name, path, downloaded=False):
    if name == "trivy":
        stamp = json.loads((path / "metadata.json").read_bytes())["DownloadedAt"]
        if not isinstance(stamp, str):
            raise ValueError("invalid timestamp")
        # Go emits nanoseconds. Python before 3.11 accepts microseconds.
        stamp = re.sub(r"\.([0-9]{1,9})(?=Z|[+-])", lambda m: "." + m[1][:6].ljust(6, "0"), stamp)
        date = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if not date.tzinfo or not any(p.is_file() for p in (path / "content").rglob("*.rego")):
            raise ValueError("missing checks")
        modified = date.timestamp()
    else:
        modified = path.stat().st_mtime
        with zipfile.ZipFile(path) as archive:
            if not archive.filelist or (downloaded and
                    (not any(f.filename.endswith(".json") for f in archive.filelist) or archive.testzip())):
                raise ValueError("invalid archive")
    if not 0 <= time.time() - modified <= WEEK:
        raise ValueError("expired or future timestamp")


def database(name):
    for path in locations(name):
        try:
            validate(name, path)
            return path.resolve()
        except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
            continue
    raise SetupError(f"{name} cache missing, expired or invalid. Run ./merge.sh --check-scanners.")


def refresh(name):
    # Only replace the managed copy. Never overwrite the operator's native cache.
    target = locations(name)[0]
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as folder:
        stage = Path(folder).resolve()
        if name == "trivy":
            (stage / "empty").mkdir()
            env = {"HOME": str(stage), "PATH": "/usr/bin:/bin"}
            for key in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"):
                if key in os.environ:
                    env[key] = os.environ[key]
            subprocess.run([str(Path(executable("trivy")).resolve()), "config", "--disable-telemetry",
                            "--cache-dir", str(stage), "empty"], cwd=stage, env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=300)
            source = stage / "policy"
        else:
            source = stage / "all.zip"
            url = f"https://storage.googleapis.com/osv-vulnerabilities/{name}/all.zip"
            with urllib.request.urlopen(url, timeout=90) as response, source.open("xb") as stream:
                if response.geturl() != url or response.status != 200:
                    raise ValueError("unexpected OSV response")
                while chunk := response.read(1024 * 1024):
                    if stream.tell() + len(chunk) > 1024**3:
                        raise ValueError("oversize database")
                    stream.write(chunk)
        validate(name, source, downloaded=True)
        if name == "trivy" and target.exists():
            old = stage / "previous"
            target.rename(old)
            try:
                source.rename(target)
            except OSError:
                old.rename(target)
                raise
        else:
            source.replace(target)


def recover_cache(name: str, record) -> None:
    """Retry signed-off database sources only for transient read failures."""
    for attempt in range(3):
        try:
            refresh(name)
            database(name)
            return
        except (TimeoutError, ConnectionResetError, http.client.IncompleteRead,
                urllib.error.URLError) as error:
            cause = getattr(error, "reason", error)
            if (not isinstance(cause, (TimeoutError, ConnectionResetError, http.client.IncompleteRead))
                    or attempt == 2):
                raise
            delay = 2 ** attempt
            if time.monotonic() + delay + 1 >= float(os.environ.get("MERGE_DEADLINE", "inf")):
                raise
            record("recovery-attempt", operation="cache-refresh", database=name,
                   cause=type(cause).__name__, delay=delay, attempt=attempt + 1)
            time.sleep(delay)


def prepare(record, online):
    dependencies()
    if any(not path.is_absolute() for key in (*ECOSYSTEMS, "trivy") for path in locations(key)):
        raise SetupError("Set absolute cache paths for XDG_CACHE_HOME and TRIVY_CACHE_DIR.")
    for name in (*ECOSYSTEMS, "trivy"):
        record("checking-cache", database=name)
        try:
            database(name)
        except SetupError:
            if not online or os.environ.get("MERGE_OFFLINE_CACHE") == "1":
                raise
            print(f"Refreshing missing, invalid or stale {name} cache.", file=sys.stderr)
            record("preflight", value="refresh-" + name)
            try:
                recover_cache(name, record)
            except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile,
                    subprocess.SubprocessError, http.client.HTTPException) as exc:
                service = "Trivy checks registry" if name == "trivy" else "storage.googleapis.com"
                raise SetupError(f"{name} refresh failed ({type(exc).__name__}). Check {service}, cache permissions and disk space.") from None


# Paths are sandbox parameters, never interpolated into profile source.
# Each scanner sees a private working area and only its own inputs.
# macOS 27 libignition opens the root directory during process startup.
# Match only the directory itself. A subpath rule would expose host files.
MAC_PROFILE = """
(version 1)
(deny default)
(deny network*)
(allow process-exec (literal (param "TOOL")))
(allow sysctl-read)
(allow file-read-data (literal "/"))
(allow file-read-metadata (literal "/") (literal (param "WORK")))
(allow file-read* file-map-executable
    (literal (param "TOOL"))
    (subpath "/usr/lib") (subpath "/System/Library")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/usr/lib")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"))
(allow file-read* (literal "/dev/null") (literal "/dev/urandom")
    (literal "/dev/random") (literal "/dev/zero")
    (subpath (param "INPUT")))
(deny file-read* (subpath (param "GIT")))
(allow file-read* file-write* (subpath (param "TEMP")))
(allow file-write-data (literal "/dev/null"))
"""


def _shellcheck_gmp(binary: Path) -> dict[str, str]:
    """Pin Homebrew ShellCheck's GMP dependency without following arbitrary links."""
    # The launcher supplies the resolved executable, so the prefix and Cellar
    # are already canonical. Only opt/gmp itself should be a symlink.
    prefix = next((p for p in HOMEBREW_PREFIXES if binary.is_relative_to(p)), None)
    if prefix is None or not re.fullmatch(r"Cellar/shellcheck/[^/]+/bin/shellcheck",
                                          str(binary.relative_to(prefix))):
        return {}
    link = prefix / "opt/gmp"
    try:
        if not stat.S_ISDIR(link.parent.lstat().st_mode):
            return {}
        target = link.readlink()
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*(?:_[0-9]+)?", target.name):
            return {}
        keg = prefix / "Cellar/gmp" / target.name
        if target not in (Path("../Cellar/gmp") / target.name, keg):
            return {}
        for directory in (keg.parent, keg, keg / "lib"):
            if not stat.S_ISDIR(directory.lstat().st_mode):
                return {}
        library = keg / "lib/libgmp.10.dylib"
        if not stat.S_ISREG(library.lstat().st_mode):
            return {}
    except OSError:
        return {}
    return {"GMP_LINK": str(link), "GMP_LIB": str(library)}


def mac_scanner(command, binary):
    tool = command[0]
    candidate = Path("candidate").resolve(strict=True)
    args = list(command[1:])
    with tempfile.TemporaryDirectory(prefix="artex-scan-") as folder:
        work = Path(folder).resolve()
        temp = work / "tmp"
        temp.mkdir()
        home = work / "home"
        home.mkdir()
        cache = home / "Library/Caches"
        cache.mkdir(parents=True)
        env = {"HOME": str(home), "TMPDIR": str(temp), "XDG_CACHE_HOME": str(cache),
               "TRIVY_CACHE_DIR": str(cache / "trivy"), "PATH": "/usr/bin:/bin"}
        params = {"WORK": str(Path.cwd()), "TOOL": str(binary), "INPUT": str(candidate), "GIT": str(candidate / ".git"),
                  "TEMP": str(temp), "HOME": str(home)}
        if tool in ("docker-compose", "osv-scanner"):
            # Go checks PWD against the current directory before walking its parents.
            env["PWD"] = params["WORK"]
        profile = MAC_PROFILE + '(allow file-read* (subpath (param "HOME")))\n'
        inputs = []
        if tool == "docker-compose":
            env.update(POSTGRES_PASSWORD="fixture", ARTEX_RUNNER_TOKEN="fixture", ARTEX_JEPA_TOKEN="fixture",
                       ARTEX_DOCKER_SOCK="/run/fixture.sock")
            if "--project-directory" in args:
                args[args.index("--project-directory") + 1] = str(temp)
                (temp / "bench").mkdir()
                (temp / "bench/.env").touch()
        elif tool == "gitleaks":
            inputs = ["rules.toml", "empty.ignore"]
        elif tool == "shellcheck":
            # dyld reads the opt symlink. Only its validated Cellar file may be mapped.
            gmp = _shellcheck_gmp(binary)
            if gmp:
                params.update(gmp)
                profile += '(allow file-read* (literal (param "GMP_LINK")))\n'
                profile += '(allow file-read* file-map-executable (literal (param "GMP_LIB")))\n'
        elif tool == "trivy":
            shutil.copytree(database("trivy"), cache / "trivy/policy", symlinks=True)
        elif tool == "osv-scanner":
            inputs = ["osv.toml"]
            for name in ECOSYSTEMS:
                dest = cache / "osv-scalibr" / name / "all.zip"
                dest.parent.mkdir(parents=True)
                shutil.copyfile(database(name), dest)
        for i, name in enumerate(inputs):
            params[f"FILE{i}"] = str(Path(name).resolve(strict=True))
            profile += f'(allow file-read* (literal (param "FILE{i}")))\n'
        argv = ["/usr/bin/sandbox-exec"]
        for key, value in params.items():
            argv.extend(["-D", key + "=" + value])
        result = subprocess.run([*argv, "-p", profile, str(binary), *args], env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
        if tool == "docker-compose" and "--project-directory" in args and not result.returncode:
            model = json.loads(result.stdout)
            build = model["services"]["artex-bench"]["build"]
            if build["context"] != str(temp):
                raise SetupError("Unexpected benchmark build context.")
            # Use the same virtual project root as the Linux sandbox.
            build["context"] = "/tmp"
            result.stdout = json.dumps(model).encode()
        return result


def scanner_error(tool, result):
    """Map process failures to fixed messages without replaying untrusted output."""
    err = (result.stderr or b"")[-16384:].lower()
    status = result.returncode
    detail = f"signal {-status}" if status < 0 else f"exit {status}"
    rules = (
        ("profile", (b"syntax error", b"unbound variable", b"unknown operation",
                     b"unknown filter", b"invalid profile", b"error loading profile",
                     b"error compiling", b"invalid regex", b"unbound symbol"),
         "The sandbox profile was rejected. Check the macOS version and profile compatibility."),
        ("architecture", (b"bad cpu type", b"wrong architecture", b"incompatible architecture",
                          b"exec format error"),
         "Install a native build for the machine architecture."),
        ("loader", (b"dyld", b"library not loaded", b"shared library", b"symbol not found"),
         "Check the scanner's dynamic library dependencies and installation."),
        ("options", (b"unknown flag", b"unknown command", b"unrecognized option", b"invalid option"),
         "Check the installed scanner version and supported CLI options."),
        ("isolation", (b"sandbox_apply", b"sandbox initialization", b"setting up uid map",
                       b"creating new namespace", b"creating new user namespace"),
         "The operating system refused sandbox setup. Check isolation support."),
        ("exec", (b"execvp", b"execve", b"failed to exec", b"posix_spawn"),
         "The sandbox could not execute the tool. Check its location and executable permissions."),
        ("permission", (b"permission denied", b"operation not permitted", b"read-only file system"),
         "Access was denied. Check the installation and sandbox permissions."),
        ("runtime", (b"fatal error:", b"panic:"), "The scanner runtime failed during execution."),
    )
    for category, patterns, hint in rules:
        if any(pattern in err for pattern in patterns):
            break
    else:
        if b"sandbox-exec:" in err:
            category, hint = "sandbox-exec", "The macOS sandbox launcher reported an error."
        else:
            category, hint = "process", "Check the tool version and sandbox compatibility."
    return SetupError(f"{tool} failed in isolation [{category}, {detail}]. {hint}")


def check_startup(launch, record):
    # Independently exercise the profile, including the extra Gitleaks inputs,
    # before attributing a problem to any third-party executable.
    if sys.platform == "darwin":
        record("running", tool="sandbox-exec")
        result = mac_scanner(["gitleaks"], Path("/usr/bin/true"))
        if result.returncode:
            raise scanner_error("macOS sandbox probe", result)
        record("preflight", value="macos-profile-ready")
        print("macOS sandbox startup passed.", flush=True)
    for tool in TOOLS:
        record("running", tool=tool)
        if tool == "docker-compose":
            require_compose_version(launch(list(COMPOSE_PROBE)), isolated=True)
            continue
        option = "version" if tool == "gitleaks" else "--version"
        result = launch([tool, option])
        if result.returncode:
            raise scanner_error(tool, result)
