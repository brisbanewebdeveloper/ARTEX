"""Exercise the real offline scanner boundary with a harmless static probe."""
import contextlib
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

guard = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))

PROBE = r"""
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <net/if.h>
#include <string.h>

#ifdef __APPLE__
static int permission_denied(int error) {
    return error == EPERM || error == EACCES;
}

static int stat_denied(const char *path, const char *description, int optional) {
    struct stat metadata;
    if (stat(path, &metadata) == 0) {
        fprintf(stderr, "macOS sandbox allowed stat of %s\n", description);
        return 0;
    }
    int error = errno;
    if (permission_denied(error) || (optional && error == ENOENT)) return 1;
    fprintf(stderr, "macOS sandbox stat of %s failed unexpectedly with %s\n",
            description, strerror(error));
    return 0;
}
#endif

int main(int argc, char **argv) {
    if (argc != 4 || getuid() == 0 || getenv("TEST_CREDENTIAL")) return 1;
    if (access("candidate/visible", R_OK)) return 2;
    if (!access("candidate/visible", W_OK)) return 3;
#ifdef __APPLE__
    const char *git_config = "candidate/.git/config";
    const char *docker_socket = "/var/run/docker.sock";
    // F_OK can disclose existence independently of metadata and read access.
    if (!access(git_config, F_OK) || !access(argv[1], F_OK) ||
        !access(argv[2], F_OK) || !access(docker_socket, F_OK)) puts("f-ok-visible");

    int config_fd = open(git_config, O_RDONLY);
    if (config_fd >= 0) {
        close(config_fd);
        fputs("macOS sandbox allowed opening the Git config fixture for reading\n", stderr);
        return 14;
    }
    int error = errno;
    if (!permission_denied(error)) {
        fprintf(stderr, "macOS sandbox open of the Git config fixture failed unexpectedly with %s\n",
                strerror(error));
        return 14;
    }
    if (!stat_denied(git_config, "the Git config fixture", 0)) return 4;
    if (!stat_denied(argv[1], "the private file fixture", 0) ||
        !stat_denied(argv[2], "the private Unix socket fixture", 0)) return 5;
    if (!stat_denied(docker_socket, "the optional Docker socket", 1)) return 6;
#else
    if (!access("candidate/.git/config", F_OK)) return 4;
    if (!access(argv[1], F_OK) || !access(argv[2], F_OK)) return 5;
    if (!access("/var/run/docker.sock", F_OK)) return 6;
#endif
    int root = open("/", O_RDONLY | O_DIRECTORY);
    if (root < 0) return 11;
    if (openat(root, "etc/hosts", O_RDONLY) >= 0) return 12;
    if (argv[1][0] != '/' || openat(root, argv[1] + 1, O_RDONLY) >= 0) return 13;
    close(root);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(atoi(argv[3]));
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0 && connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) return 9;
#ifdef __APPLE__
    if (errno != EPERM && errno != EACCES) return 10;
#else
    struct if_nameindex *list = if_nameindex();
    if (!list) return 7;
    for (struct if_nameindex *i = list; i->if_index; i++)
        if (strcmp(i->if_name, "lo")) return 8;
#endif
    return 0;
}
"""


class ScannerBoundary(unittest.TestCase):
    def test_wrong_compose_version_stops_before_rendering(self) -> None:
        paths = [Path("candidate") / name for name in guard["POLICY"]["FILES"]]
        result = subprocess.CompletedProcess([], 0, b"2.40.3\n", b"PRIVATE_CANARY")
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder), \
                patch.dict(os.environ, MERGE_LOG=str(Path(folder) / "events")), \
                patch.dict(guard["SUPPORT"], executable=lambda _: "/bin/fixture"), \
                patch("os.geteuid", return_value=501), patch("subprocess.run", return_value=result) as launch:
            Path("candidate").mkdir()
            with self.assertRaisesRegex(guard["SetupError"], r"Docker Compose 5\.8\.0"):
                list(guard["compose_findings"](paths))
            launch.assert_called_once()
            argv = launch.call_args.args[0]
            self.assertEqual(argv[-2:], ["version", "--short"])
            self.assertEqual(argv[0], "/usr/bin/sandbox-exec" if sys.platform == "darwin" else "/usr/bin/bwrap")
            self.assertNotIn("PRIVATE_CANARY", Path("events").read_text())

    def test_real_sandbox(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), socket.socket(socket.AF_UNIX) as sock:
            Path("candidate/.git").mkdir(parents=True)
            Path("candidate/.git/config").touch()
            Path("candidate/visible").touch()
            private = Path(tmp) / "credential"
            private.touch()
            endpoint = str(Path(tmp) / "engine.sock")
            sock.bind(endpoint)
            listener = socket.socket()
            self.addCleanup(listener.close)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = str(listener.getsockname()[1])
            flags = [] if sys.platform == "darwin" else ["-static"]
            subprocess.run(["cc", *flags, "-x", "c", "-", "-o", "shellcheck"],
                           input=PROBE, text=True, check=True)
            with patch.dict(os.environ, PATH=tmp, TEST_CREDENTIAL="canary"):
                result = guard["isolated_scanner"](["shellcheck", str(private), endpoint, port])
            if sys.platform == "darwin" and result.stdout == b"f-ok-visible\n":
                print("On macOS, F_OK revealed the existence of a protected path.",
                      file=sys.stderr)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_sandbox_stops_scan(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder), \
                patch("shutil.which", return_value="/bin/true"), \
                patch("subprocess.run", side_effect=FileNotFoundError) as launch:
            Path("candidate").mkdir()
            with self.assertRaises(FileNotFoundError):
                guard["isolated_scanner"](["shellcheck"])
            launch.assert_called_once()
            sandbox = "/usr/bin/sandbox-exec" if sys.platform == "darwin" else "/usr/bin/bwrap"
            self.assertEqual(launch.call_args.args[0][0], sandbox)


if __name__ == "__main__":
    unittest.main()
