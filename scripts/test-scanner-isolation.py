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
#include <netinet/in.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <net/if.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 4 || getuid() == 0 || getenv("TEST_CREDENTIAL")) return 1;
    if (access("candidate/visible", R_OK)) return 2;
    if (!access("candidate/visible", W_OK)) return 3;
    if (!access("candidate/.git/config", F_OK)) return 4;
    if (!access(argv[1], F_OK) || !access(argv[2], F_OK)) return 5;
    if (!access("/var/run/docker.sock", F_OK)) return 6;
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
