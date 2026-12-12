"""Exercise the real offline scanner boundary with a harmless static probe."""
import contextlib
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

guard = runpy.run_path(str(Path(__file__).with_name("merge_guard.py")))

PROBE = r"""
#include <stdlib.h>
#include <unistd.h>
#include <net/if.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 3 || getuid() == 0 || getenv("TEST_CREDENTIAL")) return 1;
    if (access("candidate/visible", R_OK)) return 2;
    if (!access("candidate/visible", W_OK)) return 3;
    if (!access("candidate/.git/config", F_OK)) return 4;
    if (!access(argv[1], F_OK) || !access(argv[2], F_OK)) return 5;
    if (!access("/var/run/docker.sock", F_OK)) return 6;
    struct if_nameindex *list = if_nameindex();
    if (!list) return 7;
    for (struct if_nameindex *i = list; i->if_index; i++)
        if (strcmp(i->if_name, "lo")) return 8;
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
            subprocess.run(["cc", "-static", "-x", "c", "-", "-o", "shellcheck"],
                           input=PROBE, text=True, check=True)
            with patch.dict(os.environ, PATH=tmp, TEST_CREDENTIAL="canary"):
                result = guard["isolated_scanner"](["shellcheck", str(private), endpoint])
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_sandbox_stops_scan(self):
        with patch("shutil.which", return_value="/bin/true"), \
                patch("subprocess.run", side_effect=FileNotFoundError) as launch:
            with self.assertRaises(FileNotFoundError):
                guard["isolated_scanner"](["shellcheck"])
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args[0][0], "/usr/bin/bwrap")


if __name__ == "__main__":
    unittest.main()
