"""Offline VM policy tests. Never create a real approval or change a host."""
import importlib.util
import os
from pathlib import Path
import stat
from subprocess import CompletedProcess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("policy", ROOT / "internal/hostguard/check-vm.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class PolicyTests(unittest.TestCase):
    def platform(self, container=b"none", machine=b"kvm", filesystem="ext4"):
        results = [CompletedProcess([], int(value == b"none"), value)
                   for value in (container, machine)]
        with patch.object(policy.subprocess, "run", side_effect=results), \
                patch.object(Path, "read_text", return_value=f"1 2 3:4 / / rw - {filesystem} source rw"):
            policy.require_vm()

    def test_guest(self):
        self.platform()

    def test_unsupported(self):
        for values in (dict(container=b"docker"), dict(machine=b"none"),
                       dict(filesystem="virtiofs"), dict(filesystem="9p"), dict(filesystem="nfs")):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.platform(**values)

    def test_mount_table(self):
        root = "1 2 3:4 / / rw shared:1 - ext4 /dev/root rw"
        policy.check_mounts(root + "\n2 1 0:1 / /run rw - tmpfs tmpfs rw\n")
        for line in ("", "invalid", root + "\n2 1 0:1 / /run rw - tmpfs"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                policy.check_mounts(line)
        for filesystem in ("ceph", "fuse.rclone", "fuse.s3fs", "fuse.glusterfs", "fuse.sshfs"):
            with self.subTest(filesystem=filesystem), self.assertRaises(ValueError):
                policy.check_mounts(root + f"\n2 1 0:1 / /mnt rw - {filesystem} remote rw")

    def test_marker(self):
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "isolated-vm"
            directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
            with patch.object(policy, "APPROVAL", marker), patch.object(Path, "lstat", return_value=directory):
                with self.assertRaises(FileNotFoundError):
                    policy.require_approval()
                marker.write_bytes(policy.CONTENT)
                real_stat = os.fstat
                def inspect(fd):
                    info = real_stat(fd)
                    return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_nlink=info.st_nlink)
                with patch.object(os, "fstat", side_effect=inspect):
                    marker.chmod(0o444)
                    policy.require_approval()
                    alias = Path(d) / "alias"
                    os.link(marker, alias)
                    with self.assertRaises(ValueError):
                        policy.require_approval()
                    alias.unlink()
                    marker.chmod(0o644)
                    with self.assertRaises(ValueError):
                        policy.require_approval()
                    marker.write_text("wrong")
                    marker.chmod(0o444)
                    with self.assertRaises(ValueError):
                        policy.require_approval()
                    marker.rename(alias)
                    marker.symlink_to(alias)
                    with self.assertRaises(OSError):
                        policy.require_approval()


if __name__ == "__main__":
    unittest.main()
