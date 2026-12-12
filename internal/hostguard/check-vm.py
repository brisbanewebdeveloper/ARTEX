"""Deployment guard. Never create or change the administrator's approval."""
from pathlib import Path
import os
import stat
import subprocess
import sys

APPROVAL = Path("/etc/artex/isolated-vm")
CONTENT = b"ARTEX dedicated isolated VM v1\n"
SHARED = {"9p", "virtiofs", "vboxsf", "fuse.vmhgfs-fuse", "vmhgfs", "prl_fs",
          "cifs", "smb3", "nfs", "nfs4", "fuse.sshfs", "ceph", "fuse.ceph",
          "fuse.glusterfs", "fuse.rclone", "fuse.s3fs", "fuse.davfs", "fuse.vmhgfs"}


def require_vm():
    # Detect containers first, including those running inside a guest.
    tool = "/usr/bin/systemd-detect-virt"
    for kind, expected in (("--container", 1), ("--vm", 0)):
        probe = subprocess.run([tool, kind], capture_output=True, timeout=5,
                               env={"PATH": "/usr/bin:/bin"})
        if probe.stdout.strip() in (b"wsl", b"unknown", b"vm-other"):
            raise ValueError("Unsupported or unidentified guest")
        if probe.returncode != expected or not probe.stdout.strip() or (
                (probe.stdout.strip() == b"none") != (expected == 1)):
            raise ValueError("Requires a Linux virtual machine outside containers")
    check_mounts(Path("/proc/self/mountinfo").read_text(errors="replace"))


def check_mounts(table):
    if not table:
        raise ValueError("Missing mount information")
    for line in table.rstrip("\n").split("\n"):
        mount, _, backing = line.partition(" - ")
        fields = backing.split(" ", 2)
        if len(mount.split(" ")) < 6 or len(fields) != 3 or not all(fields):
            raise ValueError("Incomplete mount information")
        if fields[0] in SHARED:
            raise ValueError("Disconnect shared folders and network filesystems")


def require_approval():
    for directory in (APPROVAL.parent.parent, APPROVAL.parent):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Untrusted VM approval directory")
    fd = os.open(APPROVAL, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o444
                or stream.read(len(CONTENT) + 1) != CONTENT):
            raise ValueError("Invalid VM approval file")


if __name__ == "__main__":
    try:
        require_vm()
        require_approval()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Deployment stopped. {error}. See INSTALL.md for VM requirements.")
