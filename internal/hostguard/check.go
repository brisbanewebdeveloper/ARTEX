// Package hostguard restricts service startup to approved guest deployments.
package hostguard

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

//go:embed check-vm.py
var guestCheck string

const marker = "/run/artex-isolated-vm"
const approval = "ARTEX dedicated isolated VM v1\n"

// Mounted services have no access to the guest's virtualization detector.
// Require a separate read-only file mount, never a file baked into the image.
func readOnlyMount(info []byte) bool {
	found := false
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[4] != marker {
			continue
		}
		// Stacked mounts can hide a read-only approval beneath a writable one.
		// Mountinfo ordering does not establish which file is visible.
		if found || len(fields) < 10 || fields[len(fields)-4] != "-" {
			return false
		}
		options := "," + fields[5] + ","
		if !strings.Contains(options, ",ro,") || strings.Contains(options, ",rw,") {
			return false
		}
		found = true
	}
	return found
}

func RequireVM() error {
	denied := errors.New("dedicated isolated Linux VM required, see INSTALL.md")
	if runtime.GOOS != "linux" {
		return denied
	}
	if info, err := os.Lstat(marker); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0444 || info.Size() != int64(len(approval)) {
			return denied
		}
		mounts, err := os.ReadFile("/proc/self/mountinfo")
		if err != nil || !readOnlyMount(mounts) {
			return denied
		}
		data, err := os.ReadFile(marker)
		if err != nil || !bytes.Equal(data, []byte(approval)) {
			return denied
		}
		return nil
	} else if !os.IsNotExist(err) {
		return denied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-c", guestCheck)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stderr = os.Stderr
	if cmd.Run() != nil {
		return denied
	}
	return nil
}
