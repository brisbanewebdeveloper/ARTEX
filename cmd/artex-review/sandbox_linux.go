package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
)

// The launcher never reads the archive. Re-enter the same executable as
// namespace PID 1, without a command-line or environment opt-out.
func enterSandbox() {
	if os.Getpid() == 1 {
		if err := checkIsolation(); err != nil {
			fmt.Fprintln(os.Stderr, "Viewer isolation check failed:", err)
			os.Exit(1)
		}
		return
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot open running viewer for isolation:", err)
		os.Exit(1)
	}
	defer self.Close()
	args := []string{
		"--unshare-all", "--unshare-user", "--die-with-parent", "--new-session", "--as-pid-1",
		"--clearenv", "--cap-drop", "ALL", "--ro-bind-fd", "3", "/viewer",
		"--chdir", "/", "--remount-ro", "/", "/viewer",
	}
	cmd := exec.Command("/usr/bin/bwrap", append(args, os.Args[1:]...)...)
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{self}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "Cannot run sandboxed viewer:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func checkIsolation() error {
	// A PID alone is insufficient, e.g. when started as a container init.
	const prGetNoNewPrivs = 39
	nnp, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0, 0, 0, 0)
	if errno != 0 || nnp != 1 {
		return errors.New("expected no-new-privileges")
	}
	for _, entry := range os.Environ() {
		if entry != "PWD=/" {
			return errors.New("unexpected environment")
		}
	}
	root, err := os.ReadDir("/")
	if err != nil || len(root) != 1 || root[0].Name() != "viewer" || !root[0].Type().IsRegular() {
		return errors.New("expected only the viewer in the sandbox")
	}
	for _, path := range []string{"/", "/viewer"} {
		var stat syscall.Statfs_t
		const readOnly = 1 // ST_RDONLY
		if syscall.Statfs(path, &stat) != nil || stat.Flags&readOnly == 0 {
			return errors.New("expected read-only mounts")
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			return errors.New("unexpected network interface")
		}
	}
	return nil
}
