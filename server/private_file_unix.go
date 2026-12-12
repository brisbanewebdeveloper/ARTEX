//go:build unix

package server

import (
	"fmt"
	"os"
	"syscall"
)

// Pin the verified inode before changing sensitive file ownership or mode.
// Missing files are valid for first launch and environment-only deployments.
func restrictConfigFile(path string, rootOwned bool) error {
	if path == "" {
		return nil
	}
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() || wsFileHasMultipleLinks(before) {
		return fmt.Errorf("expected a private regular file at %s", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, fi) || wsFileHasMultipleLinks(fi) {
		return fmt.Errorf("unsafe change to %s", path)
	}
	if rootOwned {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("unknown owner at %s", path)
		}
		if st.Uid != 0 {
			if err := f.Chown(0, -1); err != nil {
				return err
			}
		}
	}
	if fi.Mode().Perm()&0077 != 0 {
		return f.Chmod(0600)
	}
	return nil
}
