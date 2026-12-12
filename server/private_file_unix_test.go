//go:build unix

package server

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSecretMetadata(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := restrictConfigFile(path, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	alias := path + ".alias"
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		if err := link(path, alias); err != nil {
			t.Fatal(err)
		}
		if restrictConfigFile(alias, false) == nil {
			t.Fatal("accepted alias")
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0644 {
			t.Fatal("alias modified original")
		}
		if err := os.Remove(alias); err != nil {
			t.Fatal(err)
		}
	}
	if err := restrictConfigFile(path, false); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("incorrect permissions")
	}
	if err := syscall.Mkfifo(alias, 0600); err != nil {
		t.Fatal(err)
	}
	if restrictConfigFile(alias, false) == nil {
		t.Fatal("accepted fifo")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if f, err := root.OpenFile("secret.alias", os.O_WRONLY|wsNonblock, 0); err == nil {
		f.Close()
		t.Fatal("unexpected FIFO writer")
	}
}
