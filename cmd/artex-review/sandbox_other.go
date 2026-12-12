//go:build !linux

package main

import (
	"fmt"
	"os"
)

func enterSandbox() {
	fmt.Fprintln(os.Stderr, "The offline viewer requires Linux and Bubblewrap.")
	os.Exit(1)
}
