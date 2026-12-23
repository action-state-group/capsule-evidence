//go:build unix

package cli

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// terminalInterrupted reports that an interrupt came from a terminal's Ctrl-C,
// which the plugin got too: the launcher is in the terminal's foreground
// process group, and so is its plugin. Sending it again could make a plugin
// that stops at once on a second interrupt skip its cleanup. Tests replace it.
var terminalInterrupted = func() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	defer func() { _ = tty.Close() }()
	group, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	return err == nil && group == syscall.Getpgrp()
}
