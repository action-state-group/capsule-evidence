//go:build unix

package cli

import (
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// terminalInterrupted reports that an interrupt may be a terminal's Ctrl-C,
// which the plugin got too: the launcher is in the terminal's foreground
// process group, and so is its plugin. Sending it again at once could make a
// plugin that stops on a second interrupt skip its cleanup. Tests replace it.
var terminalInterrupted = func() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	defer func() { _ = tty.Close() }()
	// A pid_t is 32 bits and x/sys has no portable call that reads one.
	var group int32
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, tty.Fd(), uintptr(unix.TIOCGPGRP), uintptr(unsafe.Pointer(&group)))
	return errno == 0 && int(group) == syscall.Getpgrp()
}
