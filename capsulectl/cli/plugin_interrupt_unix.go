//go:build unix

package cli

import (
	"encoding/binary"
	"math/bits"
	"os"
	"syscall"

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
	group, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	if err != nil {
		return false
	}
	// TIOCGPGRP writes a 32-bit pid_t into the first four bytes of
	// IoctlGetInt's zero-initialized int.
	if bits.UintSize == 64 {
		var probe [2]byte
		binary.NativeEndian.PutUint16(probe[:], 1)
		if probe[1] == 1 && uint32(group) == 0 {
			group = int(int32(uint64(group) >> 32))
		}
	}
	return group == syscall.Getpgrp()
}
