// SPDX-License-Identifier: Apache-2.0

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
	return pidFromInt(int64(group), bits.UintSize, binary.NativeEndian) == syscall.Getpgrp()
}

// pidFromInt is the 32-bit pid_t in the first four bytes of value's memory,
// an int of size bits in byte order order: TIOCGPGRP writes it there, in
// IoctlGetInt's zero-initialized int.
func pidFromInt(value int64, size int, order binary.ByteOrder) int {
	var memory [8]byte
	if size == 64 {
		order.PutUint64(memory[:], uint64(value))
	} else {
		order.PutUint32(memory[:], uint32(value))
	}
	return int(int32(order.Uint32(memory[:4])))
}
