// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal: what is written to tty is read from ptm.
func openPTY() (ptm, tty *os.File, err error) {
	if ptm, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0); err != nil {
		return nil, nil, err
	}
	var name [128]byte
	failed := func(errno unix.Errno) {
		if errno != 0 && err == nil {
			err = errno
		}
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, ptm.Fd(), unix.TIOCPTYGRANT, 0)
	failed(errno)
	_, _, errno = unix.Syscall(unix.SYS_IOCTL, ptm.Fd(), unix.TIOCPTYUNLK, 0)
	failed(errno)
	// The pointer is converted in the call, so it cannot go stale.
	_, _, errno = unix.Syscall(unix.SYS_IOCTL, ptm.Fd(), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))) // #nosec G103 -- the kernel fills the 128-byte name
	failed(errno)
	if err == nil {
		end := bytes.IndexByte(name[:], 0)
		tty, err = os.OpenFile(string(name[:end]), os.O_RDWR|unix.O_NOCTTY, 0)
	}
	if err != nil {
		ptm.Close()
		return nil, nil, err
	}
	return ptm, tty, nil
}
