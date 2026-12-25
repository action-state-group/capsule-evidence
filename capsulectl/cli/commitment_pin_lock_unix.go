// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// acquire takes the key's lock: an flock on the lock file, which the system
// releases when the run ends, however it ends, so a killed run leaves nothing
// behind and two runs never hold it together.
func (p *commitmentPins) acquire() error {
	f, err := lockFile(p.lock, 5*time.Second, 100*time.Millisecond)
	if errors.Is(err, errLockHeld) {
		return InputError("another run holds " + p.lock + " for longer than 5 seconds")
	}
	if err != nil {
		return err
	}
	p.lockFile = f
	return nil
}

// errLockHeld is lockFile's error when another run kept the lock for the
// whole wait.
var errLockHeld = errors.New("another run holds the lock")

// lockFile takes an exclusive flock on path, created when absent, trying
// again every poll for at most wait. Closing the file releases the lock.
func lockFile(path string, wait, poll time.Duration) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for waited := time.Duration(0); ; waited += poll {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return f, nil
		} else if err != syscall.EWOULDBLOCK {
			f.Close()
			return nil, err
		}
		if waited >= wait {
			f.Close()
			return nil, errLockHeld
		}
		time.Sleep(poll)
	}
}

func (p *commitmentPins) unlock() {
	_ = syscall.Flock(int(p.lockFile.Fd()), syscall.LOCK_UN)
	_ = p.lockFile.Close()
}
