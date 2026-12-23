package cli

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// profileLockWait is how long a writer waits for another one. Tests shorten
// it, and profileLockHeld tells them a writer has found the lock taken.
var (
	profileLockWait = 5 * time.Second
	profileLockHeld = func() {}
)

// LockProfiles takes the one lock every writer of a profile holds while it
// reads a profile and saves it again, so that no change is lost, a revoked
// key included. A plugin that changes a profile takes it too: LockProfiles,
// LoadProfile, change, SaveProfile(p, true), release. SaveProfile does not
// take it, and taking it twice in one process fails. The lock is released when
// the process ends, however it ends.
func LockProfiles() (release func() error, err error) {
	dir, err := ProfilesDir()
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Not a .yaml name, so it is never listed or read as a profile.
	path := filepath.Join(dir, ".lock")
	f, err := lockFile(path, 0, time.Millisecond)
	if errors.Is(err, errLockHeld) {
		profileLockHeld()
		f, err = lockFile(path, profileLockWait, 50*time.Millisecond)
	}
	if errors.Is(err, errLockHeld) {
		return nil, InputError("another run is changing a profile and still holds " + path + ": try again when it has finished")
	}
	if err != nil {
		return nil, err
	}
	return f.Close, nil
}
