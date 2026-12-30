// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"
)

// profileLockWait is how long a writer waits for another one; tests shorten it.
var profileLockWait = 5 * time.Second

// LockProfiles takes the one lock every writer of a profile holds while it
// reads a profile and saves it again, so that no change is lost, a revoked
// key included. A plugin that changes a profile takes it too: LockProfiles,
// LoadProfile, change, SaveProfile(p, true), release. SaveProfile does not
// take it, and taking it twice in one process fails. The lock is released when
// the process ends, however it ends.
func LockProfiles() (release func() error, err error) { return lockProfiles(nil) }

func lockProfiles(onHeld func()) (release func() error, err error) {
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
		if onHeld != nil {
			onHeld()
		}
		f, err = lockFile(path, profileLockWait, 50*time.Millisecond)
	}
	if errors.Is(err, errLockHeld) {
		return nil, InputError(fmt.Sprintf("another run is changing a profile and still held %s after %g seconds: try again when it has finished", path, profileLockWait.Seconds()))
	}
	if err != nil {
		return nil, err
	}
	return f.Close, nil
}

// unchangedProfile refuses to save over a profile that is no longer the one
// this run read, for a run that did not hold the lock while it read.
func unchangedProfile(read Profile) error {
	now, err := LoadProfile(read.Name)
	if err != nil {
		return err
	}
	a, err := yaml.Marshal(read)
	if err != nil {
		return err
	}
	b, err := yaml.Marshal(now)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return InputError("profile " + read.Name + " was changed by another run while this one asked its questions: nothing was saved; run it again")
	}
	return nil
}
