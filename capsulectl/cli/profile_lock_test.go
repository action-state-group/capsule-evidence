// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func invokeProfile(t *testing.T, input string, ops retireOps, args ...string) (string, error) {
	t.Helper()
	root, _ := buildTreeFor(true, args, []*cobra.Command{profileCommands(ops)})
	var out bytes.Buffer
	root.SetIn(strings.NewReader(input))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func lockedProfile(t *testing.T) Profile {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p := Profile{Name: "locked", Type: "jsonl", Namespace: "capsule"}
	p.Connection.Database = t.TempDir()
	require.NoError(t, SaveProfile(p, false))
	return p
}

// whileLocked holds the lock, starts run, waits until run has found the lock
// taken, calls change and releases.
func whileLocked(t *testing.T, change func(), run func(onHeld func()) error) error {
	t.Helper()
	release, err := LockProfiles()
	require.NoError(t, err)
	waiting := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- run(func() { close(waiting) }) }()
	select {
	case <-waiting:
	case err := <-done:
		require.NoError(t, release())
		t.Fatalf("finished without waiting for the lock: %v", err)
	}
	change()
	require.NoError(t, release())
	return <-done
}

func TestAProfileUpdateKeepsAChangeMadeWhileItWaited(t *testing.T) {
	p := lockedProfile(t)
	err := whileLocked(t, func() {
		p.Operator = "first"
		require.NoError(t, SaveProfile(p, true))
	}, func(onHeld func()) error {
		_, err := invokeProfile(t, "", retireOps{lockHeld: onHeld}, "profile", "update", "--profile", "locked", "--namespace", "second")
		return err
	})
	require.NoError(t, err)
	got, err := LoadProfile("locked")
	require.NoError(t, err)
	assert.Equal(t, "first", got.Operator)
	assert.Equal(t, "second", got.Namespace)
}

func TestProfileRetireKeepsAChangeMadeWhileItWaited(t *testing.T) {
	p := lockedProfile(t)
	err := whileLocked(t, func() {
		p.Operator = "kept"
		require.NoError(t, SaveProfile(p, true))
	}, func(onHeld func()) error {
		_, err := invokeProfile(t, "", retireOps{lockHeld: onHeld}, "profile", "retire", "locked")
		return err
	})
	require.NoError(t, err)
	out, err := invoke(t, "", "profile", "list")
	require.NoError(t, err)
	assert.NotContains(t, out, `".lock"`)
	dir, err := ProfilesDir()
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(dir, ".lock"))
	entries, err := filepath.Glob(filepath.Join(dir, "locked-retired-*.yaml"))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	got, err := LoadProfile(strings.TrimSuffix(filepath.Base(entries[0]), ".yaml"))
	require.NoError(t, err)
	assert.Equal(t, "kept", got.Operator)
}

func TestAProfileUpdateGivesUpOnAHeldLock(t *testing.T) {
	lockedProfile(t)
	was := profileLockWait
	profileLockWait = 100 * time.Millisecond
	t.Cleanup(func() { profileLockWait = was })
	release, err := LockProfiles()
	require.NoError(t, err)
	defer func() { require.NoError(t, release()) }()
	_, err = invoke(t, "", "profile", "update", "--profile", "locked", "--operator", "late")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "another run is changing a profile")
}

func TestAnInteractiveUpdateDoesNotSaveOverAChangeMadeWhileItAsked(t *testing.T) {
	p := lockedProfile(t)
	err := whileLocked(t, func() {
		p.Operator = "first"
		require.NoError(t, SaveProfile(p, true))
	}, func(onHeld func()) error {
		_, err := invokeProfile(t, "\n\n\n\n", retireOps{lockHeld: onHeld}, "profile", "update", "--profile", "locked", "--namespace", "second", "--interactive")
		return err
	})
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "was changed by another run")
	got, err := LoadProfile("locked")
	require.NoError(t, err)
	assert.Equal(t, "first", got.Operator)
	assert.Equal(t, "capsule", got.Namespace)
}
