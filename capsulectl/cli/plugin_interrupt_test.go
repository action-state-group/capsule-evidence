// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// interrupted runs a plugin whose script is body and interrupts the launcher
// once the script has made $READY, which it does after it set its trap.
func interrupted(t *testing.T, delay time.Duration, body string) (string, error) {
	t.Helper()
	return interruptedBy(t, delay, false, body)
}

// interruptedBy is interrupted, told whether a terminal sent the interrupt.
func interruptedBy(t *testing.T, delay time.Duration, fromTerminal bool, body string) (string, error) {
	t.Helper()
	was, terminal := pluginStopDelay, terminalInterrupted
	pluginStopDelay, terminalInterrupted = delay, func() bool { return fromTerminal }
	t.Cleanup(func() { pluginStopDelay, terminalInterrupted = was, terminal })
	ready := filepath.Join(t.TempDir(), "ready")
	t.Setenv("READY", ready)
	root := pluginRoot(t)
	path := writeLauncher(t, root, "capsulectl-"+"deal", "#!/bin/sh\n"+body, 0o755)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(ready); err == nil {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var out bytes.Buffer
	c := &cobra.Command{}
	c.SetContext(ctx)
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	err := execPlugin(c, pluginInfo{Name: "deal", path: path}, []string{"serve"})
	return out.String(), err
}

const serving = "\n: > \"$READY\"\nwhile :; do sleep 0.05; done\n"

func TestAnInterruptedPluginThatFinishesIsSuccess(t *testing.T) {
	out, err := interrupted(t, 10*time.Second, "trap 'echo finished; exit 0' INT"+serving)
	require.NoError(t, err)
	assert.Equal(t, "finished\n", out)
}

func TestAnInterruptedPluginKeepsItsExitStatus(t *testing.T) {
	_, err := interrupted(t, 10*time.Second, "trap 'exit 3' INT"+serving)
	require.Error(t, err)
	assert.Equal(t, 3, ExitCode(err))
}

func TestAPluginThatIgnoresTheInterruptIsKilled(t *testing.T) {
	_, err := interrupted(t, 200*time.Millisecond, "trap '' INT\n: > \"$READY\"\nexec sleep 30\n")
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "deal stopped before it finished (signal: killed)")
}

func TestAnInterruptedPluginWhoseOutputIsHeldOpenIsNotSuccess(t *testing.T) {
	_, err := interrupted(t, 2*time.Second, "trap 'sleep 5 & exit 0' INT"+serving)
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "its output could not be passed on")
}

func TestAPluginKilledBeforeTheInterruptIsNotBlamedOnIt(t *testing.T) {
	_, err := interrupted(t, time.Second, "sleep 5 &\n(sleep 0.2; : > \"$READY\") &\nkill -9 $$\n")
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "signal: killed")
	assert.NotContains(t, SafeError(err), "interrupt")
}

func TestAnInterruptBeforeThePluginStartsIsNotAStartFailure(t *testing.T) {
	root := pluginRoot(t)
	path := writeLauncher(t, root, "capsulectl-"+"deal", "#!/bin/sh\n", 0o755)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &cobra.Command{}
	c.SetContext(ctx)
	err := execPlugin(c, pluginInfo{Name: "deal", path: path}, []string{"serve"})
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "interrupted before deal started")
	assert.False(t, errors.Is(err, errPluginNotStarted))
}

// A terminal's Ctrl-C has reached the plugin already, so the launcher does not
// send it at once: this plugin ends on its own, without its trap having run.
func TestATerminalsInterruptIsNotSentAgain(t *testing.T) {
	out, err := interruptedBy(t, 10*time.Second, true, "trap 'exit 3' INT\n: > \"$READY\"\nsleep 0.5\necho once\n")
	require.NoError(t, err)
	assert.Equal(t, "once\n", out)
}

func TestAPluginGetsTheSignalTheLauncherGot(t *testing.T) {
	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
	defer stop()
	ready := filepath.Join(t.TempDir(), "ready")
	t.Setenv("READY", ready)
	root := pluginRoot(t)
	path := writeLauncher(t, root, "capsulectl-"+"deal", "#!/bin/sh\ntrap 'echo term; exit 0' TERM\ntrap 'exit 3' INT"+serving, 0o755)
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(ready); err == nil {
				assert.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var out bytes.Buffer
	c := &cobra.Command{}
	c.SetContext(ctx)
	c.SetOut(&out)
	require.NoError(t, execPlugin(c, pluginInfo{Name: "deal", path: path}, []string{"serve"}))
	assert.Equal(t, "term\n", out.String())
}

func TestAnInterruptTheTerminalPathMissedIsSentLater(t *testing.T) {
	_, err := interruptedBy(t, 2*time.Second, true, "trap 'exit 3' INT"+serving)
	require.Error(t, err)
	assert.Equal(t, 3, ExitCode(err))
}

// The kernel writes a pid_t over the first four bytes of the int that
// IoctlGetInt reads into, which on a 64-bit big-endian machine is its high half.
func TestPidFromInt(t *testing.T) {
	const pid = 0x01020304
	for name, tc := range map[string]struct {
		value int64
		size  int
		order binary.ByteOrder
	}{
		"64-bit little-endian": {pid, 64, binary.LittleEndian},
		"64-bit big-endian":    {pid << 32, 64, binary.BigEndian},
		"32-bit little-endian": {pid, 32, binary.LittleEndian},
		"32-bit big-endian":    {pid, 32, binary.BigEndian},
	} {
		assert.Equal(t, pid, pidFromInt(tc.value, tc.size, tc.order), name)
	}
}
