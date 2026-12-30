// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const defaultTerminalInterruptHelperEnv = "CAPSULECTL_TEST_DEFAULT_TERMINAL_INTERRUPT"

// When execPlugin runs in a controlling terminal's foreground process group
// with a zero pluginExecOps, ops.terminal defaults to isTerminalInterrupted
// (returning true) so the launcher does not immediately re-send SIGINT.
func TestDefaultTerminalInterruptUsesIsTerminalInterrupted(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	ptm, tty, err := openPTY()
	require.NoError(t, err)
	defer ptm.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestDefaultTerminalInterruptHelper$")
	cmd.Env = append(os.Environ(), defaultTerminalInterruptHelperEnv+"=1")
	cmd.Stdin = tty
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	require.NoError(t, cmd.Start())
	require.NoError(t, tty.Close())
	err = cmd.Wait()
	require.NoError(t, err, out.String())
}

func TestDefaultTerminalInterruptHelper(t *testing.T) {
	if os.Getenv(defaultTerminalInterruptHelperEnv) != "1" {
		return
	}
	require.True(t, isTerminalInterrupted(), "helper must own its controlling terminal's foreground process group")

	was := pluginStopDelay
	pluginStopDelay = 10 * time.Second
	t.Cleanup(func() { pluginStopDelay = was })

	ready := filepath.Join(t.TempDir(), "ready")
	t.Setenv("READY", ready)
	root := pluginRoot(t)
	path := writeLauncher(t, root, "capsulectl-deal", "#!/bin/sh\ntrap 'exit 3' INT\n: > \"$READY\"\nsleep 0.5\necho once\n", 0o755)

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
	require.NoError(t, err)
	assert.Equal(t, "once\n", out.String())
}
