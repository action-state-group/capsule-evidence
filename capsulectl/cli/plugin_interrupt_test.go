//go:build unix

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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
	was := pluginStopDelay
	pluginStopDelay = delay
	t.Cleanup(func() { pluginStopDelay = was })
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
	_, err := interrupted(t, 200*time.Millisecond, "trap 'sleep 5 & exit 0' INT"+serving)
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
