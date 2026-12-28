package cli

import (
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The built binary on a real terminal prints plain lines, and after the line
// a shipped script sets the switch with, the JSON (capsule-evidence#1503).
func TestAShippedSwitchKeepsTheJSONOnATerminal(t *testing.T) {
	script, err := os.ReadFile("../skills/capsulectl/scripts/run-scripted-demo.sh")
	require.NoError(t, err)
	var export string
	for _, line := range strings.Split(string(script), "\n") {
		if strings.HasPrefix(line, "export "+resultJSONEnv+"=") {
			export = line
		}
	}
	require.NotEmpty(t, export, "the script no longer sets the switch")
	binary := buildCapsulectl(t)
	t.Setenv(resultJSONEnv, "")

	onTerminal := func(commands string) string {
		ptm, tty, err := openPTY()
		require.NoError(t, err)
		defer ptm.Close()
		shell := exec.Command("sh", "-c", commands, "sh", binary)
		shell.Dir = t.TempDir()
		shell.Stdout, shell.Stderr = tty, tty
		require.NoError(t, shell.Start())
		require.NoError(t, tty.Close())
		// The read ends with an error once the last writer has gone.
		read, _ := io.ReadAll(ptm)
		require.NoError(t, shell.Wait(), string(read))
		return strings.ReplaceAll(string(read), "\r\n", "\n")
	}
	plain := onTerminal(`"$1" key generate -o a.seed`)
	assert.Contains(t, plain, "Wrote a new key to ")
	assert.NotContains(t, plain, "{")
	assert.Contains(t, onTerminal(export+"\n"+`"$1" key generate -o a.seed`), `"spec_version":"capsule-cli-result/v1"`)
}
