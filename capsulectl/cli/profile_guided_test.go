// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A newcomer's interactive profile is a local directory: no database is asked
// for, and a log ID brings the question of who keeps the log (#1471).
func TestInteractiveProfileDefaultsToALocalDirectory(t *testing.T) {
	for name, tc := range map[string]struct{ answers, logID, log string }{
		"no log":    {"me\nSTORE\n\n", "", ""},
		"plain log": {"me\nSTORE\nmy-log\ncll\n", "my-log", "cll"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			store := filepath.Join(t.TempDir(), "store")
			args := []string{"profile", "create", "--interactive"}
			out, err := invoke(t, strings.Replace(tc.answers, "STORE", store, 1), args...)
			require.NoError(t, err, out)
			assert.NotContains(t, out, "MySQL")
			p, err := LoadProfile("me")
			require.NoError(t, err)
			assert.Equal(t, "jsonl", p.Type)
			assert.Equal(t, store, p.Connection.Database)
			assert.Equal(t, tc.logID, p.LogID)
			assert.Equal(t, tc.log, p.Log)
		})
	}
}

// A MySQL flag, or no --interactive, leaves the type MySQL as before.
func TestMySQLStaysTheTypeWhenItIsMeant(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := invoke(t, "me\n", "profile", "create", "--interactive", "--mysql-database", "d")
	require.Error(t, err)
	assert.Contains(t, out, "MySQL host: ")
	_, err = invoke(t, "", "profile", "create", "--name", "me", "--mysql-host", "h", "--mysql-database", "d", "--namespace", "demo")
	require.NoError(t, err)
	p, err := LoadProfile("me")
	require.NoError(t, err)
	assert.Equal(t, "mysql", p.Type)
}

// Ctrl-C cancels the command's context; a prompt waiting for a line ends.
func TestAPromptEndsWhenTheCommandIsInterrupted(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	in, keepOpen := io.Pipe()
	defer keepOpen.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	args := []string{"profile", "create", "--interactive"}
	c := NewCommandFor(args)
	var out bytes.Buffer
	c.SetIn(in)
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs(args)
	done := make(chan error, 1)
	go func() { done <- c.ExecuteContext(ctx) }()
	select {
	case err := <-done:
		assert.ErrorContains(t, err, "was interrupted before its questions were answered")
	case <-time.After(10 * time.Second):
		t.Fatal("the prompt did not end")
	}
}

func createCommand(t *testing.T) *cobra.Command {
	t.Helper()
	c, _, err := NewCommandFor(nil).Find([]string{"profile", "create"})
	require.NoError(t, err)
	return c
}

// The help names exactly the types the flag takes, and says what every flag
// sets.
func TestProfileCreateHelp(t *testing.T) {
	c := createCommand(t)
	usage := c.Flags().Lookup("type").Usage
	listed := usage[strings.Index(usage, ": ")+2 : strings.Index(usage, " (jsonl")]
	assert.Equal(t, profileTypes, strings.Split(listed, ", "))
	for _, kind := range profileTypes {
		err := Profile{Name: "x", Type: kind, Namespace: "n"}.validate()
		if err != nil {
			assert.NotContains(t, err.Error(), "profile needs a valid name", kind)
		}
	}
	assert.ErrorContains(t, Profile{Name: "x", Type: "remote", Namespace: "n"}.validate(), "profile needs a valid name")
	assert.NotContains(t, c.Flags().FlagUsages(), "Profile setting")
	assert.Contains(t, usage, "Unset: mysql, or jsonl with --interactive")
	update, _, err := NewCommandFor(nil).Find([]string{"profile", "update"})
	require.NoError(t, err)
	assert.Equal(t, profileTypeUsage, update.Flags().Lookup("type").Usage)
	for name := range profileFieldUsage {
		assert.NotNil(t, c.Flags().Lookup(name), name)
	}
	assert.NotEmpty(t, c.Long)
}

// The example in the help is the README's first record, command for command.
func TestTheHelpExampleIsTheReadmeBlocks(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	require.NoError(t, err)
	var example []string
	for _, line := range strings.Split(profileCreateExample, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			example = append(example, s)
		}
	}
	at := 0
	for _, line := range example {
		if strings.HasPrefix(line, "capsulectl publish") {
			line = "CAPSULE_ID=$(capsulectl publish --profile me --request seal.json"
		}
		i := strings.Index(string(readme)[at:], line)
		require.GreaterOrEqual(t, i, 0, "the README lacks, in order: %s", line)
		at += i
	}
}
