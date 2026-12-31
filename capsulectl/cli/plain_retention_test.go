// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"runtime"
	"testing"
	"weak"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A registered form does not keep its command alive, even when the form refers
// to the command, as a plugin's usually does to read the command's flags.
func TestPlainFormKeepsNoCommandAlive(t *testing.T) {
	const trees = 200
	built := make([]weak.Pointer[cobra.Command], 0, trees)
	for range trees {
		root := &cobra.Command{Use: "root"}
		sub := &cobra.Command{Use: "sub"}
		root.AddCommand(sub)
		PlainForm(sub, func([]byte) string { return sub.CommandPath() })
		require.Equal(t, "root sub", registeredForm(sub)(nil))
		built = append(built, weak.Make(sub))
	}
	runtime.GC()
	alive := 0
	for _, cmd := range built {
		if cmd.Value() != nil {
			alive++
		}
	}
	assert.Zero(t, alive, "commands still reachable after collection")
}

// The form travels with the command without becoming part of its command line:
// it is in no help text, and no argument can name it.
func TestPlainFormIsNoPartOfTheCommandLine(t *testing.T) {
	cmd := &cobra.Command{Use: "sub", Run: func(*cobra.Command, []string) {}}
	usage := cmd.UsageString()
	PlainForm(cmd, func([]byte) string { return "first" })
	PlainForm(cmd, func([]byte) string { return "second" })
	assert.Equal(t, "second", registeredForm(cmd)(nil), "the last registration wins")
	assert.Equal(t, usage, cmd.UsageString())
	assert.Error(t, cmd.ParseFlags([]string{"--" + plainFormFlag + "=x"}))
	assert.Nil(t, registeredForm(&cobra.Command{Use: "other"}))
}

// A plugin built as one command takes that command's flags and not its form:
// the two commands keep their own.
func TestPluginCommandForDoesNotTakeTheCommandsForm(t *testing.T) {
	cmd := &cobra.Command{Use: "one", RunE: func(*cobra.Command, []string) error { return nil }}
	cmd.Flags().String("deal", "", "")
	PlainForm(cmd, func([]byte) string { return "the command's" })
	root := NewPluginCommandFor(PluginMetadata{Name: "one", Vendor: "t"}, cmd)
	require.NotNil(t, root.Flags().Lookup("deal"))
	assert.Nil(t, registeredForm(root))
	PlainForm(root, func([]byte) string { return "the root's" })
	assert.Equal(t, "the command's", registeredForm(cmd)(nil))
	assert.Equal(t, "the root's", registeredForm(root)(nil))
}
