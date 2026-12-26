// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// handshakeLauncher records "<name>" in log on every metadata handshake, so a
// test counts which plugins a call started. A broken one fails its handshake.
func handshakeLauncher(name, log string, broken bool) string {
	handshake := `echo '{"name":"` + name + `","vendor":"t","version":"1","plugin_api":"cli-plugin/v1","subcommands":["x"]}'; exit 0`
	if broken {
		handshake = `echo not-json; exit 1`
	}
	return "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then echo " + name + " >> " + log + "; " + handshake + "; fi\necho \"ran capsulectl-" + name + ": $*\"\n"
}

// selectionFixture installs the named launchers on one trusted root and returns
// a function that reports which of them handshook since it was last called.
func selectionFixture(t *testing.T, broken []string, names ...string) func() []string {
	t.Helper()
	root := pluginRoot(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	log := filepath.Join(t.TempDir(), "handshakes")
	for _, name := range names {
		writeLauncher(t, root, "capsulectl-"+name, handshakeLauncher(name, log, slicesContains(broken, name)), 0o755)
	}
	return func() []string {
		raw, err := os.ReadFile(log)
		if os.IsNotExist(err) {
			return nil
		}
		require.NoError(t, err)
		require.NoError(t, os.Remove(log))
		return strings.Fields(string(raw))
	}
}

func slicesContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestACoreCommandHandshakesNoPlugin(t *testing.T) {
	started := selectionFixture(t, nil, "alpha", "beta", "gamma")
	for _, args := range [][]string{{"profile", "list"}, {"--version"}, {"--profile", "nope", "profile", "list"}, {"--profile=nope", "profile", "list"}} {
		_, _ = invoke(t, "", args...)
		assert.Empty(t, started(), "%v starts no plugin", args)
	}
}

func TestAPluginCallHandshakesOnlyThatPlugin(t *testing.T) {
	started := selectionFixture(t, nil, "alpha", "beta", "gamma")
	for _, args := range [][]string{
		{"beta", "run"},
		{"beta", "--help"},
		{"beta", "--version"},
		{"--profile", "p", "beta", "run"},
		{"--profile=p", "beta", "run"},
	} {
		out, err := invoke(t, "", args...)
		require.NoError(t, err, "%v: %s", args, out)
		assert.Contains(t, out, "ran capsulectl-beta")
		assert.Equal(t, []string{"beta"}, started(), "%v starts beta alone", args)
	}
}

func TestABrokenPluginFailsOnlyItsOwnCommand(t *testing.T) {
	started := selectionFixture(t, []string{"bad"}, "good", "bad")
	out, err := invoke(t, "", "good", "run")
	require.NoError(t, err, out)
	assert.Contains(t, out, "ran capsulectl-good")
	assert.Equal(t, []string{"good"}, started(), "the broken plugin is not started by a call that does not name it")

	_, err = invoke(t, "", "profile", "list")
	require.NoError(t, err)
	assert.Empty(t, started())

	_, err = invoke(t, "", "bad", "run")
	require.Error(t, err, "the broken plugin still fails the command that names it")
	assert.Equal(t, []string{"bad"}, started())
}

func TestWhatListsPluginsStillStartsEveryOne(t *testing.T) {
	started := selectionFixture(t, nil, "alpha", "beta", "gamma")
	for _, args := range [][]string{{"--help"}, {}, {"plugin", "ls"}, {"doctor"}, {"help"}, {"nosuchcommand"}} {
		_, _ = invoke(t, "", args...)
		// plugin ls and doctor also scan for themselves, so a plugin may start twice.
		got := started()
		for _, name := range []string{"alpha", "beta", "gamma"} {
			assert.Contains(t, got, name, "%v starts every plugin", args)
		}
	}
}

// NewCommand is the complete tree: a caller that builds it before choosing the
// arguments (SetArgs) reaches every plugin whatever the process was started with.
func TestNewCommandReachesEveryPlugin(t *testing.T) {
	started := selectionFixture(t, nil, "alpha", "beta")
	c := NewCommand()
	assert.ElementsMatch(t, []string{"alpha", "beta"}, started())
	var out strings.Builder
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs([]string{"alpha", "run"})
	require.NoError(t, c.ExecuteContext(t.Context()))
	assert.Contains(t, out.String(), "ran capsulectl-alpha")
}

func TestPluginSelection(t *testing.T) {
	root := NewCommandFor([]string{"--version"}) // core commands only is enough for Find
	for _, tc := range []struct {
		args []string
		want pluginSelection
	}{
		{nil, selectAllPlugins},
		{[]string{"--help"}, selectAllPlugins},
		{[]string{"--version"}, pluginSelection{}},
		{[]string{"profile", "list"}, pluginSelection{}},
		{[]string{"--profile", "x", "profile", "list"}, pluginSelection{}},
		{[]string{"--profile", "x", "book", "--version"}, pluginSelection{names: []string{"book"}}},
		{[]string{"--profile=x", "book"}, pluginSelection{names: []string{"book"}}},
		{[]string{"doctor"}, selectAllPlugins},
		{[]string{"doctor", "--install-check"}, pluginSelection{}},
		{[]string{"doctor", "--install-check=true"}, pluginSelection{}},
		{[]string{"doctor", "--install-check=false"}, selectAllPlugins},
		{[]string{"doctor", "--install-check", "--install-check=false"}, selectAllPlugins},
		{[]string{"doctor", "--expect-version", "--install-check"}, selectAllPlugins},
		{[]string{"doctor", "--profile", "x", "--install-check"}, pluginSelection{}},
		{[]string{"doctor", "--profile", "--install-check", "--profile", "x"}, selectAllPlugins},
		{[]string{"doctor", "--", "--install-check"}, selectAllPlugins},
		{[]string{"-v=true"}, pluginSelection{}},
		{[]string{"-h=true", "--version"}, selectAllPlugins},
		{[]string{"-v"}, pluginSelection{}},
		{[]string{"--version=true"}, pluginSelection{}},
		{[]string{"--version=false"}, selectAllPlugins},
		{[]string{"--help", "--version"}, selectAllPlugins},
		{[]string{"-h", "-v"}, selectAllPlugins},
		{[]string{"plugin", "ls"}, pluginSelection{}},
		{[]string{"--", "book"}, selectAllPlugins},
	} {
		assert.Equal(t, tc.want, selectPlugins(root, tc.args), "%v", tc.args)
	}
}

// A command a plugin owns (bundle, store init, a checkpoint cadence) starts
// the owner alone, and a missing owner is the same error as before.
func TestOwnerForwardingHandshakesOnlyTheOwner(t *testing.T) {
	started := selectionFixture(t, nil, "deal", "alpha", "beta")
	owned := ownedProfile(t, "sqlite", "deal")
	for _, args := range [][]string{
		{"bundle", "--profile", owned.Name, "--root", "abc"},
	} {
		out, err := invoke(t, "", args...)
		require.NoError(t, err, "%v: %s", args, out)
		assert.Contains(t, out, "ran capsulectl-deal")
		assert.Equal(t, []string{"deal"}, started(), "%v starts the owner alone", args)
	}

	// store init reaches the owner through delegateLog (ForwardToPlugin).
	jsonl := ownedProfile(t, "jsonl", "deal")
	out, err := invoke(t, "", "store", "init", "--profile", jsonl.Name)
	require.NoError(t, err, out)
	assert.Contains(t, out, "ran capsulectl-deal")
	assert.Equal(t, []string{"deal"}, started(), "store init starts the owner alone")

	ghost := ownedProfile(t, "sqlite", "ghost")
	_, err = invoke(t, "", "bundle", "--profile", ghost.Name, "--root", "abc")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "the capsulectl-ghost plugin, which is not installed")
	assert.Empty(t, started(), "a missing owner starts no other plugin")
}

func TestCadenceAndDoctorChecksHandshakeOnlyTheOwner(t *testing.T) {
	home, root, _ := dealHome(t, "")
	log := filepath.Join(t.TempDir(), "handshakes")
	for _, name := range []string{"alpha", "beta"} {
		writeLauncher(t, root, "capsulectl-"+name, handshakeLauncher(name, log, false), 0o755)
	}
	started := func() []string {
		raw, err := os.ReadFile(log)
		if os.IsNotExist(err) {
			return nil
		}
		require.NoError(t, err)
		require.NoError(t, os.Remove(log))
		return strings.Fields(string(raw))
	}
	// The cadence heals a group-writable home and discovers the owner again.
	require.NoError(t, os.Chmod(home, 0o775))
	lines, rest, err := cadenceLines(t)
	require.NoError(t, err, rest)
	assert.Contains(t, lines, "plugin_root_healed", rest)
	assert.Empty(t, started(), "the cadence and its rediscovery after healing start the owner alone")

	check, _ := pluginInstallCheck("deal")
	assert.Equal(t, true, check["installed"])
	assert.Empty(t, started(), "doctor --install-check looks up the owner alone")
}

func TestARefusedLauncherDoesNotShadowALaterRoot(t *testing.T) {
	first, second := pluginRoot(t), t.TempDir()
	require.NoError(t, os.Chmod(second, 0o755))
	t.Setenv("CAPSULECTL_PLUGIN_ROOTS", first+string(os.PathListSeparator)+second)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	log := filepath.Join(t.TempDir(), "handshakes")
	writeLauncher(t, first, "capsulectl-beta", handshakeLauncher("beta", log, false), 0o775) // group-writable: refused
	writeLauncher(t, first, "capsulectl-alpha", handshakeLauncher("alpha", log, false), 0o755)
	writeLauncher(t, second, "capsulectl-beta", handshakeLauncher("beta", log, false), 0o755)
	out, err := invoke(t, "", "beta", "run")
	require.NoError(t, err, out)
	assert.Contains(t, out, "ran capsulectl-beta")
	raw, err := os.ReadFile(log)
	require.NoError(t, err)
	assert.Equal(t, []string{"beta"}, strings.Fields(string(raw)), "the refused launcher never ran; alpha was not started")
}

func TestNarrationPacksHandshakeOnlyTheOwner(t *testing.T) {
	started := selectionFixture(t, nil, "deal", "alpha", "beta")
	_, err := profilePacks(ownedProfile(t, "sqlite", "deal"))
	require.NoError(t, err)
	assert.Equal(t, []string{"deal"}, started())
}

// Shell completion asks for the command names, plugins included.
func TestCompletionListsEveryPlugin(t *testing.T) {
	started := selectionFixture(t, nil, "alpha", "beta")
	out, err := invoke(t, "", "__complete", "")
	require.NoError(t, err, out)
	assert.Contains(t, out, "alpha")
	assert.Contains(t, out, "beta")
	assert.ElementsMatch(t, []string{"alpha", "beta"}, started())
	_, err = invoke(t, "", "completion", "bash")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"alpha", "beta"}, started())
}

// plugin ls starts each launcher once: one that hangs costs one wait.
func TestPluginLsStartsEachLauncherOnce(t *testing.T) {
	started := selectionFixture(t, nil, "alpha", "beta")
	_, err := invoke(t, "", "plugin", "ls")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"alpha", "beta"}, started())
}

// plugin remove and install skip discovery by the arguments NewCommandFor is
// given, not by the process's own.
func TestManagementSkipsDiscoveryByTheGivenArguments(t *testing.T) {
	started := selectionFixture(t, nil, "alpha", "beta")
	oldArgs := os.Args
	os.Args = []string{"capsulectl", "profile", "list"}
	defer func() { os.Args = oldArgs }()
	NewCommandFor([]string{"plugin", "remove", "alpha"})
	assert.Empty(t, started())
}
