// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// firstPartyLauncher is a stand-in for capsulectl-book or capsulectl-deal:
// it answers the handshake and prints what it was run with, the profile it
// inherited included.
func firstPartyLauncher(name string) string {
	return `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"` + name + `","vendor":"action-state-group","version":"test","plugin_api":"cli-plugin/v1"}'
  exit 0
fi
echo "ran capsulectl-` + name + `: $* | profile=$CAPSULECTL_PROFILE"
`
}

// firstPartyPlugins installs both stand-ins on a trusted root.
func firstPartyPlugins(t *testing.T) {
	t.Helper()
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-"+"book", firstPartyLauncher("book"), 0o755)
	writeLauncher(t, root, "capsulectl-"+"deal", firstPartyLauncher("deal"), 0o755)
}

// A plain profile needs no plugin: publish, a checkpoint, a bundle and its
// verification all run in the core with no plugin installed.
func TestPlainProfileRunsWithoutPlugins(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	pluginRoot(t) // an empty root: no plugin anywhere
	p, _ := profileFixture(t)
	p.Type, p.Log = "jsonl", LogCLL
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err)
	request := filepath.Join(t.TempDir(), "request.json")
	require.NoError(t, os.WriteFile(request, requestFixture(t), 0o600))
	out, err := invoke(t, "", "publish", "--profile", p.Name, "--request", request)
	require.NoError(t, err, out)
	var published Publication
	require.NoError(t, json.Unmarshal([]byte(out), &published))
	assert.Equal(t, "appended", published.State)
	_, err = invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
	require.NoError(t, err)
	bundle := filepath.Join(t.TempDir(), "bundle.json")
	_, err = invoke(t, "", "bundle", "--profile", p.Name, "--root", published.CapsuleID, "--out", bundle)
	require.NoError(t, err)
	result, err := verifyBundleOutput(t, bundle)
	require.NoError(t, err)
	assert.Equal(t, "VALID", result["verdict"])
	assert.NoDirExists(t, filepath.Join(p.Connection.Database, "book"), "a plain profile keeps no book")
}

// A book profile's log is kept by capsulectl-book: without it, every
// command that would reach the book says so, before it reads or writes
// anything.
func TestBookProfileNeedsTheBookPlugin(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	pluginRoot(t)
	p, _ := profileFixture(t)
	p.Type = "jsonl"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))
	p.Log = "book"
	require.NoError(t, SaveProfile(p, true))
	for _, args := range [][]string{
		{"store", "init"},
		{"publish", "--request", "unread.json"},
		{"cll", "list"},
		{"cll", "append", "--capsule", "unread.json"},
		{"cll", "checkpoint", "create"},
		{"bundle", "--root", strings.Repeat("ab", 32)},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			_, err := invoke(t, "", append(args, "--profile", p.Name)...)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "needs the capsulectl-book plugin, which is not installed")
			assert.Equal(t, 2, ExitCode(err))
		})
	}
	assert.NoDirExists(t, p.Connection.Database, "nothing was written")
}

// --profile reaches a plugin wherever it is written: before the plugin's
// name (in its arguments, and as CAPSULECTL_PROFILE for the commands it runs
// back in the core), or after it; when it is given twice the later wins, as
// it does for every flag.
func TestProfileReachesThePlugin(t *testing.T) {
	firstPartyPlugins(t)
	for _, tc := range []struct {
		args          []string
		ran, inherits string
	}{
		{[]string{"--profile", "a", "deal", "list"}, "--profile a list", "a"},
		{[]string{"deal", "list", "--profile", "b"}, "list --profile b", "b"},
		{[]string{"deal", "--profile=c", "list"}, "--profile=c list", "c"},
		{[]string{"--profile", "a", "deal", "list", "--profile", "b"}, "--profile a list --profile b", "b"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			out, err := invoke(t, "", tc.args...)
			require.NoError(t, err, out)
			assert.Contains(t, out, "ran capsulectl-deal: "+tc.ran+" | profile="+tc.inherits)
		})
	}
}

// A CAPSULECTL_PROFILE exported in the operator's shell selects nothing: the
// plugin sees only the profile this run selected.
func TestAStrayProfileExportDoesNotReachThePlugin(t *testing.T) {
	firstPartyPlugins(t)
	t.Setenv(ProfileEnv, "prod")
	t.Setenv("CAPSULECTL_PLUGIN_API", "")
	out, err := invoke(t, "", "deal", "list")
	require.NoError(t, err, out)
	assert.Contains(t, out, "ran capsulectl-deal: list | profile=\n")
	out, err = invoke(t, "", "deal", "list", "--profile", "b")
	require.NoError(t, err, out)
	assert.Contains(t, out, "| profile=b")

	// Inside a plugin run (a core callback that hands on to a plugin again),
	// the profile the run selected still travels.
	t.Setenv("CAPSULECTL_PLUGIN_API", PluginAPI)
	t.Setenv(ProfileEnv, "a")
	out, err = invoke(t, "", "deal", "list")
	require.NoError(t, err, out)
	assert.Contains(t, out, "| profile=a\n")
}

// A command run back in the core from a plugin uses the profile the plugin
// was run with (CAPSULECTL_PROFILE), unless it names its own.
func TestSelectedFallsBackToTheInheritedProfile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, name := range []string{"inherited", "named"} {
		p, _ := profileFixture(t)
		p.Name = name
		require.NoError(t, SaveProfile(p, false))
	}
	selected := func(args ...string) string {
		var got string
		c := &cobra.Command{Use: "x", RunE: func(c *cobra.Command, _ []string) error {
			p, err := Selected(c)
			got = p.Name
			return err
		}}
		c.Flags().String("profile", "", "")
		c.SetArgs(args)
		require.NoError(t, c.Execute())
		return got
	}
	t.Setenv(ProfileEnv, "inherited")
	t.Setenv("CAPSULECTL_PLUGIN_API", "")
	_, err := invoke(t, "", "cll", "list")
	require.ErrorIs(t, err, ErrInput, "outside a plugin run the variable selects nothing")
	t.Setenv("CAPSULECTL_PLUGIN_API", PluginAPI)
	assert.Equal(t, "inherited", selected())
	assert.Equal(t, "named", selected("--profile", "named"), "--profile wins over the inherited one")
	t.Setenv(ProfileEnv, "")
	_, err = invoke(t, "", "cll", "list")
	require.ErrorIs(t, err, ErrInput, "neither: the command says it needs --profile")
}

// CommandLine rebuilds what a command parsed, so a delegated command runs
// in the plugin exactly as it was asked for here.
func TestCommandLineRebuildsTheInvocation(t *testing.T) {
	var got []string
	root := &cobra.Command{Use: "capsulectl"}
	root.PersistentFlags().String("profile", "", "")
	cll := &cobra.Command{Use: "cll"}
	list := &cobra.Command{Use: "list", RunE: func(c *cobra.Command, args []string) error {
		got = CommandLine(c, args)
		return nil
	}}
	list.Flags().Int("limit", 100, "")
	list.Flags().StringSlice("suppress", nil, "")
	list.Flags().Bool("all", false, "")
	cll.AddCommand(list)
	root.AddCommand(cll)
	root.SetArgs([]string{"--profile", "a", "cll", "list", "--limit", "5", "--suppress", "x", "--suppress", "y,z", "--all", "pos"})
	require.NoError(t, root.Execute())
	assert.Equal(t, []string{"cll", "list", "--all=true", "--limit=5", "--profile=a", "--suppress=x", "--suppress=y", "--suppress=z", "--", "pos"}, got)
}

// A plugin's exit code is capsulectl's, with nothing added to what the
// plugin said; it reads as the error class of its code.
func TestAPluginsExitIsCapsulectls(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-"+"deal", `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"deal","vendor":"v","version":"1","plugin_api":"cli-plugin/v1"}'
  exit 0
fi
echo "capsulectl-deal: invalid input" >&2
exit 2
`, 0o755)
	_, err := invoke(t, "", "deal", "list")
	require.Error(t, err)
	assert.Equal(t, 2, ExitCode(err))
	assert.ErrorIs(t, err, ErrInput)
	assert.Empty(t, SafeError(err), "the plugin already said why")
}

func TestAPluginKilledBySignalSaysSo(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-"+"deal", `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"deal","vendor":"v","version":"1","plugin_api":"cli-plugin/v1"}'
  exit 0
fi
kill -9 $$
`, 0o755)
	_, err := invoke(t, "", "deal", "list")
	require.Error(t, err)
	assert.Equal(t, 1, ExitCode(err))
	assert.Contains(t, SafeError(err), "plugin stopped")
	assert.Contains(t, SafeError(err), "signal: killed")
}

func TestAPluginThatCannotStartIsNamed(t *testing.T) {
	root := pluginRoot(t)
	path := writeLauncher(t, root, "capsulectl-"+"deal", "#!/nonexistent/interpreter\n", 0o755)
	c := &cobra.Command{}
	c.SetContext(t.Context())
	err := execPlugin(c, pluginInfo{Name: "deal", path: path}, []string{"list"})
	require.Error(t, err)
	assert.Equal(t, 1, ExitCode(err))
	assert.Contains(t, SafeError(err), "plugin deal could not be started")
}

// withholdLog is a plugin's open log; Bundle notes the request it got.
type withholdLog struct {
	OwnedLog
	got *LogBundleRequest
}

func (w *withholdLog) Bundle(_ context.Context, req LogBundleRequest) ([]byte, error) {
	w.got = &req
	return []byte(`{"bundle_kind":"evidence-bundle/v2"}`), nil
}
func (w *withholdLog) Release() error { return nil }

// withholdLogWith adds the capability marker.
type withholdLogWith struct{ *withholdLog }

func (withholdLogWith) WithholdsPayloads() bool { return true }

type withholdBackend struct {
	LogBackend
	log OwnedLog
}

func (b withholdBackend) Open(context.Context, Profile, ArtifactStore) (OwnedLog, error) {
	return b.log, nil
}

// A plugin log gets --withhold-payload only when it says it honors it; one
// that does not is refused before Bundle is called, so it cannot disclose the
// payloads the caller asked to leave out.
func TestDiscloseWithholdPayloadReachesOnlyALogThatHonorsIt(t *testing.T) {
	p := ownedProfile(t, "jsonl", "ledger")
	previous := runningPlugin
	runningPlugin = "ledger"
	t.Cleanup(func() { runningPlugin = previous; delete(logBackends, "ledger") })
	require.NoError(t, os.MkdirAll(p.Connection.Database, 0o755))
	root := strings.Repeat("cd", 32)
	id := strings.Repeat("ab", 32)
	args := []string{"disclose", "--profile", p.Name, "--root", root, "--payloads", "selected", "--withhold-payload", id}

	plain := &withholdLog{}
	RegisterLogBackend("ledger", withholdBackend{log: plain})
	_, err := invoke(t, "", args...)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "does not support --withhold-payload")
	assert.Nil(t, plain.got, "Bundle is not called")

	honoring := &withholdLog{}
	RegisterLogBackend("ledger", withholdBackend{log: withholdLogWith{honoring}})
	_, err = invoke(t, "", args...)
	require.NoError(t, err)
	require.NotNil(t, honoring.got)
	assert.Equal(t, map[string]bool{id: true}, honoring.got.Withhold)
	assert.Equal(t, "selected", honoring.got.Payloads)

	// Without the flag the request carries none, for either kind of log.
	plain.got = nil
	RegisterLogBackend("ledger", withholdBackend{log: plain})
	_, err = invoke(t, "", "disclose", "--profile", p.Name, "--root", root, "--payloads", "selected")
	require.NoError(t, err)
	require.NotNil(t, plain.got)
	assert.Empty(t, plain.got.Withhold)

	// All with the flag is refused before the plugin is reached.
	honoring.got = nil
	RegisterLogBackend("ledger", withholdBackend{log: withholdLogWith{honoring}})
	_, err = invoke(t, "", "disclose", "--profile", p.Name, "--root", root, "--withhold-payload", id)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "needs --payloads selected")
	assert.Nil(t, honoring.got)
}

// A bundle extension handles disclose first; one that never heard of
// --withhold-payload must not run when it is set, nor be combined with it.
func TestWithholdPayloadNeverReachesAnExtensionThatDoesNotDeclareIt(t *testing.T) {
	previous := bundleExtensions
	t.Cleanup(func() { bundleExtensions = previous })
	pluginRoot(t)
	p := ownedProfile(t, "jsonl", LogCLL)
	_ = p
	root := strings.Repeat("cd", 32)
	id := strings.Repeat("ab", 32)
	var ran []string
	ExtendBundle(BundleExtension{
		Withholds: true,
		Flags:     func(f *pflag.FlagSet, use string) { f.String("honoring-case", "", "honoring") },
		Run: func(c *cobra.Command, use string) (bool, error) {
			if honoring, _ := c.Flags().GetString("honoring-case"); honoring == "" {
				return false, nil
			}
			ran = append(ran, "honoring")
			return true, nil
		},
	})
	ExtendBundle(BundleExtension{
		Flags: func(f *pflag.FlagSet, use string) { f.String("legacy-case", "", "legacy") },
		Run: func(c *cobra.Command, use string) (bool, error) {
			ran = append(ran, "legacy")
			return true, nil
		},
	})
	base := []string{"disclose", "--profile", p.Name, "--root", root, "--payloads", "selected", "--withhold-payload", id}

	// The legacy extension's flag with the option: refused, nothing run.
	_, err := invoke(t, "", append(base, "--legacy-case", "x")...)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "--legacy-case does not support --withhold-payload")
	assert.Empty(t, ran)

	// An extension that declares it is still handed the run.
	_, err = invoke(t, "", append(base, "--honoring-case", "x")...)
	require.NoError(t, err)
	assert.Equal(t, []string{"honoring"}, ran)

	// An honoring extension that takes the run first does not hide the refusal.
	ran = nil
	_, err = invoke(t, "", append(base, "--honoring-case", "x", "--legacy-case", "x")...)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "--legacy-case does not support --withhold-payload")
	assert.Empty(t, ran)

	// Without the option the legacy extension runs as before.
	ran = nil
	_, err = invoke(t, "", "disclose", "--profile", p.Name, "--root", root, "--legacy-case", "x")
	require.NoError(t, err)
	assert.Equal(t, []string{"legacy"}, ran)
}
