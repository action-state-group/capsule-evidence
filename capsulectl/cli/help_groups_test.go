// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type helpSection struct {
	Title    string
	Commands []string
}

// helpSections reads the command headings of a help text, in order, with the
// command names listed under each. It reads every heading that lists
// commands, cobra's own "Available Commands:" and "Additional Commands:"
// included, so a command outside the verb groups shows up.
func helpSections(t *testing.T, out string) []helpSection {
	t.Helper()
	var sections []helpSection
	var current *helpSection
	for _, line := range strings.Split(out, "\n") {
		switch {
		case line == "":
			current = nil
		case !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") && line != "Usage:" && !strings.HasSuffix(line, "Flags:"):
			sections = append(sections, helpSection{Title: line})
			current = &sections[len(sections)-1]
		case current != nil && strings.HasPrefix(line, "  "):
			current.Commands = append(current.Commands, strings.Fields(line)[0])
		}
	}
	return sections
}

var coreRootRecord = []string{"emit", "hook", "import", "publish", "record", "seal"}
var coreRootAsk = []string{"ask", "commitment", "mailbox", "request", "respond"}
var coreRootVerify = []string{"verify"}
var coreRootShow = []string{"bundle", "disclose", "get", "permalink", "show"}
var coreRootSetUp = []string{"doctor", "key", "plugin", "profile", "store"}

func coreRootExpert(extra ...string) []string {
	names := []string{"cll", "completion", "countersign", "help", "http"}
	names = append(names, extra...)
	slices.Sort(names)
	return names
}

func assertEachOnce(t *testing.T, sections []helpSection) {
	t.Helper()
	seen := map[string]int{}
	for _, s := range sections {
		for _, name := range s.Commands {
			seen[name]++
		}
	}
	for name, n := range seen {
		assert.Equal(t, 1, n, "%s is listed once", name)
	}
}

func TestRootHelpGroupsByVerbWithoutPlugins(t *testing.T) {
	pluginRoot(t)
	out, err := invoke(t, "", "help", "all")
	require.NoError(t, err)
	sections := helpSections(t, out)
	assert.Equal(t, []helpSection{
		{"Record:", coreRootRecord},
		{"Ask:", coreRootAsk},
		{"Verify:", coreRootVerify},
		{"Show:", coreRootShow},
		{"Set up:", coreRootSetUp},
		{"Expert:", coreRootExpert()},
	}, sections, out)
	assertEachOnce(t, sections)
}

func TestRootHelpGroupsDiscoveredPluginsUnderExpert(t *testing.T) {
	root := pluginRoot(t)
	for _, name := range []string{"book", "deal", "ledger"} {
		writeLauncher(t, root, "capsulectl-"+name, strings.Replace(fakePlugin, `"name":"guard"`, `"name":"`+name+`"`, 1), 0o755)
	}
	// A launcher whose handshake is refused still answers its name.
	writeLauncher(t, root, "capsulectl-stale", strings.Replace(strings.Replace(fakePlugin, `"name":"guard"`, `"name":"stale"`, 1), "cli-plugin/v1", "cli-plugin/v2", 1), 0o755)

	out, err := invoke(t, "", "help", "all")
	require.NoError(t, err)
	sections := helpSections(t, out)
	assert.Equal(t, []helpSection{
		{"Record:", coreRootRecord},
		{"Ask:", coreRootAsk},
		{"Verify:", coreRootVerify},
		{"Show:", coreRootShow},
		{"Set up:", coreRootSetUp},
		{"Expert:", coreRootExpert("book", "deal", "ledger", "stale")},
	}, sections, out)
	assertEachOnce(t, sections)

	// book, deal and ledger are the discovered plugins, not refusals.
	c := NewCommand()
	for _, cmd := range c.Commands() {
		switch cmd.Name() {
		case "book", "deal", "ledger":
			assert.Equal(t, cmd.Name(), cmd.Annotations[pluginAnnotation])
		case "stale":
			assert.Empty(t, cmd.Annotations[pluginAnnotation])
		}
	}
}

// The company plugins the core once named are grouped as any other discovered
// plugin: under Expert (settlement was under Verify and result under Record
// while the core listed them).
func TestRootHelpGroupsFormerlyNamedPluginsUnderExpert(t *testing.T) {
	root := pluginRoot(t)
	names := []string{"calibration", "contract", "discover", "judge", "map", "result", "settlement"}
	for _, name := range names {
		writeLauncher(t, root, "capsulectl-"+name, strings.Replace(fakePlugin, `"name":"guard"`, `"name":"`+name+`"`, 1), 0o755)
	}
	out, err := invoke(t, "", "help", "all")
	require.NoError(t, err)
	sections := helpSections(t, out)
	assert.Equal(t, []helpSection{
		{"Record:", coreRootRecord},
		{"Ask:", coreRootAsk},
		{"Verify:", coreRootVerify},
		{"Show:", coreRootShow},
		{"Set up:", coreRootSetUp},
		{"Expert:", coreRootExpert(names...)},
	}, sections, out)
	assertEachOnce(t, sections)
}

// Every core command at the root is placed by coreHelpGroup, so a new command
// is put under a verb or Expert on purpose, not by the Expert default.
func TestEveryCoreRootCommandHasAHelpGroup(t *testing.T) {
	for _, cmd := range newCommand(false, nil).Commands() {
		if cmd.Hidden {
			continue
		}
		assert.Contains(t, coreHelpGroup, cmd.Name(), "place %s in coreHelpGroup", cmd.Name())
	}
}

// store has only init, so its summary must not promise verification.
func TestStoreHelpSaysItOnlyInitializes(t *testing.T) {
	pluginRoot(t)
	const summary = "Initialize the profile's artifact and CLL store"

	out, err := invoke(t, "", "help", "all")
	require.NoError(t, err)
	var listed []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == "store" {
			listed = append(listed, strings.Join(f[1:], " "))
		}
	}
	assert.Equal(t, []string{summary}, listed, out)

	out, err = invoke(t, "", "store", "--help")
	require.NoError(t, err)
	first, _, _ := strings.Cut(out, "\n")
	assert.Equal(t, summary, first, out)
}

func TestMixedVerbParentsGroupTheirOwnHelp(t *testing.T) {
	pluginRoot(t)
	cases := map[string][]helpSection{
		"cll":         {{"Record:", []string{"append", "checkpoint"}}, {"Verify:", []string{"verify"}}, {"Show:", []string{"list"}}},
		"commitment":  {{"Ask:", []string{"find"}}, {"Expert:", []string{"publish"}}},
		"countersign": {{"Ask:", []string{"request"}}, {"Verify:", []string{"verify"}}},
		"mailbox":     {{"Ask:", []string{"ask", "inbox", "poll", "reply"}}, {"Expert:", []string{"key"}}},
		// A parent of one verb keeps cobra's plain list.
		"profile": {{"Available Commands:", []string{"create", "list", "retire", "show", "update"}}},
	}
	for parent, want := range cases {
		t.Run(parent, func(t *testing.T) {
			out, err := invoke(t, "", parent, "--help")
			require.NoError(t, err)
			assert.Equal(t, want, helpSections(t, out), out)
		})
	}
}

func runHelp(t *testing.T, root *cobra.Command, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append(args, "--help"))
	require.NoError(t, root.ExecuteContext(t.Context()))
	return out.String()
}

func leaf(name, group string, hidden bool) *cobra.Command {
	return &cobra.Command{Use: name, Short: name, GroupID: group, Hidden: hidden, RunE: func(*cobra.Command, []string) error { return nil }}
}

// runAll is root's `help all`.
func runAll(t *testing.T, root *cobra.Command) string {
	t.Helper()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"help", "all"})
	require.NoError(t, root.ExecuteContext(t.Context()))
	return out.String()
}

// ledgerPlugin builds a fresh plugin tree each call: grouping writes GroupID
// and groups into the commands it is given.
func ledgerPlugin() *cobra.Command {
	ledger := &cobra.Command{Use: "ledger", Short: "ledger"}
	ledger.AddCommand(
		leaf("history", groupShow, false),
		leaf("request", groupAsk, false),
		leaf("open", "", false),          // no group: Expert
		leaf("audit", groupVerify, true), // hidden and alone in Verify: no heading
	)
	ledger.InitDefaultHelpCmd() // an initialized help child is listed under Expert
	return NewPluginCommand(PluginMetadata{Name: "ledger", Vendor: "t", Subcommands: []string{"history"}}, ledger)
}

func TestAPluginGroupsItsSubcommandsThroughNewPluginCommand(t *testing.T) {
	oldRunning := runningPlugin
	t.Cleanup(func() { runningPlugin = oldRunning })
	sections := helpSections(t, runHelp(t, ledgerPlugin(), "ledger"))
	assert.Equal(t, []helpSection{
		{"Ask:", []string{"request"}},
		{"Show:", []string{"history"}},
		{"Expert:", []string{"help", "open"}},
	}, sections)

	// The plugin's root help lists its own command, and no core command.
	rootHelp := runHelp(t, ledgerPlugin())
	rootSections := helpSections(t, rootHelp)
	assert.Equal(t, []helpSection{{"Expert:", []string{"help", "ledger"}}}, rootSections, rootHelp)

	// A grouped plugin still answers the handshake, so discovery finds it.
	root := ledgerPlugin()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs([]string{"cli-plugin-metadata"})
	require.NoError(t, root.ExecuteContext(t.Context()))
	var info pluginInfo
	require.NoError(t, json.Unmarshal(buf.Bytes(), &info), buf.String())
	assert.Equal(t, "ledger", info.Name)
	assert.Equal(t, []string{"history"}, info.Subcommands)
}

func TestAHiddenChildAloneInTheDefaultGroupAddsNoHeading(t *testing.T) {
	parent := &cobra.Command{Use: "ledger", Short: "ledger"}
	parent.AddCommand(leaf("history", groupShow, false), leaf("internal", "", true))
	out := runHelp(t, NewCommandWith(parent), "ledger")
	assert.Equal(t, []helpSection{{"Show:", []string{"history"}}}, helpSections(t, out), out)
}

// An initialized help child, which cobra lists though it is not an
// available command, keeps Expert when it is alone there.
func TestAnInitializedHelpChildAloneUnderExpertIsListed(t *testing.T) {
	parent := &cobra.Command{Use: "ledger", Short: "ledger"}
	parent.AddCommand(leaf("history", groupShow, false))
	parent.InitDefaultHelpCmd()
	out := runHelp(t, NewCommandWith(parent), "ledger")
	assert.Equal(t, []helpSection{{"Show:", []string{"history"}}, {"Expert:", []string{"help"}}}, helpSections(t, out), out)
}

func TestCallerGroupsWinOverTheCoreMap(t *testing.T) {
	// An explicit GroupID on a replacement wins; a replacement without one
	// takes the core command's place.
	getAsExpert := leaf("get", groupExpert, false)
	out := runAll(t, NewCommandWith(getAsExpert, leaf("seal", "", false)))
	sections := helpSections(t, out)
	require.NotEmpty(t, sections)
	assert.Contains(t, sections[len(sections)-1].Commands, "get")
	assert.NotContains(t, runHelp(t, NewCommandWith(leaf("get", groupExpert, false)), "show"), "\n  get ")
	assert.Equal(t, helpSection{"Record:", coreRootRecord}, sections[0])
	assertEachOnce(t, sections)

	// Groups a caller registered with AddGroup are kept as it set them.
	parent := &cobra.Command{Use: "ledger", Short: "ledger"}
	parent.AddGroup(&cobra.Group{ID: "mine", Title: "Mine:"})
	parent.AddCommand(leaf("history", "mine", false), leaf("open", "", false))
	out = runHelp(t, NewCommandWith(parent), "ledger")
	assert.Equal(t, []helpSection{{"Mine:", []string{"history"}}, {"Additional Commands:", []string{"open"}}}, helpSections(t, out), out)
}

// A plugin's --help is headed by the plugin, lists its own commands, and says
// what it leaves out and what it adds to the core's (capsule-cli#722).
func TestAPluginsHelpIsThePlugins(t *testing.T) {
	oldRunning, oldGrafts, oldExtensions := runningPlugin, grafts, bundleExtensions
	t.Cleanup(func() { runningPlugin, grafts, bundleExtensions = oldRunning, oldGrafts, oldExtensions })
	GraftCommand([]string{"cll", "checkpoint"}, func() *cobra.Command { return leaf("cadence", "", false) })
	GraftCommand([]string{"cll", "checkpoint"}, func() *cobra.Command { return leaf("other", "", false) })
	ExtendBundle(BundleExtension{Flags: func(f *pflag.FlagSet, use string) {
		if use == "bundle" {
			f.String("deal", "", "a deal")
		}
	}})
	plugin := func() *cobra.Command {
		return NewPluginCommand(PluginMetadata{Name: "deal", Vendor: "t"}, leaf("offer", "", false))
	}
	out := runHelp(t, plugin())
	assert.True(t, strings.HasPrefix(out, "The capsulectl deal plugin. The commands listed here are the plugin's own.\n"), out)
	assert.Contains(t, out, "Core commands run here too; `capsulectl help all` lists them.")
	assert.Contains(t, out, "  capsulectl deal cll checkpoint cadence\n  capsulectl deal cll checkpoint other\n  capsulectl deal bundle --deal\n")
	assert.Equal(t, 1, strings.Count(out, "capsulectl deal cll checkpoint cadence"), out)
	assert.NotContains(t, out, "Record what an agent did, ask for evidence")
	listed := out[strings.Index(out, "Expert:"):strings.Index(out, "Flags:")]
	assert.Contains(t, listed, "\n  offer ")
	for _, core := range []string{"publish", "bundle", "cll", "profile", "plugin", "store"} {
		assert.NotContains(t, listed, "\n  "+core+" ")
	}
	// What the help names runs as written.
	assert.Contains(t, runHelp(t, plugin(), "cll", "checkpoint", "cadence"), "capsulectl deal cll checkpoint cadence")
	// A core command left out of the help still runs (capsule-cli#236).
	assert.Contains(t, runHelp(t, plugin(), "profile"), "capsulectl deal profile")
	root := plugin()
	root.SetOut(io.Discard)
	root.SetArgs([]string{"plugin", "ls"})
	t.Setenv("HOME", t.TempDir())
	assert.NoError(t, root.ExecuteContext(t.Context()))
}
