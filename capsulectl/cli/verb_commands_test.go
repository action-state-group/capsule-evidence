// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func verbCommandNames(t *testing.T, verb string) []string {
	t.Helper()
	root := newCommand(false, nil)
	var names []string
	for _, c := range verbPaths(root, verb) {
		names = append(names, strings.TrimPrefix(c.CommandPath(), root.Name()+" "))
	}
	return names
}

func verbLine(verb string) string {
	for _, v := range verbs {
		if v.id == verb {
			return v.line
		}
	}
	return ""
}

// The first screen shows the verbs before anything else, names a command to
// start with for each, and stays short with every company plugin installed.
func TestTheFirstScreenShowsTheVerbs(t *testing.T) {
	root := pluginRoot(t)
	for _, name := range []string{"actionstate", "book", "calibration", "contract", "deal", "discover", "judge", "map", "presentation", "result", "settlement"} {
		writeLauncher(t, root, "capsulectl-"+name, strings.Replace(fakePlugin, `"name":"guard"`, `"name":"`+name+`"`, 1), 0o755)
	}
	out, err := invoke(t, "", "--help")
	require.NoError(t, err)
	assert.LessOrEqual(t, strings.Count(out, "\n"), 24, out)

	at := 0
	for _, want := range []string{"Verbs:", "\n  record ", "first: capsulectl publish", "\n  ask ", "first: capsulectl request",
		"\n  verify ", "first: capsulectl verify --bundle FILE", "\n  show ", "first: capsulectl bundle", "Before you record, ask or show", "verifying a bundle needs none:", "also: plugin install, doctor", "A first record: capsulectl profile create --help", "capsulectl help all"} {
		i := strings.Index(out[at:], want)
		require.GreaterOrEqual(t, i, 0, "%q after what precedes it:\n%s", want, out)
		at += i
	}
	// No plugin adds a verb, or is named, here.
	for _, name := range []string{"check", "actionstate", "deal", "book"} {
		assert.NotRegexp(t, `\b`+name+`\b`, out)
	}
	for _, v := range verbs {
		assert.Contains(t, verbCommandNames(t, v.id), v.first)
	}
}

func TestAskAndShowListTheirVerb(t *testing.T) {
	pluginRoot(t)
	for _, verb := range []string{groupAsk, groupShow} {
		bare, err := invoke(t, "", verb)
		require.NoError(t, err)
		help, err := invoke(t, "", verb, "--help")
		require.NoError(t, err)
		assert.Equal(t, help, bare)
		assert.True(t, strings.HasPrefix(bare, verbLine(verb)+". These commands do that:\n"), bare)
		for _, name := range verbCommandNames(t, verb) {
			assert.Contains(t, bare, "\n  "+name+" ")
		}
		_, err = invoke(t, "", verb, "extra")
		assert.ErrorContains(t, err, "takes no positional arguments")
	}
}

// `record` and `verify` keep what they did, and their help lists the verb.
func TestRecordAndVerifyHelpListTheirVerb(t *testing.T) {
	pluginRoot(t)
	for _, verb := range []string{groupRecord, groupVerify} {
		out, err := invoke(t, "", verb, "--help")
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(out, verbLine(verb)+". These commands do that:\n"), out)
		for _, name := range verbCommandNames(t, verb) {
			assert.Contains(t, out, "\n  "+name+" ")
		}
	}
}

// Every command the skill teaches as a verb's step is listed under that verb.
func TestTheSkillsVerbsMatchTheHelp(t *testing.T) {
	raw, err := os.ReadFile("../skills/capsulectl/spec.yaml")
	require.NoError(t, err)
	var spec struct {
		Verbs []struct {
			Name string `yaml:"name"`
			Verb string `yaml:"five_verb"`
		} `yaml:"verbs"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &spec))
	require.NotEmpty(t, spec.Verbs)
	for _, v := range spec.Verbs {
		assert.Contains(t, verbCommandNames(t, v.Verb), v.Name, "the skill teaches %q as %s", v.Name, v.Verb)
	}
}

// The README's table is the help's lists.
func TestTheREADMEsVerbsMatchTheHelp(t *testing.T) {
	raw, err := os.ReadFile("../README.md")
	require.NoError(t, err)
	listed := map[string][]string{}
	for _, row := range regexp.MustCompile(`(?m)^\| (record|ask|verify|show|check) \| (.*) \|$`).FindAllStringSubmatch(string(raw), -1) {
		for _, name := range strings.Split(row[2], ", ") {
			listed[row[1]] = append(listed[row[1]], strings.Trim(name, "`"))
		}
	}
	want := map[string][]string{}
	for _, v := range verbs {
		want[v.id] = verbCommandNames(t, v.id)
	}
	assert.Equal(t, want, listed)
}

// `ask` and `show` are the core's names: a plugin's tree does not get them,
// and no launcher takes them.
func TestAskAndShowAreCoreNames(t *testing.T) {
	oldRunning := runningPlugin
	t.Cleanup(func() { runningPlugin = oldRunning })
	root := NewPluginCommand(PluginMetadata{Name: "ledger", Vendor: "t"}, leaf("open", "", false))
	for _, c := range root.Commands() {
		assert.NotContains(t, []string{"ask", "show"}, c.Name())
	}
	reserved := reservedPluginNames()
	assert.True(t, reserved["ask"])
	assert.True(t, reserved["show"])
}

func declaringPlugin(name, verbs string) string {
	return strings.Replace(strings.Replace(fakePlugin, `"name":"guard"`, `"name":"`+name+`"`, 1), `"subcommands"`, verbs+`"subcommands"`, 1)
}

// `check` is at the root only when one accepted plugin declares it, and runs
// that plugin's `check`.
func TestCheckIsAPluginsVerb(t *testing.T) {
	root := pluginRoot(t)
	// A subcommand called check declares nothing.
	writeLauncher(t, root, "capsulectl-deal", strings.Replace(declaringPlugin("deal", ""), `"decide"`, `"check"`, 1), 0o755)
	out, err := invoke(t, "", "--help")
	require.NoError(t, err)
	assert.NotRegexp(t, `\bcheck\b`, out)

	writeLauncher(t, root, "capsulectl-gate", declaringPlugin("gate", `"verbs":["check"],`), 0o755)
	out, err = invoke(t, "", "--help")
	require.NoError(t, err)
	assert.Contains(t, out, "\n  check   before you act (gate plugin)")
	assert.LessOrEqual(t, strings.Count(out, "\n"), 24, out)
	out, err = invoke(t, "", "check", "--amount", "5")
	require.NoError(t, err)
	assert.Equal(t, "guard ran: check --amount 5\n", out)
	all, err := invoke(t, "", "help", "all")
	require.NoError(t, err)
	assert.Equal(t, helpSection{"Check:", []string{"check"}}, helpSections(t, all)[0])

	writeLauncher(t, root, "capsulectl-other", declaringPlugin("other", `"verbs":["check"],`), 0o755)
	_, err = invoke(t, "", "check")
	assert.ErrorContains(t, err, "gate, other")
	assert.ErrorContains(t, err, "`capsulectl gate check` or `capsulectl other check`")
	out, err = invoke(t, "", "--help")
	require.NoError(t, err)
	assert.NotRegexp(t, `\bcheck\b`, out)
}

// A launcher called check keeps the word, accepted or refused.
func TestALauncherCalledCheckKeepsTheWord(t *testing.T) {
	for name, body := range map[string]string{
		"accepted": declaringPlugin("check", ""),
		"refused":  strings.Replace(declaringPlugin("check", ""), "cli-plugin/v1", "cli-plugin/v2", 1),
	} {
		t.Run(name, func(t *testing.T) {
			root := pluginRoot(t)
			writeLauncher(t, root, "capsulectl-check", body, 0o755)
			writeLauncher(t, root, "capsulectl-gate", declaringPlugin("gate", `"verbs":["check"],`), 0o755)
			out, err := invoke(t, "", "--help")
			require.NoError(t, err)
			assert.NotContains(t, out, "gate plugin")
			out, err = invoke(t, "", "check", "x")
			if name == "accepted" {
				require.NoError(t, err)
				assert.Equal(t, "guard ran: x\n", out)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestAnUnclearVerbsDeclarationRefusesTheHandshake(t *testing.T) {
	for _, verbs := range []string{
		`"verbs":["check"],"verbs":[],`, `"Verbs":["check"],`, `"verbs":"check",`,
		`"verbs":[1],`, `"verbs":null,`, `"verbs":["check",null],`,
	} {
		root := pluginRoot(t)
		path := writeLauncher(t, root, "capsulectl-gate", declaringPlugin("gate", verbs), 0o755)
		_, err := pluginMetadata(path, "gate")
		assert.ErrorContains(t, err, `"verbs"`, verbs)
	}
}

// A verb the core does not know is ignored, and no plugin takes a core verb.
func TestAnUnknownVerbIsIgnored(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-gate", declaringPlugin("gate", `"verbs":["record","later"],`), 0o755)
	out, err := invoke(t, "", "--help")
	require.NoError(t, err)
	assert.NotContains(t, out, "gate")
	_, err = pluginMetadata(root+"/capsulectl-gate", "gate")
	require.NoError(t, err)
}

// A launcher that gets no command cannot claim the verb.
func TestAnUnregisteredLauncherDeclaresNothing(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-verify", declaringPlugin("verify", `"verbs":["check"],`), 0o755)
	out, err := invoke(t, "", "--help")
	require.NoError(t, err)
	assert.NotRegexp(t, `\bcheck\b`, out)
}

// Two declarations are refused as that, on a ledger profile too, whichever
// plugin says it never reads the log.
func TestTwoDeclarationsAreRefusedOnALedgerProfile(t *testing.T) {
	const offline = `"ledger_offline":true,`
	for name, extra := range map[string][2]string{"first offline": {offline, ""}, "second offline": {"", offline}} {
		t.Run(name, func(t *testing.T) {
			newLedger(t)
			root := pluginRoot(t)
			writeLauncher(t, root, "capsulectl-gate", declaringPlugin("gate", `"verbs":["check"],`+extra[0]), 0o755)
			writeLauncher(t, root, "capsulectl-other", declaringPlugin("other", `"verbs":["check"],`+extra[1]), 0o755)
			_, err := invoke(t, "", "--profile", "led", "check")
			assert.ErrorContains(t, err, "more than one plugin declares check: gate, other")
			assert.ErrorContains(t, err, "`capsulectl gate check` or `capsulectl other check`")
		})
	}
}
