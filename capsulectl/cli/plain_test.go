// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shell runs command lines as the binary does, with stdout read by a person
// at a terminal or by a program.
type shell struct{ terminal bool }

func (sh *shell) context() context.Context {
	return context.WithValue(context.Background(), terminalKey{}, sh.terminal)
}

// run is one command line's stdout and exit code.
func (sh *shell) run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	old := os.Args
	os.Args = append([]string{"capsulectl"}, args...)
	defer func() { os.Args = old }()
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	defer out.Close()
	root := NewCommandFor(args)
	root.SetArgs(args)
	var stderr strings.Builder
	code := runTo(sh.context(), root, "capsulectl", out, &stderr)
	text, err := os.ReadFile(out.Name())
	require.NoError(t, err)
	return string(text), code
}

func TestATerminalReadsPlainLinesAndAProgramReadsJSON(t *testing.T) {
	var sh shell
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(resultJSONEnv, "")
	t.Chdir(t.TempDir())
	sh.terminal = false
	captured, code := sh.run(t, "key", "generate", "-o", "a.seed")
	require.Equal(t, 0, code)
	require.True(t, strings.HasPrefix(captured, `{"public_key":"`), captured)
	public := jsonString(t, captured, "public_key")
	shown := []string{"key", "show-public", "a.seed"}
	printed := `{"public_key":"` + public + `","spec_version":"capsule-cli-result/v1","voice":"silent"}` + "\n"

	out, _ := sh.run(t, shown...)
	assert.Equal(t, printed, out, "captured output is unchanged")

	sh.terminal = true
	out, code = sh.run(t, shown...)
	assert.Equal(t, 0, code)
	assert.Equal(t, "Public key: "+public+"\n", out)

	for _, args := range [][]string{
		append([]string{"--result-json"}, shown...),
		append(append([]string{}, shown...), "--result-json"),
	} {
		out, _ = sh.run(t, args...)
		assert.Equal(t, printed, out, "%v", args)
	}
	t.Setenv(resultJSONEnv, "1")
	out, _ = sh.run(t, shown...)
	assert.Equal(t, printed, out)
}

// Every step of a first record reads as lines, with the next command where
// there is one.
func TestAFirstRecordAtATerminal(t *testing.T) {
	var sh shell
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(resultJSONEnv, "")
	dir := t.TempDir()
	t.Chdir(dir)
	sh.terminal = false
	keys := map[string]string{}
	for _, name := range []string{"a", "b"} {
		out, _ := sh.run(t, "key", "generate", "-o", name+".seed")
		keys[name] = jsonString(t, out, "public_key")
	}
	require.NoError(t, os.WriteFile("r.json", []byte(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-02T03:04:05Z"},"payload":{"n":1}}`), 0o600))
	sh.terminal = true
	step := func(want string, args ...string) string {
		out, code := sh.run(t, args...)
		require.Equal(t, 0, code, "%v: %s", args, out)
		assert.Contains(t, out, want, "%v", args)
		assert.NotContains(t, out, "{", "%v", args)
		assert.NotContains(t, out, "spec_version", "%v", args)
		return out
	}
	step("No profiles yet.", "profile", "list")
	step("Next: capsulectl store init --profile p", "profile", "create", "--name", "p", "--type", "jsonl", "--jsonl-path", filepath.Join(dir, "s"), "--log-id", "l", "--log", "cll",
		"--signing-key-file", filepath.Join(dir, "a.seed"), "--trusted-key", keys["a"], "--checkpoint-signing-key-file", filepath.Join(dir, "b.seed"), "--checkpoint-trusted-key", keys["b"])
	step("p", "profile", "list")
	shown := step("Type: jsonl", "profile", "show", "p")
	assert.NotContains(t, shown, "Token:")
	assert.Equal(t, "The store is ready (log l).\n", step("", "store", "init", "--profile", "p"))
	// The store is made: a changed setting does not ask for it again.
	assert.Equal(t, "Saved profile p.\n", step("", "profile", "update", "--profile", "p", "--operator", "Me"))
	recorded := step("Next: capsulectl cll checkpoint create --profile p", "publish", "--profile", "p", "--request", "r.json")
	id := strings.Fields(recorded)[1]
	step("Next: capsulectl bundle --profile p", "cll", "checkpoint", "create", "--profile", "p")
	sh.run(t, "bundle", "--profile", "p", "--root", id, "--out", "b.json")
	step("unchanged since it was locked", "verify", "--bundle", "b.json")
	step("capsule id: "+id, "cll", "list", "--profile", "p")
	step("binary version", "doctor")
	step("No plugins installed.", "plugin", "ls")
}

func TestPlainLinesKeepReasonsEscapeTextAndKeepNumbers(t *testing.T) {
	plain := func(text string) string {
		out, ok := plainResult(&cobra.Command{Use: "x"}, []byte(text+"\n"))
		require.True(t, ok, text)
		return out
	}
	// A refusal's reasons are kept beside what the result says.
	out := plain(`{"spec_version":"capsule-cli-result/v1","say":"Not checked.","checkpoint":{"findings":["bad_root"]},"failed":[{"check":"store","reason":"line 3 differs"}]}`)
	for _, want := range []string{"Not checked.", "checkpoint findings: bad_root", "check: store", "reason: line 3 differs"} {
		assert.Contains(t, out, want)
	}
	// A doctor's issues and a warning are reasons too.
	out = plain(`{"spec_version":"capsule-cli-result/v1","say":"Looked.","issues":["no plugin"],"warning":"position not confirmed"}`)
	assert.Contains(t, out, "issues: no plugin")
	assert.Contains(t, out, "warning: position not confirmed")
	// Nothing in a value can act on the terminal or pass for a line of its own.
	out = plain(`{"spec_version":"capsule-cli-result/v1","name":"a\u001b[2J\u202eb\nChecked: fine"}`)
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "\u202e")
	assert.NotContains(t, out, "\nChecked")
	// A missing witness receipt is said in words; other findings stay codes.
	out = plain(`{"spec_version":"capsule-cli-result/v1","say":"Checked.","witnesses":{"findings":["witness_receipt_absent"],"status":"withheld"}}`)
	assert.Equal(t, "Checked.\nNo witness receipt was found in this file's checkpoint receipt list.\n", out)
	out = plain(`{"spec_version":"capsule-cli-result/v1","say":"Checked.","witnesses":{"findings":["checkpoint_unverified"]}}`)
	assert.Contains(t, out, "witnesses findings: checkpoint_unverified")
	// A number above 2^53 is printed as it is.
	assert.Contains(t, plain(`{"spec_version":"capsule-cli-result/v1","sequence":9007199254740993}`), "sequence: 9007199254740993")
	// Space around the object changes nothing, and a list in a list is lines.
	assert.Equal(t, "rows:\n  1:\n    1:\n      a: 1\n", plain(`  {"spec_version":"capsule-cli-result/v1","rows":[[{"a":1}]]} `))
	// Anything that is not one result object is left as it is.
	for _, other := range []string{"<html>", `{"a":1}`, "{}\n{}"} {
		_, ok := plainResult(&cobra.Command{Use: "x"}, []byte(other))
		assert.False(t, ok, other)
	}
}

// A result already printed when the command fails keeps its exit code and
// shows why, and the captured bytes are the ones written before.
func TestAResultFollowedByAFailure(t *testing.T) {
	var sh shell
	t.Setenv(resultJSONEnv, "")
	run := func() (string, int) {
		out, err := os.CreateTemp(t.TempDir(), "stdout")
		require.NoError(t, err)
		defer out.Close()
		root := &cobra.Command{Use: "capsulectl", SilenceErrors: true, SilenceUsage: true}
		root.PersistentFlags().Bool(resultJSONFlag, false, "")
		root.AddCommand(&cobra.Command{Use: "half", RunE: func(c *cobra.Command, _ []string) error {
			require.NoError(t, Output(c, struct {
				Done int `json:"done"`
			}{1}))
			return ErrPartial
		}})
		root.SetArgs([]string{"half"})
		var stderr strings.Builder
		code := runTo(sh.context(), root, "capsulectl", out, &stderr)
		text, err := os.ReadFile(out.Name())
		require.NoError(t, err)
		return string(text), code
	}
	sh.terminal = false
	captured, code := run()
	assert.Contains(t, captured, `"done":1`)
	assert.Contains(t, captured, `"reason"`)
	sh.terminal = true
	out, plainCode := run()
	assert.Equal(t, code, plainCode)
	assert.Contains(t, out, "done: 1")
	assert.Contains(t, out, "reason")
	assert.NotContains(t, out, "{")
}

// A bundle written to --out with nothing else to say names the next step at a
// terminal; stderr names the file.
func TestAWrittenBundleNamesTheNextStep(t *testing.T) {
	cmd := &cobra.Command{Use: "bundle"}
	cmd.Flags().String("out", "", "")
	require.NoError(t, cmd.Flags().Set("out", "b.json"))
	(&cobra.Command{Use: "capsulectl"}).AddCommand(cmd)
	out, ok := plainResult(cmd, []byte(`{"spec_version":"capsule-cli-result/v1"}`))
	require.True(t, ok)
	assert.Equal(t, "Next: capsulectl verify --bundle b.json\n", out)
}

// With the switch a terminal gets the error object a pipe gets.
func TestTheSwitchKeepsTheErrorObjectAtATerminal(t *testing.T) {
	var sh shell
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(resultJSONEnv, "")
	args := []string{"profile", "show", "absent"}
	sh.terminal = false
	captured, code := sh.run(t, args...)
	require.NotEqual(t, 0, code)
	require.Contains(t, captured, `"error_class"`)
	sh.terminal = true
	out, _ := sh.run(t, args...)
	assert.Empty(t, out)
	out, again := sh.run(t, append([]string{"--result-json"}, args...)...)
	assert.Equal(t, code, again)
	assert.Equal(t, captured, out)
	t.Setenv(resultJSONEnv, "1")
	out, _ = sh.run(t, args...)
	assert.Equal(t, captured, out)
}

// The next command names the file as one shell word, and the switch counts
// even when the command line fails before its flags are read.
func TestPrintedNamesAreOneShellWordAndAnEarlyFailureKeepsTheSwitch(t *testing.T) {
	for in, want := range map[string]string{"b.json": "b.json", "my bundle.json": "'my bundle.json'", "a;rm x": "'a;rm x'", "it's": `'it'\''s'`, "-x": "'-x'"} {
		assert.Equal(t, want, shellWord(in), in)
	}
	t.Setenv(resultJSONEnv, "")
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	os.Args = []string{"capsulectl", "--result-json", "bundle", "--profile", "absent"}
	assert.True(t, wantsJSON(nil))
	os.Args = []string{"capsulectl", "x", "--", "--result-json"}
	assert.False(t, wantsJSON(nil))
}

// "--result-json" given as another flag's value is that value.
func TestAValueSpelledLikeTheSwitchIsNotTheSwitch(t *testing.T) {
	var sh shell
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(resultJSONEnv, "")
	t.Chdir(t.TempDir())
	sh.terminal = true
	out, code := sh.run(t, "key", "generate", "--output", "--result-json")
	require.Equal(t, 0, code, out)
	assert.True(t, strings.HasPrefix(out, "Wrote a new key to --result-json"), out)
	// Also when the command fails before it reads its flags.
	out, code = sh.run(t, "bundle", "--profile", "absent", "--out", "--result-json")
	require.NotEqual(t, 0, code)
	assert.Empty(t, out)
}

// After the guided set-up printed the lines to paste, the result names no
// other next step; where it printed none, the next step stays
// (capsule-evidence#1480).
func TestTheGuidedSetUpNamesOneNextStep(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(resultJSONEnv, "")
	for name, answers := range map[string]string{"cll": "me\n" + t.TempDir() + "\nmy-log\ncll\n\n", "none": "bare\n" + t.TempDir() + "\n\n\n"} {
		out, err := os.CreateTemp(t.TempDir(), "stdout")
		require.NoError(t, err)
		args := []string{"profile", "create", "--interactive"}
		root := NewCommandFor(args)
		root.SetArgs(args)
		root.SetIn(strings.NewReader(answers))
		var stderr strings.Builder
		code := runTo((&shell{terminal: true}).context(), root, "capsulectl", out, &stderr)
		require.NoError(t, out.Close())
		printed, err := os.ReadFile(out.Name())
		require.NoError(t, err)
		require.Equal(t, 0, code, stderr.String())
		if name == "cll" {
			assert.Contains(t, stderr.String(), "paste these lines")
			assert.Equal(t, "Saved profile me.\n", string(printed))
		} else {
			assert.NotContains(t, stderr.String(), "paste these lines")
			assert.Equal(t, "Saved profile bare.\nNext: capsulectl store init --profile bare\n", string(printed))
		}
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	}
}

func TestPlainFormRegisteredByACommand(t *testing.T) {
	cmd := &cobra.Command{Use: "mine"}
	PlainForm(cmd, func(result []byte) string {
		var r struct {
			Name string `json:"name"`
		}
		require.NoError(t, json.Unmarshal(result, &r))
		return "Mine: " + r.Name
	})
	out, ok := plainResult(cmd, []byte(`{"spec_version":"capsule-cli-result/v1","name":"n","reason":"why"}`))
	require.True(t, ok)
	assert.Equal(t, "Mine: n\nreason: why\n", out)
}

func TestTheSwitchReachesAPluginAsItsVariable(t *testing.T) {
	for _, tc := range []struct {
		in, rest []string
		on       bool
	}{
		{[]string{"--result-json", "deal", "x"}, []string{"deal", "x"}, true},
		{[]string{"x", "--result-json=true", "--profile", "p"}, []string{"x", "--profile", "p"}, true},
		{[]string{"x", "--result-json=false"}, []string{"x"}, false},
		{[]string{"x", "--", "--result-json"}, []string{"x", "--", "--result-json"}, false},
	} {
		rest, on := takeResultJSON(tc.in)
		assert.Equal(t, tc.rest, rest, "%v", tc.in)
		assert.Equal(t, tc.on, on, "%v", tc.in)
	}
	word, _, _, _ := rootWord([]string{"--result-json", "deal", "x"})
	assert.Equal(t, "deal", word)
}

// A form that says a failure field in words covers it: that path is not
// printed again, and every other one still is (#1643).
func TestAPlainFormCoversItsFailureFields(t *testing.T) {
	result := `{"spec_version":"capsule-cli-result/v1","rules":{"findings":["limit 5, value 9"]},"other":{"findings":["kept"]},"reason":"also kept"}`
	cmd := &cobra.Command{Use: "check"}
	(&cobra.Command{Use: "capsulectl"}).AddCommand(cmd)
	form := func([]byte) string { return "You are over your limit of 5." }

	PlainForm(cmd, form)
	out, ok := plainResult(cmd, []byte(result))
	require.True(t, ok)
	assert.Contains(t, out, "limit 5, value 9")

	PlainForm(cmd, form, "rules.findings")
	out, ok = plainResult(cmd, []byte(result))
	require.True(t, ok)
	assert.Equal(t, "You are over your limit of 5.\nother findings: kept\nreason: also kept\n", out)

	// A form with no answer covers nothing: the generic form says every field.
	PlainForm(cmd, func([]byte) string { return "" }, "rules.findings")
	out, ok = plainResult(cmd, []byte(result))
	require.True(t, ok)
	assert.Contains(t, out, "limit 5, value 9")

	for _, path := range []string{"rules.limit", "failed.reason"} {
		assert.PanicsWithValue(t, "capsulectl: PlainForm: "+path+" is no failure field",
			func() { PlainForm(cmd, form, path) })
	}
}

// The writer a command prints through while its result is held is still the
// terminal behind it.
func TestHeldStdoutIsStillTheTerminal(t *testing.T) {
	device, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = device.Close() })
	assert.True(t, stdoutIsTerminal(&heldStdout{File: device}), "a character device")
}

// A next step names the program as the person ran it: by the path or the
// name it was started by, and as capsulectl when a plugin runs the command
// (capsule-evidence#1686).
func TestNextStepsNameTheProgramAsItWasRun(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(resultJSONEnv, "")
	for _, c := range []struct{ name, arg0, want string }{
		{"capsulectl", "./capsulectl", "./capsulectl"},
		{"capsulectl", "/a b/capsulectl", "'/a b/capsulectl'"},
		{"capsulectl", "capsulectl", "capsulectl"},
		{"capsulectl", "capsulectl-dev", "capsulectl-dev"},
		{"capsulectl", "", "capsulectl"},
		{"capsulectl", "./x\x1b[2J", "capsulectl"},
		{"capsulectl-deal", "/plugins/capsulectl-deal", "capsulectl"},
	} {
		out, err := os.CreateTemp(t.TempDir(), "stdout")
		require.NoError(t, err)
		args := []string{"profile", "list"}
		root := NewCommandFor(args)
		noteRunAs(root, c.name, c.arg0)
		root.SetArgs(args)
		var stderr strings.Builder
		require.Equal(t, 0, runTo((&shell{terminal: true}).context(), root, c.name, out, &stderr), stderr.String())
		require.NoError(t, out.Close())
		printed, err := os.ReadFile(out.Name())
		require.NoError(t, err)
		assert.Equal(t, "No profiles yet.\nNext: "+c.want+" profile create --help\n", string(printed), "%q", c.arg0)
	}
	steps := guidedNextSteps("./capsulectl", Profile{Name: "me", Type: "jsonl", LogID: "l", Log: "cll"}, time.Unix(0, 0))
	assert.Equal(t, 5, strings.Count(steps, "./capsulectl "), steps)
	assert.NotContains(t, strings.ReplaceAll(steps, "./capsulectl", ""), "capsulectl")
}
