// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The page renderer is the presentation plugin (cmd/capsulectl-presentation,
// capsule-cli#719): the core builds no page, so a test that writes one runs
// the real plugin binary, built once per test run, from a plugin root.
var (
	presentationBinDir  string
	presentationBinOnce sync.Once
	presentationBinErr  error
)

func presentationBinary(t *testing.T) string {
	t.Helper()
	// The presentation plugin stays in capsule-cli, which runs these tests
	// against the released core; here its source is absent.
	if _, err := os.Stat("../cmd/capsulectl-presentation"); err != nil {
		t.Skip("the presentation plugin's source is in capsule-cli, which runs this test")
	}
	presentationBinOnce.Do(func() {
		if presentationBinDir, presentationBinErr = os.MkdirTemp("", "capsulectl-presentation-"); presentationBinErr != nil {
			return
		}
		cmd := exec.Command("go", "build", "-o", filepath.Join(presentationBinDir, "capsulectl-presentation"), "../cmd/capsulectl-presentation")
		if out, err := cmd.CombinedOutput(); err != nil {
			presentationBinErr = &exec.ExitError{Stderr: out, ProcessState: cmd.ProcessState}
			t.Logf("go build: %s", out)
		}
	})
	require.NoError(t, presentationBinErr)
	return filepath.Join(presentationBinDir, "capsulectl-presentation")
}

func removePresentationBinary() {
	if presentationBinDir != "" {
		os.RemoveAll(presentationBinDir)
	}
}

// installPresentationPlugin puts the real presentation plugin on a fresh
// trusted plugin root and returns the root.
func installPresentationPlugin(t *testing.T) string {
	t.Helper()
	bin, err := os.ReadFile(presentationBinary(t))
	require.NoError(t, err)
	root := pluginRoot(t)
	require.NoError(t, os.WriteFile(filepath.Join(root, "capsulectl-presentation"), bin, 0o755))
	return root
}

const notInstalled = "this needs the capsulectl-presentation plugin, which is not installed"

// bundle --html writes the bundle as one self-contained page: the bundle
// embedded and the page runtime, which checks it offline.
func TestBundleHTMLWritesASelfCheckingPage(t *testing.T) {
	installPresentationPlugin(t)
	// A sqlite profile: a jsonl profile writes no page (page_gate_test.go).
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()

	page := filepath.Join(t.TempDir(), "bundle.html")
	out, err := invoke(t, "", "bundle", "--profile", "rep", "--root", root, "--html", page)
	require.NoError(t, err, out)
	raw, err := os.ReadFile(page)
	require.NoError(t, err)
	html := string(raw)
	assert.NotRegexp(t, regexp.MustCompile(`(?i)<(script|link|img|iframe)[^>]+(src|href)=`), html, "nothing is fetched")
	embedded, err := json.Marshal(embeddedBundle(t, html))
	require.NoError(t, err)
	var stdout, inPage map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(out)), &stdout))
	require.NoError(t, json.Unmarshal(embedded, &inPage))
	assert.Equal(t, stdout["records"], inPage["records"], "the page holds the bundle the command wrote")
	v := aacbundle.VerifyBundle(embeddedBundle(t, html))
	assert.Equal(t, "pass", v.IntervalCoverage.Status, v.IntervalCoverage.Findings)
	assert.Equal(t, "pass", v.PerRecordMembership.Status, v.PerRecordMembership.Findings)

	// The page's bootstrap carries the command that re-checks this very file
	// offline, and `verify --bundle` accepts that file.
	hint := "capsulectl verify --bundle " + shellQuote(page)
	assert.Contains(t, html, `"verifierHint":`+strconv.Quote(hint), "the page names the re-check command")
	_, err = invoke(t, "", "verify", "--bundle", page)
	require.NoError(t, err, "the command the page names runs")

	// An existing file is never overwritten; a permalink takes no --html.
	_, err = invoke(t, "", "bundle", "--profile", "rep", "--root", root, "--html", page)
	require.Error(t, err)
	_, err = invoke(t, "", "permalink", "--profile", "rep", "--root", root, "--html", filepath.Join(t.TempDir(), "x.html"))
	require.ErrorIs(t, err, ErrInput)
}

// embeddedBundle recovers the bundle the emitter embedded in the page.
func embeddedBundle(t *testing.T, html string) map[string]interface{} {
	t.Helper()
	text, ok, err := receiptBundleJSON([]byte(html))
	require.NoError(t, err)
	require.True(t, ok, "the page carries its bundle in a JSON element")
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(text))
	require.NoError(t, err)
	b, ok := v.(map[string]interface{})
	require.True(t, ok)
	return b
}

// disclose --html with the plugin records the disclosure and writes the page;
// the same line without it refuses first: no page, no JSON, no disclosure on
// record, so installing the plugin and repeating records exactly one.
func TestDiscloseHTMLNeedsThePlugin(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	pluginRoot(t) // an empty trusted root: no plugin installed
	dir := t.TempDir()
	page, out := filepath.Join(dir, "d.html"), filepath.Join(dir, "d.json")
	entries := len(d.logIDs())

	args := []string{"disclose", "--profile", "rep", "--root", root, "--html", page, "--out", out}
	code, stdout, stderr := runCapsulectl(t, args...)
	assert.Equal(t, 2, code, stdout)
	assert.Contains(t, stderr, notInstalled)
	assert.Contains(t, stderr, "capsulectl plugin install ./capsulectl-presentation", "the refusal names the fix")
	assert.NoFileExists(t, page)
	assert.NoFileExists(t, out)
	assert.Len(t, d.logIDs(), entries, "no disclosure goes on record")

	// The plugin's source is in capsule-cli, so the half that installs it
	// skips here (as its own result); the refusal above runs.
	t.Run("with the plugin", func(t *testing.T) {
		if _, err := os.Stat("../cmd/capsulectl-presentation"); err != nil {
			t.Skip("the presentation plugin's source is in capsule-cli, which runs this half")
		}
		installPresentationPlugin(t)
		code, stdout, stderr := runCapsulectl(t, args...)
		require.Equal(t, 0, code, stdout+stderr)
		assert.FileExists(t, page)
		assert.FileExists(t, out)
		assert.Len(t, d.logIDs(), entries+1, "the disclosure is on record once")
	})
}

// bundle --html without the plugin writes nothing either, the --out file
// included: the refusal comes before the command reads anything.
func TestBundleHTMLNeedsThePlugin(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	pluginRoot(t)
	dir := t.TempDir()
	page, out := filepath.Join(dir, "b.html"), filepath.Join(dir, "b.json")
	code, stdout, stderr := runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--html", page, "--out", out)
	assert.Equal(t, 2, code, stdout)
	assert.Contains(t, stderr, notInstalled)
	assert.NoFileExists(t, page)
	assert.NoFileExists(t, out)

	// A bundle without --html never needs the plugin.
	code, stdout, stderr = runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--out", out)
	assert.Equal(t, 0, code, stdout+stderr)
}

// A launcher that exists but is refused (here: it fails its handshake) is
// named as refused, and nothing is written.
func TestHTMLWithARefusedPluginWritesNothing(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	writeLauncher(t, pluginRoot(t), "capsulectl-presentation", "#!/bin/sh\nexit 3\n", 0o755)
	dir := t.TempDir()
	page := filepath.Join(dir, "d.html")
	entries := len(d.logIDs())
	code, stdout, stderr := runCapsulectl(t, "disclose", "--profile", "rep", "--root", root, "--html", page)
	assert.Equal(t, 2, code, stdout)
	assert.Contains(t, stderr, "capsulectl-presentation")
	assert.NotContains(t, stderr, notInstalled+": install")
	assert.NoFileExists(t, page)
	assert.Len(t, d.logIDs(), entries)
}

// The core hands the raw command line, not a rebuilt one, to the plugin: a
// quoted comma value that the core would refuse stays one value, and the
// selected profile travels both as the flag and in the environment.
func TestHTMLForwardsTheRawCommandLine(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	pluginDir := pluginRoot(t)
	record := filepath.Join(t.TempDir(), "record")
	body := "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then echo '{\"name\":\"presentation\",\"vendor\":\"t\",\"version\":\"1\",\"plugin_api\":\"" + PluginAPI + "\",\"core_version\":\"" + firstRootOnlyCore + "\"}'; exit 0; fi\n" +
		"for a in \"$@\"; do printf '%s\\n' \"$a\"; done > " + record + "\nprintf 'profile=%s\\n' \"$CAPSULECTL_PROFILE\" >> " + record + "\n"
	writeLauncher(t, pluginDir, "capsulectl-presentation", body, 0o755)
	args := []string{"disclose", "--root", root, "--suppress", `"agent_input,agent_output"`, "--html", filepath.Join(t.TempDir(), "x.html"), "--profile", "rep"}
	code, stdout, stderr := runCapsulectl(t, args...)
	require.Equal(t, 0, code, stdout+stderr)
	got, err := os.ReadFile(record)
	require.NoError(t, err)
	assert.Equal(t, strings.Join(args, "\n")+"\nprofile=rep\n", string(got))
}

// No profile selected: the command says so itself; the plugin is not asked.
// (A profile a plugin keeps is TestHTMLOnAPluginKeptLogStaysWithTheOwner.)
func TestHTMLIsNotForwardedWhenNoPageCanBeBuilt(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	pluginRoot(t)
	code, stdout, stderr := runCapsulectl(t, "bundle", "--root", "x", "--html", filepath.Join(t.TempDir(), "x.html"))
	assert.NotEqual(t, 0, code, stdout)
	assert.NotContains(t, stderr, notInstalled)
}

// Only the core forwards a page line: capsulectl presentation takes build and
// list, and a core command named after it is not a command of the plugin.
func TestPresentationPluginRunsNoHiddenCoreCommandOnItsOwn(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	installPresentationPlugin(t)
	entries := len(d.logIDs())
	code, stdout, stderr := runCapsulectl(t, "presentation", "disclose", "--profile", "rep", "--root", root, "--out", filepath.Join(t.TempDir(), "d.json"))
	assert.NotEqual(t, 0, code, stdout)
	assert.Contains(t, stderr, "disclose is not a command of capsulectl presentation")
	assert.Len(t, d.logIDs(), entries, "no disclosure goes on record")
}

// --help=true prints the help before any plugin is asked for; a missing
// plugin is not the answer to a help request.
func TestHTMLHelpValueNeedsNoPlugin(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	pluginRoot(t)
	code, stdout, stderr := runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--html", filepath.Join(t.TempDir(), "x.html"), "--help=true")
	assert.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout+stderr, "Usage:")
}

// A refusal from the forwarded command names the command as the core does, not
// as the plugin's display name.
func TestForwardedRefusalNamesTheCommand(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	installPresentationPlugin(t)
	code, _, stderr := runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--html", filepath.Join(t.TempDir(), "x.html"), "extra")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "capsulectl: bundle takes no positional arguments")
}

// `presentation build` and `list` without the plugin say how to get it.
func TestPresentationWithoutThePluginNamesTheInstall(t *testing.T) {
	pluginRoot(t)
	code, _, stderr := runCapsulectl(t, "presentation", "build")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "capsulectl plugin install ./capsulectl-presentation")
}

// A profile whose log a plugin keeps, or whose store one owns, never reaches
// the presentation plugin: the log's owner answers an --html line, and the
// presentation plugin routing it back would loop.
func TestHTMLOnAPluginKeptLogStaysWithTheOwner(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-ledger", firstPartyLauncher("ledger"), 0o755)
	writeLauncher(t, root, "capsulectl-presentation", strings.Replace(firstPartyLauncher("ledger"), `"name":"ledger"`, `"name":"presentation"`, 1), 0o755)
	owned := ownedProfile(t, "jsonl", "ledger")
	out, err := invoke(t, "", "bundle", "--profile", owned.Name, "--root", "abc", "--html", filepath.Join(t.TempDir(), "x.html"))
	require.NoError(t, err, out)
	assert.Contains(t, out, "ran capsulectl-ledger: bundle")
	assert.NotContains(t, out, "capsulectl-presentation")

	// Checked directly, for a jsonl and then for a sqlite store a plugin owns
	// (ownedProfile names both "test": the later save replaces the earlier).
	bundle, _, err := NewCommand().Find([]string{"bundle"})
	require.NoError(t, err)
	check := func(p Profile) {
		t.Helper()
		loaded, err := LoadProfile(p.Name)
		require.NoError(t, err)
		require.Equal(t, p.Type, loaded.Type)
		routed, err := routeToPresentation(bundle, []string{"--profile", p.Name, "--html", "x.html"})
		assert.False(t, routed, p.Type)
		assert.NoError(t, err)
	}
	check(owned)
	sqlite := ownedProfile(t, "sqlite", "ledger")
	sqlite.Namespace = "ns"
	require.NoError(t, SaveProfile(sqlite, true))
	check(sqlite)
}

// An inherited CAPSULECTL_PAGE_LINE opens nothing: the host drops it before it
// starts a plugin, so only the core's own forward can run a core command in
// the presentation plugin.
func TestAnInheritedPageLineMarkOpensNoHiddenCommand(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	installPresentationPlugin(t)
	t.Setenv(pageLineEnv, "1")
	entries := len(d.logIDs())
	code, stdout, stderr := runCapsulectl(t, "presentation", "disclose", "--profile", "rep", "--root", root, "--out", filepath.Join(t.TempDir(), "d.json"))
	assert.NotEqual(t, 0, code, stdout)
	assert.Contains(t, stderr, "disclose is not a command of capsulectl presentation")
	assert.Len(t, d.logIDs(), entries)
}

// The last --help value decides, as in the command's own parse: a later
// --help=false leaves a page line a page line.
func TestHTMLLastHelpValueDecides(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	installPresentationPlugin(t)
	page := filepath.Join(t.TempDir(), "x.html")
	code, stdout, stderr := runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--html", page, "--help=true", "--help=false")
	assert.Equal(t, 0, code, stdout+stderr)
	assert.FileExists(t, page)
}

// The public entry keeps its plugin word in a refusal; a forwarded page line
// does not.
func TestPresentationRefusalNamesTheCommandTheUserRan(t *testing.T) {
	installPresentationPlugin(t)
	code, _, stderr := runCapsulectl(t, "presentation", "build", "--bogus")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "presentation build has no flag --bogus")
}

// A page the gate refuses, through the real plugin: disclose --html exits 3
// before it writes a file or records anything (the bundle path's gate runs
// in-process in refusal_causes_test.go).
func TestPageGateRefusalThroughThePlugin(t *testing.T) {
	installPresentationPlugin(t)
	d := newDisclosureProfile(t)
	// A report row cites a record the bundle does not carry: its page would
	// show 0 of 1 rows (a disclosure carries the report document the gate reads).
	missing := strings.Repeat("0", 64)
	root := d.publish("report", fmt.Sprintf(`{"spec_version":"report/v1","title":"T","rows":[{"row_id":"r","label":"L","status":"same","references":[{"type":"agent-action-capsule","digest_alg":"sha256","digest":%q,"citation_purpose":"acted_on"}]}]}`, missing))
	d.checkpoint()
	dir := t.TempDir()
	page, out := filepath.Join(dir, "p.html"), filepath.Join(dir, "d.json")

	entries := len(d.logIDs())
	code, stdout, stderr := runCapsulectl(t, "disclose", "--profile", "rep", "--root", root, "--html", page, "--out", out)
	assert.Equal(t, 3, code, stdout)
	assert.Contains(t, stderr, "would show 0 of 1 rows")
	assert.Equal(t, 1, strings.Count(stderr, "no page written"), "the refusal is printed once: %s", stderr)
	assert.NoFileExists(t, page)
	assert.NoFileExists(t, out)
	assert.Len(t, d.logIDs(), entries, "no disclosure goes on record")
}

// bundle --html through the real plugin when the page gate refuses (the
// capsule's chain parent is a record the bundle cannot carry): the bundle JSON is still the
// one object on stdout, the refusal is printed once, exit 3, no page.
func TestBundlePageGateRefusalThroughThePlugin(t *testing.T) {
	installPresentationPlugin(t)
	d := newDisclosureProfile(t)
	path := filepath.Join(d.dir, "cites.json")
	missing := strings.Repeat("0", 64)
	req := fmt.Sprintf(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"cites","ActionType":"fyi","Operator":"example-operator","Developer":"example-developer","Timestamp":"2026-10-07T00:00:00Z"},"chain":{"parent_capsule_id":%q,"relation":"follows"},"payload":{"x":1}}`, missing)
	require.NoError(t, os.WriteFile(path, []byte(req), 0o600))
	root := d.run("publish", "--profile", "rep", "--request", path)["capsule_id"].(string)
	d.checkpoint()
	page := filepath.Join(d.dir, "p.html")

	code, stdout, stderr := runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--html", page)
	assert.Equal(t, 3, code, stderr)
	assert.Equal(t, 1, strings.Count(stderr, "no page written"), stderr)
	assert.NoFileExists(t, page)
	var bundle map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &bundle), "one bundle object on stdout: %s", stdout)
	assert.Contains(t, bundle, "records")
}
