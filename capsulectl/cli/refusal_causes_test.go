// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// printedErrorObject is the error object a failed run prints on stdout.
func printedErrorObject(t *testing.T, out string) map[string]any {
	t.Helper()
	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &obj), out)
	assert.Equal(t, "error", obj["voice"])
	return obj
}

// disclose (and bundle) onto an output file that already exists refuse it by
// name and say what to do, before anything is built or put on record, and
// leave its bytes as they were (capsule-cli#707).
func TestDiscloseOntoAnExistingFileNamesItAndTheFix(t *testing.T) {
	installPresentationPlugin(t) // --html is the presentation plugin's
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	for _, verb := range []string{"disclose", "bundle"} {
		t.Run(verb, func(t *testing.T) {
			for _, flag := range []string{"--out", "--html"} {
				t.Run(flag, func(t *testing.T) {
					dir := t.TempDir()
					path := filepath.Join(dir, "existing")
					before := []byte("someone else's file\n")
					require.NoError(t, os.WriteFile(path, before, 0o600))
					other := filepath.Join(dir, "other")
					args := []string{verb, "--profile", "rep", "--root", root, flag, path}
					if flag == "--html" {
						args = append(args, "--out", other)
					} else {
						args = append(args, "--html", other)
					}
					entries := len(d.logIDs())
					code, out, stderr := runCapsulectl(t, args...)
					assert.Equal(t, 2, code)
					want := flag + " " + path + " already exists; nothing was written or recorded; move it or pass another path"
					assert.Equal(t, "capsulectl: "+want+"\n", stderr)
					assert.Equal(t, want, printedErrorObject(t, out)["error"])
					after, err := os.ReadFile(path)
					require.NoError(t, err)
					assert.Equal(t, before, after, "the existing file is not overwritten")
					assert.NoFileExists(t, other, "the other output is not written either")
					assert.Len(t, d.logIDs(), entries, "no disclosure goes on record")
				})
			}
		})
	}

	// A directory of the output that cannot be made is not reported as an
	// existing output file.
	dangling := filepath.Join(t.TempDir(), "dangling")
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "gone"), dangling))
	code, out, stderr := runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--out", filepath.Join(dangling, "b.json"))
	assert.Equal(t, 1, code, out)
	assert.NotContains(t, stderr, "already exists")
	assert.NotContains(t, stderr, "appeared while this command ran")
}

// bundle with a page the gate refuses still writes its JSON and exits with
// the page refusal, whatever is at the --html path, since no page is written
// there; disclose stops at the refusal. (capsule-cli#707).
func TestBundleOutputChecksKeepThePageRefusalFallback(t *testing.T) {
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config file","result":"same"}`)
	d.checkpoint()
	refusal := Hint(ErrPartial, "no page written: its report would show 0 of 1 rows, because the records its rows cite are not in this bundle")
	gate := bundlePageGate
	bundlePageGate = func(map[string]interface{}) error { return refusal } //nolint:antislop // stubs the page gate in process and restores it
	t.Cleanup(func() { bundlePageGate = gate })                            //nolint:antislop // stubs the page gate in process and restores it
	// The gate is the core's and is injected in process, so this part runs
	// with a stub page builder registered here: the process is then its own
	// renderer and forwards nothing to the presentation plugin.
	extensions := bundleExtensions
	bundleExtensions = append(slices.Clone(extensions), BundleExtension{Page: func(map[string]interface{}, string) ([]byte, error) { return []byte("<html>"), nil }})
	t.Cleanup(func() { bundleExtensions = extensions })

	dir := t.TempDir()
	html := filepath.Join(dir, "existing.html")
	require.NoError(t, os.WriteFile(html, []byte("x"), 0o600))
	out := filepath.Join(dir, "b.json")
	code, stdout, stderr := runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--html", html, "--out", out)
	assert.Equal(t, 3, code, stdout)
	assert.Equal(t, "Wrote "+out+".\ncapsulectl: "+ErrPartial.Error()+": no page written: its report would show 0 of 1 rows, because the records its rows cite are not in this bundle\n", stderr)
	assert.FileExists(t, out, "the JSON is still written")

	entries := len(d.logIDs())
	code, _, stderr = runCapsulectl(t, "disclose", "--profile", "rep", "--root", root, "--html", html, "--out", filepath.Join(dir, "d.json"))
	assert.Equal(t, 3, code)
	assert.Contains(t, stderr, "no page written")
	assert.Len(t, d.logIDs(), entries, "no disclosure goes on record")
	bundlePageGate = gate //nolint:antislop // stubs the page gate in process and restores it
	bundleExtensions = extensions
	installPresentationPlugin(t) // the page below is the plugin's

	// --html and --out naming one file, through an alias too: the page is
	// written, then the JSON's own write says so and what is on record.
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(".", link))
	same := filepath.Join(dir, "same")
	code, stdout, stderr = runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--html", same, "--out", filepath.Join(link, "same"))
	assert.Equal(t, 2, code)
	want := "--out " + filepath.Join(link, "same") + " is where --html just wrote the page; the bundle JSON was not written; pass another path for --out"
	assert.Equal(t, "capsulectl: "+want+"\n", stderr)
	assert.Equal(t, want, printedErrorObject(t, stdout)["error"])
	page, err := os.ReadFile(same)
	require.NoError(t, err)
	assert.Contains(t, string(page), "<html", "the page is what was written there")
	// Through a link, after a disclose: the disclosure is on record.
	page2 := filepath.Join(dir, "same-disclosed")
	code, _, stderr = runCapsulectl(t, "disclose", "--profile", "rep", "--root", root, "--html", page2, "--out", filepath.Join(link, "same-disclosed"))
	assert.Equal(t, 2, code)
	assert.Equal(t, "capsulectl: --out "+filepath.Join(link, "same-disclosed")+" is where --html just wrote the page; the bundle JSON was not written, but this disclosure is already on record; running it again records a second one; pass another path for --out\n", stderr)
	assert.Len(t, d.logIDs(), entries+1, "the message says the disclosure is on record")

	// The same path in both flags is refused before anything runs, page
	// refused or not.
	for _, verb := range []string{"bundle", "disclose"} {
		both := filepath.Join(dir, verb+"-both")
		spelled := dir + "/./" + verb + "-both"
		code, stdout, stderr = runCapsulectl(t, verb, "--profile", "rep", "--root", root, "--html", both, "--out", spelled)
		assert.Equal(t, 2, code)
		want = "--out and --html both name " + spelled + "; nothing was written or recorded; give them different paths"
		assert.Equal(t, "capsulectl: "+want+"\n", stderr)
		assert.Equal(t, want, printedErrorObject(t, stdout)["error"])
		assert.NoFileExists(t, both)
		assert.Len(t, d.logIDs(), entries+1, "no second disclosure goes on record")
	}

	// A file name with a newline or an escape is shown escaped: one line.
	odd := filepath.Join(dir, "a\nb\x1b[31m")
	require.NoError(t, os.WriteFile(odd, []byte("x"), 0o600))
	code, stdout, stderr = runCapsulectl(t, "bundle", "--profile", "rep", "--root", root, "--out", odd)
	assert.Equal(t, 2, code)
	want = "--out " + strconv.Quote(odd) + " already exists; nothing was written or recorded; move it or pass another path"
	assert.Equal(t, "capsulectl: "+want+"\n", stderr)
	assert.Equal(t, want, printedErrorObject(t, stdout)["error"])

	// A name that is not UTF-8 is quoted too, so the JSON shows the same text.
	assert.Equal(t, `"a\xffb"`, shownPath("a\xffb"))
	assert.Equal(t, "plain report.json", shownPath("plain report.json"))
}

// An output file another process creates after the check, before the write,
// is named by the write's own refusal; other write errors pass through.
func TestExistingOutputNamesOnlyTheRefusedLink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.json")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	err := existingOutput("--out", path, "", false, AtomicFile(path, []byte("y"), false))
	assert.Equal(t, 2, ExitCode(err))
	assert.Equal(t, "--out "+path+" appeared while this command ran; nothing was overwritten; pass another path", SafeError(err))

	err = existingOutput("--out", path, "", true, AtomicFile(path, []byte("y"), false))
	assert.Equal(t, "--out "+path+" appeared while this command ran; nothing was overwritten, but this disclosure is already on record; running it again records a second one", SafeError(err))

	other := &os.PathError{Op: "mkdir", Path: dir, Err: os.ErrExist}
	assert.Same(t, error(other), existingOutput("--out", path, "", true, other))
}

// An input refusal names the input or profile setting at fault without the
// class text before it; one with no shown reason stays redacted
// (capsule-cli#707).
func TestInputRefusalLeadsWithItsCause(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CAPSULECTL_PLUGIN_API", "")
	code, out, stderr := runCapsulectl(t, "get")
	assert.Equal(t, 2, code)
	want := "get needs --profile NAME (see `capsulectl profile list`)"
	assert.Equal(t, "capsulectl: "+want+"\n", stderr)
	obj := printedErrorObject(t, out)
	assert.Equal(t, want, obj["error"])
	assert.True(t, strings.HasSuffix(obj["say"].(string), "\n"+BuiltinWording().Entries["say.error.cause.input"]), obj["say"])

	// A configuration error with no safe hint prints the class alone: no
	// underlying error text.
	secret := errors.New("dial tcp 10.0.0.1:3306: password do-not-print-me")
	err := errors.Join(ErrInput, secret)
	assert.Equal(t, 2, ExitCode(err))
	assert.Equal(t, "invalid input or profile configuration", SafeError(err))
	// A hint of another class keeps its class text.
	assert.Equal(t, ErrConflict.Error()+": pass another id", SafeError(Hint(ErrConflict, "pass another id")))
}

// Each incomplete `verify --capsule` names its own cause and no other.
func TestIncompleteVerifyCapsuleNamesItsCause(t *testing.T) {
	line := func(cause string) string { return "capsulectl: verification incomplete: " + cause + "\n" }
	verify := func(path string) (int, string) {
		code, _, stderr := runCapsulectl(t, "verify", "--profile", "test", "--capsule", path)
		return code, stderr
	}

	bareCapsuleProfile(t)
	code, stderr := verify(bareCapsuleFixture)
	assert.Equal(t, 3, code)
	assert.Equal(t, line("the profile lists no trusted Ed25519 key, so the producer's trust was not checked: get the public key from the producer, not from this file, and pin it with `capsulectl profile update --profile NAME --trusted-key PUBLIC_KEY_HEX`"), stderr)

	raw, err := os.ReadFile(bareCapsuleFixture)
	require.NoError(t, err)
	var capsule map[string]any
	require.NoError(t, json.Unmarshal(raw, &capsule))
	delete(capsule, "signature")
	delete(capsule, "key_id")
	unsigned, err := json.Marshal(capsule)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "unsigned.json")
	require.NoError(t, os.WriteFile(path, unsigned, 0o600))
	code, stderr = verify(path)
	assert.Equal(t, 3, code)
	assert.Equal(t, line("the capsule carries no producer signature"), stderr)

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, key := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	request, err := ParseRequest(requestFixture(t))
	require.NoError(t, err)
	record, err := Seal(request, key)
	require.NoError(t, err)
	record.Artifacts = nil
	encoded, err := json.Marshal(record)
	require.NoError(t, err)
	path = filepath.Join(t.TempDir(), "missing.json")
	require.NoError(t, os.WriteFile(path, encoded, 0o600))
	code, stderr = verify(path)
	assert.Equal(t, 3, code)
	assert.Equal(t, line("a required original is unavailable"), stderr)

	code, _, stderr = runCapsulectl(t, "cll", "append", "--profile", "test", "--capsule", path)
	assert.Equal(t, 3, code)
	assert.Equal(t, line("a required original is unavailable"), stderr)

	// publish refuses a request that commits to an original it does not carry.
	newDisclosureProfile(t)
	path = filepath.Join(t.TempDir(), "request.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"Example Operator","Developer":"d","Timestamp":"2026-09-08T00:00:00Z","Effect":{"Type":"payment","Status":"dispatched","EffectAttestation":"self_attested","IrreversibilityClass":"two_way","RequestDigest":"`+strings.Repeat("ab", 32)+`"}}}`), 0o600))
	code, _, stderr = runCapsulectl(t, "publish", "--profile", "rep", "--request", path)
	assert.Equal(t, 3, code)
	assert.Equal(t, line("a required original is unavailable"), stderr)
}

// profile update selects the profile with --profile; its help does not offer
// --name, which only create reads (#1013).
func TestProfileUpdateHelpDoesNotListName(t *testing.T) {
	code, stdout, _ := runCapsulectl(t, "profile", "update", "--help")
	assert.Zero(t, code)
	assert.NotContains(t, stdout, "--name ", "--namespace is a different flag")
	assert.Contains(t, stdout, "--trusted-key")

	code, stdout, _ = runCapsulectl(t, "profile", "create", "--help")
	assert.Zero(t, code)
	assert.Contains(t, stdout, "--name ")
	assert.Contains(t, stdout, "New profile name")
}

// A hidden --name is still accepted by update, and update without --profile
// still says what it needs.
func TestProfileUpdateWithoutProfileKeepsItsError(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CAPSULECTL_PLUGIN_API", "")
	code, _, stderr := runCapsulectl(t, "profile", "update", "--name", "x")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "profile update needs --profile NAME")
}
