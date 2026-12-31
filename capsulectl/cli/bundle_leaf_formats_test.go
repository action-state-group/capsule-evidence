// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// leafOf returns the leaf format a Bundle file states, and whether it states one.
func leafOf(t *testing.T, path string) (any, bool) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var bundle struct {
		Certificate map[string]any `json:"completeness_certificate"`
	}
	require.NoError(t, json.Unmarshal(data, &bundle))
	leaf, stated := bundle.Certificate["leaf"]
	return leaf, stated
}

// A file from a new log can arrive before this program writes one itself, so
// both formats verify, and a change to either file is still found.
func TestVerifyBundleReadsBothLeafFormats(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for name, want := range map[string]any{"older-log.json": nil, "new-log.json": "mmr-profile-01"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("testdata", "bundle-leaf-formats", name)
			leaf, _ := leafOf(t, path)
			require.Equal(t, want, leaf)
			out, err := invoke(t, "", "verify", "--bundle", path)
			require.NoError(t, err, out)
			var result map[string]any
			require.NoError(t, json.Unmarshal([]byte(out), &result), out)
			assert.Equal(t, "VALID", result["verdict"])
			draft := CheckedAgainstDraft
			if want != nil {
				draft = LeafFormatDraft
			}
			assert.Equal(t, draft, result["checked_against"].(map[string]any)["bundle_draft"])

			data, err := os.ReadFile(path)
			require.NoError(t, err)
			var bundle map[string]any
			require.NoError(t, json.Unmarshal(data, &bundle))
			certificate := bundle["completeness_certificate"].(map[string]any)
			for change, apply := range map[string]func(){
				"another digest": func() {
					digests := certificate["body_digests"].([]any)
					digests[0], digests[1] = digests[1], digests[0]
				},
				"the other format": func() {
					if want == nil {
						certificate["leaf"] = "mmr-profile-01"
					} else {
						delete(certificate, "leaf")
					}
				},
				"an unknown format": func() { certificate["leaf"] = "other" },
			} {
				t.Run(change, func(t *testing.T) {
					require.NoError(t, json.Unmarshal(data, &bundle))
					certificate = bundle["completeness_certificate"].(map[string]any)
					apply()
					changed, err := json.Marshal(bundle)
					require.NoError(t, err)
					file := filepath.Join(t.TempDir(), "changed.json")
					require.NoError(t, os.WriteFile(file, changed, 0o600))
					out, err := invoke(t, "", "verify", "--bundle", file)
					require.Error(t, err, out)
				})
			}
		})
	}
}

// A log in the older format can have a parent log in the new one: the draft
// named is the one that defines the parent's format.
func TestVerifyBundleNamesTheDraftOfTheParentLogsFormat(t *testing.T) {
	path := filepath.Join("testdata", "bundle-leaf-formats", "new-parent-log.json")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var bundle map[string]any
	require.NoError(t, json.Unmarshal(data, &bundle))
	_, stated := leafOf(t, path)
	require.False(t, stated)
	assert.Equal(t, LeafFormatDraft, bundlecore.CoreCheckedAgainstDraft(bundle))

	witness := bundle["extensions"].(map[string]any)["parent-log-witness/v1"].(map[string]any)
	delete(witness["parent"].(map[string]any), "leaf")
	assert.Equal(t, CheckedAgainstDraft, bundlecore.CoreCheckedAgainstDraft(bundle))
}

// A log the evidence store keeps starts in the newer format, and a file from it
// says so and verifies here.
func TestANewStoreLogIsInTheNewerLeafFormat(t *testing.T) {
	r := newStoreRig(t)
	published := r.run(t, "publish", "--request", r.request)
	r.run(t, "cll", "checkpoint", "create")
	path := filepath.Join(r.dir, "bundle.json")
	out, err := invoke(t, "", "disclose", "--profile", r.p.Name, "--root", published["capsule_id"].(string), "--out", path)
	require.NoError(t, err, out)
	leaf, _ := leafOf(t, path)
	assert.Equal(t, "mmr-profile-01", leaf)
	out, err = invoke(t, "", "verify", "--bundle", path)
	require.NoError(t, err, out)
	assert.Contains(t, out, LeafFormatDraft)
}

const readerNotice = "Readers older than capsulectl v0.1.27 or actionstate v0.47.0 will call this file invalid. It is not: they need to update."

// Only a bundle that names the newer format, of its own log or the parent log,
// gets the notice: earlier releases read every other one.
func TestOlderReaderNoticeGoesByTheStatedFormat(t *testing.T) {
	read := func(name string) map[string]any {
		data, err := os.ReadFile(filepath.Join("testdata", "bundle-leaf-formats", name))
		require.NoError(t, err)
		var bundle map[string]any
		require.NoError(t, json.Unmarshal(data, &bundle))
		return bundle
	}
	assert.Equal(t, readerNotice, OlderReaderNotice(read("new-log.json")))
	assert.Equal(t, readerNotice, OlderReaderNotice(read("new-parent-log.json")))
	older := read("older-log.json")
	assert.Empty(t, OlderReaderNotice(older))
	older["completeness_certificate"].(map[string]any)["leaf"] = string(mmr.LeafFormatCLL02)
	assert.Empty(t, OlderReaderNotice(older), "the older format, stated")
	older = read("older-log.json")
	older["extensions"] = map[string]any{aacbundle.RecordKeysKind: map[string]any{}}
	assert.Equal(t, LeafFormatDraft, bundlecore.CoreCheckedAgainstDraft(older))
	assert.Empty(t, OlderReaderNotice(older), "record keys say nothing about the log")
}

// bundle and disclose say it on stderr once something is written, and in a
// result object when --out leaves stdout free. The file itself says nothing.
func TestBundleAndDiscloseWarnAboutOlderReaders(t *testing.T) {
	extensions := bundleExtensions
	bundleExtensions = append(slices.Clone(extensions), BundleExtension{Page: func(map[string]any, string) ([]byte, error) { return []byte("<html>"), nil }})
	t.Cleanup(func() { bundleExtensions = extensions })
	for format, line := range map[mmr.LeafFormat]string{mmr.LeafFormatMMR01: readerNotice + "\n", mmr.LeafFormatCLL02: ""} {
		for _, verb := range []string{"bundle", "disclose"} {
			t.Run(string(format)+" "+verb, func(t *testing.T) {
				d := newDisclosureProfile(t)
				root := d.publish("first", `{"a":1}`)
				if format == mmr.LeafFormatMMR01 {
					startLogIn(t, format)
				}
				d.checkpoint()
				path := func(name string) string { return filepath.Join(d.dir, name) }
				run := func(args ...string) (int, string, string) {
					return runCapsulectl(t, append([]string{verb, "--profile", "rep", "--root", root}, args...)...)
				}

				code, stdout, stderr := run("--out", path("b.json"))
				require.Equal(t, 0, code, stderr)
				assert.Equal(t, line+"Wrote "+path("b.json")+".\n", stderr)
				if line == "" {
					assert.Empty(t, stdout)
				} else {
					var result map[string]any
					require.NoError(t, json.Unmarshal([]byte(stdout), &result), stdout)
					assert.Equal(t, readerNotice, result["reader_notice"])
				}
				written, err := os.ReadFile(path("b.json"))
				require.NoError(t, err)
				assert.NotContains(t, string(written), "Readers older")

				code, stdout, stderr = run()
				require.Equal(t, 0, code, stderr)
				assert.Equal(t, line, stderr)
				assert.NotContains(t, stdout, "reader_notice", "stdout is the bundle")

				code, _, stderr = run("--html", path("page.html"), "--out", path("with-page.json"))
				require.Equal(t, 0, code, stderr)
				assert.Equal(t, line+"Wrote "+path("page.html")+".\nWrote "+path("with-page.json")+".\n", stderr, "the notice once for both files")

				code, stdout, stderr = run("--out", path("b.json"))
				assert.Equal(t, 2, code)
				assert.NotContains(t, stdout+stderr, "Readers older", "nothing was written")

				// The page is written, then --out fails on the same file.
				link := path("link")
				require.NoError(t, os.Symlink(".", link))
				code, stdout, stderr = run("--html", path("same"), "--out", filepath.Join(link, "same"))
				assert.Equal(t, 2, code)
				assert.Contains(t, stderr, "is where --html just wrote the page")
				assert.Equal(t, line != "", strings.HasPrefix(stderr, readerNotice), stderr)
				assert.NotContains(t, stdout, "reader_notice")
				printedErrorObject(t, stdout)

				// The page is refused: bundle still writes its JSON, disclose nothing.
				gate := bundlePageGate
				bundlePageGate = func(map[string]any) error { return Hint(ErrPartial, "no page written") } //nolint:antislop // stubs the page gate in process and restores it
				t.Cleanup(func() { bundlePageGate = gate })                                                //nolint:antislop // stubs the page gate in process and restores it
				code, stdout, stderr = run("--html", path("refused.html"), "--out", path("refused.json"))
				assert.Equal(t, 3, code)
				assert.Equal(t, line != "" && verb == "bundle", strings.Contains(stderr, readerNotice), stderr)
				assert.NotContains(t, stdout, "reader_notice")
			})
		}
	}
}

// A file can be in place although the command fails: the notice comes on stderr
// then too, and stdout has the failure object alone.
func TestReaderNoticeOnALateFailure(t *testing.T) {
	setup := func(t *testing.T) (r storeRig, root string) {
		r = newStoreRig(t)
		root = r.run(t, "publish", "--request", r.request)["capsule_id"].(string)
		r.run(t, "cll", "checkpoint", "create")
		return r, root
	}
	check := func(t *testing.T, r storeRig, root, out string) {
		code, stdout, stderr := runCapsulectl(t, "bundle", "--profile", r.p.Name, "--root", root, "--out", out)
		assert.NotEqual(t, 0, code)
		assert.Equal(t, 1, strings.Count(stderr, readerNotice), stderr)
		assert.Equal(t, 1, strings.Count(stderr, "Wrote "+out+".\n"), stderr)
		assert.FileExists(t, out)
		assert.NotContains(t, printedErrorObject(t, stdout), "reader_notice")
	}
	t.Run("the directory cannot be synced", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads every directory")
		}
		r, root := setup(t)
		dir := filepath.Join(r.dir, "unreadable")
		require.NoError(t, os.Mkdir(dir, 0o300))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		check(t, r, root, filepath.Join(dir, "b.json"))
	})
	t.Run("the store does not close", func(t *testing.T) {
		r, root := setup(t)
		backend := logBackends[LogStore]
		logBackends[LogStore] = unclosableBackend{backend}    //nolint:antislop // stands in a store that fails to close, and restores it
		t.Cleanup(func() { logBackends[LogStore] = backend }) //nolint:antislop // stands in a store that fails to close, and restores it
		check(t, r, root, filepath.Join(r.dir, "b.json"))
	})
}

type unclosableBackend struct{ LogBackend }

func (b unclosableBackend) Open(ctx context.Context, p Profile, artifacts ArtifactStore) (OwnedLog, error) {
	log, err := b.LogBackend.Open(ctx, p, artifacts)
	return unclosableLog{log}, err
}

type unclosableLog struct{ OwnedLog }

func (l unclosableLog) Release() error {
	return errors.Join(l.OwnedLog.Release(), errors.New("not closed"))
}

// startLogIn cuts the first checkpoint of profile rep's log in format.
func startLogIn(t *testing.T, format mmr.LeafFormat) {
	t.Helper()
	p, err := LoadProfile("rep")
	require.NoError(t, err)
	key, err := PrivateKey(p.Checkpoint.Signing)
	require.NoError(t, err)
	log, err := OpenLog(t.Context(), p, p.Connection.Database, p.LogID)
	require.NoError(t, err)
	defer func() { require.NoError(t, log.Close()) }()
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(p.LogID)
	config.Cadence.CadenceEntries, config.LeafFormat = 1, format
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)
}
