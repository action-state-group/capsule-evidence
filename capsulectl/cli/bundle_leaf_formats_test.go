// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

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
	assert.Equal(t, LeafFormatDraft, checkedAgainstDraft(bundle))

	witness := bundle["extensions"].(map[string]any)["parent-log-witness/v1"].(map[string]any)
	delete(witness["parent"].(map[string]any), "leaf")
	assert.Equal(t, CheckedAgainstDraft, checkedAgainstDraft(bundle))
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
