// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// journals is each file of the store's own, without the derived indexes.
func journals(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		out[path] = info.Mode().String() + string(data)
		return err
	}))
	return out
}

func TestStoreVerify(t *testing.T) {
	r := newStoreRig(t)
	r.run(t, "publish", "--request", r.request)
	database := r.p.Connection.Database
	verify := func() (string, error) { return invoke(t, "", "store", "verify", "--profile", r.p.Name) }
	check := func(t *testing.T, want string) {
		before := journals(t, database)
		out, err := verify()
		if want == "" {
			require.NoError(t, err, out)
			assert.Contains(t, out, "verified")
		} else {
			require.Error(t, err, out)
			assert.Contains(t, out+SafeError(err), want)
		}
		assert.Equal(t, before, journals(t, database), "verify changes nothing")
	}
	check(t, "")

	damage := func(t *testing.T, path, want string, change func(string) string) {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		changed := change(string(data))
		require.NotEqual(t, string(data), changed, "the damage changed "+path)
		require.NoError(t, os.WriteFile(path, []byte(changed), 0o600))
		check(t, want)
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	records := filepath.Join(database, "book", "records", "records.jsonl")
	damage(t, records, "records.jsonl line 1", func(s string) string {
		return strings.Replace(s, `"own_capsule"`, `"own_capsulx"`, 1)
	})
	// A damaged original is named too.
	originals := filepath.Join(database, JSONLArtifactFile)
	damage(t, originals, "original of record 1", func(s string) string {
		return strings.Replace(s, `"content":"`, `"content":"AAAA`, 1)
	})
	damage(t, originals, "original of record 1", func(s string) string {
		return regexp.MustCompile(`"content":"[^"]*"`).ReplaceAllString(s, `"content":null`)
	})
	damage(t, records, "is torn", func(s string) string { return s + `{"seq":9` })
	// A torn log says what to run.
	damage(t, filepath.Join(database, "book", "log.jsonl"), "store init --profile seller", func(s string) string { return s + `{"torn` })
	check(t, "")
}

func TestStoreVerifyOfAStoreNeverWritten(t *testing.T) {
	r := newStoreRig(t)
	out, err := invoke(t, "", "store", "verify", "--profile", r.p.Name)
	require.NoError(t, err, out)
	assert.Contains(t, out, "verified")
}

// get reads without the originals' index, so it writes nothing.
func TestGetWritesNoIndex(t *testing.T) {
	r := newStoreRig(t)
	published := r.run(t, "publish", "--request", r.request)
	database := r.p.Connection.Database
	index := filepath.Join(database, JSONLArtifactFile+".index")
	require.NoError(t, os.Remove(index))
	id, _ := published["capsule_id"].(string)
	out, err := invoke(t, "", "get", "--profile", r.p.Name, "--capsule-id", id)
	require.NoError(t, err, out)
	assert.NoFileExists(t, index)
}

func TestInstalledVersion(t *testing.T) {
	const module = "github.com/action-state-group/capsule-evidence/capsulectl"
	info := func(path, version string, settings ...debug.BuildSetting) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: path, Version: version}, Settings: settings}
	}
	for name, c := range map[string]struct {
		set  string
		info *debug.BuildInfo
		want string
	}{
		"go install":     {devVersion, info(module, "v0.2.0"), "v0.2.0"},
		"release build":  {"v0.3.0", info(module, "v0.2.0"), "v0.3.0"},
		"checkout":       {devVersion, info(module, "v0.2.1-0.20260101000000-abcdef123456+dirty", debug.BuildSetting{Key: "vcs.revision", Value: "abc"}), devVersion},
		"no version":     {devVersion, info(module, "(devel)"), devVersion},
		"another module": {devVersion, info("example.com/plugin", "v1.0.0"), devVersion},
	} {
		assert.Equal(t, c.want, installedVersion(c.set, c.info), name)
	}
}
