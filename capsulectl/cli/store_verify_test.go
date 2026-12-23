package cli

import (
	"io/fs"
	"os"
	"path/filepath"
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
			assert.Contains(t, out+err.Error(), want)
		}
		assert.Equal(t, before, journals(t, database), "verify changes nothing")
	}
	check(t, "")

	damage := func(t *testing.T, path, want string, change func(string) string) {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, []byte(change(string(data))), 0o600))
		check(t, want)
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	records := filepath.Join(database, "book", "records", "records.jsonl")
	damage(t, records, "records.jsonl line 1", func(s string) string {
		return strings.Replace(s, `"own_capsule"`, `"own_capsulx"`, 1)
	})
	damage(t, records, "is torn", func(s string) string { return s + `{"seq":9` })
	// A torn log says what to run.
	damage(t, filepath.Join(database, "book", "log.jsonl"), "store init --profile seller", func(s string) string { return s + `{"torn` })
	check(t, "")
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
