// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// olderStoreRecord is the capsule published in testdata/older-store.
const olderStoreRecord = "dd4410731c94b105d1d879e37e08d467261362c88ee0fd795af7aeb742e96c9e"

// newOlderStoreRig is newStoreRig on a store an earlier capsulectl wrote, its
// log in the older format.
func newOlderStoreRig(t *testing.T) storeRig {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	seed := sha256.Sum256([]byte("capsulectl: older log test store"))
	public := hex.EncodeToString(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
	key := filepath.Join(dir, "signing.seed")
	require.NoError(t, os.WriteFile(key, []byte(hex.EncodeToString(seed[:])), 0o600))
	db := filepath.Join(dir, "db")
	require.NoError(t, os.MkdirAll(filepath.Join(db, "book", "records"), 0o700))
	for from, to := range map[string]string{"artifacts": JSONLArtifactFile, "log": "book/log.jsonl",
		"records": "book/records/records.jsonl", "checkpoints": "book/records/checkpoints.jsonl"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "older-store", from+".ndjson"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(db, filepath.FromSlash(to)), raw, 0o600))
	}
	_, err := invoke(t, "", "profile", "create", "--name", "seller", "--type", "jsonl", "--jsonl-path", db,
		"--log-id", "seller-log", "--log", "store", "--operator", "test-operator", "--signing-key-file", key, "--trusted-key", public,
		"--checkpoint-signing-key-file", key, "--checkpoint-trusted-key", public)
	require.NoError(t, err)
	p, err := LoadProfile("seller")
	require.NoError(t, err)
	request := filepath.Join(dir, "request.json")
	require.NoError(t, os.WriteFile(request, requestFixture(t), 0o600))
	return storeRig{p: p, public: public, dir: dir, request: request}
}

// A store whose log is in the older format keeps recording and refuses every
// request, telling its owner what to do; `profile retire --new-log` is that
// one step. The old log stays whole under the retired name.
func TestRetireWithANewLogAnswersAgain(t *testing.T) {
	retireOn(t, "2026-12-24")
	r := newOlderStoreRig(t)
	ask := filepath.Join(r.dir, "ask.json")
	require.NoError(t, os.WriteFile(ask, []byte(`{"coverage":{"min_freshness":1},"nonce":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","profile":"`+evidencestore.ProfileID+`","subject":{"checkpoints":null}}`), 0o600))

	refused := r.respond(t, ask, "refused.json")
	assert.Equal(t, evidencestore.OutcomeRefusal, refused["outcome"])
	assert.Contains(t, refused["detail"], "this book cannot answer evidence-interop/3: its log uses the older log format")
	assert.Contains(t, refused["detail"], "capsulectl profile retire NAME --new-log LOG_ID")
	r.run(t, "cll", "checkpoint", "create")
	verdict := bundleVerdictOf(t, "seller", olderStoreRecord)
	assert.NotEqual(t, "INVALID", verdict)
	files := treeDigests(t, r.p.Connection.Database)

	out, err := invoke(t, "", "profile", "retire", "seller", "--new-log", "seller-log-2")
	require.NoError(t, err, out)
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &result))
	assert.Equal(t, "seller-retired-20261224", result["now"])
	assert.Equal(t, "seller-log-2", result["new_log_id"])
	assert.Equal(t, r.p.Connection.Database+"-2", result["new_data"])
	assert.Equal(t, files, treeDigests(t, r.p.Connection.Database), "the old store is untouched")
	assert.Equal(t, verdict, bundleVerdictOf(t, "seller-retired-20261224", olderStoreRecord))

	next, err := LoadProfile("seller")
	require.NoError(t, err)
	want := r.p
	want.LogID, want.Connection.Database = "seller-log-2", r.p.Connection.Database+"-2"
	assert.Equal(t, want, next, "only the log id and the data directory differ")

	r.run(t, "publish", "--request", r.request)
	r.run(t, "cll", "checkpoint", "create")
	assert.Equal(t, evidencestore.OutcomeArtifact, r.respond(t, ask, "answer.json")["outcome"])
	r.run(t, "store", "verify")
}

// The replacement of the profile can fail before it happened, which leaves
// everything as it was, or after it, on the directory's sync: then the retired
// profile is the only one that names the old log, and it stays.
func TestRetireWithANewLogFailingAtTheReplacement(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		retireOn(t, "2026-12-24")
		p, _ := jsonlWithARecord(t)
		previous := retireReplace
		retireReplace = func(next Profile) error {
			if replaced {
				require.NoError(t, previous(next))
			}
			return &os.PathError{Op: "sync", Path: "profiles", Err: syscall.EIO}
		}
		_, err := invoke(t, "", "profile", "retire", p.Name, "--new-log", "another-log")
		retireReplace = previous
		if replaced {
			require.ErrorIs(t, err, errRetireUnfinished)
		} else {
			require.ErrorIs(t, err, syscall.EIO)
		}
		retired := p.Name + "-retired-20261224"
		now, loadErr := LoadProfile(p.Name)
		require.NoError(t, loadErr)
		if !replaced {
			assert.Equal(t, []string{p.Name}, profileNames(t))
			assert.Equal(t, p, now)
			continue
		}
		assert.Contains(t, SafeError(err), "was retired as "+retired)
		assert.Equal(t, "another-log", now.LogID)
		old, loadErr := LoadProfile(retired)
		require.NoError(t, loadErr)
		assert.Equal(t, p.LogID, old.LogID)
		assert.Equal(t, p.Connection.Database, old.Connection.Database)
	}
}

// The new store exists before NAME becomes the new profile, so a store that
// cannot be created changes no profile.
func TestRetireCreatesTheNewStoreFirst(t *testing.T) {
	retireOn(t, "2026-12-24")
	p, _ := jsonlWithARecord(t)
	previous := retireReplace
	t.Cleanup(func() { retireReplace = previous })
	retireReplace = func(next Profile) error {
		target, err := OpenTarget(t.Context(), next, UseCLL)
		require.NoError(t, err, "the store is ready when the profile names it")
		require.NoError(t, target.Close())
		return previous(next)
	}
	_, err := invoke(t, "", "profile", "retire", p.Name, "--new-log", "another-log")
	require.NoError(t, err)

	parent := filepath.Dir(p.Connection.Database)
	require.NoError(t, os.Chmod(parent, 0o500)) // #nosec G302 -- a directory nothing can be created in.
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	before := profileNames(t)
	_, err = invoke(t, "", "profile", "retire", p.Name, "--new-log", "third-log")
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "profile "+p.Name+" is unchanged")
	assert.ElementsMatch(t, before, profileNames(t))
}

// A new log is refused, with the profile left as it was, where it could not
// start: an id some profile already has, no id, a store that is not jsonl, a
// read-only profile, and a plugin's log with no such plugin here.
func TestRetireRefusesANewLogItCannotStart(t *testing.T) {
	retireOn(t, "2026-12-24")
	p, _ := jsonlWithARecord(t)
	refuse := func(why string, args ...string) {
		t.Helper()
		_, err := invoke(t, "", append([]string{"profile", "retire", p.Name}, args...)...)
		require.ErrorIs(t, err, ErrInput, why)
		assert.ErrorContains(t, err, why)
		assert.Equal(t, []string{p.Name}, profileNames(t), why)
		assert.NoDirExists(t, p.Connection.Database+"-2")
	}
	refuse("is the log id of profile "+p.Name, "--new-log", p.LogID)
	refuse("needs the new log's id", "--new-log", "")
	refuse("do not go together", "--new-log", "another-log", "--move-data", filepath.Join(t.TempDir(), "moved"))

	readOnly := p
	readOnly.ReadOnly = true
	require.NoError(t, SaveProfile(readOnly, true))
	refuse("read-only", "--new-log", "another-log")

	plugin := p
	plugin.Log, plugin.Operator = "absentplugin", "test-operator"
	require.NoError(t, SaveProfile(plugin, true))
	refuse("capsulectl-absentplugin plugin, which is not installed", "--new-log", "another-log")

	sqlite := p
	sqlite.Type, sqlite.Log = "sqlite", ""
	require.NoError(t, SaveProfile(sqlite, true))
	refuse("jsonl profile", "--new-log", "another-log")

	// A store its plugin writes: the message names the steps that do start a
	// new log, not `profile create`, which cannot make such a profile.
	owned := sqlite
	owned.Namespace, owned.Log = "ns", "ledger"
	require.NoError(t, SaveProfile(owned, true))
	refuse("run `capsulectl profile retire "+p.Name+"`, then make "+p.Name+" again with that plugin", "--new-log", "another-log")
	refuse("`capsulectl ledger --help`", "--new-log", "another-log")
}

// A plugin that keeps the log creates its store last, reading NAME. When
// another run changed NAME before that, the command says so: the store the
// plugin made is not this run's.
func TestRetireNoticesAChangeBeforeThePluginsInit(t *testing.T) {
	const change, fail, unsynced, unreadable = "change", "fail", "unsynced", "unreadable"
	find := "which one has log_id another-log and the data directory "
	for name, tc := range map[string]struct {
		want, find string
		actions    []string
		does       []string
	}{
		"ok":                 {},
		"changed":            {"was changed meanwhile, so it is not certain", find, findNewLogActions, []string{change}},
		"failed":             {"run `capsulectl store init --profile test`", "", []string{actionStoreInit}, []string{fail}},
		"changed and failed": {"was changed meanwhile, so it is not certain", find, findNewLogActions, []string{change, fail}},
		"unreadable":         {"could not be read again, so it is not certain", find, findNewLogActions, []string{unreadable}},
		"not synced":         {"store was not created either", find, findNewLogActions, []string{unsynced}},
	} {
		does := tc.does
		retireOn(t, "2026-12-24")
		p, _ := jsonlWithARecord(t)
		p.Log, p.Operator = "keeper", "test-operator"
		require.NoError(t, SaveProfile(p, true))
		path, err := ProfilePath(p.Name)
		require.NoError(t, err)
		ran := filepath.Join(t.TempDir(), "ran")
		script := "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then echo '{\"name\":\"keeper\",\"vendor\":\"t\",\"version\":\"1\",\"plugin_api\":\"cli-plugin/v1\",\"subcommands\":[\"store\"]}'; exit 0; fi\n" +
			"echo \"$*\" > '" + ran + "'\n"
		if slices.Contains(does, change) {
			script += "umask 077; sed 's/another-log/third-log/' '" + path + "' > '" + path + ".tmp' && mv '" + path + ".tmp' '" + path + "'\n"
		}
		if slices.Contains(does, unreadable) {
			script += "chmod 644 '" + path + "'\n"
		}
		if slices.Contains(does, fail) {
			script += "exit 5\n"
		}
		writeLauncher(t, pluginRoot(t), "capsulectl-keeper", script, 0o755)
		previous := retireReplace
		if slices.Contains(does, unsynced) {
			retireReplace = func(next Profile) error { return errors.Join(previous(next), syscall.EIO) }
		}
		out, err := invoke(t, "", "profile", "retire", p.Name, "--new-log", "another-log")
		retireReplace = previous
		if !slices.Contains(does, unsynced) {
			args, readErr := os.ReadFile(ran)
			require.NoError(t, readErr, "%s: %v", name, err)
			assert.Equal(t, "store init --profile="+p.Name+"\n", string(args))
		}
		if tc.want == "" {
			require.NoError(t, err, out)
			continue
		}
		require.ErrorIs(t, err, errRetireUnfinished)
		// What the person reads, not only what the error holds.
		assert.Contains(t, SafeError(err), "was retired as "+p.Name+"-retired-20261224")
		assert.Contains(t, SafeError(err), tc.want, name)
		assert.Contains(t, SafeError(err), tc.find, name)
		assert.Equal(t, tc.actions, hintActions(err), name)
	}
}

// A directory another profile names is not taken, though its store was never
// created.
func TestRetireLeavesAnotherProfilesDirectory(t *testing.T) {
	retireOn(t, "2026-12-24")
	p, _ := jsonlWithARecord(t)
	other := p
	// Named relative to the working directory, which resolves to the same place.
	t.Chdir(filepath.Dir(p.Connection.Database))
	other.Name, other.LogID, other.Connection.Database = "other", "other-log", filepath.Base(p.Connection.Database)+"-2"
	require.NoError(t, SaveProfile(other, false))
	_, err := invoke(t, "", "profile", "retire", p.Name, "--new-log", "another-log")
	require.NoError(t, err)
	next, err := LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Equal(t, p.Connection.Database+"-3", next.Connection.Database)
	assert.NoDirExists(t, other.Connection.Database)
}

// A profile whose directory is a symlink to nothing could mean any directory.
func TestRetireRefusesADanglingDirectory(t *testing.T) {
	retireOn(t, "2026-12-24")
	p, _ := jsonlWithARecord(t)
	alias := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(p.Connection.Database+"-2", alias))
	other := p
	other.Name, other.LogID, other.Connection.Database = "other", "other-log", alias
	require.NoError(t, SaveProfile(other, false))
	_, err := invoke(t, "", "profile", "retire", p.Name, "--new-log", "another-log")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "profile other cannot be resolved")
	assert.NoDirExists(t, p.Connection.Database+"-2")
	now, err := LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Equal(t, p, now)
}

// A retired profile's log id is not free either.
func TestRetireRefusesARetiredLogsID(t *testing.T) {
	retireOn(t, "2026-12-24")
	p, _ := jsonlWithARecord(t)
	_, err := invoke(t, "", "profile", "retire", p.Name, "--new-log", "another-log")
	require.NoError(t, err)
	_, err = invoke(t, "", "profile", "retire", p.Name, "--new-log", p.LogID)
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, p.Name+"-retired-20261224")
}

// The ids in use are read from every profile, wherever the profiles are kept,
// and a profile whose id cannot be read stops the command.
func TestRetireReadsEveryLogID(t *testing.T) {
	retireOn(t, "2026-12-24")
	p, _ := jsonlWithARecord(t)
	config := filepath.Join(t.TempDir(), "c[1]")
	dir := filepath.Join(config, "capsule", "profiles")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	t.Setenv("XDG_CONFIG_HOME", config)
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "profile", "retire", p.Name, "--new-log", p.LogID)
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, "is the log id of profile "+p.Name)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "damaged.yaml"), []byte("name: [\n"), 0o600))
	_, err = invoke(t, "", "profile", "retire", p.Name, "--new-log", "another-log")
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, "the log id of profile damaged cannot be read")
	assert.NoDirExists(t, p.Connection.Database+"-2")
}
