package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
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

// With --move-data the new log takes the old path.
func TestRetireWithANewLogAndMovedData(t *testing.T) {
	retireOn(t, "2026-12-24")
	p, _ := jsonlWithARecord(t)
	moved := filepath.Join(t.TempDir(), "retired")
	_, err := invoke(t, "", "profile", "retire", p.Name, "--move-data", moved, "--new-log", "another-log")
	require.NoError(t, err)
	next, err := LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Equal(t, p.Connection.Database, next.Connection.Database)
	assert.Equal(t, "another-log", next.LogID)
	old, err := LoadProfile(p.Name + "-retired-20261224")
	require.NoError(t, err)
	assert.Equal(t, moved, old.Connection.Database)
	assert.Equal(t, p.LogID, old.LogID)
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
