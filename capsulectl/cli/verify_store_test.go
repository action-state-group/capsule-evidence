// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	aacverify "github.com/action-state-group/agent-action-capsule/go/verify"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	artifactsqlite "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// verifyProfileStore runs `verify --profile rep` and decodes its JSON.
func verifyProfileStore(t *testing.T) (map[string]any, error) {
	t.Helper()
	out, err := invoke(t, "", "verify", "--profile", "rep")
	var v map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &v), out)
	return v, err
}

// publishChild publishes a capsule whose chain names parent.
func publishChild(d *disclosureProfile, name, parent string) string {
	d.t.Helper()
	path := filepath.Join(d.dir, name+".json")
	require.NoError(d.t, os.WriteFile(path, []byte(fmt.Sprintf(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":%q,"ActionType":"fyi","Operator":"example-operator","Developer":"example-developer","Timestamp":"2026-10-07T00:00:00Z"},"chain":{"parent_capsule_id":%q,"relation":"confirms"},"payload":{"n":2}}`, name, parent)), 0o600))
	return d.run("publish", "--profile", "rep", "--request", path)["capsule_id"].(string)
}

func openRep(t *testing.T, use TargetUse) *Target {
	t.Helper()
	p, err := LoadProfile("rep")
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), p, use)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, target.Close()) })
	return target
}

func TestVerifyProfileStorePasses(t *testing.T) {
	d := newDisclosureProfile(t)
	v, err := verifyProfileStore(t)
	require.NoError(t, err)
	assert.EqualValues(t, 0, v["entries"], "an empty log verifies")

	// One page per entry: the parent is on an earlier page than its child,
	// and still found, since the store checks run once on the whole log.
	old := storeScanPage
	storeScanPage = 1
	t.Cleanup(func() { storeScanPage = old })
	parent := d.publish("parent", `{"n":1}`)
	publishChild(d, "child", parent)
	v, err = verifyProfileStore(t)
	require.NoError(t, err)
	assert.EqualValues(t, 2, v["entries"])
	assert.EqualValues(t, 2, v["records_passed"])
	assert.Equal(t, "passed", v["store_checks"])
	assert.Empty(t, v["failed"])
	assert.Empty(t, v["could_not_check"])
	assert.Equal(t, "rep-log", v["log_id"])
}

func TestVerifyProfileStoreChainParentMissing(t *testing.T) {
	d := newDisclosureProfile(t)
	absent := strings.Repeat("ab", 32)
	child := publishChild(d, "orphan", absent)
	v, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrPartial)
	assert.Equal(t, "failed", v["store_checks"])
	failed := v["failed"].([]any)
	require.Len(t, failed, 1)
	got := failed[0].(map[string]any)
	assert.Equal(t, child, got["capsule_id"])
	assert.EqualValues(t, 1, got["sequence"])
	assert.Equal(t, "store_checks", got["check"])
	assert.Contains(t, got["reason"], "chain_parent_missing")
}

func TestVerifyProfileStoreEntryWithoutRecord(t *testing.T) {
	d := newDisclosureProfile(t)
	d.publish("kept", `{"n":1}`)
	id := strings.Repeat("cd", 32)
	_, err := appendRecord(t.Context(), openRep(t, UseCLL).Log, id)
	require.NoError(t, err)
	v, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrPartial)
	assert.EqualValues(t, 2, v["entries"])
	assert.EqualValues(t, 1, v["records_passed"])
	assert.Equal(t, []any{map[string]any{"sequence": float64(2), "capsule_id": id, "check": "record", "reason": "the artifact store holds no record for this entry"}}, v["failed"])
}

func TestVerifyProfileStoreUntrustedProducer(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("signed", `{"n":1}`)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	d.run("profile", "update", "--profile", "rep", "--trusted-key", hex.EncodeToString(other))
	v, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrPartial)
	failed := v["failed"].([]any)
	require.Len(t, failed, 1)
	assert.Equal(t, id, failed[0].(map[string]any)["capsule_id"])
	assert.Equal(t, "record", failed[0].(map[string]any)["check"])
	assert.Equal(t, "incomplete", v["store_checks"], "the refused record's capsule was not checked")
}

// A refused parent stays in the log, so its intact child is no orphan.
func TestVerifyProfileStoreRefusedParentIntactChild(t *testing.T) {
	d := newDisclosureProfile(t)
	parent := d.publish("parent", `{"n":1}`)
	p, err := LoadProfile("rep")
	require.NoError(t, err)
	oldKey := p.TrustedKeys[0]
	seed := filepath.Join(d.dir, "seed2")
	newKey := d.run("key", "generate", "--output", seed)["public_key"].(string)
	d.run("profile", "update", "--profile", "rep", "--signing-key-file", seed, "--trusted-key", oldKey+","+newKey)
	publishChild(d, "child", parent)
	d.run("profile", "update", "--profile", "rep", "--trusted-key", newKey)
	v, err := verifyProfileStore(t)
	require.Error(t, err)
	failed := v["failed"].([]any)
	require.Len(t, failed, 1, "only the parent's record fails, not the child's store checks")
	assert.Equal(t, parent, failed[0].(map[string]any)["capsule_id"])
	assert.Equal(t, "record", failed[0].(map[string]any)["check"])
	assert.EqualValues(t, 1, v["records_passed"])
	assert.Equal(t, "incomplete", v["store_checks"])
}

// An edited capsule in the store is a failed record, exit 1.
func TestVerifyProfileStoreEditedRecord(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("edited", `{"n":1}`)
	target := openRep(t, UseArtifacts)
	_, err := target.db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET capsule_bytes = CAST(REPLACE(CAST(capsule_bytes AS TEXT), 'edited', 'editeD') AS BLOB) WHERE capsule_id = ?`, id)
	require.NoError(t, err)
	v, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrPartial)
	failed := v["failed"].([]any)
	require.Len(t, failed, 1)
	assert.Equal(t, id, failed[0].(map[string]any)["capsule_id"])
	assert.Equal(t, "record", failed[0].(map[string]any)["check"])
}

func TestStoreFindingsSeparatesVerifierErrors(t *testing.T) {
	reason, internal := storeFindings(aacverify.VerificationResult{Findings: []aacverify.Finding{{Code: "verifier_internal_error", Severity: "error"}}})
	assert.True(t, internal)
	assert.Equal(t, "verifier_internal_error", reason)
	reason, internal = storeFindings(aacverify.VerificationResult{Findings: []aacverify.Finding{{Code: "verifier_internal_error", Severity: "error"}, {Code: "chain_parent_missing", Severity: "error"}, {Code: "note", Severity: "info"}}})
	assert.False(t, internal, "a real failure beside an internal error is a failure")
	assert.Equal(t, "verifier_internal_error, chain_parent_missing", reason)
}

func TestVerifyProfileStorePurgedOriginalsCouldNotCheck(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("purged", `{"n":1}`)
	require.NoError(t, openRep(t, UseArtifacts).Artifacts.Purge(t.Context(), id))
	v, err := verifyProfileStore(t)
	require.ErrorIs(t, err, ErrPartial, "a missing original is not a failed check")
	assert.Empty(t, v["failed"])
	unchecked := v["could_not_check"].([]any)
	require.NotEmpty(t, unchecked)
	for _, item := range unchecked {
		got := item.(map[string]any)
		assert.Equal(t, id, got["capsule_id"])
		assert.Equal(t, "originals", got["check"])
	}
	assert.EqualValues(t, 0, v["records_passed"])
}

func TestVerifyProfileStoreRefusals(t *testing.T) {
	newDisclosureProfile(t)
	_, err := invoke(t, "", "verify", "--profile", "rep", "--witness-directory", "witnesses.json")
	require.ErrorIs(t, err, ErrInput)
	c := NewCommand()
	c.SetContext(t.Context())
	owned := Profile{Name: "owned", Type: "jsonl", LogID: "l", Log: "example"}
	require.ErrorContains(t, verifyStore(c, owned, 0, nil), "capsulectl-example plugin")
}

// The store's exit-3 line names an original only when its report holds an
// original problem; a failed record still exits 1.
func TestVerifyProfileStoreExitNamesOriginalsOnlyWhenOneIsMissing(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("purged", `{"n":1}`)
	require.NoError(t, openRep(t, UseArtifacts).Artifacts.Purge(t.Context(), id))
	code, _, stderr := runCapsulectl(t, "verify", "--profile", "rep")
	assert.Equal(t, 3, code)
	assert.Equal(t, "capsulectl: verification incomplete: a record's original is missing or not verified\n", stderr)

	_, err := appendRecord(t.Context(), openRep(t, UseCLL).Log, strings.Repeat("cd", 32))
	require.NoError(t, err)
	code, stdout, _ := runCapsulectl(t, "verify", "--profile", "rep")
	assert.Equal(t, 1, code)
	assert.Contains(t, stdout, "originals")

	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	err = reportStore(cmd, &storeReport{}, storeFindingsInput{unchecked: []storeCheck{{Sequence: 1, Check: "store_checks"}}})
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, ErrPartial.Error()+": the verifier could not check a record", SafeError(err))
}

func TestVerifyHelpNamesTheProfileCheck(t *testing.T) {
	out, err := invoke(t, "", "verify", "--help")
	require.NoError(t, err)
	assert.Contains(t, out, "verify the profile's store (--profile NAME)")
}

// verify --profile reads a --log store profile: nothing locked, locked, added
// after, and changed (capsule-evidence#1247).
func TestVerifyReadsALogStoreProfile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	out, err := invoke(t, "me\nstore\nmy-log\nstore\nMy Org\n\n", "profile", "create", "--interactive")
	require.NoError(t, err, out)
	run := func(args ...string) string {
		out, err := invoke(t, "", args...)
		require.NoError(t, err, "%v: %s", args, out)
		return out
	}
	publish := func(action string) {
		require.NoError(t, os.WriteFile("seal.json", []byte(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"`+action+`","ActionType":"fyi","Operator":"My Org","Developer":"my-agent","Timestamp":"2026-01-02T03:04:05Z"},"payload":{"note":"`+action+`"}}`), 0o600))
		run("publish", "--profile", "me", "--request", "seal.json")
	}
	verify := func() string { return run("verify", "--profile", "me") }

	run("store", "init", "--profile", "me")
	assert.Contains(t, verify(), noCheckpoint)
	publish("first")
	run("cll", "checkpoint", "create", "--profile", "me")
	assert.Contains(t, verify(), wholeCheckpoint)
	publish("second")
	assert.Contains(t, verify(), partCheckpoint)

	// A changed original and a changed record each fail on their own.
	for name, damage := range map[string]struct{ path, old, new string }{
		"original": {filepath.Join(dir, "store", JSONLArtifactFile), `"capsule":"eyJ`, `"capsule":"eyK`},
		"record":   {filepath.Join(dir, "store", "book", "records", "records.jsonl"), `"record_id":"`, `"record_id":"0`},
	} {
		raw, err := os.ReadFile(damage.path)
		require.NoError(t, err)
		changed := bytes.Replace(raw, []byte(damage.old), []byte(damage.new), 1)
		require.NotEqual(t, raw, changed, "%s: nothing to damage in %s", name, raw)
		require.NoError(t, os.WriteFile(damage.path, changed, 0o600))
		out, err := invoke(t, "", "verify", "--profile", "me")
		require.Error(t, err, name)
		assert.Contains(t, out, `"status":"failed"`, name)
		assert.Equal(t, 1, ExitCode(err), name)
		require.NoError(t, os.WriteFile(damage.path, raw, 0o600))
	}
	assert.Contains(t, verify(), partCheckpoint)
}

// damageCheckpoint locks the log and then flips a bit of the checkpoint's
// signature in place: the store refuses to replace a checkpoint.
func damageCheckpoint(t *testing.T, d *disclosureProfile) {
	t.Helper()
	d.checkpoint()
	target := openRep(t, UseCLL)
	state, err := target.Log.LoadCLL(t.Context())
	require.NoError(t, err)
	signed := slices.Clone(state.Checkpoint.Bytes)
	signed[len(signed)-1] ^= 1
	var stored string
	require.NoError(t, target.db.QueryRowContext(t.Context(), `SELECT CAST(state AS TEXT) FROM cll_meta`).Scan(&stored))
	damaged := strings.Replace(stored, base64.StdEncoding.EncodeToString(state.Checkpoint.Bytes), base64.StdEncoding.EncodeToString(signed), 1)
	require.NotEqual(t, stored, damaged)
	_, err = target.db.ExecContext(t.Context(), `UPDATE cll_meta SET state = CAST(? AS BLOB)`, damaged)
	require.NoError(t, err)
}

// The five cases of a refused signer and an unusable checkpoint.
func TestVerifyProfileStoreSignerAndCheckpointSentences(t *testing.T) {
	const signer = "Failed: a record in this log is signed by a key this profile does not trust. "
	const changed = "Changed: a record does not match this log's store. This log has no checkpoint, so nothing was locked yet."
	const unusable = "Failed: this log's checkpoint could not be used, so nothing was compared with it."
	untrust := func(d *disclosureProfile) {
		other, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		d.run("profile", "update", "--profile", "rep", "--trusted-key", hex.EncodeToString(other))
	}
	sql := func(statement string) {
		_, err := openRep(t, UseCLL).db.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	for name, tc := range map[string]struct {
		damage, want string
		untrusted    bool
	}{
		"signer, record matches": {want: signer + "The record matches this log's store, so nothing shows it was changed.", untrusted: true},
		"signer, not compared": {
			damage:    `UPDATE capsule_store_artifacts SET retention_state='purged', content_bytes=NULL, purged_at='2026-01-01T00:00:00Z' WHERE name<>'producer_key'`,
			want:      signer + "Nothing shows the record was changed.",
			untrusted: true,
		},
		"signer and changed record": {
			damage:    `UPDATE capsule_store_artifacts SET content_bytes=CAST('{"n":2}' AS BLOB) WHERE name<>'producer_key'`,
			want:      changed,
			untrusted: true,
		},
		"checkpoint and record": {
			damage: `UPDATE capsule_store_artifacts SET content_bytes=CAST('{"n":2}' AS BLOB) WHERE name<>'producer_key'`,
			want:   unusable + " A record also does not match this log's store.",
		},
		"checkpoint and signer": {untrusted: true, want: unusable},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDisclosureProfile(t)
			d.publish("signed", `{"n":1}`)
			if tc.damage != "" {
				sql(tc.damage)
			}
			if strings.HasPrefix(name, "checkpoint") {
				damageCheckpoint(t, d)
			}
			if tc.untrusted {
				untrust(d)
			}
			v, err := verifyProfileStore(t)
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrPartial)
			assert.Equal(t, tc.want, v["say"])
			failed := v["failed"].([]any)
			require.NotEmpty(t, failed)
		})
	}
}

// With no option, a profile's artifact store still refuses an untrusted signer.
func TestArtifactStoreDefaultRequiresATrustedSigner(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("signed", `{"n":1}`)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	p, err := LoadProfile("rep")
	require.NoError(t, err)
	db := openRep(t, UseArtifacts).db
	plain, err := NewArtifactStore(p, db, []ed25519.PublicKey{other})
	require.NoError(t, err)
	_, err = plain.Get(t.Context(), id)
	require.ErrorIs(t, err, artifact.ErrUntrustedSigner)
	// Nor does it open with no key to hold a signer to.
	_, err = newArtifactStore(p, db, nil, true)
	require.ErrorContains(t, err, "no trusted keys")
}

// A refused child whose parent the log lacks does not match it, and a record
// that cannot be read again was not compared rather than found different.
func TestVerifyProfileStoreRefusedRecordMatch(t *testing.T) {
	d := newDisclosureProfile(t)
	publishChild(d, "orphan", strings.Repeat("a", 64))
	other, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	d.run("profile", "update", "--profile", "rep", "--trusted-key", hex.EncodeToString(other))
	v, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.Equal(t, "Changed: a record does not match this log's store. This log has no checkpoint, so nothing was locked yet.", v["say"])

	for name, failure := range map[string]error{
		"read":       errors.New("disk read"),
		"unresolved": fmt.Errorf("%w: envelope: envelope_key_unresolved", artifact.ErrInvalid),
	} {
		capsule, compared, mismatch := matchesUnderAnySigner(t.Context(), failingStore{err: failure}, "id")
		assert.Nil(t, capsule, name)
		assert.False(t, compared, name)
		assert.False(t, mismatch, name)
	}
}

type failingStore struct {
	ArtifactStore
	err error
}

func (s failingStore) Get(context.Context, string) (artifact.Record, error) {
	return artifact.Record{}, s.err
}

// signUnlisted re-signs the stored record id under a new ML-DSA key, which no
// profile lists.
func signUnlisted(t *testing.T, id string) {
	t.Helper()
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(private)
	require.NoError(t, err)
	db := openRep(t, UseArtifacts).db
	var namespace string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT namespace FROM capsule_store_capsules WHERE capsule_id = ?`, id).Scan(&namespace))
	store, err := artifactsqlite.New(db, namespace, nil, artifact.AnySigner(), artifact.ResolveStoredKeys())
	require.NoError(t, err)
	record, err := store.Get(t.Context(), id)
	require.NoError(t, err)
	record.ProducerEnvelope, err = emit.Sign(emit.BuiltPayload{CapsuleID: id, JSON: record.Capsule}, identity)
	require.NoError(t, err)
	record.Artifacts = slices.DeleteFunc(record.Artifacts, func(a artifact.Artifact) bool { return a.Name == "producer_public_key" })
	checksum, err := record.StorageChecksum()
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET producer_envelope = ?, record_sha256 = ? WHERE capsule_id = ?`, record.ProducerEnvelope, checksum, id)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `DELETE FROM capsule_store_artifacts WHERE name = 'producer_public_key' AND capsule_id = ?`, id)
	require.NoError(t, err)
}

// A signature under an ML-DSA key the profile does not list was not checked:
// alone it is exit 3, never a failure. Whatever fails beside it is still exit 1
// under its own line.
func TestVerifyProfileStoreUnlistedMLDSAKey(t *testing.T) {
	const unlisted = "Not checked: a record in this log is signed with an ML-DSA key this profile does not list, so its signature was not checked. If you trust the signer, get the key from them, add it to the profile and run this again."
	edit := func(d *disclosureProfile, id string) {
		_, err := openRep(d.t, UseArtifacts).db.ExecContext(d.t.Context(), `UPDATE capsule_store_artifacts SET content_bytes = CAST('{"n":3}' AS BLOB) WHERE capsule_id = ? AND name <> 'producer_public_key'`, id)
		require.NoError(d.t, err)
	}
	trustAnother := func(d *disclosureProfile, flag string) {
		other, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(d.t, err)
		d.run("profile", "update", "--profile", "rep", flag, hex.EncodeToString(other))
	}
	for name, tc := range map[string]struct {
		// arrange returns the id of the record under the unlisted key.
		arrange func(d *disclosureProfile) string
		want    string
		// failed is the check of each failure; none means exit 3.
		failed     []string
		checkpoint string
	}{
		"alone": {want: unlisted, checkpoint: noCheckpoint, arrange: func(d *disclosureProfile) string {
			return d.publish("unlisted", `{"n":1}`)
		}},
		"before the checkpoint": {want: unlisted, checkpoint: wholeCheckpoint, arrange: func(d *disclosureProfile) string {
			id := d.publish("unlisted", `{"n":1}`)
			d.checkpoint()
			return id
		}},
		"after the checkpoint": {want: unlisted, checkpoint: partCheckpoint, arrange: func(d *disclosureProfile) string {
			d.publish("locked", `{"n":1}`)
			d.checkpoint()
			return d.publish("later", `{"n":2}`)
		}},
		"beside an original not kept": {want: unlisted, checkpoint: noCheckpoint, arrange: func(d *disclosureProfile) string {
			require.NoError(d.t, openRep(d.t, UseArtifacts).Artifacts.Purge(d.t.Context(), d.publish("purged", `{"n":1}`)))
			return d.publish("unlisted", `{"n":2}`)
		}},
		"beside a checkpoint by an untrusted signer": {want: unlisted, checkpoint: unreadCheckpoint, arrange: func(d *disclosureProfile) string {
			id := d.publish("unlisted", `{"n":1}`)
			d.checkpoint()
			trustAnother(d, "--checkpoint-trusted-key")
			return id
		}},
		"beside a damaged checkpoint": {want: "Failed: this log's checkpoint could not be used, so nothing was compared with it.", failed: []string{"checkpoint"}, checkpoint: failedCheckpoint, arrange: func(d *disclosureProfile) string {
			id := d.publish("unlisted", `{"n":1}`)
			damageCheckpoint(d.t, d)
			return id
		}},
		"beside a changed record": {want: "Changed: a record does not match this log's store. This log has no checkpoint, so nothing was locked yet.", failed: []string{"record"}, checkpoint: noCheckpoint, arrange: func(d *disclosureProfile) string {
			edit(d, d.publish("changed", `{"n":1}`))
			return d.publish("unlisted", `{"n":2}`)
		}},
		"beside an untrusted signer": {want: "Failed: a record in this log is signed by a key this profile does not trust. The record matches this log's store, so nothing shows it was changed.", failed: []string{"record"}, checkpoint: noCheckpoint, arrange: func(d *disclosureProfile) string {
			d.publish("untrusted", `{"n":1}`)
			id := d.publish("unlisted", `{"n":2}`)
			trustAnother(d, "--trusted-key")
			return id
		}},
		// Both records came after the checkpoint, so the failed one was not locked.
		"after the checkpoint, beside a changed record": {want: "Changed: a record does not match this log's store. It was added after the last checkpoint, so it was not locked yet.", failed: []string{"record"}, checkpoint: lateCheckpoint, arrange: func(d *disclosureProfile) string {
			d.publish("locked", `{"n":1}`)
			d.checkpoint()
			edit(d, d.publish("changed", `{"n":2}`))
			return d.publish("unlisted", `{"n":4}`)
		}},
		"before the checkpoint, with a record changed after it": {want: "Changed: a record does not match this log's store. It was added after the last checkpoint, so it was not locked yet.", failed: []string{"record"}, checkpoint: lateCheckpoint, arrange: func(d *disclosureProfile) string {
			id := d.publish("unlisted", `{"n":1}`)
			d.checkpoint()
			edit(d, d.publish("changed", `{"n":2}`))
			return id
		}},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDisclosureProfile(t)
			id := tc.arrange(d)
			signUnlisted(t, id)
			v, err := verifyProfileStore(t)
			require.Error(t, err)
			assert.Equal(t, tc.want, v["say"])
			assert.Equal(t, tc.checkpoint, v["checkpoint"])
			assert.Equal(t, "incomplete", v["store_checks"])
			failed, _ := v["failed"].([]any)
			var checks []string
			for _, f := range failed {
				checks = append(checks, f.(map[string]any)["check"].(string))
				assert.NotEqual(t, id, f.(map[string]any)["capsule_id"])
			}
			assert.Equal(t, tc.failed, checks)
			assert.Equal(t, len(tc.failed) == 0, errors.Is(err, ErrPartial))
			var record map[string]any
			for _, item := range v["could_not_check"].([]any) {
				if got := item.(map[string]any); got["check"] == "record" {
					require.Nil(t, record, "one unchecked record")
					record = got
				}
			}
			assert.Equal(t, id, record["capsule_id"])
			assert.Contains(t, record["reason"], "envelope_key_unresolved")
			code, _, stderr := runCapsulectl(t, "verify", "--profile", "rep")
			want := 1
			if len(tc.failed) == 0 {
				want = 3
			}
			assert.Equal(t, want, code, stderr)
		})
	}
}
