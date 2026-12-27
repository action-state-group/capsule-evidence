// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A log with no checkpoint locks nothing, so the report line does not say it
// did (#1146), and a stored time is said to be unchecked where it is listed
// and in verify's details (#1156).
func TestVerifyProfileStoreSaysWhatNoCheckpointAndStoredTimesDoNotShow(t *testing.T) {
	d := newDisclosureProfile(t)
	out, err := verifyProfileStore(t)
	require.NoError(t, err)
	assert.Equal(t, "Checked: this log has no records yet.", out["say"])
	assert.Equal(t, noCheckpoint, out["checkpoint"])

	d.publish("root", `{"n":1}`)
	out, err = verifyProfileStore(t)
	require.NoError(t, err)
	assert.Equal(t, "Checked: the records match this log's store. This log has no checkpoint, so nothing is locked yet.", out["say"])
	assert.Equal(t, storedTimeNote, out["appended_at_note"])

	listed, err := invoke(t, "", "cll", "list", "--profile", "rep")
	require.NoError(t, err, listed)
	assert.Equal(t, "This is the time the record was stored. It is not checked. `get` shows the signed time.", decodeResult(t, listed)["appended_at_note"])

	checkpointed, err := invoke(t, "", "cll", "checkpoint", "create", "--profile", "rep")
	require.NoError(t, err, checkpointed)
	out, err = verifyProfileStore(t)
	require.NoError(t, err)
	assert.Equal(t, "Checked: unchanged since it was locked.", out["say"])

	// What is appended after that checkpoint is not locked.
	d.publish("later", `{"n":3}`)
	out, err = verifyProfileStore(t)
	require.NoError(t, err)
	assert.Equal(t, "Checked: the records match this log's store. Some were added after the last checkpoint, so those are not locked yet.", out["say"])
}

// An accepted History with a --receipt that fails stays accepted with no
// finding, so the report line says the receipt shows no witness (#1324).
func TestAVerifyLineSaysAnAcceptedHistorysReceiptShowsNoWitness(t *testing.T) {
	line := func(result map[string]any) string {
		return verifyNarration(&cobra.Command{Use: "verify"}, result, nil).Say
	}
	failed := map[string]any{"verdict": "ACCEPTED", "anchor_witnessed": map[string]any{"status": "FAIL"}}
	assert.Equal(t, "Checked: unchanged since it was locked. The receipt you gave does not show a witness. The verdict does not depend on it.", line(failed))
	failed["anchor_witnessed"] = map[string]any{"status": "NOT_PRESENT"}
	assert.Equal(t, "Checked: unchanged since it was locked.", line(failed))
}

// A ledger may keep unsigned records, so its pointer says which have a time.
func TestLedgerListPointsAtASignedTimeOnlyWhereThereIsOne(t *testing.T) {
	newLedger(t, unsignedRecord(t, ledgerLines(t, "logonly")[0]))
	out, err := invoke(t, "", "cll", "list", "--profile", "led")
	require.NoError(t, err, out)
	assert.Equal(t, "This is the time the record was stored. It is not checked. Records in this log may be unsigned; `get` shows the signed time of a record that has one.", decodeResult(t, out)["appended_at_note"])
}

// The checkpoint is what locks a log: an entry exchanged for another valid
// record after it fails, though every record in the store still verifies.
func TestVerifyProfileStoreComparesTheCheckpointWithTheEntries(t *testing.T) {
	d := newDisclosureProfile(t)
	d.publish("first", `{"n":1}`)
	d.checkpoint()
	other := d.publish("other", `{"n":2}`)
	value, err := hex.DecodeString(other)
	require.NoError(t, err)
	target := openRep(t, UseArtifacts)
	_, err = target.db.ExecContext(t.Context(), `DELETE FROM cll_entries WHERE seq = 2`)
	require.NoError(t, err)
	_, err = target.db.ExecContext(t.Context(), `UPDATE cll_entries SET value = ? WHERE seq = 1`, value)
	require.NoError(t, err)

	out, err := verifyProfileStore(t)
	require.Error(t, err)
	failed := out["failed"].([]any)[0].(map[string]any)
	assert.Equal(t, "checkpoint", failed["check"])
	assert.EqualValues(t, 1, failed["sequence"])
	assert.Equal(t, "Changed: the records do not match the last checkpoint.", out["say"])
}

// A signer the profile does not trust leaves the comparison not made, and
// entries missing below the checkpoint or a damaged checkpoint fail it.
func TestCompareCheckpointRefusals(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("only", `{"n":1}`)
	d.checkpoint()
	value, err := hex.DecodeString(id)
	require.NoError(t, err)
	target := openRep(t, UseRead)
	state, err := target.Log.LoadCLL(t.Context())
	require.NoError(t, err)

	covered, untrusted, err := compareCheckpoint(target.Profile, state, [][]byte{value})
	require.NoError(t, err)
	assert.False(t, untrusted)
	assert.EqualValues(t, 1, covered)

	other := target.Profile
	other.Checkpoint.TrustedKeys = nil
	_, untrusted, err = compareCheckpoint(other, state, [][]byte{value})
	require.NoError(t, err)
	assert.True(t, untrusted)

	_, _, err = compareCheckpoint(target.Profile, state, nil)
	assert.ErrorContains(t, err, "covers 1 entries and the log holds 0")

	state.Checkpoint.Bytes = state.Checkpoint.Bytes[:len(state.Checkpoint.Bytes)-1]
	_, _, err = compareCheckpoint(target.Profile, state, [][]byte{value})
	assert.Error(t, err)
}

// A signer the profile does not trust: no claim either way, exit 3.
func TestVerifyProfileStoreUntrustedCheckpointSigner(t *testing.T) {
	d := newDisclosureProfile(t)
	d.publish("only", `{"n":1}`)
	d.checkpoint()
	seed := filepath.Join(d.dir, "other")
	other := d.run("key", "generate", "--output", seed)["public_key"].(string)
	d.run("profile", "update", "--profile", "rep", "--checkpoint-signing-key-file", seed, "--checkpoint-trusted-key", other)
	out, err := verifyProfileStore(t)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "I couldn't check this file here.", out["say"])

	// A record that also fails is a failure, and still no claim of a lock.
	target := openRep(t, UseArtifacts)
	_, err = target.db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET capsule_bytes = CAST(REPLACE(CAST(capsule_bytes AS TEXT), 'only', 'onlY') AS BLOB)`)
	require.NoError(t, err)
	out, err = verifyProfileStore(t)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrPartial)
	assert.Equal(t, "Failed: this log's checkpoint could not be used, so nothing was compared with it. A record also does not match this log's store.", out["say"])
}

// `get` on a ledger shows a signed record's own time, as the listing says.
func TestLedgerGetShowsASignedRecordsTime(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("signed", `{"n":1}`)
	target := openRep(t, UseArtifacts)
	signed, err := target.Artifacts.Get(t.Context(), id)
	require.NoError(t, err)
	newLedger(t, signed)
	out, err := invoke(t, "", "get", "--profile", "led", "--capsule-id", id)
	require.NoError(t, err, out)
	assert.Contains(t, out, "2026-10-07T00:00:00Z")
}

// With no checkpoint, an edited record fails without a claim of a lock.
func TestVerifyProfileStoreEditedRecordWithoutACheckpoint(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("edited", `{"n":1}`)
	target := openRep(t, UseArtifacts)
	_, err := target.db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET capsule_bytes = CAST(REPLACE(CAST(capsule_bytes AS TEXT), 'edited', 'editeD') AS BLOB) WHERE capsule_id = ?`, id)
	require.NoError(t, err)
	out, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.Equal(t, "Changed: a record does not match this log's store. This log has no checkpoint, so nothing was locked yet.", out["say"])
}

// A failure that sits only after the last checkpoint was never locked.
func TestVerifyProfileStoreEditedRecordAfterTheCheckpoint(t *testing.T) {
	d := newDisclosureProfile(t)
	early := d.publish("early", `{"n":1}`)
	d.checkpoint()
	late := d.publish("edited", `{"n":2}`)
	target := openRep(t, UseArtifacts)
	edit := func(id, from, to string) {
		_, err := target.db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET capsule_bytes = CAST(REPLACE(CAST(capsule_bytes AS TEXT), ?, ?) AS BLOB) WHERE capsule_id = ?`, from, to, id)
		require.NoError(t, err)
	}
	edit(late, "edited", "editeD")
	out, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.Equal(t, "Changed: a record does not match this log's store. It was added after the last checkpoint, so it was not locked yet.", out["say"])

	// One locked record edited too, and the lock is what broke.
	edit(early, "early", "earlY")
	out, err = verifyProfileStore(t)
	require.Error(t, err)
	assert.Equal(t, "This file was changed after it was locked.", out["say"])
}

// A checkpoint that cannot be used is said to be that, not a changed record.
func TestVerifyProfileStoreUnusableCheckpoint(t *testing.T) {
	d := newDisclosureProfile(t)
	d.publish("only", `{"n":1}`)
	d.checkpoint()
	target := openRep(t, UseCLL)
	state, err := target.Log.LoadCLL(t.Context())
	require.NoError(t, err)
	// The store refuses to replace a checkpoint, so its stored bytes are
	// damaged in place: the signature's last bit.
	signed := slices.Clone(state.Checkpoint.Bytes)
	signed[len(signed)-1] ^= 1
	var stored string
	require.NoError(t, target.db.QueryRowContext(t.Context(), `SELECT CAST(state AS TEXT) FROM cll_meta`).Scan(&stored))
	damaged := strings.Replace(stored, base64.StdEncoding.EncodeToString(state.Checkpoint.Bytes), base64.StdEncoding.EncodeToString(signed), 1)
	require.NotEqual(t, stored, damaged)
	_, err = target.db.ExecContext(t.Context(), `UPDATE cll_meta SET state = CAST(? AS BLOB)`, damaged)
	require.NoError(t, err)
	out, err := verifyProfileStore(t)
	require.Error(t, err)
	assert.Equal(t, "Failed: this log's checkpoint could not be used, so nothing was compared with it.", out["say"])
}
