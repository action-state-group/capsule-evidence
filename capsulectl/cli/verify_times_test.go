// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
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
	assert.Equal(t, "Checked: the records match this log's store. No checkpoint has been made, so nothing is locked yet.", out["say"])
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

// A ledger keeps unsigned records, which have no signed time to point to.
func TestLedgerListDoesNotPointAtASignedTime(t *testing.T) {
	newLedger(t, unsignedRecord(t, ledgerLines(t, "logonly")[0]))
	out, err := invoke(t, "", "cll", "list", "--profile", "led")
	require.NoError(t, err, out)
	assert.Equal(t, "This is the time the record was stored. It is not checked. This log keeps unsigned records, so there is no signed time.", decodeResult(t, out)["appended_at_note"])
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
	assert.Equal(t, "checkpoint", out["failed"].([]any)[0].(map[string]any)["check"])
	assert.Equal(t, "This file was changed after it was locked.", out["say"])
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

// A ledger of signed records alone still points at their signed time.
func TestLedgerListPointsAtASignedTimeWhenEveryRecordIsSigned(t *testing.T) {
	d := newDisclosureProfile(t)
	id := d.publish("signed", `{"n":1}`)
	target := openRep(t, UseArtifacts)
	signed, err := target.Artifacts.Get(t.Context(), id)
	require.NoError(t, err)
	newLedger(t, signed)
	out, err := invoke(t, "", "cll", "list", "--profile", "led")
	require.NoError(t, err, out)
	assert.Equal(t, "This is the time the record was stored. It is not checked. `get` shows the signed time.", decodeResult(t, out)["appended_at_note"])
}
