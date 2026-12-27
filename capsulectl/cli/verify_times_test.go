// SPDX-License-Identifier: Apache-2.0

package cli

import (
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
	assert.Equal(t, storedTimeNote, decodeResult(t, out)["appended_at_note"])
}
