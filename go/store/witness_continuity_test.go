// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	aacwitness "github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// claimReceipt is receiptAt with cll-continuity [status, digest of statement]
// in the protected header, or in the unsigned one.
func claimReceipt(t *testing.T, statement []byte, status uint64, unsigned bool) WitnessReceipt {
	t.Helper()
	var tag cbor.RawTag
	var parts []cbor.RawMessage
	var protected, payload []byte
	require.NoError(t, cbor.Unmarshal(statement, &tag))
	require.NoError(t, cbor.Unmarshal(tag.Content, &parts))
	require.NoError(t, cbor.Unmarshal(parts[0], &protected))
	require.NoError(t, cbor.Unmarshal(parts[2], &payload))
	structure, err := cbor.Marshal([]any{"Signature1", protected, []byte{}, payload})
	require.NoError(t, err)
	digest := sha256.Sum256(structure)
	claim := []any{status, digest[:]}
	key, _ := testWitness()
	minted := mintReceiptAt(t, statement, key, time.Time{}, func(m *cose.Sign1Message) {
		if unsigned {
			m.Headers.Unprotected[int64(-65538)] = claim
		} else {
			m.Headers.Protected[int64(-65538)] = claim
		}
	})
	raw, err := base64.StdEncoding.DecodeString(minted["receipt_b64"].(string))
	require.NoError(t, err)
	return WitnessReceipt{TSURL: testWitnessURL, EntryHash: minted["entry_hash"].(string), Receipt: raw, TreeSize: 1}
}

func TestWitnessCheckContinuity(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, 130)
	p.join(t, h)
	now := tickTime.Add(10 * time.Minute)
	first := p.stamp(t, now)
	require.NoError(t, p.c.HandToHost(ctx, h))
	second := p.stamp(t, now.Add(time.Hour))

	read := func(statement []byte, r WitnessReceipt) aacwitness.Continuity {
		check, _, err := VerifyWitnessReceipt(statement, r, testWitnesses(t))
		require.NoError(t, err)
		require.Equal(t, WitnessVerified, check.State, check.Reason)
		return check.Continuity
	}
	assert.Equal(t, aacwitness.ContinuityChecked, read(second.Checkpoint, claimReceipt(t, second.Checkpoint, 1, false)))
	assert.Equal(t, aacwitness.ContinuityNotAsserted, read(second.Checkpoint, receiptAt(t, second.Checkpoint, testWitnessURL, now)), "no label")
	assert.Equal(t, aacwitness.ContinuityNotAsserted, read(second.Checkpoint, claimReceipt(t, second.Checkpoint, 1, true)), "unsigned label")
	assert.Equal(t, aacwitness.ContinuityNotAsserted, read(second.Checkpoint, claimReceipt(t, second.Checkpoint, 0, false)), "status 0 for a grown log")

	// A receipt that does not verify asserts nothing.
	check, _, err := VerifyWitnessReceipt(first.Checkpoint, claimReceipt(t, second.Checkpoint, 1, false), testWitnesses(t))
	require.NoError(t, err)
	assert.NotEqual(t, WitnessVerified, check.State)
	assert.Equal(t, aacwitness.ContinuityNotAsserted, check.Continuity)

	// Through a host the witness registered the host's checkpoint: the receipt
	// asserts nothing about the holder's log.
	_, err = h.Tick(ctx, now, false)
	require.NoError(t, err)
	req, ok, err := h.Request(ctx, now, false)
	require.NoError(t, err)
	require.True(t, ok)
	labelled := claimReceipt(t, req.Statement, 0, false)
	require.Equal(t, aacwitness.ContinuityFirstCheckpoint, read(req.Statement, labelled))
	_, err = h.RecordReceipt(ctx, req.Size, labelled)
	require.NoError(t, err)
	keyID, logID, err := p.c.HostIdentity(ctx)
	require.NoError(t, err)
	proofs, err := h.MemberProofs(ctx, keyID, logID, 0)
	require.NoError(t, err)
	require.NotEmpty(t, proofs)
	through := proofs[0].Receipt
	through.HostChain = &proofs[0].Chain
	assert.Equal(t, aacwitness.ContinuityNotAsserted, read(first.Checkpoint, through))
}
