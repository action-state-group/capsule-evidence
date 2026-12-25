// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
)

// identityMemLog is a memLog that can also publish under a signing identity.
type identityMemLog struct{ *memLog }

func (l identityMemLog) PublishWith(_ context.Context, r cli.Request, identity emit.SigningIdentity) (cli.Publication, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, err := cli.SealWith(r, identity)
	if err != nil {
		return cli.Publication{}, err
	}
	l.put(rec)
	return cli.Publication{CapsuleID: rec.CapsuleID, State: "appended"}, nil
}

func mldsaCheckerIdentity(t *testing.T) (*emit.SigningIdentity, []cosekey.Key) {
	t.Helper()
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(private)
	require.NoError(t, err)
	keys, err := cli.ParseCOSEKeys([]string{"a30107033830205907a0" + hex.EncodeToString(identity.PublicKey())})
	require.NoError(t, err)
	return &identity, keys
}

// newMLDSARig is a rig whose checker signs with ML-DSA and holds no Ed25519
// key.
func newMLDSARig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, printing(askJSON))
	identity, trusted := mldsaCheckerIdentity(t)
	r.checker.Identity, r.checker.TrustedCOSE = identity, trusted
	r.checker.Key, r.checker.Trusted = nil, nil
	r.checker.Log = identityMemLog{r.log}
	return r
}

func TestCheckAPIWithAnMLDSAIdentity(t *testing.T) {
	r := newMLDSARig(t)
	answerID, digest, approval := r.askAndApprove()
	got, err := r.checker.Approve(t.Context(), approval, digest)
	require.NoError(t, err)
	pub, _, err := r.checker.SealActionRecord(t.Context(), digest, map[string]any{
		"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": got.HumanID, "ran": true})
	require.NoError(t, err)
	id, found, err := r.checker.FindActionRecord(t.Context(), answerID, got.HumanID)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, pub.CapsuleID, id)

	// Another checker, whose key this one trusts for answers but does not
	// sign with, does not take the record as its own.
	stranger := r.checker
	stranger.Identity, _ = mldsaCheckerIdentity(t)
	_, found, err = stranger.FindActionRecord(t.Context(), answerID, got.HumanID)
	require.NoError(t, err)
	assert.False(t, found)

	r.log.purge(pub.CapsuleID)
	_, found, err = r.checker.FindActionRecord(t.Context(), answerID, got.HumanID)
	require.NoError(t, err)
	assert.True(t, found, "the marker in the signed action_id survives the purge")
}

func TestCheckAPIRefusesAnAnswerUnderAnUnlistedMLDSAKey(t *testing.T) {
	r := newMLDSARig(t)
	_, digest, approval := r.askAndApprove()
	_, r.checker.TrustedCOSE = mldsaCheckerIdentity(t)
	_, err := r.checker.Approve(t.Context(), approval, digest)
	require.ErrorIs(t, err, cli.ErrInput)
	assert.Zero(t, r.log.claimCalls.Load())
}

func TestCheckAPIDoesNotSpendAnApprovalItsLogCannotRecord(t *testing.T) {
	r := newMLDSARig(t)
	_, digest, approval := r.askAndApprove()
	r.checker.Log = r.log
	_, err := r.checker.Approve(t.Context(), approval, digest)
	require.ErrorIs(t, err, cli.ErrInput)
	assert.Zero(t, r.log.claimCalls.Load())
}
