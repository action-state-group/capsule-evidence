// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// `--log cll` signs the current claims form, with or without a cadence: the commitment is the peaks
// concatenated (-04), not the CBOR array of the draft -01 form (capsule-evidence#1356).
func TestCheckpointSignerWritesTheCurrentForm(t *testing.T) {
	key := ed25519.NewKeyFromSeed(sha256.New().Sum(nil)[:32])
	peak := sha256.Sum256([]byte("one leaf"))
	signer0, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	payload := checkpoint.Payload{LogID: "log", KeyID: signer0.KeyID(), MMRSize: 1, Root: hex.EncodeToString(peak[:]), Timestamp: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}
	body, err := payload.CanonicalJSON()
	require.NoError(t, err)

	commitment := func(statement []byte) any {
		var tagged cbor.Tag
		require.NoError(t, cbor.Unmarshal(statement, &tagged))
		parts := tagged.Content.([]any)
		var claims map[any]any
		require.NoError(t, cbor.Unmarshal(parts[2].([]byte), &claims))
		return claims["commitment"]
	}

	signer, err := newCheckpointSigner(key)
	require.NoError(t, err)
	statement, err := signer.SignCheckpoint(context.Background(), body, [][]byte{peak[:]}, nil, (*mmr.ConsistencyProof)(nil))
	require.NoError(t, err)
	require.Equal(t, peak[:], commitment(statement))
	statement, err = signer.SignCheckpointWithCadence(context.Background(), body, [][]byte{peak[:]}, nil, nil, 60)
	require.NoError(t, err)
	require.Equal(t, peak[:], commitment(statement))
}

// minus01Signer writes what an earlier capsulectl wrote.
type minus01Signer struct{ *checkpoint.Ed25519Signer }

func (s minus01Signer) SignCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error) {
	return s.SignCheckpointLegacy(ctx, payload, newPeaks, prevPeaks, proof)
}

// A log whose last checkpoint is in the -01 form gets a current-form one next: it chains to that
// checkpoint with a consistency proof, and the log's leaves stay in their format.
func TestCheckpointAfterAMinus01OneKeepsTheChainAndTheLeaves(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, key := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	backend := memory.New()
	defer func() { require.NoError(t, backend.Close()) }()
	first := bytes.Repeat([]byte{1}, 32)
	add := func(value []byte) {
		_, err := backend.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
		require.NoError(t, err)
	}
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(p.LogID)
	config.Cadence.CadenceEntries = 1
	config.LeafFormat = mmr.LeafFormatMMR01
	config.WitnessIDs = []string{"w"} // keeps the signed statement beside the log's tip
	runner, err := checkpoint.NewRunner(config, backend, minus01Signer{signer})
	require.NoError(t, err)
	add(first)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)
	state, err := backend.LoadCLL(t.Context())
	require.NoError(t, err)
	signed := bytes.Clone(state.Checkpoint.Bytes)
	old, err := checkpoint.ParseRecord(signed)
	require.NoError(t, err)

	add(bytes.Repeat([]byte{2}, 32))
	_, err = CutCheckpoint(t.Context(), p, backend)
	require.NoError(t, err)

	state, err = backend.LoadCLL(t.Context())
	require.NoError(t, err)
	next, err := checkpoint.ParseRecord(state.Checkpoint.Bytes)
	require.NoError(t, err)
	require.NoError(t, next.VerifySignature())
	var tagged cbor.Tag
	require.NoError(t, cbor.Unmarshal(state.Checkpoint.Bytes, &tagged))
	var claims map[any]any
	require.NoError(t, cbor.Unmarshal(tagged.Content.([]any)[2].([]byte), &claims))
	root, err := hex.DecodeString(next.Root)
	require.NoError(t, err)
	require.Equal(t, root, claims["commitment"]) // -04: two leaves have one peak, the root
	require.Equal(t, old.MMRSize, next.PrevSize)
	require.Equal(t, old.Root, next.PrevRoot)
	require.NotNil(t, next.ConsistencyProof)
	format, err := mmr.DetectLeafFormat(state.Nodes[0], first)
	require.NoError(t, err)
	require.Equal(t, mmr.LeafFormatMMR01, format)
	kept, err := backend.GetWitness(t.Context(), "w", old.MMRSize)
	require.NoError(t, err)
	require.Equal(t, signed, kept.Checkpoint) // nothing already signed changes
}
