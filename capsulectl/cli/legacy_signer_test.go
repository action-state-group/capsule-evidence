// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// capsulectl writes the -01 claim form: a commitment that is a CBOR array of peaks, which
// agent-action-capsule's evidence-request checks read; checkpointed-local-log go v0.10.0's
// default signer writes the peaks concatenated (-04).
func TestCheckpointSignerWritesTheMinus01Form(t *testing.T) {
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

	legacy, err := newCheckpointSigner(key)
	require.NoError(t, err)
	statement, err := legacy.SignCheckpoint(context.Background(), body, [][]byte{peak[:]}, nil, (*mmr.ConsistencyProof)(nil))
	require.NoError(t, err)
	require.IsType(t, []byte{}, commitment(statement)) // -01: the CBOR encoding of an array, as a byte string

	plain, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	statement04, err := plain.SignCheckpoint(context.Background(), body, [][]byte{peak[:]}, nil, (*mmr.ConsistencyProof)(nil))
	require.NoError(t, err)
	require.Equal(t, peak[:], commitment(statement04))  // -04: the peaks concatenated
	require.NotEqual(t, peak[:], commitment(statement)) // -01 is not the bare peaks
}
