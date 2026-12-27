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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One 32-octet peak can also read as a CBOR array holding one 29-octet
// string; log_size, not the octets, says which form a commitment is in.
func TestStatementPeaksOfAPeakThatReadsAsCBOR(t *testing.T) {
	digest := sha256.Sum256([]byte("one leaf"))
	peak := append([]byte{0x81, 0x58, 0x1d}, digest[:29]...)
	key := ed25519.NewKeyFromSeed(digest[:])
	plain, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	older, err := newCheckpointSigner(key)
	require.NoError(t, err)
	body, err := checkpoint.Payload{LogID: "log", KeyID: plain.KeyID(), MMRSize: 1, Root: hex.EncodeToString(peak),
		Timestamp: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}.CanonicalJSON()
	require.NoError(t, err)
	current, err := plain.SignCheckpoint(context.Background(), body, [][]byte{peak}, nil, nil)
	require.NoError(t, err)
	array, err := older.SignCheckpoint(context.Background(), body, [][]byte{peak}, nil, nil)
	require.NoError(t, err)
	for _, statement := range [][]byte{current, array} {
		peaks, err := statementPeaks(statement)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{peak}, peaks)
	}
}
