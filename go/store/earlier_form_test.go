// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Both claim forms read through the two helpers, and a changed statement does not.
func TestCheckpointHelpersReadBothForms(t *testing.T) {
	ctx := context.Background()
	for _, format := range logFormats {
		book := newFixture(t, "helpers", 63).openIn(t, format)
		mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
		cp, err := book.Checkpoint(ctx)
		require.NoError(t, err)

		require.NoError(t, VerifyCheckpointSignature(cp.Statement))
		signed, err := ParseSignedCheckpoint(cp.Statement)
		require.NoError(t, err)
		assert.Equal(t, cp.TreeSize, signed.MMRSize)
		assert.Equal(t, cp.KeyID, signed.KeyID)
		assert.NotEmpty(t, signed.Timestamp)

		changed := append([]byte(nil), cp.Statement...)
		changed[len(changed)-1] ^= 1
		_, err = ParseSignedCheckpoint(changed)
		assert.Error(t, err)
		assert.Error(t, VerifyCheckpointSignature(changed))
	}
}
