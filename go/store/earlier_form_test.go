// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Both claim forms read through the two helpers, and a changed statement does not.
func TestCheckpointHelpersReadBothForms(t *testing.T) {
	ctx := context.Background()
	for _, earlier := range []bool{false, true} {
		f := newFixture(t, "helpers", 63)
		book := f.openIn(t, logFormatOlder)
		if earlier { // -01 claims, as an earlier release wrote them
			key, err := checkpoint.NewEd25519Signer(seededKey(f.seed + 100))
			require.NoError(t, err)
			substrate := book.commitments.(*CLLSubstrate)
			config := checkpoint.DefaultRunnerConfig(substrate.logID)
			config.LeafFormat = logFormatOlder
			config.Cadence = checkpoint.Config{CadenceEntries: 1, CadenceAge: time.Hour}
			config.ScanLimit = cll.MaxScanLimit
			substrate.runner, err = checkpoint.NewRunner(config, substrate.log, olderWriter{key})
			require.NoError(t, err)
		}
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
