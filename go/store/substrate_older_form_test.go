// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A log in the older format writes -01 claims until it has a -04 checkpoint,
// and -04 claims from then on, over the same older leaves.
func TestAnOlderLogWithACurrentFormCheckpointKeepsThatForm(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "mixed", 62)
	first := f.openIn(t, logFormatOlder)
	checkpoint := func(book *Book) Checkpoint {
		mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
		cp, err := book.Checkpoint(ctx)
		require.NoError(t, err)
		return cp
	}
	_, err := evidencerequest.DecodeCLLCheckpoint(checkpoint(first).Statement)
	require.Error(t, err)

	// What a later release writes: -04 claims over these leaves.
	substrate := first.commitments.(*CLLSubstrate)
	substrate.format = logFormatNew
	_, err = evidencerequest.DecodeCLLCheckpoint(checkpoint(first).Statement)
	require.NoError(t, err)
	require.NoError(t, first.Release())

	book := f.open(t)
	record := mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	after, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	_, err = evidencerequest.DecodeCLLCheckpoint(after.Statement)
	require.NoError(t, err)
	format, err := book.commitments.(*CLLSubstrate).logFormat(ctx)
	require.NoError(t, err)
	assert.Equal(t, logFormatOlder, format)
	bundle, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
	require.NoError(t, err)
	verified, err := VerifyBundle(bundle.JSON)
	require.NoError(t, err)
	require.NoError(t, verified.FullyVerified())
}
