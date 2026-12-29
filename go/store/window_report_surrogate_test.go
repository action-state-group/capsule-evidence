// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecordWindowChainRefusesTextItWouldChange(t *testing.T) {
	ctx := context.Background()
	r := newWindowReport(t)
	chain, err := r.holder.WindowChain(ctx, "2026-10", "2026-12", WindowChainOptions{})
	require.NoError(t, err)
	opts := VerifyChainOptions{CheckpointKey: r.keys.Checkpoint}
	size := r.requester.Size()

	chain.Windows[0].Receipts = []json.RawMessage{json.RawMessage(`{"note":"\ud800"}`)}
	_, err = r.requester.RecordWindowChain(ctx, chain, opts)
	assert.ErrorIs(t, err, ErrInvalid)
	assert.Equal(t, size, r.requester.Size())

	// A repeated member name would be sealed with only its last value.
	chain.Windows[0].Receipts = []json.RawMessage{json.RawMessage(`{"note":"a","note":"b"}`)}
	_, err = r.requester.RecordWindowChain(ctx, chain, opts)
	assert.ErrorIs(t, err, ErrInvalid)
	assert.Equal(t, size, r.requester.Size())

	// A surrogate pair and the six characters written out are both whole text.
	chain.Windows[0].Receipts = []json.RawMessage{json.RawMessage(`{"note":"\ud83d\ude00 \\ud800"}`)}
	_, err = r.requester.RecordWindowChain(ctx, chain, opts)
	assert.NoError(t, err)
}
