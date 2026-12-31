// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The bytes of a delivery's state, with and without a receipt (#1565).
func TestWitnessResultBytes(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	pending, err := json.Marshal(witnessResult("https://witness.example/", cll.WitnessState{Attempts: 2, NextAttemptAt: at}))
	require.NoError(t, err)
	assert.Equal(t, `{"attempts":2,"next_attempt_at":"2026-01-02T03:04:05Z","receipt":null,"state":"pending"}`, string(pending))

	index, size := int64(0), int64(3)
	receipt := &cll.WitnessReceiptState{LeafIndex: &index, TreeSize: &size, EntryHash: "ab", Bytes: []byte{1, 2}}
	verified, err := json.Marshal(witnessResult("https://witness.example/", cll.WitnessState{Attempts: 1, NextAttemptAt: at, Receipt: receipt}))
	require.NoError(t, err)
	raw, err := json.Marshal(receipt)
	require.NoError(t, err)
	assert.Equal(t, `{"attempts":1,"next_attempt_at":"2026-01-02T03:04:05Z","receipt":`+string(raw)+`,"state":"verified","witness":{"entry_hash":"ab","leaf_index":0,"receipt_b64":"AQI=","tree_size":3,"ts_url":"https://witness.example"}}`, string(verified))
}
