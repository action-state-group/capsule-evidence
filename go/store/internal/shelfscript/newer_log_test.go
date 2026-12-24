// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/go/store"
)

// A handover of a shelf on a newer log reads as the version that wrote it
// says, and one with an entry changed does not verify.
func TestAHandoverOverANewerLogIsRead(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "newer-log")
	handover, err := os.ReadFile(filepath.Join(dir, "handover.json"))
	require.NoError(t, err)
	want, err := os.ReadFile(filepath.Join(dir, "handover-result.json"))
	require.NoError(t, err)
	got, err := VerifyHandoverJSON(handover)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))

	var h store.Handover
	require.NoError(t, json.Unmarshal(handover, &h))
	h.Entries[0] = hex.EncodeToString(make([]byte, 32))
	changed, err := json.Marshal(h)
	require.NoError(t, err)
	_, err = VerifyHandoverJSON(changed)
	assert.ErrorIs(t, err, store.ErrInvalid)
	assert.ErrorContains(t, err, "do not recompute the anchor's root")
}
