// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The typed append takes and refuses what AppendRecordDigest does, with the
// same digest: a copied bundle member is not re-encoded on the way.
func TestDisclosedRecordAppendsAsItsMapDoes(t *testing.T) {
	log := memory.New()
	defer func() { require.NoError(t, log.Close()) }()
	for _, root := range []any{"r", float64(1), nil} {
		bundle := map[string]interface{}{"root": root}
		record, err := DisclosureRecord(bundle)
		require.NoError(t, err)
		typed, err := BundleOf(bundle).DisclosedRecord()
		require.NoError(t, err)
		want, wantErr := AppendRecordDigest(t.Context(), log, record)
		got, gotErr := typed.AppendDigest(t.Context(), log)
		assert.Equal(t, plainError(wantErr), plainError(gotErr), "root %v", root)
		assert.Equal(t, want.Value, got.Value, "root %v", root)
	}
}

// The appended digest is that of the record as it is written, nil maps
// included.
func TestDisclosedRecordAppendsTheDigestOfItsJSON(t *testing.T) {
	log := memory.New()
	defer func() { require.NoError(t, log.Close()) }()
	for _, record := range []DisclosedRecord{
		{Type: "disclosure_record"},
		{Revealed: map[string]map[string]string{"id": nil}},
		{Revealed: map[string]map[string]string{"id": {}}, Nonce: "n"},
	} {
		encoded, err := json.Marshal(record)
		require.NoError(t, err)
		var written any
		require.NoError(t, unmarshalNumbers(encoded, &written))
		want, err := canonical.JSONDigest(written)
		require.NoError(t, err)
		entry, err := record.AppendDigest(t.Context(), log)
		require.NoError(t, err)
		assert.Equal(t, want, hex.EncodeToString(entry.Value), "%s", encoded)
	}
}
