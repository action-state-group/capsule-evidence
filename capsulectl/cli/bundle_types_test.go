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

// A disclosure record copies a bundle's root as it is, and the append takes or
// refuses it unchanged: a copied member is not re-encoded on the way.
func TestADisclosureRecordKeepsTheBundlesMembers(t *testing.T) {
	log := memory.New()
	defer func() { require.NoError(t, log.Close()) }()
	for _, root := range []any{"r", float64(1), nil} {
		record, err := DisclosureRecord(map[string]interface{}{"root": root})
		require.NoError(t, err)
		assert.Equal(t, map[string]interface{}{"type": "disclosure_record", "root": root, "payloads_mode": nil, "suppressed_fields": nil, "revealed": map[string]interface{}{}}, record)
		entry, err := AppendRecordDigest(t.Context(), log, record)
		if _, float := root.(float64); float {
			assert.Error(t, err, "a float has no canonical digest")
			continue
		}
		require.NoError(t, err)
		want, err := canonical.JSONDigest(record)
		require.NoError(t, err)
		assert.Equal(t, want, hex.EncodeToString(entry.Value), "root %v", root)
	}
}

// The appended digest is that of the record as it is written, nil maps
// included.
func TestDisclosedRecordAppendsTheDigestOfItsJSON(t *testing.T) {
	log := memory.New()
	defer func() { require.NoError(t, log.Close()) }()
	for _, record := range []disclosureRecord{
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
		entry, err := AppendRecordDigest(t.Context(), log, record.asMap())
		require.NoError(t, err)
		assert.Equal(t, want, hex.EncodeToString(entry.Value), "%s", encoded)
	}
}

// A reader's claim that did not pass is named from a report that holds the
// core's own types.
func TestAReadersUnmetClaimIsNamed(t *testing.T) {
	report := map[string]any{"reader_claims": []map[string]any{{"read_by": "x/v1", "status": "fail", "findings": []string{"bad"}}}}
	assert.Equal(t, []string{"x/v1 fail bad"}, UnmetClaims(report))
}
