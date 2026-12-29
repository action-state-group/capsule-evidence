// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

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
