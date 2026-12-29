// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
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

// The typed forms answer as the forms over a decoded map do.
func TestBundleTypedFormsMatchTheMapForms(t *testing.T) {
	for _, name := range []string{"bundle-assembled-all.json", "bundle-assembled-unsigned.json", "bundle-assembled-tampered-sig.json"} {
		raw, err := os.ReadFile(filepath.Join("fixedbytes", "testdata", "fixed", "inputs", name))
		require.NoError(t, err)
		value, err := DecodeBundleJSON(raw)
		require.NoError(t, err)
		bundle := BundleOf(value)

		verdict, result := BundleVerdict(value, nil)
		typedVerdict, report := bundle.Verdict(nil)
		assert.Equal(t, verdict, typedVerdict, name)
		want, err := json.Marshal(result)
		require.NoError(t, err)
		got, err := json.Marshal(report)
		require.NoError(t, err)
		assert.Equal(t, string(want), string(got), name)
		assert.Equal(t, UnmetClaims(result), report.UnmetClaims(), name)

		assert.Equal(t, PageGate(value), bundle.PageGate(), name)
		assert.Equal(t, PageGateWith(value, nil), bundle.PageGateWith(nil), name)
		assert.Equal(t, PageGateWithKeys(value, nil, nil), bundle.PageGateWithKeys(nil, nil), name)
		shown, total, ok := ReportRowsShown(value)
		typedShown, typedTotal, typedOK := bundle.ReportRowsShown()
		assert.Equal(t, []any{shown, total, ok}, []any{typedShown, typedTotal, typedOK}, name)
		claim, statement := CheckpointClaim(value)
		typedClaim, typedStatement := bundle.CheckpointClaim()
		assert.Equal(t, claim, typedClaim, name)
		assert.Equal(t, statement, typedStatement, name)
		assert.Equal(t, OlderReaderNotice(value), bundle.OlderReaderNotice(), name)
	}
}

// A reader's claim that did not pass is named from the typed report too: the
// report keeps the core's own types.
func TestBundleReportNamesAReadersUnmetClaim(t *testing.T) {
	report := BundleReport{map[string]any{"reader_claims": []map[string]any{{"read_by": "x/v1", "status": "fail", "findings": []string{"bad"}}}}}
	assert.Equal(t, []string{"x/v1 fail bad"}, report.UnmetClaims())
}
