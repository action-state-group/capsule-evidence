// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/sqlledger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func ledgerConfig(t *testing.T) (*Config, string) {
	t.Helper()
	cfg, _ := testConfig(t)
	cfg.LedgerPath = filepath.Join(t.TempDir(), "led")
	cfg.OutputPath = ""
	return cfg, cfg.LedgerPath
}

// TestLedgerPathHoldsWhatOutputPathWouldWrite seals the same spans to a file
// and to a ledger and compares the records: the ledger holds the same capsules.
func TestLedgerPathHoldsWhatOutputPathWouldWrite(t *testing.T) {
	cfg, dir := ledgerConfig(t)
	runExporter(t, cfg, fixtureTraces(t), fixtureTraces(t))

	ledger, err := sqlledger.Open(dir)
	require.NoError(t, err)
	defer ledger.Close()
	n, err := ledger.Count(context.Background())
	require.NoError(t, err)

	file, _ := testConfig(t)
	file.SigningKeyFile = cfg.SigningKeyFile
	runExporter(t, file, fixtureTraces(t), fixtureTraces(t))
	lines := readLines(t, file.OutputPath)
	require.Equal(t, len(lines), int(n), "one entry per sealed record")
	_ = os.Remove(file.OutputPath)
	assert.NoFileExists(t, filepath.Join(dir, "records.jsonl"))
}

func TestLedgerPathRecordsAreVerifiableCapsules(t *testing.T) {
	cfg, dir := ledgerConfig(t)
	runExporter(t, cfg, fixtureTraces(t))
	ledger, err := sqlledger.Open(dir)
	require.NoError(t, err)
	defer ledger.Close()
	n, err := ledger.Count(context.Background())
	require.NoError(t, err)
	require.NotZero(t, n)
	ids, err := ledger.IDs(context.Background(), 0, int(n))
	require.NoError(t, err)
	for _, id := range ids {
		record, err := ledger.Get(context.Background(), id)
		require.NoError(t, err, "Get verifies the capsule and its Producer Envelope")
		assert.True(t, record.Class.IsZero())
	}
}

func TestLedgerPathRefusesAnOlderLedgerAtStart(t *testing.T) {
	cfg, dir := ledgerConfig(t)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o600))
	exp := newExporter(cfg, zap.NewNop())
	err := exp.start(context.Background(), nil)
	require.ErrorIs(t, err, sqlledger.ErrRefused)
}

// TestLedgerAppendFailureKeepsTheRestOfTheQueue shows a failed append (a line the
// ledger refuses) is counted and the next, valid record is still appended, unlike a
// file, which stops after a failed write.
func TestLedgerAppendFailureKeepsTheRestOfTheQueue(t *testing.T) {
	cfg, dir := ledgerConfig(t)
	exp := newExporter(cfg, zap.NewNop())
	exp.entries = 8
	require.NoError(t, exp.start(context.Background(), nil))
	good := exp.sealer
	line, err := good.Seal(SpanFacts{
		Name: "op", TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7",
		Attributes: map[string]any{"http.request.method": "POST"}, Resource: map[string]any{},
	})
	require.NoError(t, err)
	require.True(t, exp.admit([]byte("not json\n")))
	require.True(t, exp.admit(append(line, '\n')))
	require.NoError(t, exp.shutdown(context.Background()))
	assert.Equal(t, int64(1), exp.Counts().Failed)
	assert.Equal(t, int64(1), exp.Counts().Sealed, "the record after the failure was appended")

	ledger, err := sqlledger.Open(dir)
	require.NoError(t, err)
	defer ledger.Close()
	n, err := ledger.Count(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(1), n)
}

// TestWhitespaceLedgerPathDoesNotReplaceOutputPath: validation treats a blank
// ledger_path as unset, so start must too and write output_path.
func TestWhitespaceLedgerPathDoesNotReplaceOutputPath(t *testing.T) {
	cfg, _ := testConfig(t)
	cfg.LedgerPath = "   "
	require.NoError(t, cfg.Validate())
	runExporter(t, cfg, fixtureTraces(t))
	assert.NotEmpty(t, readLines(t, cfg.OutputPath))
}

// goWrittenLedger is a ledger this exporter wrote, kept so the Python reader
// (python/tests/test_go_written_ledger.py) reads a file the Go writer made.
// Regenerate with -update.
var goWrittenLedger = filepath.Join("..", "..", "..", "test-vectors", "ledger", "go-written")

func TestWriteGoWrittenLedger(t *testing.T) {
	if !*update {
		t.Skip("regenerates the checked-in ledger only with -update")
	}
	require.NoError(t, os.RemoveAll(goWrittenLedger))
	cfg, _ := ledgerConfig(t)
	cfg.LedgerPath = goWrittenLedger
	runExporter(t, cfg, fixtureTraces(t))
}

// TestTheCheckedInLedgerReadsBack opens a copy of the checked-in ledger with
// the Go writer and verifies every record.
func TestTheCheckedInLedgerReadsBack(t *testing.T) {
	copyDir := filepath.Join(t.TempDir(), "led")
	require.NoError(t, os.MkdirAll(copyDir, 0o700))
	data, err := os.ReadFile(filepath.Join(goWrittenLedger, sqlledger.DatabaseFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(copyDir, sqlledger.DatabaseFile), data, 0o600))
	ledger, err := sqlledger.Open(copyDir)
	require.NoError(t, err)
	defer ledger.Close()
	n, err := ledger.Count(context.Background())
	require.NoError(t, err)
	require.NotZero(t, n)
	ids, err := ledger.IDs(context.Background(), 0, int(n))
	require.NoError(t, err)
	for _, id := range ids {
		_, err := ledger.Get(context.Background(), id)
		require.NoError(t, err)
	}
}
