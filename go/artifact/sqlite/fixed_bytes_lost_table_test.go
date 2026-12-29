// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes test for go/artifact/sqlite Init on a store that lost an artifact
// table. Expected bytes in testdata/fixedbytes/sqlite-lost-table.json hold
// main's refusal, added on purpose in PR #1518 (7ace2847) after go/v0.19.0.
// Read-only: compares exact output against testdata/fixedbytes/sqlite-lost-table.json.
package sqlite_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/stretchr/testify/require"
)

type fixedLostTableSuite struct {
	Cases []fixedStepRow `json:"cases"`
}

func TestFixedBytesSQLiteLostTable(t *testing.T) {
	ctx := t.Context()
	db := fixedOpenDB(t, filepath.Join(t.TempDir(), "lost.db"))
	st, err := sqlitestore.New(db, "ns-lost", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.NoError(t, st.Init(ctx))
	_, err = db.Exec(`DROP TABLE capsule_store_artifacts`)
	require.NoError(t, err)

	row := fixedStepRow{Name: "init-after-dropped-artifacts-table"}
	if ierr := st.Init(ctx); ierr != nil {
		row.Err = ierr.Error()
	}
	got, err := json.MarshalIndent(fixedLostTableSuite{Cases: []fixedStepRow{row}}, "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')

	wantPath := filepath.Join("testdata", "fixedbytes", "sqlite-lost-table.json")
	want, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	if !bytes.Equal(want, got) {
		t.Fatalf("sqlite lost-table Init differs from %s:\nwant:\n%s\ngot:\n%s", wantPath, want, got)
	}
}
