// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes difference test for go/artifact/sqlite Init on a store that lost
// an artifact table. Expected bytes come strictly from tag go/v0.19.0
// (f8e65cd4fd121cf7c3b2c1b417537cefc3517363), where Init recreated the missing
// table. Main differs after PR #1518 (7ace2847), which refuses Init on a lost
// table; this test stays red on main until a person decides.
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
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

func TestFixedBytesSQLiteLostTableV0190(t *testing.T) {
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

	wantPath := filepath.Join("testdata", "fixedbytes", "sqlite-lost-table.v0190.json")
	want, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	if !bytes.Equal(want, got) {
		t.Fatalf("sqlite lost-table Init differs from go/v0.19.0 expected bytes in %s:\nwant:\n%s\ngot:\n%s", wantPath, want, got)
	}
}
