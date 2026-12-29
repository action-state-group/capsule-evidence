// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes characterization tests for go/artifact/jsonl indexed sidecar
// refusals and damaged-index recovery introduced after go/v0.19.0 by PR #1532
// (f4104101). Expected bytes in testdata/fixedbytes/jsonl-indexed-recovery.json
// hold main's result and are not written by testdata/genfixed/main.go.
// Read-only: compares exact output against testdata/fixedbytes/jsonl-indexed-recovery.json.
package jsonl_test

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

type fixedIndexedRecoverySuite struct {
	Cases []fixedStepRow `json:"cases"`
}

func TestFixedBytesJSONLIndexedRecovery(t *testing.T) {
	var s fixedIndexedRecoverySuite
	ctx := t.Context()

	rec1, pub := fixedMakeRecord(t, 0x41, "act-1", time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), `{"k":"v1"}`)
	rec2, _ := fixedMakeRecord(t, 0x41, "act-2", time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), `{"k":"v2"}`)

	tmp := t.TempDir()
	idxBase := filepath.Join(tmp, "sidecar.db")

	// PR #1532 sidecar refusals (.lock and .lock-journal).
	for _, tc := range []struct {
		name string
		path string
	}{
		{"new-indexed-lock-collision", idxBase + ".lock"},
		{"new-indexed-lock-journal-collision", idxBase + ".lock-journal"},
	} {
		row := fixedStepRow{Name: tc.name}
		if _, err := jsonl.NewIndexed(tc.path, idxBase, "ns-sidecar", []ed25519.PublicKey{pub}); err != nil {
			row.Err = err.Error()
		}
		s.Cases = append(s.Cases, row)
	}

	// Prepare a valid store with two records to test damaged-index recovery.
	runRecovery := func(name string, damage func(idxPath string)) {
		dir := t.TempDir()
		dataPath := filepath.Join(dir, "store.jsonl")
		idxPath := filepath.Join(dir, "store.idx")
		st, err := jsonl.NewIndexed(dataPath, idxPath, "ns-rec", []ed25519.PublicKey{pub})
		require.NoError(t, err)
		require.NoError(t, st.Init(ctx))
		require.NoError(t, st.Put(ctx, rec1))
		require.NoError(t, st.Put(ctx, rec2))

		damage(idxPath)

		reopened, err := jsonl.NewIndexed(dataPath, idxPath, "ns-rec", []ed25519.PublicKey{pub})
		require.NoError(t, err)
		row := fixedStepRow{Name: name}
		got, gerr := reopened.Get(ctx, rec1.CapsuleID)
		if gerr != nil {
			row.Err = gerr.Error()
		} else {
			raw, merr := jsonv2.Marshal(got)
			require.NoError(t, merr)
			row.RecordJSON = string(raw)
		}
		s.Cases = append(s.Cases, row)
	}

	openIdxDB := func(idxPath string) *sql.DB {
		uri := (&url.URL{Scheme: "file", Path: idxPath, RawQuery: "mode=rwc"}).String()
		db, err := sql.Open("sqlite", uri)
		require.NoError(t, err)
		db.SetMaxOpenConns(1)
		return db
	}

	runRecovery("recover-corrupt-index-notadb", func(idxPath string) {
		require.NoError(t, os.WriteFile(idxPath, []byte("not a sqlite database\n"), 0o600))
	})

	runRecovery("recover-wrong-schema-index", func(idxPath string) {
		require.NoError(t, os.Remove(idxPath))
		db := openIdxDB(idxPath)
		defer func() { _ = db.Close() }()
		_, err := db.ExecContext(ctx, `CREATE TABLE journal (id INTEGER)`)
		require.NoError(t, err)
	})

	runRecovery("recover-tampered-line-offset", func(idxPath string) {
		db := openIdxDB(idxPath)
		defer func() { _ = db.Close() }()
		_, err := db.ExecContext(ctx, `UPDATE lines SET offset = 1, length = 5 WHERE capsule_id = ?`, rec1.CapsuleID)
		require.NoError(t, err)
	})

	runRecovery("recover-swapped-capsule-line", func(idxPath string) {
		db := openIdxDB(idxPath)
		defer func() { _ = db.Close() }()
		var off2, len2 int64
		require.NoError(t, db.QueryRowContext(ctx, `SELECT offset, length FROM lines WHERE capsule_id = ?`, rec2.CapsuleID).Scan(&off2, &len2))
		_, err := db.ExecContext(ctx, `UPDATE lines SET offset = ?, length = ? WHERE capsule_id = ?`, off2, len2, rec1.CapsuleID)
		require.NoError(t, err)
	})

	got, err := json.MarshalIndent(s, "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')

	wantPath := filepath.Join("testdata", "fixedbytes", "jsonl-indexed-recovery.json")
	want, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "artifact/jsonl indexed recovery fixed bytes differ from %s", wantPath)
}
