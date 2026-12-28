// SPDX-License-Identifier: Apache-2.0

package sqlite_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A UNIQUE violation raised by a trigger on another table must be returned as
// the driver's error, never treated as a duplicate capsule row.
func TestSQLitePutReturnsTriggerUniqueOnOtherTable(t *testing.T) {
	db := openTestDB(t)
	fresh, pub1 := testutil.Record(t, "sqlite-audit-fresh")
	existing, pub2 := testutil.Record(t, "sqlite-audit-existing")
	store, err := sqlitestore.New(db, "audit-ns", []ed25519.PublicKey{pub1, pub2})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), existing))

	_, err = db.ExecContext(t.Context(), `
		CREATE TABLE audit (k TEXT UNIQUE);
		INSERT INTO audit VALUES ('x');
		CREATE TRIGGER t BEFORE INSERT ON capsule_store_capsules
		BEGIN INSERT INTO audit VALUES ('x'); END;`)
	require.NoError(t, err)

	err = store.Put(t.Context(), fresh)
	require.Error(t, err)
	assert.NotErrorIs(t, err, artifact.ErrNotFound)
	assert.ErrorContains(t, err, "audit.k")

	err = store.Put(t.Context(), existing)
	require.Error(t, err)
	assert.ErrorContains(t, err, "audit.k")

	// Drop the trigger and confirm real PK duplicates still work.
	_, err = db.ExecContext(t.Context(), `DROP TRIGGER t`)
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), existing))

	conflict := existing
	conflict.Artifacts = append([]artifact.Artifact(nil), existing.Artifacts...)
	conflict.Artifacts[2].Content = []byte("changed")
	require.ErrorIs(t, store.Put(t.Context(), conflict), artifact.ErrConflict)
}

// Backfill and Admit must ignore only the (namespace, capsule_id) duplicate
// conflict on capsule_store_index_records, never silently dropping a record
// refused by a CHECK constraint.
func TestSQLiteBackfillDoesNotDropConstraintRefusedRecord(t *testing.T) {
	db := openTestDB(t)
	rec, pub := testutil.Record(t, "sqlite-index-check")
	store, err := sqlitestore.New(db, "index-check-ns", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	_, err = db.ExecContext(t.Context(), `
		DROP TABLE capsule_store_index_records;
		CREATE TABLE capsule_store_index_records (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			namespace TEXT NOT NULL,
			capsule_id TEXT NOT NULL CHECK (length(capsule_id) < 8),
			ts INTEGER NULL,
			UNIQUE (namespace, capsule_id)
		)`)
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), rec))

	err = store.Reindex(t.Context(), []string{"operator"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "CHECK constraint failed")

	err = store.InitIndex(t.Context(), []string{"operator"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "CHECK constraint failed")
}
