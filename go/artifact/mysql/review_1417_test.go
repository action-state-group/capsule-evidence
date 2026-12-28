// SPDX-License-Identifier: Apache-2.0

package mysql_test

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/index"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	mysqlstore "github.com/action-state-group/capsule-evidence/go/artifact/mysql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type reindexInterleaveTx struct {
	*sql.Tx
	triggered bool
	onDelete  func(ctx context.Context)
}

func (w *reindexInterleaveTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	res, err := w.Tx.ExecContext(ctx, query, args...)
	if err == nil && !w.triggered && strings.Contains(query, "DELETE FROM capsule_store_index_records") {
		w.triggered = true
		w.onDelete(ctx)
	}
	return res, err
}

// Under MySQL READ COMMITTED, interleaving a second Reindex after the first
// deletes capsule_store_index_records on an undeclared namespace must never
// let both succeed with the stored record missing from the winning index.
func TestMySQLReindexReadCommittedInterleavingKeepsRecordFindable(t *testing.T) {
	db := openReadCommittedMySQL(t)
	record, pub := testutil.Record(t, "mysql-rc-reindex-interleave")
	ns := fmt.Sprintf("rc-interleave-%d", time.Now().UnixNano())

	storeA, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, storeA.Init(t.Context()))
	require.NoError(t, storeA.Put(t.Context(), record))

	storeB, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
	require.NoError(t, err)

	bDone := make(chan error, 1)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	wrapped := &reindexInterleaveTx{
		Tx: tx,
		onDelete: func(ctx context.Context) {
			go func() { bDone <- storeB.Reindex(ctx, []string{"operator"}) }()
			// Wait until either storeB completes (unblocked -> buggy) or InnoDB
			// shows storeB blocked on storeA's declaration row lock (fixed).
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				select {
				case bErr := <-bDone:
					bDone <- bErr
					return
				default:
				}
				var waits int
				if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM performance_schema.data_lock_waits`).Scan(&waits); err == nil && waits > 0 {
					return
				}
				time.Sleep(15 * time.Millisecond)
			}
		},
	}

	require.NoError(t, storeA.ReindexOn(t.Context(), wrapped, []string{"developer"}))
	require.True(t, wrapped.triggered, "expected DELETE FROM capsule_store_index_records to trigger interleaving")
	require.NoError(t, tx.Commit())
	require.NoError(t, <-bDone)

	var stored string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT paths FROM capsule_store_index_paths WHERE namespace=?`, ns).Scan(&stored))
	paths, err := index.DecodePaths(stored)
	require.NoError(t, err)
	require.Len(t, paths, 1)

	values := map[string]string{
		"developer": "test-developer",
		"operator":  "test-operator",
	}
	wantVal, ok := values[paths[0]]
	require.True(t, ok, "unexpected winning path %q", paths[0])

	page, err := storeA.Find(t.Context(), artifact.Query{Where: map[string]string{paths[0]: wantVal}})
	require.NoError(t, err)
	require.Equal(t, []string{record.CapsuleID}, page.IDs, "winning index %q must contain the stored record", paths[0])
}

// Backfill and Admit must ignore only the (namespace, capsule_id) duplicate
// conflict on capsule_store_index_records, never silently dropping a record
// refused by a CHECK constraint or a trigger on another table.
func TestMySQLBackfillDoesNotDropConstraintRefusedRecord(t *testing.T) {
	t.Run("check constraint on index_records", func(t *testing.T) {
		db := emptyDB(t)
		rec, pub := testutil.Record(t, "mysql-index-check")
		store, err := mysqlstore.New(db, "index-check-ns", []ed25519.PublicKey{pub})
		require.NoError(t, err)
		require.NoError(t, store.Init(t.Context()))
		_, err = db.ExecContext(t.Context(), "DROP TABLE capsule_store_index_records")
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), `
			CREATE TABLE capsule_store_index_records (
				seq BIGINT NOT NULL AUTO_INCREMENT,
				namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
				capsule_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL CHECK (CHAR_LENGTH(capsule_id) < 8),
				ts BIGINT NULL,
				PRIMARY KEY (seq),
				UNIQUE KEY capsule_store_index_records_id (namespace, capsule_id),
				KEY capsule_store_index_records_ts (namespace, ts)
			) ENGINE=InnoDB`)
		require.NoError(t, err)

		require.NoError(t, store.Put(t.Context(), rec))

		err = store.Reindex(t.Context(), []string{"operator"})
		require.Error(t, err)
		assert.ErrorContains(t, err, "3819")
	})

	t.Run("trigger unique violation on another table", func(t *testing.T) {
		db := emptyDB(t)
		rec, pub := testutil.Record(t, "mysql-index-trigger-unique")
		store, err := mysqlstore.New(db, "index-trigger-ns", []ed25519.PublicKey{pub})
		require.NoError(t, err)
		require.NoError(t, store.Init(t.Context()))
		require.NoError(t, store.Put(t.Context(), rec))

		_, err = db.ExecContext(t.Context(), `CREATE TABLE audit (k VARCHAR(16) UNIQUE) ENGINE=InnoDB`)
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), `INSERT INTO audit VALUES ('x')`)
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), `
			CREATE TRIGGER index_audit_dup BEFORE INSERT ON capsule_store_index_records FOR EACH ROW
			BEGIN INSERT INTO audit VALUES ('x'); END`)
		require.NoError(t, err)

		err = store.Reindex(t.Context(), []string{"operator"})
		require.Error(t, err)
		assert.ErrorContains(t, err, "audit")

		// Drop the trigger and confirm Reindex and Find succeed cleanly.
		_, err = db.ExecContext(t.Context(), `DROP TRIGGER index_audit_dup`)
		require.NoError(t, err)
		require.NoError(t, store.Reindex(t.Context(), []string{"operator"}))
		page, err := store.Find(t.Context(), artifact.Query{Where: map[string]string{"operator": "test-operator"}})
		require.NoError(t, err)
		require.Equal(t, []string{rec.CapsuleID}, page.IDs)
	})
}
