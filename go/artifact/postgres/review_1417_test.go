// SPDX-License-Identifier: Apache-2.0

package postgres_test

import (
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	"github.com/action-state-group/capsule-evidence/go/artifact/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Purge must run inside a READ COMMITTED transaction even on a pool whose
// default isolation is REPEATABLE READ (verified directly via
// current_setting('transaction_isolation') inside Purge's transaction so a
// retry loop cannot mask a missing WriteTxOpts).
func TestPostgresPurgeRunsAtReadCommittedIsolation(t *testing.T) {
	admin := openTestDB(t)
	schemaName := fmt.Sprintf("capsule_purge_iso_%d", os.Getpid())
	for _, stmt := range []string{"DROP SCHEMA IF EXISTS " + schemaName + " CASCADE", "CREATE SCHEMA " + schemaName} {
		_, err := admin.ExecContext(t.Context(), stmt)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := admin.Exec("DROP SCHEMA IF EXISTS " + schemaName + " CASCADE")
		assert.NoError(t, err)
	})

	u, err := url.Parse(os.Getenv("CAPSULE_STORAGE_TEST_POSTGRES_DSN"))
	require.NoError(t, err)
	q := u.Query()
	q.Set("search_path", schemaName)
	u.RawQuery = q.Encode() + "&default_transaction_isolation=repeatable%20read"
	rrDB, err := sql.Open("pgx", u.String())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, rrDB.Close()) })

	var poolIso string
	require.NoError(t, rrDB.QueryRowContext(t.Context(), `SHOW transaction_isolation`).Scan(&poolIso))
	require.Equal(t, "repeatable read", poolIso)

	record, pub := testutil.Record(t, "postgres-purge-iso-check")
	store, err := postgres.New(rrDB, "purge-iso-ns", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))

	_, err = rrDB.ExecContext(t.Context(), `
		CREATE TABLE purge_iso_log (level TEXT NOT NULL);
		CREATE FUNCTION check_purge_iso_fn() RETURNS trigger AS $$
		DECLARE
			lvl TEXT := current_setting('transaction_isolation');
		BEGIN
			INSERT INTO purge_iso_log(level) VALUES (lvl);
			IF lvl <> 'read committed' THEN
				RAISE EXCEPTION 'purge ran at % instead of read committed', lvl;
			END IF;
			RETURN NULL;
		END;
		$$ LANGUAGE plpgsql;
		CREATE TRIGGER check_purge_iso
		BEFORE UPDATE ON capsule_store_artifacts
		FOR EACH STATEMENT EXECUTE FUNCTION check_purge_iso_fn();`)
	require.NoError(t, err)

	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))

	rows, err := rrDB.QueryContext(t.Context(), `SELECT level FROM purge_iso_log`)
	require.NoError(t, err)
	defer func() { assert.NoError(t, rows.Close()) }()
	var seen []string
	for rows.Next() {
		var lvl string
		require.NoError(t, rows.Scan(&lvl))
		seen = append(seen, lvl)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"read committed"}, seen)
}

// Backfill must ignore only the (namespace, capsule_id) duplicate conflict on
// capsule_store_index_records, never dropping a record refused by another
// constraint.
func TestPostgresBackfillDoesNotDropConstraintRefusedRecord(t *testing.T) {
	t.Run("check constraint on index_records", func(t *testing.T) {
		db := emptySchema(t)
		rec, pub := testutil.Record(t, "pg-index-check")
		store, err := postgres.New(db, "index-check-ns", []ed25519.PublicKey{pub})
		require.NoError(t, err)
		require.NoError(t, store.Init(t.Context()))
		_, err = db.ExecContext(t.Context(), `ALTER TABLE capsule_store_index_records ADD CONSTRAINT short_id CHECK (length(capsule_id) < 8)`)
		require.NoError(t, err)
		require.NoError(t, store.Put(t.Context(), rec))

		err = store.Reindex(t.Context(), []string{"operator"})
		require.Error(t, err)
		assert.ErrorContains(t, err, "23514")
	})

	t.Run("unrelated unique constraint on index_records", func(t *testing.T) {
		db2 := emptySchema(t)
		rec1, pub1 := testutil.Record(t, "pg-index-uniq-1")
		rec2, pub2 := testutil.Record(t, "pg-index-uniq-2")
		store2, err := postgres.New(db2, "index-uniq-ns", []ed25519.PublicKey{pub1, pub2})
		require.NoError(t, err)
		require.NoError(t, store2.Init(t.Context()))
		_, err = db2.ExecContext(t.Context(), `ALTER TABLE capsule_store_index_records ADD CONSTRAINT uniq_ts UNIQUE (ts)`)
		require.NoError(t, err)
		require.NoError(t, store2.Put(t.Context(), rec1))
		require.NoError(t, store2.Put(t.Context(), rec2))

		err = store2.Reindex(t.Context(), []string{"operator"})
		require.Error(t, err)
		assert.ErrorContains(t, err, "23505")
	})
}
