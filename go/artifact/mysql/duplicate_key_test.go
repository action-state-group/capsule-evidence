// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
)

// duplicateKeyDB opens the test database with the server messages in locale.
// (openTestDB belongs to the external test package.)
func duplicateKeyDB(t *testing.T, locale string) *sql.DB {
	t.Helper()
	dsn := os.Getenv("CAPSULE_STORAGE_TEST_DSN")
	if dsn == "" {
		t.Skip("set CAPSULE_STORAGE_TEST_DSN for isolated MySQL integration tests")
	}
	config, err := driver.ParseDSN(dsn)
	require.NoError(t, err)
	require.Equal(t, "capsule_storage_test", config.DBName)
	if config.Params == nil {
		config.Params = map[string]string{}
	}
	config.Params["lc_messages"] = "'" + locale + "'"
	db, err := sql.Open("mysql", config.FormatDSN())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	return db
}

// A 1062 on the index-record insert means "already indexed" only when the row
// this insert would write is there. The row is read, not the message, so the
// server's lc_messages does not matter. The DSN may name MySQL or MariaDB.
func TestIndexRecordDuplicateIsReadFromTheRow(t *testing.T) {
	for locale, isolation := range map[string]sql.IsolationLevel{"en_US": sql.LevelRepeatableRead, "ja_JP": sql.LevelReadCommitted} {
		t.Run(locale, func(t *testing.T) {
			db := duplicateKeyDB(t, locale)

			_, pub := testutil.Record(t, "duplicate-key")
			namespace := fmt.Sprintf("dup-%s-%d", locale, time.Now().UnixNano())
			store, err := New(db, namespace, []ed25519.PublicKey{pub})
			require.NoError(t, err)
			require.NoError(t, store.Init(t.Context()))
			insert := backend.Dialect.InsertRecord
			id := fmt.Sprintf("%064d", 1)

			// Two writers: the second waits on the first's row, then reads it
			// although its snapshot is older than the commit.
			first, err := db.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			defer func() { _ = first.Rollback() }()
			second, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: isolation})
			require.NoError(t, err)
			defer func() { _ = second.Rollback() }()
			var count int
			require.NoError(t, second.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM capsule_store_index_records WHERE namespace=?`, namespace).Scan(&count))
			_, inserted, err := insert(t.Context(), first, namespace, id, int64(5))
			require.NoError(t, err)
			require.True(t, inserted)
			type result struct {
				inserted bool
				err      error
			}
			done := make(chan result, 1)
			go func() {
				_, inserted, err := insert(t.Context(), second, namespace, id, int64(5))
				done <- result{inserted, err}
			}()
			select {
			case r := <-done:
				t.Fatalf("the second writer did not wait: %v %v", r.inserted, r.err)
			case <-time.After(300 * time.Millisecond):
			}
			require.NoError(t, first.Commit())
			r := <-done
			require.NoError(t, r.err)
			assert.False(t, r.inserted)
			require.NoError(t, second.Commit())

			// A different row under the same key is not "already indexed".
			for _, ts := range []any{int64(6), nil} {
				_, inserted, err = insert(t.Context(), db, namespace, id, ts)
				assert.False(t, inserted)
				assert.ErrorIs(t, err, artifact.ErrConflict)
				assert.ErrorContains(t, err, "differs")
			}

			// A stored NULL: NULL again is the same row, a value is not.
			null := fmt.Sprintf("%064d", 3)
			_, inserted, err = insert(t.Context(), db, namespace, null, nil)
			require.NoError(t, err)
			require.True(t, inserted)
			_, inserted, err = insert(t.Context(), db, namespace, null, nil)
			require.NoError(t, err)
			assert.False(t, inserted)
			_, _, err = insert(t.Context(), db, namespace, null, int64(5))
			assert.ErrorIs(t, err, artifact.ErrConflict)

			// A 1062 from anything else, with no row, stays an error.
			trigger := fmt.Sprintf("dup_key_%d", time.Now().UnixNano())
			_, err = db.ExecContext(t.Context(), "CREATE TRIGGER "+trigger+" BEFORE INSERT ON capsule_store_index_records FOR EACH ROW "+
				"BEGIN IF NEW.namespace='"+namespace+"' THEN SIGNAL SQLSTATE '23000' SET MYSQL_ERRNO=1062, "+
				"MESSAGE_TEXT='Duplicate entry for key ''capsule_store_index_records_id'''; END IF; END")
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := db.Exec("DROP TRIGGER " + trigger)
				assert.NoError(t, err)
			})
			_, inserted, err = insert(t.Context(), db, namespace, fmt.Sprintf("%064d", 2), int64(5))
			assert.False(t, inserted)
			var mysqlErr *driver.MySQLError
			require.ErrorAs(t, err, &mysqlErr)
			assert.EqualValues(t, 1062, mysqlErr.Number)
		})
	}
}

// A backfill that finds a different row under the capsule's key fails: it is
// not one of the unreadable records a backfill skips. MySQL only: the backfill
// locks with FOR SHARE, which MariaDB does not parse.
func TestBackfillReportsADifferentIndexRecord(t *testing.T) {
	db := duplicateKeyDB(t, "en_US")
	var version string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT VERSION()`).Scan(&version))
	if strings.Contains(version, "MariaDB") {
		t.Skip("MariaDB does not parse the backfill's FOR SHARE")
	}
	record, pub := testutil.Record(t, "duplicate-backfill")
	namespace := fmt.Sprintf("dup-backfill-%d", time.Now().UnixNano())
	store, err := New(db, namespace, []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))
	_, err = db.ExecContext(t.Context(), `INSERT INTO capsule_store_index_records (namespace,capsule_id,ts) VALUES(?,?,1)`, namespace, record.CapsuleID)
	require.NoError(t, err)
	assert.ErrorIs(t, store.InitIndex(t.Context(), []string{"operator"}), artifact.ErrConflict)
}
