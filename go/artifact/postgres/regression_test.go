// SPDX-License-Identifier: Apache-2.0

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	"github.com/action-state-group/capsule-evidence/go/artifact/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each regression owns a namespace in the explicitly configured disposable DB.
func regressionStore(t *testing.T) (*sql.DB, *postgres.Store, artifact.Record, ed25519.PublicKey) {
	t.Helper()
	db := openTestDB(t)
	record, pub := testutil.Record(t, t.Name())
	store, err := postgres.New(db, fmt.Sprintf("regression-%d", time.Now().UnixNano()), []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	return db, store, record, pub
}

func TestPostgresPurgeDamagedRecords(t *testing.T) {
	for _, kind := range []string{"missing_inventory", "capsule_bytes", "unbound_bytes", "untrusted_signer"} {
		t.Run(kind, func(t *testing.T) {
			db, store, record, _ := regressionStore(t)
			require.NoError(t, store.Put(t.Context(), record))
			want := artifact.ErrCorrupt
			survivors := len(record.Artifacts)
			switch kind {
			case "missing_inventory":
				_, err := db.ExecContext(t.Context(), `DELETE FROM capsule_store_artifacts WHERE namespace=$1 AND capsule_id=$2 AND name='payload'`, store.Namespace(), record.CapsuleID)
				require.NoError(t, err)
				survivors--
			case "capsule_bytes":
				_, err := db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET capsule_bytes='{}' WHERE namespace=$1 AND capsule_id=$2`, store.Namespace(), record.CapsuleID)
				require.NoError(t, err)
			case "unbound_bytes":
				_, err := db.ExecContext(t.Context(), `UPDATE capsule_store_artifacts SET content_bytes='altered' WHERE namespace=$1 AND capsule_id=$2 AND name='private_note'`, store.Namespace(), record.CapsuleID)
				require.NoError(t, err)
			case "untrusted_signer":
				pub, _, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				store, err = postgres.New(db, store.Namespace(), []ed25519.PublicKey{pub})
				require.NoError(t, err)
				want = artifact.ErrUntrustedSigner
			}
			_, err := store.Get(t.Context(), record.CapsuleID)
			require.ErrorIs(t, err, want)
			require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
			require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
			var present, tombstones int
			require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM capsule_store_artifacts WHERE namespace=$1 AND capsule_id=$2 AND content_bytes IS NOT NULL`, store.Namespace(), record.CapsuleID).Scan(&present))
			require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM capsule_store_artifacts WHERE namespace=$1 AND capsule_id=$2 AND retention_state='purged' AND purged_at IS NOT NULL`, store.Namespace(), record.CapsuleID).Scan(&tombstones))
			assert.Zero(t, present)
			assert.Equal(t, survivors, tombstones)
			_, err = store.Get(t.Context(), record.CapsuleID)
			if kind == "unbound_bytes" {
				// Erasure removes the damaged bytes; the unchanged inventory still verifies.
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, want)
			}
		})
	}
}

func TestPostgresPurgeNamespaceAndInput(t *testing.T) {
	db, store, record, pub := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))
	other, err := postgres.New(db, store.Namespace()+"-other", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.ErrorIs(t, other.Purge(t.Context(), record.CapsuleID), artifact.ErrNotFound)
	require.ErrorIs(t, store.Purge(t.Context(), "bad"), artifact.ErrInvalid)
	got, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	for _, a := range got.Artifacts {
		assert.Equal(t, artifact.Present, a.State)
	}
}

func TestPostgresCallerTransactionRollback(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, store.PutTx(t.Context(), tx, record))
	for _, lock := range []bool{false, true} {
		got, err := store.GetTx(t.Context(), tx, record.CapsuleID, lock)
		require.NoError(t, err)
		assert.Equal(t, record.Capsule, got.Capsule)
		assert.Equal(t, record.ProducerEnvelope, got.ProducerEnvelope)
	}
	require.NoError(t, tx.Rollback())
	_, err = store.Get(t.Context(), record.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrNotFound)
	require.ErrorIs(t, store.PutTx(t.Context(), nil, record), artifact.ErrInvalid)
	_, err = store.GetTx(t.Context(), nil, record.CapsuleID, true)
	require.ErrorIs(t, err, artifact.ErrInvalid)
	_, err = postgres.New(db, store.Namespace(), []ed25519.PublicKey{{1}})
	require.ErrorIs(t, err, artifact.ErrInvalid)
}

func TestPostgresGetTxLockSerializesPurge(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))
	tx, err := db.BeginTx(t.Context(), nil) // READ COMMITTED, the PostgreSQL default
	require.NoError(t, err)
	before, err := store.GetTx(t.Context(), tx, record.CapsuleID, false)
	require.NoError(t, err)
	assert.Equal(t, artifact.Present, before.Artifacts[0].State)
	locked, err := store.GetTx(t.Context(), tx, record.CapsuleID, true)
	require.NoError(t, err)
	assert.Equal(t, artifact.Present, locked.Artifacts[0].State)
	// The locked parent must block a separate purge until the caller releases it.
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, store.Purge(ctx, record.CapsuleID), context.DeadlineExceeded)
	require.NoError(t, tx.Rollback())
	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
	// Once released, a locking read in a new transaction sees the erasure.
	tx, err = db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	current, err := store.GetTx(t.Context(), tx, record.CapsuleID, true)
	require.NoError(t, err)
	for _, a := range current.Artifacts {
		assert.Equal(t, artifact.Purged, a.State)
	}
	require.NoError(t, tx.Rollback())
}

// A REPEATABLE READ caller whose snapshot predates an erasure cannot lock the
// changed row: PostgreSQL reports a serialization failure instead of returning
// a stale read, and the caller replays its whole transaction.
func TestPostgresGetTxLockRepeatableReadFailsClosed(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = store.GetTx(t.Context(), tx, record.CapsuleID, false)
	require.NoError(t, err)
	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
	_, err = store.GetTx(t.Context(), tx, record.CapsuleID, true)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	assert.Equal(t, "40001", pgErr.Code)
}

// An application row and the artifact commit or roll back together, which is
// how a caller composes the store with its own checkpointed-log identity row.
func TestPostgresCallerRowAndRecordAreAtomic(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	table := fmt.Sprintf("caller_log_%d", time.Now().UnixNano())
	_, err := db.ExecContext(t.Context(), `CREATE TABLE `+table+` (capsule_id text PRIMARY KEY)`)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DROP TABLE ` + table) })
	for _, commit := range []bool{false, true} {
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		require.NoError(t, store.PutTx(t.Context(), tx, record))
		_, err = tx.ExecContext(t.Context(), `INSERT INTO `+table+` VALUES ($1)`, record.CapsuleID)
		require.NoError(t, err)
		if commit {
			require.NoError(t, tx.Commit())
		} else {
			require.NoError(t, tx.Rollback())
		}
		var rows int
		require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM `+table).Scan(&rows))
		_, getErr := store.Get(t.Context(), record.CapsuleID)
		if commit {
			assert.Equal(t, 1, rows)
			require.NoError(t, getErr)
		} else {
			assert.Zero(t, rows)
			require.ErrorIs(t, getErr, artifact.ErrNotFound)
		}
	}
}

// A duplicate inside a caller transaction: the identical record lets it commit
// the caller's row; a different one is a conflict, and the caller's rollback
// takes the row with it and leaves the stored record as it was.
func TestPostgresCallerTransactionWithDuplicateRecord(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))
	before, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	different := record
	different.Artifacts = append([]artifact.Artifact(nil), record.Artifacts...)
	require.NotEmpty(t, different.Artifacts)
	different.Artifacts[0] = artifact.Artifact{
		Name: record.Artifacts[0].Name, Binding: record.Artifacts[0].Binding, State: artifact.NeverRetained,
	}
	table := fmt.Sprintf("caller_dup_%d", time.Now().UnixNano())
	_, err = db.ExecContext(t.Context(), `CREATE TABLE `+table+` (note text)`)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DROP TABLE ` + table) })
	for _, step := range []struct {
		record artifact.Record
		want   error
	}{{record, nil}, {different, artifact.ErrConflict}} {
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		_, err = tx.ExecContext(t.Context(), `INSERT INTO `+table+` VALUES ('x')`)
		require.NoError(t, err)
		err = store.PutTx(t.Context(), tx, step.record)
		if step.want == nil {
			require.NoError(t, err)
			require.NoError(t, tx.Commit())
		} else {
			require.ErrorIs(t, err, step.want)
			require.NoError(t, tx.Rollback())
		}
		var rows int
		require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM `+table).Scan(&rows))
		assert.Equal(t, 1, rows)
		after, err := store.Get(t.Context(), record.CapsuleID)
		require.NoError(t, err)
		assert.Equal(t, before, after)
	}
}

func TestPostgresPutReturnsNonPKConstraintError(t *testing.T) {
	db := emptySchema(t)
	fresh, pub1 := testutil.Record(t, "pg-trigger-fresh")
	existing, pub2 := testutil.Record(t, "pg-trigger-existing")
	store, err := postgres.New(db, "trigger-ns", []ed25519.PublicKey{pub1, pub2})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), existing))

	_, err = db.ExecContext(t.Context(), fmt.Sprintf(
		`CREATE OR REPLACE FUNCTION block_cap_fn() RETURNS trigger AS $$
		 BEGIN IF NEW.capsule_id IN ('%s','%s') THEN
		   RAISE EXCEPTION 'blocked-by-trigger';
		 END IF; RETURN NEW; END; $$ LANGUAGE plpgsql;
		 CREATE TRIGGER block_cap BEFORE INSERT ON capsule_store_capsules
		 FOR EACH ROW EXECUTE FUNCTION block_cap_fn()`, fresh.CapsuleID, existing.CapsuleID))
	require.NoError(t, err)

	err = store.Put(t.Context(), fresh)
	require.Error(t, err)
	assert.NotErrorIs(t, err, artifact.ErrNotFound)
	assert.ErrorContains(t, err, "blocked-by-trigger")

	err = store.Put(t.Context(), existing)
	require.Error(t, err)
	assert.ErrorContains(t, err, "blocked-by-trigger")
}

// Purge opens at READ COMMITTED explicitly, so a pool whose default isolation
// is REPEATABLE READ does not fail with 40001 on concurrent Purge.
func TestPostgresPurgeIgnoresRepeatableReadDefault(t *testing.T) {
	_ = openTestDB(t)
	record, pub := testutil.Record(t, "postgres-purge-rr")
	dsn := os.Getenv("CAPSULE_STORAGE_TEST_POSTGRES_DSN")
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	rrDB, err := sql.Open("pgx", dsn+sep+"default_transaction_isolation=repeatable%20read")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, rrDB.Close()) })
	var level string
	require.NoError(t, rrDB.QueryRowContext(t.Context(), `SHOW transaction_isolation`).Scan(&level))
	require.Equal(t, "repeatable read", level)

	ns := fmt.Sprintf("purge-rr-%d", time.Now().UnixNano())
	store, err := postgres.New(rrDB, ns, []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))

	tx1, err := rrDB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx1.Rollback() }()
	var holderPID int
	require.NoError(t, tx1.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&holderPID))
	var gotID string
	require.NoError(t, tx1.QueryRowContext(t.Context(),
		`SELECT capsule_id FROM capsule_store_capsules WHERE namespace=$1 AND capsule_id=$2 FOR UPDATE`,
		ns, record.CapsuleID).Scan(&gotID))

	purgeDone := make(chan error, 1)
	go func() { purgeDone <- store.Purge(t.Context(), record.CapsuleID) }()

	require.Eventually(t, func() bool {
		var waiting bool
		_ = rrDB.QueryRowContext(t.Context(),
			`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holderPID).Scan(&waiting)
		return waiting
	}, 10*time.Second, 20*time.Millisecond)

	_, err = tx1.ExecContext(t.Context(),
		`UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=now()
		 WHERE namespace=$1 AND capsule_id=$2 AND retention_state='present'`,
		ns, record.CapsuleID)
	require.NoError(t, err)
	require.NoError(t, tx1.Commit())

	require.NoError(t, <-purgeDone)
	got, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	for _, a := range got.Artifacts {
		assert.Equal(t, artifact.Purged, a.State)
	}
}

// Purge retries a PostgreSQL deadlock (40P01) just as Put does.
func TestPostgresPurgeRetriesDeadlock(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))

	// TxB locks the artifact rows first; Purge locks the parent capsule row and
	// blocks on the artifact rows. Waiting briefly before TxB requests the parent
	// row guarantees Purge's deadlock_timeout fires first, so PostgreSQL aborts
	// Purge with 40P01, unblocking TxB; TxB rolls back and Purge retries cleanly.
	txB, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = txB.Rollback() }()
	var holderPID int
	require.NoError(t, txB.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&holderPID))
	rows, err := txB.QueryContext(t.Context(),
		`SELECT name FROM capsule_store_artifacts WHERE namespace=$1 AND capsule_id=$2 FOR UPDATE`,
		store.Namespace(), record.CapsuleID)
	require.NoError(t, err)
	require.NoError(t, rows.Close())

	purgeDone := make(chan error, 1)
	go func() { purgeDone <- store.Purge(t.Context(), record.CapsuleID) }()

	require.Eventually(t, func() bool {
		var waiting bool
		_ = db.QueryRowContext(t.Context(),
			`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holderPID).Scan(&waiting)
		return waiting
	}, 10*time.Second, 20*time.Millisecond)

	// Keep Purge's wait strictly older than TxB's so PostgreSQL aborts Purge.
	time.Sleep(150 * time.Millisecond)

	var capID string
	err = txB.QueryRowContext(t.Context(),
		`SELECT capsule_id FROM capsule_store_capsules WHERE namespace=$1 AND capsule_id=$2 FOR UPDATE`,
		store.Namespace(), record.CapsuleID).Scan(&capID)
	require.NoError(t, err)
	require.NoError(t, txB.Rollback())

	require.NoError(t, <-purgeDone)
	got, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	for _, a := range got.Artifacts {
		assert.Equal(t, artifact.Purged, a.State)
	}
}
