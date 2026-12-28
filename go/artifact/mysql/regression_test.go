// SPDX-License-Identifier: Apache-2.0

package mysql_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	mysqlstore "github.com/action-state-group/capsule-evidence/go/artifact/mysql"
	"github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each regression owns a namespace in the explicitly configured disposable DB.
func regressionStore(t *testing.T) (*sql.DB, *mysqlstore.Store, artifact.Record, ed25519.PublicKey) {
	t.Helper()
	db := openTestDB(t)
	record, pub := testutil.Record(t, t.Name())
	store, err := mysqlstore.New(db, fmt.Sprintf("regression-%d", time.Now().UnixNano()), []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	return db, store, record, pub
}

func TestMySQLPurgeDamagedRecords(t *testing.T) {
	for _, kind := range []string{"missing_inventory", "capsule_bytes", "unbound_bytes", "untrusted_signer"} {
		t.Run(kind, func(t *testing.T) {
			db, store, record, _ := regressionStore(t)
			require.NoError(t, store.Put(t.Context(), record))
			want := artifact.ErrCorrupt
			survivors := len(record.Artifacts)
			switch kind {
			case "missing_inventory":
				_, err := db.ExecContext(t.Context(), `DELETE FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? AND name='payload'`, store.Namespace(), record.CapsuleID)
				require.NoError(t, err)
				survivors--
			case "capsule_bytes":
				_, err := db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET capsule_bytes='{}' WHERE namespace=? AND capsule_id=?`, store.Namespace(), record.CapsuleID)
				require.NoError(t, err)
			case "unbound_bytes":
				_, err := db.ExecContext(t.Context(), `UPDATE capsule_store_artifacts SET content_bytes='altered' WHERE namespace=? AND capsule_id=? AND name='private_note'`, store.Namespace(), record.CapsuleID)
				require.NoError(t, err)
			case "untrusted_signer":
				pub, _, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				store, err = mysqlstore.New(db, store.Namespace(), []ed25519.PublicKey{pub})
				require.NoError(t, err)
				want = artifact.ErrUntrustedSigner
			}
			_, err := store.Get(t.Context(), record.CapsuleID)
			require.ErrorIs(t, err, want)
			require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
			require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
			var present, tombstones int
			require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? AND content_bytes IS NOT NULL`, store.Namespace(), record.CapsuleID).Scan(&present))
			require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? AND retention_state='purged' AND purged_at IS NOT NULL`, store.Namespace(), record.CapsuleID).Scan(&tombstones))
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

func TestMySQLPurgeNamespaceAndInput(t *testing.T) {
	db, store, record, pub := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))
	other, err := mysqlstore.New(db, store.Namespace()+"-other", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.ErrorIs(t, other.Purge(t.Context(), record.CapsuleID), artifact.ErrNotFound)
	require.ErrorIs(t, store.Purge(t.Context(), "bad"), artifact.ErrInvalid)
	got, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	for _, a := range got.Artifacts {
		assert.Equal(t, artifact.Present, a.State)
	}
}

func TestMySQLCallerTransactionRollback(t *testing.T) {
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
	_, err = mysqlstore.New(db, store.Namespace(), []ed25519.PublicKey{{1}})
	require.ErrorIs(t, err, artifact.ErrInvalid)
}

func TestMySQLGetTxCurrentReadAndSerialization(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	// Establish a snapshot before erasure in another connection.
	before, err := store.GetTx(t.Context(), tx, record.CapsuleID, false)
	require.NoError(t, err)
	assert.Equal(t, artifact.Present, before.Artifacts[0].State)
	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
	current, err := store.GetTx(t.Context(), tx, record.CapsuleID, true)
	require.NoError(t, err)
	for _, a := range current.Artifacts {
		assert.Equal(t, artifact.Purged, a.State)
	}
	// The locked parent must block a separate purge until the caller releases it.
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, store.Purge(ctx, record.CapsuleID), context.DeadlineExceeded)
	require.NoError(t, tx.Rollback())
	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
}

func TestMySQLSDKWritesUTC(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	// One pooled connection makes the non-UTC session setting apply to every write.
	db.SetMaxOpenConns(1)
	_, err := db.ExecContext(t.Context(), `SET time_zone = '+09:00'`)
	require.NoError(t, err)
	var zone string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT @@session.time_zone`).Scan(&zone))
	require.Equal(t, "+09:00", zone)
	require.NoError(t, store.Put(t.Context(), record))
	rows, err := db.QueryContext(t.Context(), `SELECT ABS(TIMESTAMPDIFF(SECOND,created_at,UTC_TIMESTAMP(6))) FROM capsule_store_capsules WHERE namespace=? AND capsule_id=? UNION ALL SELECT ABS(TIMESTAMPDIFF(SECOND,created_at,UTC_TIMESTAMP(6))) FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=?`, store.Namespace(), record.CapsuleID, store.Namespace(), record.CapsuleID)
	require.NoError(t, err)
	count := 0
	for rows.Next() {
		var seconds int
		require.NoError(t, rows.Scan(&seconds))
		assert.Less(t, seconds, 30)
		count++
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	assert.Equal(t, 1+len(record.Artifacts), count)
	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
	var coherent int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? AND purged_at >= created_at AND TIMESTAMPDIFF(SECOND,created_at,purged_at) < 30`, store.Namespace(), record.CapsuleID).Scan(&coherent))
	assert.Equal(t, len(record.Artifacts), coherent)
}

// waitForLockWaits waits until n statements naming namespace are blocked on a
// row lock.
func waitForLockWaits(t *testing.T, db *sql.DB, namespace string, n int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting int
		err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE ?`, "%"+namespace+"%").Scan(&waiting)
		return err == nil && waiting == n
	}, 30*time.Second, 150*time.Millisecond)
}

// Identical puts queued behind an uncommitted first insert all see the
// duplicate key at once when it commits.
func TestMySQLQueuedIdenticalPutsAllSucceed(t *testing.T) {
	const writers = 16
	db, store, record, _ := regressionStore(t)
	for round := range 3 {
		_, err := db.ExecContext(t.Context(), `DELETE FROM capsule_store_artifacts WHERE namespace=?`, store.Namespace())
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), `DELETE FROM capsule_store_capsules WHERE namespace=?`, store.Namespace())
		require.NoError(t, err)
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }() // releases the writers if the round fails
		require.NoError(t, store.PutTx(t.Context(), tx, record))
		results := make(chan error, writers)
		for range writers {
			go func() { results <- store.Put(t.Context(), record) }()
		}
		waitForLockWaits(t, db, store.Namespace(), writers)
		require.NoError(t, tx.Commit())
		for range writers {
			require.NoError(t, <-results, "round %d", round)
		}
		_, err = store.Get(t.Context(), record.CapsuleID)
		require.NoError(t, err)
	}
}

// A duplicate PutTx reads past its transaction's snapshot and holds off a
// purge until that transaction ends.
func TestMySQLDuplicatePutTxReadsCurrentAndBlocksPurge(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	var before int
	require.NoError(t, tx.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM capsule_store_capsules WHERE namespace=?`, store.Namespace()).Scan(&before))
	require.Zero(t, before)
	require.NoError(t, store.Put(t.Context(), record))
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, store.PutTx(t.Context(), tx, record))
	// Another duplicate does not wait for this transaction.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require.NoError(t, store.Put(ctx, record))
	purged := make(chan error, 1)
	go func() { purged <- store.Purge(t.Context(), record.CapsuleID) }()
	waitForLockWaits(t, db, store.Namespace(), 1)
	require.NoError(t, tx.Commit())
	require.NoError(t, <-purged)
	require.ErrorIs(t, store.Put(t.Context(), record), artifact.ErrPurged)
}

func TestMySQLPutReturnsNonPKConstraintError(t *testing.T) {
	db := emptyDB(t)
	fresh, pub1 := testutil.Record(t, "mysql-trigger-fresh")
	existing, pub2 := testutil.Record(t, "mysql-trigger-existing")
	store, err := mysqlstore.New(db, "trigger-ns", []ed25519.PublicKey{pub1, pub2})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), existing))

	_, err = db.ExecContext(t.Context(), fmt.Sprintf(
		`CREATE TRIGGER block_cap BEFORE INSERT ON capsule_store_capsules FOR EACH ROW
		 BEGIN IF NEW.capsule_id IN ('%s','%s') THEN
		   SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'blocked-by-trigger';
		 END IF; END`, fresh.CapsuleID, existing.CapsuleID))
	require.NoError(t, err)

	err = store.Put(t.Context(), fresh)
	require.Error(t, err)
	assert.NotErrorIs(t, err, artifact.ErrNotFound)
	assert.ErrorContains(t, err, "blocked-by-trigger")

	err = store.Put(t.Context(), existing)
	require.Error(t, err)
	assert.ErrorContains(t, err, "blocked-by-trigger")
}

// Purge retries an InnoDB deadlock (1213) just as Put does.
func TestMySQLPurgeRetriesDeadlock(t *testing.T) {
	db, store, record, _ := regressionStore(t)
	require.NoError(t, store.Put(t.Context(), record))

	weightTable := fmt.Sprintf("purge_weight_%d", time.Now().UnixNano())
	_, err := db.ExecContext(t.Context(), `CREATE TABLE `+weightTable+` (id INT PRIMARY KEY) ENGINE=InnoDB`)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DROP TABLE IF EXISTS ` + weightTable) })

	// TxB modifies weightTable so InnoDB gives it higher undo weight than Purge
	// (which has zero undo records when blocked on UPDATE), then locks the
	// artifact rows first and waits for Purge to hold the parent capsule row
	// before requesting the parent row itself (A->C vs C->A deadlock -> Purge gets 1213).
	txB, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = txB.Rollback() }()
	for i := range 8 {
		_, err = txB.ExecContext(t.Context(), `INSERT INTO `+weightTable+` VALUES (?)`, i)
		require.NoError(t, err)
	}
	rows, err := txB.QueryContext(t.Context(),
		`SELECT name FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? FOR UPDATE`,
		store.Namespace(), record.CapsuleID)
	require.NoError(t, err)
	require.NoError(t, rows.Close())

	purgeDone := make(chan error, 1)
	go func() { purgeDone <- store.Purge(t.Context(), record.CapsuleID) }()

	waitForLockWaits(t, db, store.Namespace(), 1)

	var capID string
	err = txB.QueryRowContext(t.Context(),
		`SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=? FOR UPDATE`,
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

func openReadCommittedMySQL(t *testing.T) *sql.DB {
	t.Helper()
	base := openTestDB(t)
	_ = base
	cfg, err := mysql.ParseDSN(os.Getenv("CAPSULE_STORAGE_TEST_DSN"))
	require.NoError(t, err)
	if cfg.Params == nil {
		cfg.Params = map[string]string{}
	}
	cfg.Params["transaction_isolation"] = "'READ-COMMITTED'"
	db, err := sql.Open("mysql", cfg.FormatDSN())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	require.NoError(t, db.PingContext(t.Context()))
	var iso string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT @@transaction_isolation`).Scan(&iso))
	require.Equal(t, "READ-COMMITTED", iso)
	return db
}

// Under READ COMMITTED (no gap locks), concurrent InitIndex and Reindex calls
// on MySQL never fail with raw duplicate-key 1062: same paths all succeed,
// different InitIndex paths produce one winner and ErrConflict for the rest.
func TestMySQLConcurrentInitIndexAndReindexReadCommitted(t *testing.T) {
	db := openReadCommittedMySQL(t)
	record, pub := testutil.Record(t, "mysql-rc-index")
	seed, err := mysqlstore.New(db, fmt.Sprintf("rc-seed-%d", time.Now().UnixNano()), []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, seed.Init(t.Context()))

	t.Run("InitIndex same paths", func(t *testing.T) {
		for round := range 5 {
			ns := fmt.Sprintf("rc-same-%d-%d", time.Now().UnixNano(), round)
			st, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
			require.NoError(t, err)
			require.NoError(t, st.Put(t.Context(), record))

			const callers = 8
			start := make(chan struct{})
			errs := make(chan error, callers)
			var wg sync.WaitGroup
			for range callers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					s, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
					if err != nil {
						errs <- err
						return
					}
					<-start
					errs <- s.InitIndex(t.Context(), []string{"operator"})
				}()
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				require.NoError(t, err, "round %d", round)
			}
			page, err := st.Find(t.Context(), artifact.Query{Where: map[string]string{"operator": "test-operator"}})
			require.NoError(t, err)
			assert.Equal(t, []string{record.CapsuleID}, page.IDs)
		}
	})

	t.Run("InitIndex different paths", func(t *testing.T) {
		for round := range 5 {
			ns := fmt.Sprintf("rc-diff-%d-%d", time.Now().UnixNano(), round)
			st, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
			require.NoError(t, err)
			require.NoError(t, st.Put(t.Context(), record))

			type res struct {
				path string
				err  error
			}
			paths := []string{"operator", "developer", "operator", "developer"}
			start := make(chan struct{})
			out := make(chan res, len(paths))
			var wg sync.WaitGroup
			for _, p := range paths {
				wg.Add(1)
				go func(p string) {
					defer wg.Done()
					s, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
					if err != nil {
						out <- res{path: p, err: err}
						return
					}
					<-start
					out <- res{path: p, err: s.InitIndex(t.Context(), []string{p})}
				}(p)
			}
			close(start)
			wg.Wait()
			close(out)
			winners := map[string]int{}
			conflicts := map[string]int{}
			for r := range out {
				switch {
				case r.err == nil:
					winners[r.path]++
				case errors.Is(r.err, artifact.ErrConflict):
					assert.ErrorContains(t, r.err, "namespace already indexes", "round %d", round)
					conflicts[r.path]++
				default:
					t.Fatalf("round %d path %s unexpected error: %v", round, r.path, r.err)
				}
			}
			require.Len(t, winners, 1, "round %d: exactly one path set must win, got %v", round, winners)
			require.Len(t, conflicts, 1, "round %d: the other path set must conflict, got %v", round, conflicts)
			for p, n := range winners {
				assert.Equal(t, 2, n, "round %d: both callers for winning path %s must succeed", round, p)
			}
			for p, n := range conflicts {
				assert.Equal(t, 2, n, "round %d: both callers for losing path %s must get ErrConflict", round, p)
			}
		}
	})

	t.Run("Reindex same and different paths on undeclared namespace", func(t *testing.T) {
		for round := range 5 {
			ns := fmt.Sprintf("rc-reindex-%d-%d", time.Now().UnixNano(), round)
			st, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
			require.NoError(t, err)
			require.NoError(t, st.Put(t.Context(), record))

			paths := []string{"operator", "developer", "operator", "developer", "operator", "developer"}
			start := make(chan struct{})
			errs := make(chan error, len(paths))
			var wg sync.WaitGroup
			for _, p := range paths {
				wg.Add(1)
				go func(p string) {
					defer wg.Done()
					s, err := mysqlstore.New(db, ns, []ed25519.PublicKey{pub})
					if err != nil {
						errs <- err
						return
					}
					<-start
					errs <- s.Reindex(t.Context(), []string{p})
				}(p)
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				require.NoError(t, err, "round %d", round)
			}
			page, err := st.Find(t.Context(), artifact.Query{})
			require.NoError(t, err)
			assert.Equal(t, []string{record.CapsuleID}, page.IDs)
		}
	})
}
