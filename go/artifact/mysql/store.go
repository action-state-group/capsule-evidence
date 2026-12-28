// SPDX-License-Identifier: Apache-2.0

// Package mysql implements the artifact Store on MySQL 8.4/InnoDB.
package mysql

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/index"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
	driver "github.com/go-sql-driver/mysql"
)

// indexedRecord settles a 1062 from the index-record insert by reading the row,
// never the message, whose wording follows the server's lc_messages. The row
// this insert would write is "already indexed"; a different one under the same
// (namespace, capsule_id) is an error; with none, the duplicate was another
// key's and duplicate is returned. A locking read sees the committed row whatever
// the transaction's snapshot.
func indexedRecord(ctx context.Context, tx artifact.SQLHandle, namespace, id string, ts any, duplicate error) error {
	var same bool
	err := tx.QueryRowContext(ctx,
		`SELECT ts <=> ? FROM capsule_store_index_records WHERE namespace=? AND capsule_id=? LOCK IN SHARE MODE`,
		ts, namespace, id).Scan(&same)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return duplicate
	case err != nil:
		// Not wrapping duplicate: a deadlock here must be seen as one to retry.
		return fmt.Errorf("reading the index record after %v: %w", duplicate, err)
	case !same:
		// Not ErrCorrupt, which a backfill skips.
		return fmt.Errorf("%w: capsule %s is indexed with a timestamp that differs", artifact.ErrConflict, id)
	}
	return nil
}

//go:embed schema.sql
var schema string

var backend = index.SQLBackend{
	Schema: schema,
	Tables: `SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND table_name IN ('capsule_store_capsules','capsule_store_artifacts','capsule_store_index_paths','capsule_store_index_records','capsule_store_index')`,
	// MySQL DDL commits implicitly: an advisory lock holds other Inits off instead.
	Begin: `SELECT GET_LOCK(CONCAT('capsule_store_init:', MD5(DATABASE())), 60)`,
	End:   `DO RELEASE_LOCK(CONCAT('capsule_store_init:', MD5(DATABASE())))`,
	Abort: `DO RELEASE_LOCK(CONCAT('capsule_store_init:', MD5(DATABASE())))`,
	// MySQL DDL commits implicitly, so index tables once seen stay.
	Dialect: index.Dialect{
		TablesExist: `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()` +
			` AND table_name IN ('capsule_store_index_paths','capsule_store_index_records','capsule_store_index')`,
		Cache:      true,
		LockShared: ` FOR SHARE`,
		LockUpdate: ` FOR UPDATE`,
		// Plain INSERT so CHECK constraints, triggers, and unrelated keys fail
		// instead of being swallowed by INSERT IGNORE; ignore only a duplicate
		// of the row itself (indexedRecord).
		InsertRecord: func(ctx context.Context, tx artifact.SQLHandle, namespace, id string, ts any) (int64, bool, error) {
			result, err := tx.ExecContext(ctx,
				`INSERT INTO capsule_store_index_records (namespace,capsule_id,ts) VALUES(?,?,?)`,
				namespace, id, ts)
			if err != nil {
				var mysqlErr *driver.MySQLError
				if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
					return 0, false, indexedRecord(ctx, tx, namespace, id, ts, err)
				}
				return 0, false, err
			}
			seq, err := result.LastInsertId()
			return seq, err == nil, err
		},
	},
	Class: func() *sqlclass.Column {
		return &sqlclass.Column{
			Exists: `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE()` +
				` AND table_name='capsule_store_capsules' AND column_name='record_class'`,
			Add: `ALTER TABLE capsule_store_capsules ADD COLUMN record_class ` +
				`VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'capsule'`,
			Cache: true,
			Raced: func(err error) bool {
				var mysqlErr *driver.MySQLError
				return errors.As(err, &mysqlErr) && mysqlErr.Number == 1060
			},
		}
	},
	// RepeatableRead keeps declared() and the index query on the same side of a
	// concurrent Reindex.
	ReadTxOpts: &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
	Retry:      retryDeadlock,
	CreatedCol: `,created_at`,
	CreatedVal: `,UTC_TIMESTAMP(6)`,
	IsDuplicate: func(err error) bool {
		var mysqlErr *driver.MySQLError
		return errors.As(err, &mysqlErr) && mysqlErr.Number == 1062
	},
	// The failed INSERT left a shared lock on the record. Reading it FOR UPDATE
	// would upgrade that lock, and identical puts upgrading together deadlock.
	DupLock:   ` FOR SHARE`,
	GetTxLock: ` FOR UPDATE`,
	PurgeLock: ` FOR UPDATE`,
	PurgeSQL: "UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=UTC_TIMESTAMP(6)\n" +
		"\t\tWHERE namespace=? AND capsule_id=? AND retention_state='present'",
}

var (
	_ artifact.TxStore    = (*Store)(nil)
	_ artifact.IndexStore = (*Store)(nil)
)

// Store is an application-importable SDK, independent of CLI profiles and CLL
// log IDs. The caller owns the DB pool, credentials, TLS, and trusted keys.
type Store struct {
	core index.SQLStore
}

func (s *Store) ptr() *index.SQLStore {
	if s == nil {
		return nil
	}
	return &s.core
}

// New does not connect, migrate schema, or start background workers.
// A namespace isolates an artifact collection; it must not implicitly be a log ID.
func New(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (*Store, error) {
	core, err := backend.New(db, namespace, trusted, opts...)
	if err != nil {
		return nil, err
	}
	return &Store{core: core}, nil
}

// Migrate adds what a database provisioned by an earlier version lacks (the
// record_class column). It is idempotent. Run it during provisioning, not within
// an application transaction.
func (s *Store) Migrate(ctx context.Context) error { return s.core.Migrate(ctx) }

// Namespace returns the explicit storage scope, independent of CLL coordinates.
func (s *Store) Namespace() string { return s.core.Namespace }

// Init creates v1 tables. Run explicitly during provisioning, never within an
// application transaction: MySQL DDL implicitly commits. No existing table or
// application data is altered. Future schema upgrades require versioned migrations.
func (s *Store) Init(ctx context.Context) error { return backend.Init(ctx, s.ptr()) }

// Put persists an immutable record atomically, accepting byte-identical retries.
func (s *Store) Put(ctx context.Context, record artifact.Record) (err error) {
	return backend.Put(ctx, s.ptr(), record)
}

// PutTx joins a caller-owned transaction on this store's database. The caller
// MUST roll back the whole transaction on error; this method never commits or
// hides partial work with a nested transaction. This lets Alchemy atomically
// finalize originals, advance a session head, and queue CLL delivery.
func (s *Store) PutTx(ctx context.Context, tx *sql.Tx, record artifact.Record) error {
	return backend.PutTx(ctx, s.ptr(), tx, record)
}

// Get loads a coherent snapshot and verifies authenticity and original digests.
// Missing rows return artifact.ErrNotFound, never an invented retention status.
func (s *Store) Get(ctx context.Context, id string) (_ artifact.Record, err error) {
	return backend.Get(ctx, s.ptr(), id)
}

// GetTx reads within a caller transaction. lock serializes this read with
// PutTx/Purge via the Capsule parent row when finalization requires it.
func (s *Store) GetTx(ctx context.Context, tx *sql.Tx, id string, lock bool) (artifact.Record, error) {
	return backend.GetTx(ctx, s.ptr(), tx, id, lock)
}

// Purge deletes business originals, retaining the exact Capsule/envelope,
// inventory and tombstones. It does not remove CLL entries or claim to erase
// database backups, replicas, exports, or application copies.
// Erasure requires only namespace-scoped existence, not integrity or signer
// verification: damaged records must not prevent retention enforcement. Get
// continues to fail closed; purging does not repair a corrupt record.
func (s *Store) Purge(ctx context.Context, id string) (err error) {
	return backend.Purge(ctx, s.ptr(), id)
}

// InitIndex provisions the tables as Init does, then declares paths for the
// namespace and indexes its stored records. The same set again does nothing; a
// different set is artifact.ErrConflict.
func (s *Store) InitIndex(ctx context.Context, paths []string) error {
	return backend.InitIndex(ctx, s.ptr(), paths)
}

// Reindex replaces the namespace's declared paths and rebuilds its index.
func (s *Store) Reindex(ctx context.Context, paths []string) error {
	return backend.Reindex(ctx, s.ptr(), paths)
}

// Find returns one page of IDs matching q in admission order.
func (s *Store) Find(ctx context.Context, q artifact.Query) (page artifact.Page, err error) {
	return backend.Find(ctx, s.ptr(), q)
}
