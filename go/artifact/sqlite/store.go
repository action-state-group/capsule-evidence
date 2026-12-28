// SPDX-License-Identifier: Apache-2.0

// Package sqlite implements the artifact Store on SQLite (modernc, pure Go).
// It mirrors the MySQL backend's contract: immutable records, byte-identical
// retry admission, and fail-closed reads that verify signer and original digests.
package sqlite

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	_ "embed"
	"strings"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/index"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

var backend = index.SQLBackend{
	Schema: schema,
	Tables: `SELECT name FROM sqlite_master WHERE type='table' AND name COLLATE NOCASE IN ('capsule_store_capsules','capsule_store_artifacts','capsule_store_index_paths','capsule_store_index_records','capsule_store_index')`,
	// The write lock, taken before the look, so two Inits run one after the other.
	Begin: `BEGIN IMMEDIATE`, End: `COMMIT`, Abort: `ROLLBACK`,
	// SQLite DDL can be rolled back, so index tables once seen are not remembered.
	Dialect: index.Dialect{
		TablesExist: `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('capsule_store_index_paths','capsule_store_index_records','capsule_store_index')`,
	},
	Class: func() *sqlclass.Column {
		return &sqlclass.Column{
			Exists: `SELECT COUNT(*) FROM pragma_table_info('capsule_store_capsules') WHERE name='record_class'`,
			Add:    `ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'`,
			Raced:  func(err error) bool { return strings.Contains(err.Error(), "duplicate column name") },
		}
	},
	// Detect duplicate capsule rows via ON CONFLICT (namespace,capsule_id) DO NOTHING
	// and RowsAffected()==0 so trigger UNIQUE violations on other tables and any
	// other constraint errors are returned verbatim.
	InsertCapEnd: "\n\t\tON CONFLICT (namespace,capsule_id) DO NOTHING",
	DynamicTypes: true,
	PurgeSQL:     `UPDATE capsule_store_artifacts SET content_bytes=NULL, retention_state='purged', purged_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE namespace=? AND capsule_id=? AND retention_state='present'`,
}

var (
	_ artifact.TxStore    = (*Store)(nil)
	_ artifact.IndexStore = (*Store)(nil)
)

// Store is an application-importable SDK, independent of CLI profiles and CLL
// log IDs. The caller owns the DB pool (single writer), and trusted keys. The
// same database file may also hold a cll-go SQLite log in separate tables.
type Store struct {
	core   index.SQLStore
	lookup *index.SQL // aliased to core.Lookup for rollback_test.go
}

func (s *Store) ptr() *index.SQLStore {
	if s == nil {
		return nil
	}
	return &s.core
}

// New does not connect, migrate schema, or start background workers. The caller
// must open the *sql.DB with the "sqlite" driver, foreign_keys ON and a single
// open connection so writes serialize. A namespace isolates an artifact
// collection; it must not implicitly be a log ID.
func New(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (*Store, error) {
	core, err := backend.New(db, namespace, trusted, opts...)
	if err != nil {
		return nil, err
	}
	return &Store{core: core, lookup: core.Lookup}, nil
}

// Migrate adds what a database provisioned by an earlier version lacks (the
// record_class column). It is idempotent. Run it during provisioning, not within
// an application transaction.
func (s *Store) Migrate(ctx context.Context) error { return s.core.Migrate(ctx) }

// Namespace returns the explicit storage scope, independent of CLL coordinates.
func (s *Store) Namespace() string { return s.core.Namespace }

// Init creates v1 tables. Run explicitly during provisioning. No existing table
// or application data is altered. Future schema upgrades require versioned
// migrations.
func (s *Store) Init(ctx context.Context) error { return backend.Init(ctx, s.ptr()) }

// Put persists an immutable record atomically, accepting byte-identical retries.
// The single open connection with busy_timeout serializes writers, so no
// SQLITE_BUSY retry loop is needed.
func (s *Store) Put(ctx context.Context, record artifact.Record) (err error) {
	return backend.Put(ctx, s.ptr(), record)
}

// PutTx joins a caller-owned transaction on this store's database. The caller
// MUST roll back the whole transaction on error; this method never commits.
func (s *Store) PutTx(ctx context.Context, tx *sql.Tx, record artifact.Record) error {
	return backend.PutTx(ctx, s.ptr(), tx, record)
}

// PutOn is PutTx on any handle inside a caller-owned transaction on this
// store's database, such as the one a CLL SQLite log's transaction hands out,
// so the record and a log entry commit together. The same rules apply: it
// never commits, and on any error the caller rolls the whole transaction back.
func (s *Store) PutOn(ctx context.Context, tx artifact.SQLHandle, record artifact.Record) error {
	return backend.PutOn(ctx, s.ptr(), tx, record)
}

// Get loads a coherent snapshot and verifies authenticity and original digests.
// Missing rows return artifact.ErrNotFound, never an invented retention status.
func (s *Store) Get(ctx context.Context, id string) (_ artifact.Record, err error) {
	return backend.Get(ctx, s.ptr(), id)
}

// GetTx reads within a caller transaction. lock is accepted for the shared
// artifact.TxStore signature and changes nothing here: SQLite serializes
// writers, so the read is already consistent with PutTx/Purge.
func (s *Store) GetTx(ctx context.Context, tx *sql.Tx, id string, lock bool) (artifact.Record, error) {
	return backend.GetTx(ctx, s.ptr(), tx, id, lock)
}

// Purge deletes business originals, retaining the exact Capsule/envelope,
// inventory and tombstones. It does not remove CLL entries. Erasure requires
// only namespace-scoped existence, not integrity or signer verification.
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
