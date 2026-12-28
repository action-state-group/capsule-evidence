// SPDX-License-Identifier: Apache-2.0

// Package postgres implements the artifact Store on PostgreSQL through
// database/sql. Open the *sql.DB with the pgx stdlib driver
// (github.com/jackc/pgx/v5/stdlib, driver name "pgx").
package postgres

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/index"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
)

//go:embed schema.sql
var schema string

// postgres.Store owns Init, InitIndex, and Reindex (for search_path/missingTables
// checks and advisory locking), so Schema is omitted here.
var backend = index.SQLBackend{
	// PostgreSQL DDL can be rolled back, so index tables once seen are not remembered.
	Dialect: index.Dialect{
		// The tables the statements use, wherever search_path resolves them.
		TablesExist: `SELECT COUNT(to_regclass(name::text))` +
			` FROM unnest(ARRAY['capsule_store_index_paths','capsule_store_index_records','capsule_store_index']) AS name`,
		LockShared: ` FOR SHARE`,
		LockUpdate: ` FOR UPDATE`,
		Rebind:     rebind,
		// PostgreSQL has no LastInsertId; RETURNING yields the new seq, and no row
		// back means the record was already indexed.
		InsertRecord: func(ctx context.Context, tx artifact.SQLHandle, namespace, id string, ts any) (int64, bool, error) {
			var seq int64
			err := tx.QueryRowContext(ctx, `INSERT INTO capsule_store_index_records (namespace,capsule_id,ts) VALUES($1,$2,$3)`+
				` ON CONFLICT (namespace,capsule_id) DO NOTHING RETURNING seq`, namespace, id, ts).Scan(&seq)
			if errors.Is(err, sql.ErrNoRows) {
				return 0, false, nil
			}
			return seq, err == nil, err
		},
	},
	Class: func() *sqlclass.Column {
		return &sqlclass.Column{
			// The table the statements use, wherever search_path resolves it.
			Exists: `SELECT COUNT(*) FROM pg_attribute WHERE attrelid=to_regclass('capsule_store_capsules')` +
				` AND attname='record_class' AND NOT attisdropped`,
			Add: `ALTER TABLE capsule_store_capsules ADD COLUMN IF NOT EXISTS record_class VARCHAR(32) COLLATE "C" NOT NULL DEFAULT 'capsule'`,
		}
	},
	// RepeatableRead keeps declared() and the index query on the same side of a
	// concurrent Reindex; writes run at ReadCommitted under lockIndex.
	ReadTxOpts:  &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
	WriteTxOpts: &sql.TxOptions{Isolation: sql.LevelReadCommitted},
	Retry:       retryConflict,
	BeforePut: func(ctx context.Context, tx artifact.SQLHandle, s *index.SQLStore) error {
		return lockIndex(ctx, tx, s, true)
	},
	// A failed statement aborts a PostgreSQL transaction, so a duplicate is
	// detected with ON CONFLICT DO NOTHING rather than by catching the error.
	InsertCapEnd: "\n\t\tON CONFLICT (namespace,capsule_id) DO NOTHING",
	DupLock:      ` FOR UPDATE`,
	GetTxLock:    ` FOR UPDATE`,
	PurgeLock:    ` FOR UPDATE`,
	PurgeSQL: "UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=now()\n" +
		"\t\tWHERE namespace=$1 AND capsule_id=$2 AND retention_state='present'",
}

// rebind rewrites "?" placeholders to $1, $2, ... None of this package's
// statements contains a literal question mark.
func rebind(query string) string {
	var out strings.Builder
	n := 0
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			n++
			out.WriteString("$" + strconv.Itoa(n))
			continue
		}
		out.WriteByte(query[i])
	}
	return out.String()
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

// The five tables, in schema order: the two record tables, then the three index
// tables. For those search_path resolves, wherever that is: how many are record
// tables, how many index tables, how many schemas hold them, and how many are in
// the schema that CREATE TABLE writes to.
const resolvedTables = `SELECT COUNT(*) FILTER (WHERE t.i<=2), COUNT(*) FILTER (WHERE t.i>2),
 COUNT(DISTINCT c.relnamespace), COUNT(*) FILTER (WHERE n.nspname=pg_catalog.current_schema())
 FROM pg_catalog.unnest(ARRAY['capsule_store_capsules','capsule_store_artifacts',
 'capsule_store_index_paths','capsule_store_index_records','capsule_store_index']) WITH ORDINALITY AS t(name,i)
 JOIN pg_catalog.pg_class c ON c.oid=pg_catalog.to_regclass(t.name::text)
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace`

// missingTables returns the schema statements Init has to run on tx's
// connection, or artifact.ErrInvalid for a layout it must not add to.
func missingTables(ctx context.Context, tx *sql.Tx) ([]string, error) {
	var records, indexes, schemas, current int
	if err := tx.QueryRowContext(ctx, resolvedTables).Scan(&records, &indexes, &schemas, &current); err != nil {
		return nil, err
	}
	statements := strings.Split(schema, ";")
	switch {
	case records == 0 && indexes == 0:
		return statements, nil
	case records == 2 && indexes == 3 && schemas == 1:
		return nil, nil
	case records == 2 && indexes == 0 && current == 2:
		return statements[2:], nil // after the two record tables
	}
	return nil, fmt.Errorf("%w: search_path resolves only some of the artifact tables, finds them in more than one schema, "+
		"or finds the record tables behind another schema; provision them explicitly", artifact.ErrInvalid)
}

// Init creates the v1 tables that do not exist yet. Run explicitly during
// provisioning, not within an application transaction. No existing table or
// application data is altered. Future schema upgrades require versioned
// migrations.
//
// A new table goes to the first schema of search_path, where it would hide one
// of the same name in a later schema. So Init creates all five tables when
// search_path resolves none, the three index tables when it resolves only the
// two record tables and both are in the first schema, and nothing when it
// resolves all five in one schema. Anything else is artifact.ErrInvalid:
// provision those tables explicitly.
func (s *Store) Init(ctx context.Context) error {
	err := sqlclass.InTx(ctx, s.core.DB, &sql.TxOptions{Isolation: sql.LevelReadCommitted}, func(tx *sql.Tx) error {
		// Held to commit, so that no other Init is halfway through creating.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_init',0))`); err != nil {
			return err
		}
		statements, err := missingTables(ctx, tx)
		if err != nil {
			return err
		}
		for _, statement := range statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("initialize artifact store: %w", err)
	}
	return nil
}

// declare runs an index declaration under the namespace's exclusive lock. The
// tables may have changed since Init committed, and the pool may give it another
// connection, so it runs only if all five still resolve in one schema.
func (s *Store) declare(ctx context.Context, run func(*sql.Tx) error) error {
	return retryConflict(ctx, func() error {
		return sqlclass.InTx(ctx, s.core.DB, &sql.TxOptions{Isolation: sql.LevelReadCommitted}, func(tx *sql.Tx) error {
			if err := lockIndex(ctx, tx, &s.core, false); err != nil {
				return err
			}
			missing, err := missingTables(ctx, tx)
			if err != nil {
				return err
			}
			if len(missing) > 0 {
				return fmt.Errorf("%w: the artifact tables changed during provisioning; provision them explicitly", artifact.ErrInvalid)
			}
			return run(tx)
		})
	})
}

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

// lockIndex orders writes against index declaration for this namespace with a
// transaction-scoped advisory lock: PutTx holds it shared from before its insert
// until the caller's commit, InitIndex and Reindex take it exclusively. A
// PostgreSQL locking read does not see, and does not wait for, a row another
// transaction has inserted but not committed, so the row locks the MySQL
// backend relies on cannot keep a record out of the index here. With this lock
// a declaration and an in-flight Put never overlap: whichever commits first, the
// other then reads the committed result in a fresh READ COMMITTED statement.
// The store opens its own Put, InitIndex, and Reindex transactions at
// READ COMMITTED explicitly, whatever the connection default. PutTx requires
// READ COMMITTED for the same reason: a REPEATABLE READ snapshot
// could predate a declaration that committed before the insert.
func lockIndex(ctx context.Context, tx artifact.SQLHandle, s *index.SQLStore, shared bool) error {
	if shared {
		var level string
		if err := tx.QueryRowContext(ctx, `SELECT current_setting('transaction_isolation')`).Scan(&level); err != nil {
			return err
		}
		if level != "read committed" {
			return fmt.Errorf("%w: PutTx requires a READ COMMITTED transaction, got %s", artifact.ErrInvalid, level)
		}
	}
	fn := "pg_advisory_xact_lock"
	if shared {
		fn += "_shared"
	}
	_, err := tx.ExecContext(ctx, `SELECT `+fn+`(hashtextextended('capsule_store_index:' || $1::text, 0))`, s.Namespace)
	return err
}

// InitIndex provisions the tables as Init does, then declares paths for the
// namespace and indexes its stored records. The same set again does nothing; a
// different set is artifact.ErrConflict.
func (s *Store) InitIndex(ctx context.Context, paths []string) error {
	if _, err := index.NormalizePaths(paths); err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return s.declare(ctx, func(tx *sql.Tx) error { return s.core.Lookup.Declare(ctx, tx, paths) })
}

// Reindex replaces the namespace's declared paths and rebuilds its index.
func (s *Store) Reindex(ctx context.Context, paths []string) error {
	if _, err := index.NormalizePaths(paths); err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return s.declare(ctx, func(tx *sql.Tx) error { return s.core.Lookup.Reindex(ctx, tx, paths) })
}

// Find returns one page of IDs matching q in admission order.
func (s *Store) Find(ctx context.Context, q artifact.Query) (page artifact.Page, err error) {
	return backend.Find(ctx, s.ptr(), q)
}
