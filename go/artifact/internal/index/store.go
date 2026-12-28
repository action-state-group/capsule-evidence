// SPDX-License-Identifier: Apache-2.0

package index

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
)

// SQLBackend parameterizes the SQL syntax and locking details that differ
// between the SQLite, MySQL, and PostgreSQL artifact stores.
// Spliced SQL fragments (CreatedCol/CreatedVal with leading comma;
// InsertCapEnd/DupLock/GetTxLock/PurgeLock with leading whitespace) must not
// contain '?' placeholders when Dialect.Rebind is set.
type SQLBackend struct {
	// Schema is the semicolon-separated DDL run by SQLBackend.Init (unused when
	// a backend implements Init itself, as PostgreSQL does).
	Schema string
	// Tables lists, one name a row, the artifact tables the database holds.
	// Begin and End hold other Inits off the layout between the look and the
	// DDL, on one connection; Init runs Begin, then End or Abort.
	Tables            string
	Begin, End, Abort string
	Dialect           Dialect
	// Class constructs a fresh per-Store Column so cached schema checks stay
	// isolated to each Store instance.
	Class func() *sqlclass.Column
	// ReadTxOpts and WriteTxOpts configure Get/Find and Put/Purge/InitIndex/Reindex
	// transactions; Retry wraps Put, Purge, InitIndex, and Reindex.
	ReadTxOpts  *sql.TxOptions
	WriteTxOpts *sql.TxOptions
	Retry       func(context.Context, func() error) error
	// BeforePut runs inside PutOn after Config.Prepare and before inserting.
	BeforePut  func(context.Context, artifact.SQLHandle, *SQLStore) error
	CreatedCol string
	CreatedVal string
	// InsertCapEnd is appended to the capsule INSERT (e.g. ON CONFLICT DO NOTHING).
	// When IsDuplicate is nil, PutOn detects duplicates via RowsAffected() == 0.
	InsertCapEnd string
	IsDuplicate  func(error) bool
	DupLock      string
	GetTxLock    string
	// DynamicTypes enables SQLite dynamic-typing scans and type checks in Read()
	// and backfill().
	DynamicTypes bool
	PurgeLock    string
	PurgeSQL     string
}

// SQLStore holds the per-instance state of a SQL artifact store.
// Embedding or storing it by value inside each backend's Store keeps Store
// non-comparable (via Config) and keeps field reads live across *Store writes.
type SQLStore struct {
	DB        *sql.DB
	Config    artifact.Config
	Namespace string
	Class     *sqlclass.Column
	Lookup    *SQL
}

// New constructs a SQLStore without connecting or migrating.
func (b *SQLBackend) New(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (SQLStore, error) {
	if db == nil {
		return SQLStore{}, artifact.ErrInvalid
	}
	config, err := artifact.NewConfig(namespace, trusted, opts...)
	if err != nil {
		return SQLStore{}, err
	}
	class := b.Class()
	return SQLStore{
		DB: db, Config: config, Namespace: namespace, Class: class,
		Lookup: &SQL{Namespace: namespace, Dialect: b.Dialect, Class: class, DynamicTypes: b.DynamicTypes},
	}, nil
}

func (b *SQLBackend) rebind(query string) string {
	if b.Dialect.Rebind != nil {
		return b.Dialect.Rebind(query)
	}
	return query
}

func (b *SQLBackend) retry(ctx context.Context, fn func() error) error {
	if b.Retry != nil {
		return b.Retry(ctx, fn)
	}
	return fn()
}

// Migrate adds the record_class column if absent.
func (s *SQLStore) Migrate(ctx context.Context) error {
	return s.Class.Migrate(ctx, s.DB)
}

// Init executes each semicolon-separated DDL statement in Schema.
func (b *SQLBackend) Init(ctx context.Context, s *SQLStore) (err error) {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("initialize artifact store: %w", err)
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	// Begin answers 0 where a lock was not had in time (MySQL GET_LOCK).
	var had sql.NullInt64
	rows, err := conn.QueryContext(ctx, b.Begin)
	if err != nil {
		return fmt.Errorf("initialize artifact store: %w", err)
	}
	for rows.Next() {
		if err = rows.Scan(&had); err != nil {
			break
		}
		if had.Int64 != 1 {
			err = errors.New("another Init holds the store's layout")
		}
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("initialize artifact store: %w", err)
	}
	defer func() {
		end := b.End
		if err != nil {
			end = b.Abort
		}
		// The connection goes back to the pool: release it even if ctx is done.
		_, endErr := conn.ExecContext(context.WithoutCancel(ctx), end)
		if endErr != nil && end != b.Abort {
			// A failed COMMIT (SQLITE_BUSY) leaves the transaction open.
			_, abortErr := conn.ExecContext(context.WithoutCancel(ctx), b.Abort)
			endErr = errors.Join(endErr, abortErr)
		}
		err = errors.Join(err, endErr)
	}()
	if err := checkLayout(ctx, conn, b.Tables); err != nil {
		return err
	}
	for _, statement := range strings.Split(b.Schema, ";") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize artifact store: %w", err)
		}
	}
	return nil
}

// checkLayout accepts the layouts Init may add to: no artifact table, all of
// them, or the two record tables alone, which is the layout from before the
// index tables. Any other is a store that lost a table: making it again, empty,
// would hide what was in it.
func checkLayout(ctx context.Context, conn *sql.Conn, query string) (err error) {
	rows, err := conn.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("initialize artifact store: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		have[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var missing []string
	for _, name := range Tables {
		if !have[name] {
			missing = append(missing, name)
		}
	}
	records := have[Tables[0]] && have[Tables[1]]
	if len(have) == 0 || len(missing) == 0 || records && len(have) == 2 {
		return nil
	}
	return fmt.Errorf("%w: the store has some artifact tables and is missing %s; restore it, or provision the tables explicitly",
		artifact.ErrInvalid, strings.Join(missing, ", "))
}

// Tables are the artifact store's tables: the two record tables, then the three
// index tables.
var Tables = []string{"capsule_store_capsules", "capsule_store_artifacts",
	"capsule_store_index_paths", "capsule_store_index_records", "capsule_store_index"}

// Put persists an immutable record atomically, retrying transient conflicts.
func (b *SQLBackend) Put(ctx context.Context, s *SQLStore, record artifact.Record) error {
	return b.retry(ctx, func() error {
		return sqlclass.InTx(ctx, s.DB, b.WriteTxOpts, func(tx *sql.Tx) error { return b.PutTx(ctx, s, tx, record) })
	})
}

// PutTx joins a caller-owned *sql.Tx.
func (b *SQLBackend) PutTx(ctx context.Context, s *SQLStore, tx *sql.Tx, record artifact.Record) error {
	if tx == nil {
		return artifact.ErrInvalid
	}
	return b.PutOn(ctx, s, tx, record)
}

// PutOn persists a record on any handle inside a caller-owned transaction.
func (b *SQLBackend) PutOn(ctx context.Context, s *SQLStore, tx artifact.SQLHandle, record artifact.Record) error {
	if tx == nil {
		return artifact.ErrInvalid
	}
	record, err := s.Config.Prepare(record)
	if err != nil {
		return err
	}
	if b.BeforePut != nil {
		if err := b.BeforePut(ctx, tx, s); err != nil {
			return err
		}
	}
	hash, err := record.StorageChecksum()
	if err != nil {
		return err
	}
	column, value, args, err := s.Class.Insert(ctx, tx, record.Class)
	if err != nil {
		return err
	}
	capSQL := b.rebind("INSERT INTO capsule_store_capsules\n\t\t(namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256" +
		column + b.CreatedCol + ") VALUES(?,?,?,?,?" + value + b.CreatedVal + ")" + b.InsertCapEnd)
	res, err := tx.ExecContext(ctx, capSQL, append([]any{s.Namespace, record.CapsuleID, record.Capsule, record.ProducerEnvelope, hash}, args...)...)
	dup := false
	if b.IsDuplicate != nil {
		if err != nil {
			if !b.IsDuplicate(err) {
				return err
			}
			dup = true
		}
	} else {
		if err != nil {
			return err
		}
		inserted, err := res.RowsAffected()
		if err != nil {
			return err
		}
		dup = inserted == 0
	}
	if dup {
		old, oldHash, readErr := b.Read(ctx, s, tx, record.CapsuleID, b.DupLock)
		if readErr != nil {
			return readErr
		}
		return sqlclass.CheckDuplicate(old, oldHash, hash)
	}
	artSQL := b.rebind("INSERT INTO capsule_store_artifacts\n\t\t\t(namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state" +
		b.CreatedCol + ") VALUES(?,?,?,?,?,?,?" + b.CreatedVal + ")")
	for _, a := range record.Artifacts {
		if _, err := tx.ExecContext(ctx, artSQL,
			s.Namespace, record.CapsuleID, a.Name, string(a.Binding), a.Content, a.ContentSHA256, string(a.State)); err != nil {
			return err
		}
	}
	return s.Lookup.Admit(ctx, tx, record.CapsuleID, record.Capsule, record.Class)
}

// Get loads and verifies one record inside a snapshot transaction.
func (b *SQLBackend) Get(ctx context.Context, s *SQLStore, id string) (artifact.Record, error) {
	if !IsHexID(id) {
		return artifact.Record{}, artifact.ErrInvalid
	}
	var record artifact.Record
	err := sqlclass.InTx(ctx, s.DB, b.ReadTxOpts, func(tx *sql.Tx) error {
		var readErr error
		record, _, readErr = b.Read(ctx, s, tx, id, "")
		return readErr
	})
	if err != nil {
		return artifact.Record{}, err
	}
	return record, nil
}

// GetTx reads one record inside a caller-owned transaction.
func (b *SQLBackend) GetTx(ctx context.Context, s *SQLStore, tx *sql.Tx, id string, lock bool) (artifact.Record, error) {
	if tx == nil {
		return artifact.Record{}, artifact.ErrInvalid
	}
	clause := ""
	if lock {
		clause = b.GetTxLock
	}
	record, _, err := b.Read(ctx, s, tx, id, clause)
	return record, err
}

// Read loads and verifies one record and its storage checksum on tx.
func (b *SQLBackend) Read(ctx context.Context, s *SQLStore, tx artifact.SQLHandle, id, lock string) (_ artifact.Record, _ string, err error) {
	if !IsHexID(id) {
		return artifact.Record{}, "", artifact.ErrInvalid
	}
	record := artifact.Record{CapsuleID: id}
	var expected string
	column, err := s.Class.Select(ctx, tx)
	if err != nil {
		return artifact.Record{}, "", err
	}
	capQ := b.rebind(`SELECT capsule_bytes,producer_envelope,record_sha256,`+column+` FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?`) + lock
	if b.DynamicTypes {
		var class any
		err = tx.QueryRowContext(ctx, capQ, s.Namespace, id).Scan(&record.Capsule, &record.ProducerEnvelope, &expected, &class)
		if errors.Is(err, sql.ErrNoRows) {
			return artifact.Record{}, "", artifact.ErrNotFound
		}
		if err != nil {
			return artifact.Record{}, "", err
		}
		// Scanning into a string would accept a BLOB holding a class name.
		name, ok := class.(string)
		if !ok {
			return artifact.Record{}, "", fmt.Errorf("%w: record_class is not text", artifact.ErrCorrupt)
		}
		record.Class = artifact.StoredClass(name)
	} else {
		var class string
		err = tx.QueryRowContext(ctx, capQ, s.Namespace, id).Scan(&record.Capsule, &record.ProducerEnvelope, &expected, &class)
		if errors.Is(err, sql.ErrNoRows) {
			return artifact.Record{}, "", artifact.ErrNotFound
		}
		if err != nil {
			return artifact.Record{}, "", err
		}
		record.Class = artifact.StoredClass(class)
	}
	artQ := b.rebind(`SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? ORDER BY name`) + lock
	rows, err := tx.QueryContext(ctx, artQ, s.Namespace, id)
	if err != nil {
		return artifact.Record{}, "", err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var a artifact.Artifact
		if b.DynamicTypes {
			var content any
			if err := rows.Scan(&a.Name, &a.Binding, &content, &a.ContentSHA256, &a.State); err != nil {
				return artifact.Record{}, "", err
			}
			// The driver reports a zero-length BLOB as a nil []byte; only SQL NULL
			// means absent content. A zero-length original is present.
			if raw, ok := content.([]byte); ok {
				a.Content = append([]byte{}, raw...)
			} else if content != nil {
				return artifact.Record{}, "", fmt.Errorf("%w: content_bytes is not a BLOB", artifact.ErrCorrupt)
			}
		} else if err := rows.Scan(&a.Name, &a.Binding, &a.Content, &a.ContentSHA256, &a.State); err != nil {
			return artifact.Record{}, "", err
		}
		record.Artifacts = append(record.Artifacts, a)
	}
	if err = rows.Err(); err != nil {
		return artifact.Record{}, "", err
	}
	actual, err := record.StorageChecksum()
	if err != nil {
		return artifact.Record{}, "", err
	}
	if expected != actual {
		return artifact.Record{}, "", artifact.ErrCorrupt
	}
	if err = s.Config.Verify(record); err != nil {
		return artifact.Record{}, "", err
	}
	return record, actual, nil
}

// Purge deletes business originals while keeping Capsule/envelope and tombstones.
func (b *SQLBackend) Purge(ctx context.Context, s *SQLStore, id string) error {
	if !IsHexID(id) {
		return artifact.ErrInvalid
	}
	return b.retry(ctx, func() error {
		return sqlclass.InTx(ctx, s.DB, b.WriteTxOpts, func(tx *sql.Tx) error {
			var exists string
			err := tx.QueryRowContext(ctx, b.rebind(`SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?`)+b.PurgeLock, s.Namespace, id).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				return artifact.ErrNotFound
			}
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, b.PurgeSQL, s.Namespace, id)
			return err
		})
	})
}

// retryIndex retries backend transient conflicts (deadlocks, serialization
// failures) as well as duplicate-key races on capsule_store_index_paths when a
// backend runs without gap locks (such as MySQL under READ COMMITTED).
func (b *SQLBackend) retryIndex(ctx context.Context, fn func() error) error {
	if b.IsDuplicate == nil {
		return b.retry(ctx, fn)
	}
	return b.retry(ctx, func() error {
		return sqlclass.Retry(ctx, b.IsDuplicate, fn)
	})
}

// InitIndex provisions tables and declares index paths for the namespace.
func (b *SQLBackend) InitIndex(ctx context.Context, s *SQLStore, paths []string) error {
	if _, err := NormalizePaths(paths); err != nil {
		return err
	}
	if err := b.Init(ctx, s); err != nil {
		return err
	}
	return b.retryIndex(ctx, func() error {
		return sqlclass.InTx(ctx, s.DB, b.WriteTxOpts, func(tx *sql.Tx) error { return s.Lookup.Declare(ctx, tx, paths) })
	})
}

// Reindex replaces declared paths and rebuilds the namespace's index.
func (b *SQLBackend) Reindex(ctx context.Context, s *SQLStore, paths []string) error {
	if _, err := NormalizePaths(paths); err != nil {
		return err
	}
	if err := b.Init(ctx, s); err != nil {
		return err
	}
	return b.retryIndex(ctx, func() error {
		return sqlclass.InTx(ctx, s.DB, b.WriteTxOpts, func(tx *sql.Tx) error { return s.Lookup.Reindex(ctx, tx, paths) })
	})
}

// Find returns one page of matching IDs in admission order.
func (b *SQLBackend) Find(ctx context.Context, s *SQLStore, q artifact.Query) (artifact.Page, error) {
	var page artifact.Page
	err := sqlclass.InTx(ctx, s.DB, b.ReadTxOpts, func(tx *sql.Tx) error {
		var findErr error
		page, findErr = s.Lookup.Find(ctx, tx, q)
		return findErr
	})
	if err != nil {
		return artifact.Page{}, err
	}
	return page, nil
}
