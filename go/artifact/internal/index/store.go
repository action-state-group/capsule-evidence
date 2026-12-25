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
// InsertCapEnd/DupLock/GetTxLock/PurgeLock with leading space) must not
// contain '?' placeholders when Dialect.Rebind is set.
type SQLBackend struct {
	// Schema is the semicolon-separated DDL run by SQLStore.Init (unused when a
	// backend implements Init itself, as PostgreSQL does).
	Schema  string
	Dialect Dialect
	// Class constructs a fresh per-Store Column so cached schema checks stay
	// isolated to each Store instance.
	Class func() *sqlclass.Column
	// ReadTxOpts and WriteTxOpts configure Get/Find and Put/InitIndex/Reindex
	// transactions; Purge always runs with nil TxOptions and no Retry.
	ReadTxOpts  *sql.TxOptions
	WriteTxOpts *sql.TxOptions
	Retry       func(context.Context, func() error) error
	// BeforePut runs inside PutOn after Config.Prepare and before inserting.
	BeforePut  func(context.Context, artifact.SQLHandle, string) error
	CreatedCol string
	CreatedVal string
	// InsertCapEnd is appended to the capsule INSERT (e.g. ON CONFLICT DO NOTHING).
	// When IsDuplicate is nil, PutOn detects duplicates via RowsAffected() == 0.
	InsertCapEnd string
	IsDuplicate  func(error) bool
	DupLock      string
	GetTxLock    string
	// DynamicTypes enables SQLite dynamic-typing scans and type checks in read().
	DynamicTypes bool
	PurgeLock    string
	PurgeNow     string
}

// SQLStore implements the shared SQL artifact store operations.
type SQLStore struct {
	DB        *sql.DB
	Config    artifact.Config
	Namespace string
	Class     *sqlclass.Column
	Lookup    *SQL
	Backend   SQLBackend
}

// NewSQLStore constructs a SQLStore without connecting or migrating.
func NewSQLStore(db *sql.DB, namespace string, trusted []ed25519.PublicKey, backend SQLBackend, opts ...artifact.Option) (*SQLStore, error) {
	if db == nil {
		return nil, artifact.ErrInvalid
	}
	config, err := artifact.NewConfig(namespace, trusted, opts...)
	if err != nil {
		return nil, err
	}
	class := backend.Class()
	return &SQLStore{
		DB: db, Config: config, Namespace: namespace, Class: class,
		Lookup:  &SQL{Namespace: namespace, Dialect: backend.Dialect, Class: class},
		Backend: backend,
	}, nil
}

func (s *SQLStore) rebind(query string) string {
	if s.Backend.Dialect.Rebind != nil {
		return s.Backend.Dialect.Rebind(query)
	}
	return query
}

func (s *SQLStore) retry(ctx context.Context, fn func() error) error {
	if s.Backend.Retry != nil {
		return s.Backend.Retry(ctx, fn)
	}
	return fn()
}

// Migrate adds the record_class column if absent.
func (s *SQLStore) Migrate(ctx context.Context) error {
	return s.Class.Migrate(ctx, s.DB)
}

// Init executes each semicolon-separated DDL statement in Backend.Schema.
func (s *SQLStore) Init(ctx context.Context) error {
	for _, statement := range strings.Split(s.Backend.Schema, ";") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := s.DB.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize artifact store: %w", err)
		}
	}
	return nil
}

// Put persists an immutable record atomically, retrying transient conflicts.
func (s *SQLStore) Put(ctx context.Context, record artifact.Record) error {
	return s.retry(ctx, func() error {
		return sqlclass.InTx(ctx, s.DB, s.Backend.WriteTxOpts, func(tx *sql.Tx) error { return s.PutTx(ctx, tx, record) })
	})
}

// PutTx joins a caller-owned *sql.Tx.
func (s *SQLStore) PutTx(ctx context.Context, tx *sql.Tx, record artifact.Record) error {
	if tx == nil {
		return artifact.ErrInvalid
	}
	return s.PutOn(ctx, tx, record)
}

// PutOn persists a record on any handle inside a caller-owned transaction.
func (s *SQLStore) PutOn(ctx context.Context, tx artifact.SQLHandle, record artifact.Record) error {
	if tx == nil {
		return artifact.ErrInvalid
	}
	record, err := s.Config.Prepare(record)
	if err != nil {
		return err
	}
	if s.Backend.BeforePut != nil {
		if err := s.Backend.BeforePut(ctx, tx, s.Namespace); err != nil {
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
	b := s.Backend
	capSQL := s.rebind(`INSERT INTO capsule_store_capsules
		(namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256` + column + b.CreatedCol + `) VALUES(?,?,?,?,?` + value + b.CreatedVal + `)` + b.InsertCapEnd)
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
		old, oldHash, readErr := s.Read(ctx, tx, record.CapsuleID, b.DupLock)
		if readErr != nil {
			return readErr
		}
		return sqlclass.CheckDuplicate(old, oldHash, hash)
	}
	artSQL := s.rebind(`INSERT INTO capsule_store_artifacts
		(namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state` + b.CreatedCol + `) VALUES(?,?,?,?,?,?,?` + b.CreatedVal + `)`)
	for _, a := range record.Artifacts {
		if _, err := tx.ExecContext(ctx, artSQL,
			s.Namespace, record.CapsuleID, a.Name, string(a.Binding), a.Content, a.ContentSHA256, string(a.State)); err != nil {
			return err
		}
	}
	return s.Lookup.Admit(ctx, tx, record.CapsuleID, record.Capsule, record.Class)
}

// Get loads and verifies one record inside a snapshot transaction.
func (s *SQLStore) Get(ctx context.Context, id string) (artifact.Record, error) {
	if !IsHexID(id) {
		return artifact.Record{}, artifact.ErrInvalid
	}
	var record artifact.Record
	err := sqlclass.InTx(ctx, s.DB, s.Backend.ReadTxOpts, func(tx *sql.Tx) error {
		var readErr error
		record, _, readErr = s.Read(ctx, tx, id, "")
		return readErr
	})
	if err != nil {
		return artifact.Record{}, err
	}
	return record, nil
}

// GetTx reads one record inside a caller-owned transaction.
func (s *SQLStore) GetTx(ctx context.Context, tx *sql.Tx, id string, lock bool) (artifact.Record, error) {
	if tx == nil {
		return artifact.Record{}, artifact.ErrInvalid
	}
	clause := ""
	if lock {
		clause = s.Backend.GetTxLock
	}
	record, _, err := s.Read(ctx, tx, id, clause)
	return record, err
}

// Read loads and verifies one record and its storage checksum on tx.
func (s *SQLStore) Read(ctx context.Context, tx artifact.SQLHandle, id, lock string) (_ artifact.Record, _ string, err error) {
	if !IsHexID(id) {
		return artifact.Record{}, "", artifact.ErrInvalid
	}
	record := artifact.Record{CapsuleID: id}
	var expected string
	column, err := s.Class.Select(ctx, tx)
	if err != nil {
		return artifact.Record{}, "", err
	}
	capQ := s.rebind(`SELECT capsule_bytes,producer_envelope,record_sha256,`+column+` FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?`) + lock
	if s.Backend.DynamicTypes {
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
	artQ := s.rebind(`SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? ORDER BY name`) + lock
	rows, err := tx.QueryContext(ctx, artQ, s.Namespace, id)
	if err != nil {
		return artifact.Record{}, "", err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var a artifact.Artifact
		if s.Backend.DynamicTypes {
			var content any
			if err := rows.Scan(&a.Name, &a.Binding, &content, &a.ContentSHA256, &a.State); err != nil {
				return artifact.Record{}, "", err
			}
			// The driver reports a zero-length BLOB as a nil []byte; only SQL NULL
			// means absent content. A zero-length original is present.
			if b, ok := content.([]byte); ok {
				a.Content = append([]byte{}, b...)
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
func (s *SQLStore) Purge(ctx context.Context, id string) error {
	if !IsHexID(id) {
		return artifact.ErrInvalid
	}
	b := s.Backend
	return sqlclass.InTx(ctx, s.DB, nil, func(tx *sql.Tx) error {
		var exists string
		err := tx.QueryRowContext(ctx, s.rebind(`SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?`)+b.PurgeLock, s.Namespace, id).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return artifact.ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.rebind(`UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=`+b.PurgeNow+` WHERE namespace=? AND capsule_id=? AND retention_state='present'`), s.Namespace, id)
		return err
	})
}

// InitIndex provisions tables and declares index paths for the namespace.
func (s *SQLStore) InitIndex(ctx context.Context, paths []string) error {
	if _, err := NormalizePaths(paths); err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return s.retry(ctx, func() error {
		return sqlclass.InTx(ctx, s.DB, s.Backend.WriteTxOpts, func(tx *sql.Tx) error { return s.Lookup.Declare(ctx, tx, paths) })
	})
}

// Reindex replaces declared paths and rebuilds the namespace's index.
func (s *SQLStore) Reindex(ctx context.Context, paths []string) error {
	if _, err := NormalizePaths(paths); err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return s.retry(ctx, func() error {
		return sqlclass.InTx(ctx, s.DB, s.Backend.WriteTxOpts, func(tx *sql.Tx) error { return s.Lookup.Reindex(ctx, tx, paths) })
	})
}

// Find returns one page of matching IDs in admission order.
func (s *SQLStore) Find(ctx context.Context, q artifact.Query) (artifact.Page, error) {
	var page artifact.Page
	err := sqlclass.InTx(ctx, s.DB, s.Backend.ReadTxOpts, func(tx *sql.Tx) error {
		var findErr error
		page, findErr = s.Lookup.Find(ctx, tx, q)
		return findErr
	})
	if err != nil {
		return artifact.Page{}, err
	}
	return page, nil
}
