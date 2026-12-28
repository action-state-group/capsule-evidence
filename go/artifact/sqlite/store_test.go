// SPDX-License-Identifier: Apache-2.0

package sqlite_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"database/sql"
	"fmt"
	"net/url"
	"path/filepath"
	"testing"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

// openTestDB opens a disposable file-backed SQLite database. Unlike the MySQL
// backend, SQLite needs no external server, so these tests always run. A single
// open connection and foreign_keys ON match the CLI's runtime configuration.
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "artifacts.db")
	uri := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=rwc"}).String()
	db, err := sql.Open("sqlite", uri)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{"PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000", "PRAGMA journal_mode=WAL"} {
		_, err := db.Exec(pragma)
		require.NoError(t, err)
	}
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	return db
}

func TestSQLiteLifecycle(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-lifecycle")
	namespace := "test-lifecycle"
	store, err := sqlitestore.New(db, namespace, []ed25519.PublicKey{pub})
	require.NoError(t, err)
	// Init and Put are both idempotent.
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))
	require.NoError(t, store.Put(t.Context(), record))

	got, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.Capsule, got.Capsule)
	assert.Equal(t, record.ProducerEnvelope, got.ProducerEnvelope)
	byName := map[string]artifact.Artifact{}
	for _, a := range got.Artifacts {
		byName[a.Name] = a
	}
	assert.Equal(t, record.Artifacts[0].Content, byName["payload"].Content)
	assert.Equal(t, record.Artifacts[1].Content, byName["agent_output"].Content)
}

func TestSQLiteConflictOnChangedBytes(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-conflict")
	store, err := sqlitestore.New(db, "test-conflict", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))

	conflict := record
	conflict.Artifacts = append([]artifact.Artifact(nil), record.Artifacts...)
	conflict.Artifacts[2].Content = []byte("changed unbound attachment")
	err = store.Put(t.Context(), conflict)
	assert.ErrorIs(t, err, artifact.ErrConflict)
}

func TestSQLiteGetNotFound(t *testing.T) {
	db := openTestDB(t)
	_, pub := testutil.Record(t, "sqlite-missing")
	store, err := sqlitestore.New(db, "test-missing", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	_, err = store.Get(t.Context(), fmt.Sprintf("%064x", 0))
	assert.ErrorIs(t, err, artifact.ErrNotFound)
}

func TestSQLitePurgeMarksOriginalsAndBlocksResurrection(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-purge")
	store, err := sqlitestore.New(db, "test-purge", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))
	// Purge is idempotent and preserves the commitment/tombstone.
	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))
	require.NoError(t, store.Purge(t.Context(), record.CapsuleID))

	// Get still succeeds; purged originals are reported unavailable, not erased
	// from the inventory.
	got, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	for _, a := range got.Artifacts {
		if a.Binding != "" {
			assert.Equal(t, artifact.Purged, a.State)
		}
	}
	// A retry after purge cannot resurrect originals.
	require.ErrorIs(t, store.Put(t.Context(), record), artifact.ErrPurged)
}

func TestSQLiteReadRejectsMalformedID(t *testing.T) {
	db := openTestDB(t)
	_, pub := testutil.Record(t, "sqlite-badid")
	store, err := sqlitestore.New(db, "test-badid", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	_, err = store.Get(t.Context(), "not-a-hex-id")
	assert.ErrorIs(t, err, artifact.ErrInvalid)
}

func TestSQLiteNewRejectsInvalidConfig(t *testing.T) {
	db := openTestDB(t)
	_, pub := testutil.Record(t, "sqlite-new")
	good := []ed25519.PublicKey{pub}
	cases := map[string]struct {
		db        *sql.DB
		namespace string
		trusted   []ed25519.PublicKey
	}{
		"nil db":          {nil, "ns", good},
		"empty namespace": {db, "", good},
		"bad namespace":   {db, "bad namespace!", good},
		"no trusted keys": {db, "ns", nil},
		"bad key size":    {db, "ns", []ed25519.PublicKey{{1, 2, 3}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := sqlitestore.New(tc.db, tc.namespace, tc.trusted)
			assert.ErrorIs(t, err, artifact.ErrInvalid)
		})
	}
}

func TestSQLiteNamespace(t *testing.T) {
	db := openTestDB(t)
	_, pub := testutil.Record(t, "sqlite-ns")
	store, err := sqlitestore.New(db, "test-namespace", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	assert.Equal(t, "test-namespace", store.Namespace())
}

func TestSQLitePutTxGetTxJoinCallerTransaction(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-tx")
	store, err := sqlitestore.New(db, "test-tx", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))

	// PutTx and GetTx must join a caller-owned transaction: a write and read in
	// the same tx observe each other, and the write persists only on commit.
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, store.PutTx(t.Context(), tx, record))
	got, err := store.GetTx(t.Context(), tx, record.CapsuleID, false)
	require.NoError(t, err)
	assert.Equal(t, record.Capsule, got.Capsule)
	require.NoError(t, tx.Commit())

	got, err = store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.Capsule, got.Capsule)
}

func TestSQLiteTxMethodsRejectNilTx(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-niltx")
	store, err := sqlitestore.New(db, "test-niltx", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	assert.ErrorIs(t, store.PutTx(t.Context(), nil, record), artifact.ErrInvalid)
	_, err = store.GetTx(t.Context(), nil, record.CapsuleID, true)
	assert.ErrorIs(t, err, artifact.ErrInvalid)
}

func TestSQLitePurgeRejectsMissingAndMalformed(t *testing.T) {
	db := openTestDB(t)
	_, pub := testutil.Record(t, "sqlite-purge-missing")
	store, err := sqlitestore.New(db, "test-purge-missing", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	assert.ErrorIs(t, store.Purge(t.Context(), fmt.Sprintf("%064x", 0)), artifact.ErrNotFound)
	assert.ErrorIs(t, store.Purge(t.Context(), "not-a-hex-id"), artifact.ErrInvalid)
}

// TestSQLiteReadRejectsNonBlobContent: SQLite's dynamic typing lets a direct
// writer store TEXT in content_bytes; a read fails closed instead of treating it
// as absent or reinterpreting it.
func TestSQLiteReadRejectsNonBlobContent(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-text-content")
	store, err := sqlitestore.New(db, "test-text", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))
	_, err = db.ExecContext(t.Context(), `UPDATE capsule_store_artifacts SET content_bytes='text' WHERE namespace='test-text' AND name='private_note'`)
	require.NoError(t, err)
	_, err = store.Get(t.Context(), record.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrCorrupt)
}

// TestSQLiteRejectsMalformedIDBeforeIO: a malformed ID is invalid even when the
// database is unusable, because the check runs before any transaction opens.
func TestSQLiteRejectsMalformedIDBeforeIO(t *testing.T) {
	db := openTestDB(t)
	store, err := sqlitestore.New(db, "test-closed", []ed25519.PublicKey{make([]byte, ed25519.PublicKeySize)})
	require.NoError(t, err)
	require.NoError(t, db.Close())
	_, err = store.Get(t.Context(), "not-an-id")
	require.ErrorIs(t, err, artifact.ErrInvalid)
	require.ErrorIs(t, store.Purge(t.Context(), "not-an-id"), artifact.ErrInvalid)
}

// A database provisioned before the index tables existed keeps accepting Put
// and gains the tables, and its records, on InitIndex.
func TestSQLiteIndexOnOlderSchema(t *testing.T) {
	db := openTestDB(t)
	for _, statement := range []string{
		`CREATE TABLE capsule_store_capsules (namespace TEXT NOT NULL, capsule_id TEXT NOT NULL, capsule_bytes BLOB NOT NULL,
		 producer_envelope BLOB NOT NULL, record_sha256 TEXT NOT NULL,
		 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), PRIMARY KEY (namespace, capsule_id))`,
		`CREATE TABLE capsule_store_artifacts (namespace TEXT NOT NULL, capsule_id TEXT NOT NULL, name TEXT NOT NULL,
		 digest_field TEXT NOT NULL, content_bytes BLOB NULL, content_sha256 TEXT NOT NULL, retention_state TEXT NOT NULL,
		 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), purged_at TEXT NULL,
		 PRIMARY KEY (namespace, capsule_id, name))`,
	} {
		_, err := db.Exec(statement)
		require.NoError(t, err)
	}
	record, pub := testutil.Record(t, "sqlite-older-schema")
	store, err := sqlitestore.New(db, "older", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), record))
	require.NoError(t, store.InitIndex(t.Context(), []string{"operator"}))
	page, err := store.Find(t.Context(), artifact.Query{Where: map[string]string{"operator": "test-operator"}})
	require.NoError(t, err)
	assert.Equal(t, []string{record.CapsuleID}, page.IDs)
}

// SQLite DDL can be rolled back, so seeing the index tables inside a
// transaction that rolls back must not poison the open store's cache.
func TestSQLiteRolledBackIndexTables(t *testing.T) {
	db := openTestDB(t)
	for _, statement := range []string{
		`CREATE TABLE capsule_store_capsules (
			namespace TEXT NOT NULL,
			capsule_id TEXT NOT NULL,
			capsule_bytes BLOB NOT NULL,
			producer_envelope BLOB NOT NULL,
			record_sha256 TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
			record_class TEXT NOT NULL DEFAULT 'capsule',
			PRIMARY KEY (namespace, capsule_id)
		)`,
		`CREATE TABLE capsule_store_artifacts (
			namespace TEXT NOT NULL,
			capsule_id TEXT NOT NULL,
			name TEXT NOT NULL,
			digest_field TEXT NOT NULL,
			content_bytes BLOB NULL,
			content_sha256 TEXT NOT NULL,
			retention_state TEXT NOT NULL CHECK (retention_state IN ('present','purged','never_retained')),
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
			purged_at TEXT NULL,
			PRIMARY KEY (namespace, capsule_id, name),
			FOREIGN KEY (namespace, capsule_id) REFERENCES capsule_store_capsules (namespace, capsule_id),
			CHECK (
				(retention_state = 'present' AND content_bytes IS NOT NULL AND length(content_sha256) = 64 AND purged_at IS NULL)
				OR (retention_state = 'purged' AND content_bytes IS NULL AND length(content_sha256) = 64 AND purged_at IS NOT NULL)
				OR (retention_state = 'never_retained' AND content_bytes IS NULL AND content_sha256 = '' AND purged_at IS NULL)
			)
		)`,
	} {
		_, err := db.Exec(statement)
		require.NoError(t, err)
	}
	rec1, pub1 := testutil.Record(t, "sqlite-rollback-index-1")
	rec2, pub2 := testutil.Record(t, "sqlite-rollback-index-2")
	store, err := sqlitestore.New(db, "rollback-index", []ed25519.PublicKey{pub1, pub2})
	require.NoError(t, err)

	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	for _, statement := range []string{
		`CREATE TABLE capsule_store_index_paths (namespace TEXT NOT NULL PRIMARY KEY, paths TEXT NOT NULL)`,
		`CREATE TABLE capsule_store_index_records (seq INTEGER PRIMARY KEY AUTOINCREMENT, namespace TEXT NOT NULL, capsule_id TEXT NOT NULL, ts INTEGER NULL, UNIQUE (namespace, capsule_id))`,
		`CREATE TABLE capsule_store_index (namespace TEXT NOT NULL, path TEXT NOT NULL, value_sha256 TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (namespace, path, value_sha256, seq))`,
	} {
		_, err := tx.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	require.NoError(t, store.PutTx(t.Context(), tx, rec1))
	require.NoError(t, tx.Rollback())

	require.NoError(t, store.Put(t.Context(), rec2))
	got, err := store.Get(t.Context(), rec2.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, rec2.Capsule, got.Capsule)
	assert.Equal(t, rec2.ProducerEnvelope, got.ProducerEnvelope)
	_, err = store.Find(t.Context(), artifact.Query{})
	assert.ErrorIs(t, err, artifact.ErrInvalid)
}

// Backfill leaves out a row whose Capsule bytes no longer decode, and a
// damaged declaration fails closed.
func TestSQLiteIndexDamagedRows(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-damaged")
	store, err := sqlitestore.New(db, "damaged", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))
	_, err = db.Exec(`UPDATE capsule_store_capsules SET capsule_bytes=X'7B' WHERE namespace='damaged'`)
	require.NoError(t, err)
	require.NoError(t, store.InitIndex(t.Context(), []string{"operator"}))
	page, err := store.Find(t.Context(), artifact.Query{})
	require.NoError(t, err)
	assert.Empty(t, page.IDs)

	_, err = db.Exec(`UPDATE capsule_store_index_paths SET paths='{' WHERE namespace='damaged'`)
	require.NoError(t, err)
	_, err = store.Find(t.Context(), artifact.Query{})
	assert.ErrorIs(t, err, artifact.ErrCorrupt)
	require.NoError(t, store.Reindex(t.Context(), []string{"developer"}), "reindex replaces a damaged declaration")
	_, err = store.Find(t.Context(), artifact.Query{Where: map[string]string{"developer": "x"}})
	require.NoError(t, err)
	assert.ErrorIs(t, store.InitIndex(t.Context(), []string{"a", "a"}), artifact.ErrInvalid)
	assert.ErrorIs(t, store.Reindex(t.Context(), []string{"a", "a"}), artifact.ErrInvalid)
}

func TestSQLitePutOnJoinsAnyHandleAndRollsBackWithIt(t *testing.T) {
	db := openTestDB(t)
	record, pub := testutil.Record(t, "sqlite-puton")
	store, err := sqlitestore.New(db, "test-puton", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))

	// A *sql.Conn inside BEGIN stands for the handle another library hands out.
	// The pool has one connection, so each transaction ends before the next read.
	within := func(end string) {
		conn, err := db.Conn(t.Context())
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.ExecContext(t.Context(), "BEGIN IMMEDIATE")
		require.NoError(t, err)
		require.NoError(t, store.PutOn(t.Context(), conn, record))
		_, err = conn.ExecContext(t.Context(), end)
		require.NoError(t, err)
	}
	within("ROLLBACK")
	_, err = store.Get(t.Context(), record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrNotFound, "a rolled-back handle leaves no record")

	within("COMMIT")
	got, err := store.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.Capsule, got.Capsule)

	assert.ErrorIs(t, store.PutOn(t.Context(), nil, record), artifact.ErrInvalid)
}

func TestSQLiteCorruptStoredProducerKey(t *testing.T) {
	db := openTestDB(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	signer, err := emit.NewMLDSA65SigningIdentity(key)
	require.NoError(t, err)
	record, _ := testutil.Record(t, "sqlite-corrupt-stored-key")
	envelope, err := emit.Sign(emit.BuiltPayload{CapsuleID: record.CapsuleID, JSON: record.Capsule}, signer)
	require.NoError(t, err)
	record.ProducerEnvelope = envelope
	pub := signer.PublicKey()
	record.Artifacts = append(record.Artifacts, artifact.Artifact{
		Name:    "producer_public_key",
		Content: pub,
		State:   artifact.Present,
	})

	store, err := sqlitestore.New(db, "test-corrupt-key", nil, artifact.AnySigner(), artifact.ResolveStoredKeys())
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), record))

	corrupted := append([]byte(nil), pub...)
	corrupted[0] ^= 0x01
	_, err = db.ExecContext(t.Context(),
		`UPDATE capsule_store_artifacts SET content_bytes=? WHERE namespace=? AND capsule_id=? AND name='producer_public_key'`,
		corrupted, "test-corrupt-key", record.CapsuleID)
	require.NoError(t, err)

	_, err = store.Get(t.Context(), record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrCorrupt)
	assert.NotErrorIs(t, err, artifact.ErrInvalid)
	assert.NotErrorIs(t, err, artifact.ErrUntrustedSigner)
}

func TestSQLitePutReturnsNonPKConstraintError(t *testing.T) {
	t.Run("trigger abort", func(t *testing.T) {
		db := openTestDB(t)
		fresh, pub1 := testutil.Record(t, "sqlite-trigger-fresh")
		existing, pub2 := testutil.Record(t, "sqlite-trigger-existing")
		store, err := sqlitestore.New(db, "trigger-ns", []ed25519.PublicKey{pub1, pub2})
		require.NoError(t, err)
		require.NoError(t, store.Init(t.Context()))
		require.NoError(t, store.Put(t.Context(), existing))

		_, err = db.ExecContext(t.Context(), fmt.Sprintf(
			`CREATE TRIGGER block_cap BEFORE INSERT ON capsule_store_capsules
			 WHEN NEW.capsule_id IN ('%s','%s')
			 BEGIN SELECT RAISE(ABORT, 'blocked-by-trigger'); END`, fresh.CapsuleID, existing.CapsuleID))
		require.NoError(t, err)

		err = store.Put(t.Context(), fresh)
		require.Error(t, err)
		assert.NotErrorIs(t, err, artifact.ErrNotFound)
		assert.ErrorContains(t, err, "blocked-by-trigger")

		err = store.Put(t.Context(), existing)
		require.Error(t, err)
		assert.ErrorContains(t, err, "blocked-by-trigger")

		// Drop the trigger and confirm real PK duplicates still work.
		_, err = db.ExecContext(t.Context(), `DROP TRIGGER block_cap`)
		require.NoError(t, err)
		require.NoError(t, store.Put(t.Context(), existing))
	})

	t.Run("check constraint", func(t *testing.T) {
		db := openTestDB(t)
		blocked, pub := testutil.Record(t, "sqlite-check-blocked")
		store, err := sqlitestore.New(db, "check-ns", []ed25519.PublicKey{pub})
		require.NoError(t, err)
		require.NoError(t, store.Init(t.Context()))

		_, err = db.ExecContext(t.Context(), `DROP TABLE capsule_store_artifacts; DROP TABLE capsule_store_capsules;`)
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), fmt.Sprintf(`
			CREATE TABLE capsule_store_capsules (
				namespace TEXT NOT NULL,
				capsule_id TEXT NOT NULL CHECK (capsule_id != '%s'),
				capsule_bytes BLOB NOT NULL,
				producer_envelope BLOB NOT NULL,
				record_sha256 TEXT NOT NULL,
				created_at TEXT NOT NULL DEFAULT (strftime('%%Y-%%m-%%dT%%H:%%M:%%fZ','now')),
				record_class TEXT NOT NULL DEFAULT 'capsule',
				PRIMARY KEY (namespace, capsule_id)
			)`, blocked.CapsuleID))
		require.NoError(t, err)
		require.NoError(t, store.Init(t.Context()))

		err = store.Put(t.Context(), blocked)
		require.Error(t, err)
		assert.NotErrorIs(t, err, artifact.ErrNotFound)
		assert.ErrorContains(t, err, "CHECK constraint failed")
	})
}
