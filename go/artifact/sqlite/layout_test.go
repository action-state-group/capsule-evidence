// SPDX-License-Identifier: Apache-2.0

package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

func TestInitRefusesALostTable(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "layout.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	db.SetMaxOpenConns(1)
	store, err := sqlitestore.New(db, "n", nil, artifact.AnySigner())
	require.NoError(t, err)
	artifacttest.RunLayout(t, db, func(ctx context.Context) error { return store.Init(ctx) })
}

// SQLite table names ignore case: a table spelled another way is one Init finds.
func TestInitSeesATableInAnyCase(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "case.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	_, err = db.Exec("CREATE TABLE CAPSULE_STORE_CAPSULES (x)")
	require.NoError(t, err)
	store, err := sqlitestore.New(db, "n", nil, artifact.AnySigner())
	require.NoError(t, err)
	assert.ErrorIs(t, store.Init(t.Context()), artifact.ErrInvalid)
}

// A COMMIT that a reader holds off is rolled back, so the pooled connection is
// left outside a transaction and a later Init works.
func TestInitRollsBackAFailedCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "busy.db")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	db.SetMaxOpenConns(1)
	_, err = db.Exec("CREATE TABLE other (x)")
	require.NoError(t, err)
	reader, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, reader.Close()) })
	tx, err := reader.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	var count int
	require.NoError(t, tx.QueryRow("SELECT COUNT(*) FROM other").Scan(&count))
	store, err := sqlitestore.New(db, "n", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.Error(t, store.Init(t.Context()))
	require.NoError(t, tx.Rollback())
	require.NoError(t, store.Init(t.Context()))
}
