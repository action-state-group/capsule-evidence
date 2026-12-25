// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

func TestSQLitePanicRollsBackTransaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic-rollback.db")
	uri := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=rwc"}).String()
	db, err := sql.Open("sqlite", uri)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{"PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000", "PRAGMA journal_mode=WAL"} {
		_, err := db.Exec(pragma)
		require.NoError(t, err)
	}
	t.Cleanup(func() { assert.NoError(t, db.Close()) })

	record, pub := testutil.Record(t, "sqlite-panic-rollback")
	store, err := New(db, "test-panic-rollback", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))

	// Force a panic inside the transaction opened by Find.
	store.lookup.Rebind = func(string) string { panic("simulated tx panic") }
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = store.Find(t.Context(), artifact.Query{})
	}()
	require.Equal(t, "simulated tx panic", recovered)
	store.lookup.Rebind = nil

	// If the panicked transaction was not rolled back, it still pins the sole
	// pool connection and Put blocks until the context deadline expires.
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	require.NoError(t, store.Put(ctx, record))
}
