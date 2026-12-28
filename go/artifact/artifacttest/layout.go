// SPDX-License-Identifier: Apache-2.0

package artifacttest

import (
	"context"
	"database/sql"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var layoutTables = []string{"capsule_store_capsules", "capsule_store_artifacts",
	"capsule_store_index_paths", "capsule_store_index_records", "capsule_store_index"}

// RunLayout checks what Init does with a store that lacks tables, on db, an
// empty database init creates the store on: a store that lost a table is
// refused and left as it was, and the older layout without the index tables is
// upgraded with its rows untouched (capsule-evidence#1415).
func RunLayout(t *testing.T, db *sql.DB, init func(context.Context) error) {
	t.Helper()
	ctx := context.Background()
	exec := func(statement string) {
		t.Helper()
		_, err := db.ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	require.NoError(t, init(ctx))
	require.NoError(t, init(ctx), "a complete store")
	exec(`INSERT INTO capsule_store_capsules (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256) VALUES ('n','i','c','e','s')`)
	row := func() (got [4]string) {
		t.Helper()
		require.NoError(t, db.QueryRowContext(ctx, `SELECT capsule_id,capsule_bytes,record_sha256,created_at FROM capsule_store_capsules`).Scan(&got[0], &got[1], &got[2], &got[3]))
		return got
	}
	before := row()
	for _, table := range layoutTables {
		exec("ALTER TABLE " + table + " RENAME TO lost_" + table)
		err := init(ctx)
		assert.ErrorIs(t, err, artifact.ErrInvalid, table)
		assert.ErrorContains(t, err, table)
		_, err = db.ExecContext(ctx, "SELECT 1 FROM "+table)
		assert.Error(t, err, "Init made the lost table %s again", table)
		exec("CREATE VIEW " + table + " AS SELECT 1 AS x")
		assert.ErrorIs(t, init(ctx), artifact.ErrInvalid, "a view in place of %s", table)
		exec("DROP VIEW " + table)
		exec("ALTER TABLE lost_" + table + " RENAME TO " + table)
	}
	for _, table := range layoutTables[2:] {
		exec("DROP TABLE " + table)
	}
	require.NoError(t, init(ctx), "the layout without the index tables")
	for _, table := range layoutTables {
		_, err := db.ExecContext(ctx, "SELECT 1 FROM "+table)
		assert.NoError(t, err, table)
	}
	assert.Equal(t, before, row())
}
