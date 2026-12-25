// SPDX-License-Identifier: Apache-2.0

package index

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

type countingHandle struct {
	*sql.DB
	tablesExistQuery string
	tablesExistCalls int
}

func (h *countingHandle) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if query == h.tablesExistQuery {
		h.tablesExistCalls++
	}
	return h.DB.QueryRowContext(ctx, query, args...)
}

func TestSQLDeclaredCache(t *testing.T) {
	const tablesExist = `SELECT COUNT(*) FROM probe`
	for _, tc := range []struct {
		name  string
		cache bool
	}{
		{name: "uncached", cache: false},
		{name: "cached", cache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := sql.Open("sqlite", ":memory:")
			require.NoError(t, err)
			db.SetMaxOpenConns(1)
			t.Cleanup(func() { assert.NoError(t, db.Close()) })

			for _, stmt := range []string{
				`CREATE TABLE probe (x INTEGER NOT NULL)`,
				`INSERT INTO probe VALUES (1), (2)`,
				`CREATE TABLE capsule_store_index_paths (namespace TEXT NOT NULL PRIMARY KEY, paths TEXT NOT NULL)`,
			} {
				_, err := db.ExecContext(t.Context(), stmt)
				require.NoError(t, err)
			}

			h := &countingHandle{DB: db, tablesExistQuery: tablesExist}
			s := &SQL{
				Dialect:   Dialect{TablesExist: tablesExist, Cache: tc.cache},
				Namespace: "ns",
			}

			// Fewer than 3 tables: neither mode caches yet.
			_, ok, err := s.declared(t.Context(), h, "")
			require.NoError(t, err)
			assert.False(t, ok)
			assert.Equal(t, 1, h.tablesExistCalls)

			// 3 tables present: declared checks the declaration table and caches only when Cache is true.
			_, err = db.ExecContext(t.Context(), `INSERT INTO probe VALUES (3)`)
			require.NoError(t, err)
			_, ok, err = s.declared(t.Context(), h, "")
			require.NoError(t, err)
			assert.False(t, ok)
			assert.Equal(t, 2, h.tablesExistCalls)

			if tc.cache {
				_, err = db.ExecContext(t.Context(), `DROP TABLE probe`)
				require.NoError(t, err)
				_, ok, err = s.declared(t.Context(), h, "")
				require.NoError(t, err)
				assert.False(t, ok)
				assert.Equal(t, 2, h.tablesExistCalls)
				return
			}

			// Simulate rolled-back index tables: uncached mode re-checks TablesExist and returns false cleanly.
			_, err = db.ExecContext(t.Context(), `DELETE FROM probe WHERE x = 3`)
			require.NoError(t, err)
			_, err = db.ExecContext(t.Context(), `DROP TABLE capsule_store_index_paths`)
			require.NoError(t, err)
			_, ok, err = s.declared(t.Context(), h, "")
			require.NoError(t, err)
			assert.False(t, ok)
			assert.Equal(t, 3, h.tablesExistCalls)
		})
	}
}
