// SPDX-License-Identifier: Apache-2.0

package artifacttest_test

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
