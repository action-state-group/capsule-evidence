// SPDX-License-Identifier: Apache-2.0

package mysql_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
	mysqlstore "github.com/action-state-group/capsule-evidence/go/artifact/mysql"
	"github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitRefusesALostTable(t *testing.T) {
	server := openTestDB(t)
	// Its own database: the check renames tables the other tests use.
	name := fmt.Sprintf("capsule_layout_%d", time.Now().UnixNano())
	_, err := server.ExecContext(t.Context(), "CREATE DATABASE "+name)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := server.ExecContext(context.Background(), "DROP DATABASE "+name)
		assert.NoError(t, err)
	})
	config, err := mysql.ParseDSN(os.Getenv("CAPSULE_STORAGE_TEST_DSN"))
	require.NoError(t, err)
	config.DBName = name
	db, err := sql.Open("mysql", config.FormatDSN())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	store, err := mysqlstore.New(db, "n", nil, artifact.AnySigner())
	require.NoError(t, err)
	artifacttest.RunLayout(t, db, func(ctx context.Context) error { return store.Init(ctx) })
}
