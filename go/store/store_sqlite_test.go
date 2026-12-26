// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"modernc.org/sqlite"
)

// Keep SQLite's queries and transactions, injecting errors only at the
// driver boundary where cancellation would otherwise race database/sql.
type faultConnector struct{ wrap func(driver.Conn) driver.Conn }

func (f faultConnector) Driver() driver.Driver { return &sqlite.Driver{} }

func (f faultConnector) Connect(context.Context) (driver.Conn, error) {
	c, err := f.Driver().Open(":memory:")
	if err != nil {
		return nil, err
	}
	return f.wrap(c), nil
}

func faultDB(t *testing.T, schema string, wrap func(driver.Conn) driver.Conn) *sql.DB {
	t.Helper()
	db := sql.OpenDB(faultConnector{wrap})
	t.Cleanup(func() { _ = db.Close() })
	_, err := db.Exec(schema)
	require.NoError(t, err)
	return db
}

type faultConn struct {
	driver.Conn
	commits *int
}
type faultTx struct {
	driver.Tx
	commits *int
}

func (c faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	return faultTx{tx, c.commits}, err
}

func (tx faultTx) Commit() error {
	*tx.commits++
	return errors.Join(errors.New("unexpected commit"), tx.Tx.Rollback())
}

func (tx faultTx) Rollback() error {
	if err := tx.Tx.Rollback(); err != nil {
		return err
	}
	return sql.ErrTxDone
}

func failTx(c driver.Conn) driver.Conn { return faultConn{c, new(int)} }

func TestDuplicateCheckpointSkipsCommit(t *testing.T) {
	var commits int
	counting := func(c driver.Conn) driver.Conn { return faultConn{c, &commits} }
	s := sqliteStore{db: faultDB(t, sqliteStoreSchema, counting), bookID: "b"}
	_, err := s.db.Exec(`INSERT INTO book_checkpoints(book_id,n,checkpoint_id,checkpoint) VALUES('b',1,'cp','{"id":"cp"}')`)
	require.NoError(t, err)
	require.NoError(t, s.PutCheckpoint(t.Context(), Checkpoint{ID: "cp"}))
	require.Zero(t, commits, "a duplicate checkpoint commits nothing")
}

func TestPutRecordRollbackError(t *testing.T) {
	s := sqliteStore{db: newShelfFixture(t).open(t).db, bookID: "b"}
	_, err := s.db.Exec(`CREATE TRIGGER fail BEFORE INSERT ON book_records BEGIN SELECT RAISE(ROLLBACK,'fail'); END`)
	require.NoError(t, err)
	err = s.PutRecord(t.Context(), StoredRecord{Seq: 1, RecordID: "r"})
	require.ErrorContains(t, err, "fail")
	require.IsType(t, (*sqlite.Error)(nil), err)
}
