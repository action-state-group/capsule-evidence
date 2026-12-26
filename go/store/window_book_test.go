// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql/driver"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// moreSets reports a further result set, so database/sql keeps the rows open
// at the end of the first one until they are closed.
type moreSets struct{ driver.Rows }

func (moreSets) HasNextResultSet() bool { return true }
func (moreSets) NextResultSet() error   { return io.EOF }

// ReadShelfWindowFrom holds its column rows until it returns: on a handle of
// one connection whose driver reports a further result set, the policy query
// waits for that connection until the context ends.
func TestReadShelfWindowFromHoldsColumnRows(t *testing.T) {
	db := faultDB(t, `CREATE TABLE shelf_window (id INTEGER)`, func(c driver.Conn) driver.Conn {
		return rowsConn{c, "pragma_table_info", func(r driver.Rows) driver.Rows { return moreSets{r} }}
	})
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := ReadShelfWindowFrom(ctx, db)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.EqualValues(t, 1, db.Stats().WaitCount)
}
