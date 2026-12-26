// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// rowsConn replaces the rows of every query naming match with wrap's.
type rowsConn struct {
	driver.Conn
	match string
	wrap  func(driver.Rows) driver.Rows
}

func (c rowsConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if err != nil || !strings.Contains(query, c.match) {
		return rows, err
	}
	return c.wrap(rows), nil
}

type panicRows struct {
	driver.Rows
	closed *bool
}

func (panicRows) Next([]driver.Value) error { panic("next") }

func (r panicRows) Close() error {
	*r.closed = true
	return r.Rows.Close()
}

// AdoptHostProofs closes its rows without a defer, so a panic from the driver
// that the caller recovers leaves them open.
func TestAdoptHostProofsPanicLeavesRowsOpen(t *testing.T) {
	var closed bool
	db := faultDB(t, `CREATE TABLE cadence_ticks (tick INTEGER, witnessed INTEGER, checkpoint_size INTEGER)`,
		func(c driver.Conn) driver.Conn {
			return rowsConn{c, "cadence_ticks", func(r driver.Rows) driver.Rows { return panicRows{r, &closed} }}
		})
	c := &Cadence{shelf: &Shelf{db: db}}
	require.PanicsWithValue(t, "next", func() { _, _ = c.AdoptHostProofs(t.Context(), nil) })
	require.False(t, closed)
	require.Equal(t, 1, db.Stats().InUse)
}
