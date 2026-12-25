// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordTxConnector struct {
	calls int
	opts  driver.TxOptions
	err   error
}

func (c *recordTxConnector) Connect(context.Context) (driver.Conn, error) {
	return &recordTxConn{connector: c}, nil
}

func (c *recordTxConnector) Driver() driver.Driver { return nil }

type recordTxConn struct {
	connector *recordTxConnector
}

func (c *recordTxConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected Prepare")
}

func (c *recordTxConn) Close() error { return nil }

func (c *recordTxConn) Begin() (driver.Tx, error) {
	return nil, errors.New("unexpected Begin without options")
}

func (c *recordTxConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.connector.calls++
	c.connector.opts = opts
	return nil, c.connector.err
}

func TestFindUsesRepeatableReadReadOnlyTx(t *testing.T) {
	sentinel := errors.New("stop after BeginTx")
	connector := &recordTxConnector{err: sentinel}
	db := sql.OpenDB(connector)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })

	store, err := New(db, "test-txopts", []ed25519.PublicKey{make([]byte, ed25519.PublicKeySize)})
	require.NoError(t, err)

	_, err = store.Find(t.Context(), artifact.Query{})
	require.ErrorIs(t, err, sentinel)
	assert.Equal(t, 1, connector.calls)
	assert.Equal(t, driver.IsolationLevel(sql.LevelRepeatableRead), connector.opts.Isolation)
	assert.True(t, connector.opts.ReadOnly)
}
