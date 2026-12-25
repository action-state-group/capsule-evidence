// SPDX-License-Identifier: Apache-2.0

package sqlclass

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFinishRollback(t *testing.T) {
	t.Run("normal commit ignores ErrTxDone", func(t *testing.T) {
		db := open(t)
		db.SetMaxOpenConns(1)
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())

		var retErr error
		FinishRollback(tx, &retErr)
		assert.NoError(t, retErr)
		assert.Equal(t, 0, db.Stats().InUse)
	})

	t.Run("error rollback preserves error and releases conn", func(t *testing.T) {
		db := open(t)
		db.SetMaxOpenConns(1)
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		_, err = tx.ExecContext(t.Context(), "INSERT INTO t(id) VALUES('err')")
		require.NoError(t, err)

		sentinel := errors.New("boom")
		retErr := sentinel
		FinishRollback(tx, &retErr)
		assert.ErrorIs(t, retErr, sentinel)
		assert.Equal(t, 0, db.Stats().InUse)

		var n int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM t").Scan(&n))
		assert.Equal(t, 0, n)
	})

	t.Run("panic rollback releases conn and reverts write", func(t *testing.T) {
		db := open(t)
		db.SetMaxOpenConns(1)
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			tx, err := db.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			var retErr error
			defer FinishRollback(tx, &retErr)
			_, err = tx.ExecContext(t.Context(), "INSERT INTO t(id) VALUES('panic')")
			require.NoError(t, err)
			panic("tx panic")
		}()
		require.Equal(t, "tx panic", recovered)
		assert.Equal(t, 0, db.Stats().InUse)

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var n int
		require.NoError(t, db.QueryRowContext(ctx, "SELECT COUNT(*) FROM t").Scan(&n))
		assert.Equal(t, 0, n)
	})
}

func TestInTx(t *testing.T) {
	t.Run("commit persists row", func(t *testing.T) {
		db := open(t)
		err := InTx(t.Context(), db, nil, func(tx *sql.Tx) error {
			_, execErr := tx.ExecContext(t.Context(), "INSERT INTO t(id) VALUES('ok')")
			return execErr
		})
		require.NoError(t, err)
		var n int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM t WHERE id='ok'").Scan(&n))
		assert.Equal(t, 1, n)
	})

	t.Run("error rolls back row", func(t *testing.T) {
		db := open(t)
		sentinel := errors.New("abort")
		err := InTx(t.Context(), db, nil, func(tx *sql.Tx) error {
			_, execErr := tx.ExecContext(t.Context(), "INSERT INTO t(id) VALUES('err')")
			require.NoError(t, execErr)
			return sentinel
		})
		require.ErrorIs(t, err, sentinel)
		var n int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM t").Scan(&n))
		assert.Equal(t, 0, n)
	})

	t.Run("panic rolls back row and releases single conn", func(t *testing.T) {
		db := open(t)
		db.SetMaxOpenConns(1)
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_ = InTx(t.Context(), db, nil, func(tx *sql.Tx) error {
				_, execErr := tx.ExecContext(t.Context(), "INSERT INTO t(id) VALUES('panic')")
				require.NoError(t, execErr)
				panic("intx panic")
			})
		}()
		require.Equal(t, "intx panic", recovered)
		assert.Equal(t, 0, db.Stats().InUse)

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var n int
		require.NoError(t, db.QueryRowContext(ctx, "SELECT COUNT(*) FROM t").Scan(&n))
		assert.Equal(t, 0, n)
	})

	t.Run("begin error with canceled context", func(t *testing.T) {
		db := open(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		called := false
		err := InTx(ctx, db, nil, func(*sql.Tx) error {
			called = true
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, called)
	})
}

func TestRetry(t *testing.T) {
	transient := errors.New("transient")
	permanent := errors.New("permanent")
	isTransient := func(err error) bool { return errors.Is(err, transient) }

	t.Run("context canceled upfront skips run", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		called := false
		err := Retry(ctx, isTransient, func() error {
			called = true
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, called)
	})

	t.Run("context canceled mid-backoff stops promptly", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
		defer cancel()
		attempts := 0
		err := Retry(ctx, isTransient, func() error {
			attempts++
			return transient
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, attempts, 5)
	})

	t.Run("non-retryable stops after first attempt", func(t *testing.T) {
		attempts := 0
		err := Retry(t.Context(), isTransient, func() error {
			attempts++
			return permanent
		})
		require.ErrorIs(t, err, permanent)
		assert.Equal(t, 1, attempts)
	})

	t.Run("succeeds on retry", func(t *testing.T) {
		attempts := 0
		err := Retry(t.Context(), isTransient, func() error {
			attempts++
			if attempts < 3 {
				return transient
			}
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, 3, attempts)
	})

	t.Run("exhausts five attempts", func(t *testing.T) {
		attempts := 0
		err := Retry(t.Context(), isTransient, func() error {
			attempts++
			return transient
		})
		require.ErrorIs(t, err, transient)
		assert.Equal(t, 5, attempts)
	})

	t.Run("nil error never retries even if predicate returns true", func(t *testing.T) {
		attempts := 0
		err := Retry(t.Context(), func(error) bool { return true }, func() error {
			attempts++
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, 1, attempts)
	})
}

func TestCheckDuplicate(t *testing.T) {
	present := artifact.Record{Artifacts: []artifact.Artifact{{Name: "payload", State: artifact.Present}}}
	purged := artifact.Record{Artifacts: []artifact.Artifact{
		{Name: "payload", State: artifact.Present},
		{Name: "note", State: artifact.Purged},
	}}

	assert.NoError(t, CheckDuplicate(present, "abc", "abc"))
	assert.ErrorIs(t, CheckDuplicate(present, "abc", "def"), artifact.ErrConflict)
	assert.ErrorIs(t, CheckDuplicate(purged, "abc", "abc"), artifact.ErrPurged)
	assert.ErrorIs(t, CheckDuplicate(purged, "abc", "def"), artifact.ErrConflict)
}
