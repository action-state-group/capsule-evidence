// SPDX-License-Identifier: Apache-2.0

package sqlclass

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
)

// FinishRollback rolls back tx if it has not already been committed or rolled
// back, joining any rollback error other than sql.ErrTxDone into *err. It runs
// unconditionally so a panic inside a transaction callback still releases tx.
func FinishRollback(tx *sql.Tx, err *error) {
	if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
		*err = errors.Join(*err, rollbackErr)
	}
}

// InTx runs run inside a transaction opened with opts, committing when run
// returns nil and rolling back otherwise (including on panic).
func InTx(ctx context.Context, db *sql.DB, opts *sql.TxOptions, run func(*sql.Tx) error) (err error) {
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer FinishRollback(tx, &err)
	if err = run(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Retry runs run up to five times while retryable reports a transient failure,
// waiting 10ms, 20ms, 40ms, and 80ms between attempts. Retrying is safe only
// for a caller-owned, fully rolled-back transaction.
func Retry(ctx context.Context, retryable func(error) bool, run func() error) error {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := run()
		if err == nil || !retryable(err) || attempt == 4 {
			return err
		}
		timer := time.NewTimer(time.Duration(1<<attempt) * 10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// CheckDuplicate validates a record already stored under the same capsule ID:
// differing checksums conflict, and a record with any purged artifact cannot
// be resurrected.
func CheckDuplicate(old artifact.Record, oldHash, wantHash string) error {
	if oldHash != wantHash {
		return artifact.ErrConflict
	}
	for _, a := range old.Artifacts {
		if a.State == artifact.Purged {
			return artifact.ErrPurged
		}
	}
	return nil
}
